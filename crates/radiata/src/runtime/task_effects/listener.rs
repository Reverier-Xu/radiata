use std::sync::Arc;

use super::{
  super::{
    listeners::{ACCEPT_BACKOFF_STEP, ListenerTask, encode_listen},
    recovery::encode_recovery,
    task_manager::{EffectOutcome, TaskClient, TaskEffect, TaskPayload, TaskSpec},
  },
  OperationDeps, ensure_self_descriptor, track_connection_task,
};
use crate::{
  Endpoint, Error, ListenerId, ListenerView, RecoveryChanged, RecoveryView, Result, Task, TaskKind,
  extension_registry::ExtensionRegistry,
  session::stream::{DialClass, DialDirection, run_session},
  task::encode_unit,
  time::now_seconds,
  transport::registry::{Transport, TransportListener},
};

/// Admits one new listener binding. The effect binds the advertised
/// endpoint and runs its bounded-backoff accept loop.
///
/// Admission-time failures are the pure shape checks (a stopped node,
/// an endpoint whose transport selector does not resolve in the
/// registry); the bind syscall and the frozen-store refusal are
/// effect-time and surface on the task's [`Task::wait`].
pub(crate) async fn listen(
  extensions: &ExtensionRegistry, tasks: &TaskClient, endpoint: Endpoint,
) -> Result<Task<ListenerView>> {
  let transport = extensions.resolve_transport(&endpoint.selector())?;
  let effect: TaskEffect = Arc::new(move |deps, _attempt| {
    let transport = Arc::clone(&transport);
    let endpoint = endpoint.clone();
    Box::pin(async move { reconcile_listen(deps, transport, endpoint).await })
  });
  let id = tasks
    .submit(TaskSpec::new(TaskKind::LISTEN, TaskPayload::None), effect)
    .await?;
  Ok(Task::from_parts(
    id,
    TaskKind::LISTEN,
    tasks.observer.clone(),
  ))
}

/// Bind, prepare the result, and publish the registry-owned accept loop.
/// Peers dial the advertised name (never the bound
/// wildcard socket); custom transports publish the endpoint their
/// listener reports.
async fn reconcile_listen(
  deps: Arc<OperationDeps>, transport: Arc<dyn Transport>, endpoint: Endpoint,
) -> Result<EffectOutcome> {
  let planes = deps.planes();
  planes.context.require_unblocked()?;
  let listener: Arc<dyn TransportListener> = Arc::from(transport.bind(endpoint.clone()).await?);
  let bound = listener.local_endpoint();
  let driver = planes.driver.clone();
  let sessions = planes.sessions.clone();
  let packet = Arc::clone(&planes.packet);
  let shutdown = planes.shutdown_rx.clone();
  let connection_tasks = Arc::clone(&planes.connection_tasks);
  let accept_listener = Arc::clone(&listener);
  let attachment = bound.clone();
  // Keep this future inert until every fallible publication step succeeds.
  let accept = async move {
    tracing::debug!("accept loop started");
    // The hint provider is evaluated per accepted connection (after the
    // kernel accept, before the upgrade response): a credential rotation
    // during the blocking wait is reflected in the very next join.
    let hint_provider_driver = driver.clone();
    let hint_provider = move || hint_provider_driver.merge_hint().ok().flatten();
    // Consecutive failed upgrades: drives the bounded accept backoff,
    // so a persistently failing accept sleeps longer and never spins;
    // a success clears the count.
    let mut accept_failures: u32 = 0;
    loop {
      let accepted = accept_listener.accept(&hint_provider).await;
      let mut connection = match accepted {
        Ok(connection) => {
          accept_failures = 0;
          connection
        }
        Err(error) => {
          // A failed TLS/prelude upgrade must not kill the listener;
          // consecutive failures back off on a bounded growing delay.
          accept_failures = accept_failures.saturating_add(1);
          let delay = super::super::listeners::accept_backoff(accept_failures);
          tracing::debug!(
            kind = ?error.kind(),
            consecutive = accept_failures,
            delay_ms = delay.as_millis(),
            "accept failed; backing off"
          );
          tokio::time::sleep(delay).await;
          continue;
        }
      };
      if shutdown.has_changed().unwrap_or(true) {
        // Leave may still need a pending accept to acknowledge close.
        // Keep accepting without handing off sessions or spinning on a
        // provider that always has another connection ready.
        drop(connection);
        tokio::time::sleep(ACCEPT_BACKOFF_STEP).await;
        continue;
      }
      let driver = driver.clone();
      let packet = packet.clone();
      let sessions = sessions.clone();
      let shutdown = shutdown.clone();
      let attachment = attachment.clone();
      let task = async move {
        // Shutdown may have raced the handoff before this first poll.
        if shutdown.has_changed().unwrap_or(true) {
          return;
        }
        match driver.respond(&mut connection).await {
          Ok(session) => {
            // Keep the authenticated session open: it serves packet
            // streams until the connection closes.
            run_session(
              connection,
              session,
              packet,
              sessions,
              shutdown,
              DialDirection::Incoming,
              attachment.clone(),
              None,
              // An accepted inbound session is the peer's caller dial: the
              // node's own topology, never reclaimed by pruning.
              DialClass::Caller,
            )
            .await;
          }
          Err(error) => {
            // A typed rejection must reach the dialer before the socket
            // disappears: close gracefully so the failure frame drains.
            let _ = connection.close().await;
            tracing::warn!(kind = ?error.kind(), context = %error, "session establishment failed");
          }
        }
      };
      track_connection_task(&connection_tasks, Box::pin(task));
    }
  };
  let id = ListenerId::generate(planes.entropy.as_ref())?;
  // Publish the caller's advertised endpoint, not the bound socket
  // address: peers dial the advertised name, which re-resolves across
  // network moves. A named endpoint binds the wildcard socket (see
  // the TCP bind rule), whose local address (0.0.0.0) is local
  // plumbing and undialable from other nodes. Literal-IP endpoints
  // publish the bound form directly: the requested host is the bound
  // host, and a wildcard port resolves to the real one. Custom
  // transports publish the endpoint their listener reports: the
  // medium owns its own address resolution, and the reported form is
  // its dialable contract.
  let published = if endpoint.host().is_some() {
    // URL form: keep the advertised host (it re-resolves as the machine
    // moves networks), take the bound port.
    if endpoint.host() == bound.host() {
      bound
    } else {
      endpoint.with_port(
        bound
          .port()
          .ok_or_else(|| Error::internal("listener port"))?,
      )?
    }
  } else {
    // Custom form: the medium owns its own address resolution, and the
    // reported form is its dialable contract.
    bound
  };
  let output = encode_listen(&ListenerView::new(id.clone(), published.clone()))?;
  {
    let mut listeners = planes
      .listeners
      .lock()
      .map_err(|_| Error::poisoned("listener registry"))?;
    // Pair with leave's listener snapshot, even if bind started earlier.
    if planes.network_stopped() {
      return Err(Error::shutting_down("listener publication"));
    }
    let std::collections::btree_map::Entry::Vacant(slot) = listeners.entry(id) else {
      return Err(Error::conflict("listener id"));
    };
    let mut endpoints = planes
      .published_endpoints
      .lock()
      .map_err(|_| Error::poisoned("published endpoints"))?;
    if !endpoints.contains(&published) {
      endpoints.push(published.clone());
    }
    slot.insert((published, Arc::new(ListenerTask::spawn(listener, accept))));
  }
  // Eager publication at the listener transition: the member read views
  // never await the lazy ensure inline, so the listener effect publishes
  // the descriptor here, on this effect's own lane, so a read that
  // follows the listen task's completion deterministically observes the
  // local node.
  // Best-effort by the maintenance tick's contract: a failed
  // publication defers to the read views' kick and the tick's own
  // rewrite without failing the already-bound listener.
  if let Err(error) = ensure_self_descriptor(&deps).await {
    tracing::warn!(
      kind = ?error.kind(),
      "eager descriptor publication at listen deferred to the lazy paths"
    );
  }
  Ok(EffectOutcome::new(output))
}

/// Admits one listener teardown by id. The effect unbinds the listener
/// and unpublishes its advertised endpoint.
///
/// Admission-time failures are the pure shape checks only (a stopped
/// node); an unknown listener id is effect-time and surfaces on the
/// task's [`Task::wait`] as [`crate::ErrorKind::NotFound`].
pub(crate) async fn stop_listener(tasks: &TaskClient, listener: ListenerId) -> Result<Task<()>> {
  let effect: TaskEffect = Arc::new(move |deps, _attempt| {
    let listener = listener.clone();
    Box::pin(async move { reconcile_stop_listener(deps, listener).await })
  });
  let id = tasks
    .submit(
      TaskSpec::new(TaskKind::STOP_LISTENER, TaskPayload::None),
      effect,
    )
    .await?;
  Ok(Task::from_parts(
    id,
    TaskKind::STOP_LISTENER,
    tasks.observer.clone(),
  ))
}

/// Join the accept loop and release its binding before reporting success.
async fn reconcile_stop_listener(
  deps: Arc<OperationDeps>, listener: ListenerId,
) -> Result<EffectOutcome> {
  let planes = deps.planes();
  super::super::listeners::stop_listener(&planes.listeners, &planes.published_endpoints, &listener)
    .await?;
  Ok(EffectOutcome::new(encode_unit()?))
}

/// Admits one bounded immediate recovery cycle. The effect forces the
/// controller's immediate cycle on the shared controller instance and
/// publishes the recovery view (with its [`crate::RecoveryChanged`]
/// event when the observation moved).
///
/// Admission-time failures are the pure shape checks only (a stopped
/// node); the cycle itself never fails the task.
pub(crate) async fn start_recovery(tasks: &TaskClient) -> Result<Task<RecoveryView>> {
  let effect: TaskEffect =
    Arc::new(|deps, _attempt| Box::pin(async move { reconcile_start_recovery(deps).await }));
  let id = tasks
    .submit(
      TaskSpec::new(TaskKind::START_RECOVERY, TaskPayload::None),
      effect,
    )
    .await?;
  Ok(Task::from_parts(
    id,
    TaskKind::START_RECOVERY,
    tasks.observer.clone(),
  ))
}

/// The start-recovery effect: force the immediate cycle on the shared
/// controller, publish the view, and emit the change event when the
/// observation moved.
async fn reconcile_start_recovery(deps: Arc<OperationDeps>) -> Result<EffectOutcome> {
  let planes = deps.planes();
  let mut controller = planes
    .recovery
    .lock()
    .map_err(|_| Error::poisoned("recovery controller"))?;
  let before = super::super::recovery::recovery_view(&controller);
  controller.immediate(now_seconds());
  let after = super::super::recovery::recovery_view(&controller);
  drop(controller);
  if after != before {
    deps.events().emit(RecoveryChanged::new(after.clone()));
  }
  Ok(EffectOutcome::new(encode_recovery(&after)?))
}

#[cfg(test)]
mod listener_lifecycle_tests {
  use std::{sync::Arc, time::Duration};

  use super::{OperationDeps, reconcile_listen, reconcile_stop_listener};
  use crate::{
    BoxFuture, Endpoint, ErrorKind, ListenerId, ReplaceIdentityAndDeleteOldCoreMetadata, Result,
    ShutdownReason,
    runtime::{
      LifecycleSnapshot, leave,
      shutdown::finish_shutdown,
      supervisor::{LifecyclePublisher, RuntimeDependencies, test_support},
      task_manager::{TaskManagerDeps, spawn_task_manager},
    },
    time::HostWallClock,
    transport::{
      connection::Connection,
      registry::{Transport, TransportAdmission, TransportListener},
      tcp::TcpTransport,
    },
  };

  async fn dependencies() -> RuntimeDependencies {
    let (factory, config) = test_support::reference_and_config();
    test_support::runtime_fixture_over(factory, config, |_| {})
      .await
      .dependencies
  }

  async fn listen(deps: &Arc<OperationDeps>) -> (ListenerId, Endpoint) {
    reconcile_listen(
      Arc::clone(deps),
      Arc::new(TcpTransport::new()),
      Endpoint::parse("tcp://127.0.0.1:0").unwrap(),
    )
    .await
    .unwrap();
    let registry = deps.planes().listeners.lock().unwrap();
    let (id, (endpoint, _)) = registry.first_key_value().unwrap();
    (id.clone(), endpoint.clone())
  }

  #[tokio::test]
  async fn failed_listener_publication_drops_the_binding_without_starting_accept() {
    let deps = dependencies().await.operations.unwrap();
    let listeners = Arc::clone(&deps.planes().listeners);
    let _ = std::thread::spawn(move || {
      let _guard = listeners.lock().unwrap();
      panic!("poison the listener registry");
    })
    .join();
    let tcp = Arc::new(TcpTransport::new());
    let endpoint = tcp
      .bind(Endpoint::parse("tcp://127.0.0.1:0").unwrap())
      .await
      .unwrap()
      .local_endpoint();
    let Err(error) = reconcile_listen(Arc::clone(&deps), tcp.clone(), endpoint.clone()).await
    else {
      panic!("a poisoned registry cannot publish a listener");
    };
    assert_eq!(error.kind(), ErrorKind::Internal);
    assert!(deps.planes().connection_tasks.lock().unwrap().is_empty());
    assert!(deps.planes().published_endpoints.lock().unwrap().is_empty());
    tcp
      .bind(endpoint)
      .await
      .expect("the failed bind must be released immediately");
  }

  #[tokio::test]
  async fn bind_finishing_after_leave_cannot_republish_a_listener() {
    #[derive(Debug)]
    struct SlowBind;

    impl Transport for SlowBind {
      fn admission(&self) -> TransportAdmission {
        TcpTransport::new().admission()
      }

      fn bind(&self, endpoint: Endpoint) -> BoxFuture<'static, Result<Box<dyn TransportListener>>> {
        Box::pin(async move {
          tokio::task::yield_now().await;
          TcpTransport::new().bind(endpoint).await
        })
      }

      fn connect(&self, endpoint: Endpoint) -> BoxFuture<'static, Result<Connection>> {
        TcpTransport::new().connect(endpoint)
      }
    }

    let deps = dependencies().await.operations.unwrap();
    let planes = deps.planes();
    let (client, manager) = spawn_task_manager(TaskManagerDeps {
      entropy: Arc::clone(&planes.entropy),
      clock: Arc::new(HostWallClock),
      operations: Arc::clone(&deps),
      leave_signal: planes.leave_signal.clone(),
    })
    .unwrap();
    let endpoint = Endpoint::parse("tcp://127.0.0.1:0").unwrap();
    let mut bind = std::pin::pin!(reconcile_listen(
      Arc::clone(&deps),
      Arc::new(SlowBind),
      endpoint
    ));
    assert!(futures_util::poll!(&mut bind).is_pending());
    // No supervisor: only leave itself can close publication here.
    leave(&client, ReplaceIdentityAndDeleteOldCoreMetadata::new())
      .await
      .unwrap()
      .wait()
      .await
      .unwrap();
    let Err(error) = bind.await else {
      panic!("leave must fence the in-flight bind");
    };
    assert_eq!(error.kind(), ErrorKind::ShuttingDown);
    assert!(planes.listeners.lock().unwrap().is_empty());
    assert!(planes.published_endpoints.lock().unwrap().is_empty());
    manager.begin_shutdown();
    manager.drain().await;
  }

  #[tokio::test]
  async fn existing_listener_drops_accepts_during_shutdown_without_handing_off_connections() {
    let deps = dependencies().await.operations.unwrap();
    let (id, endpoint) = listen(&deps).await;
    deps.planes().shutdown.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(2), async {
      let mut connection = TcpTransport::new().connect(endpoint).await.unwrap();
      assert!(connection.receive().await.unwrap().is_none());
    })
    .await
    .expect("the accepted stream must be dropped without a handshake");
    assert!(deps.planes().connection_tasks.lock().unwrap().is_empty());
    reconcile_stop_listener(deps, id).await.unwrap();
  }

  #[tokio::test]
  async fn explicit_stop_releases_the_port_before_returning() {
    let deps = dependencies().await.operations.unwrap();
    let (id, endpoint) = listen(&deps).await;
    reconcile_stop_listener(Arc::clone(&deps), id)
      .await
      .unwrap();
    assert!(deps.planes().listeners.lock().unwrap().is_empty());
    assert!(deps.planes().published_endpoints.lock().unwrap().is_empty());
    TcpTransport::new()
      .bind(endpoint)
      .await
      .expect("immediate rebind after stop");
  }

  #[tokio::test]
  async fn cancelled_listener_stop_leaves_the_join_owned_by_shutdown() {
    let dependencies = dependencies().await;
    let deps = dependencies.operations.clone().unwrap();
    let (id, endpoint) = listen(&deps).await;
    // On the current-thread runtime the accept task cannot finish its
    // cancellation until we yield. Drop stop while it awaits the join.
    tokio::select! {
      biased;
      _ = reconcile_stop_listener(Arc::clone(&deps), id.clone()) => panic!("stop did not await accept"),
      () = std::future::ready(()) => {}
    }
    let listeners = &deps.planes().listeners;
    assert!(listeners.lock().unwrap().contains_key(&id));
    let (_tx, control) = tokio::sync::mpsc::channel(1);
    let (state, _rx) = tokio::sync::watch::channel(LifecycleSnapshot::starting());
    finish_shutdown(
      control,
      tokio::task::JoinSet::new(),
      dependencies,
      Vec::new(),
      &mut LifecyclePublisher::new(state),
      None,
      ShutdownReason::Explicit,
    )
    .await;
    assert!(listeners.lock().unwrap().is_empty());
    TcpTransport::new()
      .bind(endpoint)
      .await
      .expect("shutdown must join even a partially stopped loop");
  }
}
