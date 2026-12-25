use std::sync::Arc;

use super::{
  super::{
    listeners::encode_listen,
    recovery::encode_recovery,
    task_manager::{EffectOutcome, TaskClient, TaskEffect, TaskPayload, TaskSpec},
  },
  OperationDeps, ensure_self_descriptor,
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

/// The listen effect: bind the advertised
/// endpoint, spawn the bounded-backoff accept loop into the node's
/// tracked connection tasks, register the listener, and publish the
/// advertised endpoint. Peers dial the advertised name (never the bound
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
  let shutdown = planes.shutdown.subscribe();
  let connection_tasks = Arc::clone(&planes.connection_tasks);
  let accept_listener = Arc::clone(&listener);
  let insert_listener = Arc::clone(&listener);
  let attachment = bound.clone();
  // The accept loop is a tracked connection task: shutdown aborts it
  // through the registry's abort handle (it parks on `accept()` and
  // cannot exit cooperatively with the graceful signal), and the registry
  // keeps that handle for the explicit stop and the leave teardown too (a
  // second abort of an already-aborted task is a no-op).
  let accept = tokio::spawn(async move {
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
      let driver = driver.clone();
      let packet = packet.clone();
      let sessions = sessions.clone();
      let shutdown = shutdown.clone();
      let attachment = attachment.clone();
      let task = tokio::spawn(async move {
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
      });
      if let Ok(mut tasks) = connection_tasks.lock() {
        tasks.push(task);
      }
    }
  });
  let abort = accept.abort_handle();
  if let Ok(mut tasks) = planes.connection_tasks.lock() {
    tasks.push(accept);
  }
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
  planes
    .listeners
    .lock()
    .map_err(|_| Error::poisoned("listener registry"))?
    .insert(id.clone(), (published.clone(), insert_listener, abort));
  // Publish the advertised endpoint so the next anti-entropy tick pages
  // it in the local descriptor (recovery dials peers through published
  // endpoints).
  if let Ok(mut endpoints) = planes.published_endpoints.lock()
    && !endpoints.contains(&published)
  {
    endpoints.push(published.clone());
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
  Ok(EffectOutcome::new(encode_listen(&ListenerView::new(
    id, published,
  ))?))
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

/// The stop-listener effect: the shared teardown, which removes the
/// registry entry, wakes and aborts the accept loop, and unpublishes the
/// advertised endpoint.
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
