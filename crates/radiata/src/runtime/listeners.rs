//! The listener plane: binding advertised endpoints, the bounded-backoff
//! accept and upgrade loop, and the shared teardown used by the
//! stop-listener effect and the leave teardown. The listen effect itself
//! lives in [`super::task_effects`] (`reconcile_listen`); both mutate the
//! one shared listener registry.

use std::{panic::AssertUnwindSafe, sync::Arc, time::Duration};

use futures_util::{FutureExt, StreamExt, stream::FuturesUnordered};
use minicbor::{Decode, Encode};
use tokio::{
  sync::{oneshot, watch},
  time::{Instant, Timeout, sleep_until, timeout},
};

use super::supervisor::ListenerRegistry;
use crate::{
  Endpoint, Error, PageCursor, ProviderErrorContext, ProviderErrorKind, Result, TaskOutput,
  api::BoxFuture,
  identity::id::{Id, IdFamily, IdGenerator, Sealed},
  membership::sync::PublishedEndpoints,
  task::output::{decode, decode_field, encode},
  transport::{
    connection::Connection,
    framing::MergeHint,
    registry::{PendingUpgrade, TransportListener},
  },
  view::page_view,
};

pub struct ListenerFamily;
impl Sealed for ListenerFamily {}
impl IdFamily for ListenerFamily {
  const GENERATOR: IdGenerator = IdGenerator::new("ListenerId", "listener", "listener id");
}
pub type ListenerId = Id<ListenerFamily>;

crate::task::declare_core_tasks! {
  LISTEN, TASK_LISTEN_TAG, "radiata.woooo.tech/tasks/listen", Local, false, Once, None;
  STOP_LISTENER, TASK_STOP_LISTENER_TAG, "radiata.woooo.tech/tasks/stop-listener", Local, false, Once, None;
}

/// One bound listener returned by `Listen`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ListenerView {
  id: ListenerId,
  endpoint: Endpoint,
}

impl ListenerView {
  pub fn id(&self) -> &ListenerId {
    &self.id
  }

  pub fn endpoint(&self) -> &Endpoint {
    &self.endpoint
  }

  pub(crate) const fn new(id: ListenerId, endpoint: Endpoint) -> Self {
    Self { id, endpoint }
  }
}

page_view!(
  /// One bounded page of listener observations.
  ListenerPage,
  ListenerView
);

/// The listen result: the bound listener.
pub(crate) fn encode_listen(view: &ListenerView) -> Result<TaskOutput> {
  encode(&ListenerViewWire {
    id: view.id().as_str().to_owned(),
    endpoint: view.endpoint().as_str().to_owned(),
  })
}

pub(crate) fn decode_listen(bytes: &[u8]) -> Result<ListenerView> {
  let wire: ListenerViewWire = decode(bytes)?;
  Ok(ListenerView::new(
    decode_field(ListenerId::parse(&wire.id))?,
    decode_field(Endpoint::parse(&wire.endpoint))?,
  ))
}

#[derive(Decode, Encode)]
#[cbor(array)]
struct ListenerViewWire {
  #[n(0)]
  id: String,
  #[n(1)]
  endpoint: String,
}

/// Once full, leave further connections with the transport until an
/// upgrade finishes. These futures live only in the listener task.
const MAX_PENDING_UPGRADES: usize = 16;

/// The accept-loop backoff: every consecutive failed upgrade delays the
/// next accept by one step, capped at `ACCEPT_BACKOFF_MAX_STEPS` steps,
/// so a persistently broken accept cannot spin hot; one success clears
/// the backoff. A single failed upgrade costs nothing (the delay applies
/// only from the second consecutive failure on).
pub(super) const ACCEPT_BACKOFF_STEP: Duration = Duration::from_millis(100);
pub(super) const ACCEPT_BACKOFF_MAX_STEPS: u32 = 5;

/// The delay after the `failures`-th consecutive failed accept: the
/// first failure does not sleep (a single bad upgrade must not delay the
/// next accept), and every further failure adds one step up to the cap.
pub(super) fn accept_backoff(failures: u32) -> Duration {
  let steps = failures.saturating_sub(1).min(ACCEPT_BACKOFF_MAX_STEPS);
  ACCEPT_BACKOFF_STEP.saturating_mul(steps)
}

async fn accept_loop(
  listener: Arc<dyn TransportListener>, hint: impl Fn() -> Option<MergeHint> + Send + Sync,
  upgrade_deadline: Duration, mut stop: oneshot::Receiver<()>, shutdown: watch::Receiver<()>,
  mut handoff: impl FnMut(Connection),
) {
  tracing::debug!("accept loop started");
  let mut failures = 0_u32;
  let mut upgrades = FuturesUnordered::<Timeout<PendingUpgrade<'_>>>::new();
  let mut resume_at = None;
  let mut stopping = false;
  // Keep the same raw accept across upgrade completions: a provider's
  // accept need not be cancellation safe or support concurrent calls.
  let mut incoming = listener.accept_pending(&hint);
  loop {
    let accepted = tokio::select! {
      biased;
      _ = &mut stop, if !stopping => {
        stopping = true;
        resume_at = None;
        upgrades.clear();
        continue;
      }
      Some(result) = upgrades.next(), if !upgrades.is_empty() => match result {
        Ok(result) => result.map(Some),
        Err(_) => {
          tracing::debug!(deadline = ?upgrade_deadline, "transport upgrade deadline elapsed");
          Err(Error::provider(ProviderErrorKind::Io, ProviderErrorContext::TransportAccept))
        }
      },
      // Only raw accept backs off. Already accepted streams keep progressing.
      result = async {
        if let Some(deadline) = resume_at {
          sleep_until(deadline).await;
        }
        (&mut incoming).await
      }, if upgrades.len() < MAX_PENDING_UPGRADES => {
        resume_at = None;
        incoming = listener.accept_pending(&hint);
        match result {
          Ok(_) if stopping => Ok(None),
          Ok(upgrade) => {
            upgrades.push(timeout(upgrade_deadline, upgrade));
            continue;
          }
          Err(error) => Err(error),
        }
      }
    };
    match accepted {
      Ok(connection) => {
        failures = 0;
        if let Some(connection) = connection.filter(|_| !shutdown.has_changed().unwrap_or(true)) {
          resume_at = None;
          handoff(connection);
        } else {
          // Leave or stop may still need an accept to acknowledge close.
          // Don't spin on a provider that always has a stream ready.
          resume_at = Some(Instant::now() + ACCEPT_BACKOFF_STEP);
        }
      }
      Err(error) => {
        // Raw accept and upgrade failures share the original backoff.
        failures = failures.saturating_add(1);
        let delay = accept_backoff(failures);
        tracing::debug!(
          kind = ?error.kind(),
          consecutive = failures,
          delay_ms = delay.as_millis(),
          "accept failed; backing off"
        );
        resume_at = (!delay.is_zero()).then(|| Instant::now() + delay);
      }
    }
  }
}

struct BoundListener {
  close: Option<BoxFuture<'static, Result<()>>>,
  close_error: Option<Error>,
  accept: tokio::task::JoinHandle<()>,
}

impl Drop for BoundListener {
  fn drop(&mut self) {
    self.accept.abort();
  }
}

/// Stop borrows both futures in place. A cancelled stop may already have
/// consumed the provider's only close acknowledgement, so the next stop
/// must resume that exact future, not issue another close.
pub(crate) struct ListenerTask {
  bound: tokio::sync::Mutex<Option<BoundListener>>,
}

impl ListenerTask {
  pub(super) fn spawn(
    listener: Arc<dyn TransportListener>,
    hint: impl Fn() -> Option<MergeHint> + Send + Sync + 'static, upgrade_deadline: Duration,
    shutdown: watch::Receiver<()>, handoff: impl FnMut(Connection) + Send + 'static,
  ) -> Self {
    let (stop, stopping) = oneshot::channel();
    let accept = tokio::spawn(accept_loop(
      Arc::clone(&listener),
      hint,
      upgrade_deadline,
      stopping,
      shutdown,
      handoff,
    ));
    Self {
      bound: tokio::sync::Mutex::new(Some(BoundListener {
        close: Some(Box::pin(async move {
          // Even a full upgrade queue must allow accept to acknowledge close.
          let _ = stop.send(());
          listener.close().await
        })),
        close_error: None,
        accept,
      })),
    }
  }

  async fn release(&self, signal_close: bool) -> Option<Result<()>> {
    let mut bound = self.bound.lock().await;
    let binding = bound.as_mut()?;
    if let Some(close) = &mut binding.close {
      // Accept may need to acknowledge close. Save any failure before
      // joining so a cancelled stop can resume without polling close again.
      if signal_close {
        binding.close_error = match AssertUnwindSafe(close).catch_unwind().await {
          Ok(result) => result.err(),
          Err(_) => Some(Error::internal("listener close panicked")),
        };
      }
      binding.close = None;
    }
    binding.accept.abort();
    let _ = (&mut binding.accept).await;
    let outcome = binding.close_error.take().map_or(Ok(()), Err);
    *bound = None;
    Some(outcome)
  }
}

/// After the manager drains no new listener can publish. Shutdown must
/// not wait on a provider's close future; abort and join the loop itself.
pub(super) async fn shutdown_listeners(listeners: &ListenerRegistry) {
  let tasks = std::mem::take(
    &mut *listeners
      .lock()
      .unwrap_or_else(std::sync::PoisonError::into_inner),
  );
  for (_, task) in tasks.into_values() {
    let _ = task.release(false).await;
  }
}

/// Explicit stop and leave unpublish only after the binding is released.
pub(super) async fn stop_listener(
  listeners: &ListenerRegistry, published_endpoints: &PublishedEndpoints, listener: &ListenerId,
) -> Result<()> {
  let task = listeners
    .lock()
    .map_err(|_| Error::poisoned("listener registry"))?
    .get(listener)
    .map(|(_, task)| Arc::clone(task))
    .ok_or_else(|| Error::not_found("listener"))?;
  // Even a panicking provider has released its binding at this point.
  let outcome = task
    .release(true)
    .await
    .ok_or_else(|| Error::not_found("listener"))?;
  let mut listeners = listeners
    .lock()
    .map_err(|_| Error::poisoned("listener registry"))?;
  let (endpoint, _) = listeners
    .remove(listener)
    .ok_or_else(|| Error::not_found("listener"))?;
  if !listeners.values().any(|(other, _)| other == &endpoint) {
    published_endpoints.remove(&endpoint)?;
  }
  outcome
}

#[cfg(test)]
mod stop_listener_tests {
  use std::{
    collections::BTreeMap,
    sync::{
      Arc, Mutex,
      atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
  };

  use tokio::sync::Notify;

  use super::{ACCEPT_BACKOFF_STEP, ListenerTask, MAX_PENDING_UPGRADES, stop_listener};
  use crate::{
    Endpoint, Error, ErrorKind, ProviderErrorContext, ProviderErrorKind, Result,
    api::BoxFuture,
    runtime::{ListenerId, supervisor::ListenerRegistry},
    session::connection_frame_rules,
    transport::{
      TransportAdmission,
      connection::{CHANNEL_BINDING_LEN, Connection},
      framing::MergeHint,
      registry::{PendingUpgrade, TransportListener},
    },
  };

  #[derive(Debug, Default)]
  struct ConfirmingListener {
    panic_on_close: bool,
    close_error: Option<ProviderErrorKind>,
    stalled_upgrades: usize,
    accepts: AtomicUsize,
    full: Notify,
    succeed_first: Notify,
    fail_rest: Notify,
    requested: Notify,
    confirmed: Notify,
    consumed: Notify,
    finish: Notify,
    completed: AtomicBool,
  }

  impl TransportListener for ConfirmingListener {
    fn local_endpoint(&self) -> Endpoint {
      Endpoint::parse("tcp://127.0.0.1:1234").unwrap()
    }

    fn accept_pending<'a>(
      &'a self, _hint: &'a (dyn Fn() -> Option<MergeHint> + Send + Sync),
    ) -> BoxFuture<'a, Result<PendingUpgrade<'a>>> {
      Box::pin(async move {
        let index = self.accepts.fetch_add(1, Ordering::Relaxed);
        if index < self.stalled_upgrades {
          let upgrade: PendingUpgrade<'_> = Box::pin(async move {
            if index + 1 == self.stalled_upgrades {
              self.full.notify_one();
            }
            if index != 0 {
              self.fail_rest.notified().await;
              return Err(Error::provider(
                ProviderErrorKind::Io,
                ProviderErrorContext::TransportAccept,
              ));
            }
            self.succeed_first.notified().await;
            Connection::accept_raw(
              Box::new(tokio::io::empty()),
              Box::new(tokio::io::sink()),
              [0; CHANNEL_BINDING_LEN],
              connection_frame_rules()?,
              None,
              TransportAdmission::Addressless,
              None,
            )
            .await
          });
          return Ok(upgrade);
        }
        self.requested.notified().await;
        self.confirmed.notify_one();
        // A single pending accept can acknowledge close only once.
        std::future::pending().await
      })
    }

    fn close(&self) -> BoxFuture<'_, Result<()>> {
      Box::pin(async move {
        assert!(!self.panic_on_close, "provider close panic");
        if let Some(kind) = self.close_error {
          return Err(Error::provider(kind, ProviderErrorContext::TransportClose));
        }
        self.requested.notify_one();
        self.confirmed.notified().await;
        self.consumed.notify_one();
        self.finish.notified().await;
        self.completed.store(true, Ordering::Relaxed);
        Ok(())
      })
    }
  }

  const UPGRADE_DEADLINE: Duration = Duration::from_secs(3);

  fn stalled_listener() -> Arc<ConfirmingListener> {
    Arc::new(ConfirmingListener {
      stalled_upgrades: MAX_PENDING_UPGRADES,
      ..Default::default()
    })
  }

  fn confirming_listener(provider: &Arc<ConfirmingListener>) -> ListenerTask {
    ListenerTask::spawn(
      provider.clone(),
      || None,
      UPGRADE_DEADLINE,
      tokio::sync::watch::channel(()).1,
      |_| panic!("no completed upgrades"),
    )
  }

  #[tokio::test(start_paused = true)]
  async fn full_upgrade_queue_resumes_accept_after_upgrade_deadline() {
    let provider = stalled_listener();
    let task = confirming_listener(&provider);
    provider.full.notified().await;
    provider.requested.notify_one();
    tokio::time::sleep(UPGRADE_DEADLINE - ACCEPT_BACKOFF_STEP).await;
    assert_eq!(
      provider.accepts.load(Ordering::Relaxed),
      MAX_PENDING_UPGRADES
    );
    tokio::time::timeout(Duration::from_secs(1), provider.confirmed.notified())
      .await
      .expect("expired upgrades must free capacity without stopping the listener");
    // The resumed raw accept itself must not time out and restart.
    tokio::time::sleep(UPGRADE_DEADLINE * 2).await;
    assert_eq!(
      provider.accepts.load(Ordering::Relaxed),
      MAX_PENDING_UPGRADES + 1
    );
    task.release(false).await.unwrap().unwrap();
  }

  #[tokio::test(start_paused = true)]
  async fn accept_backoff_does_not_delay_an_in_flight_upgrade() {
    let provider = stalled_listener();
    let (_shutdown, shutdown) = tokio::sync::watch::channel(());
    let handed_off = Arc::new(Notify::new());
    let done = Arc::clone(&handed_off);
    let task = ListenerTask::spawn(
      provider.clone(),
      || None,
      UPGRADE_DEADLINE,
      shutdown,
      move |_| done.notify_one(),
    );
    provider.full.notified().await;
    provider.fail_rest.notify_waiters();
    tokio::time::sleep(ACCEPT_BACKOFF_STEP / 4).await;
    assert_eq!(
      provider.accepts.load(Ordering::Relaxed),
      MAX_PENDING_UPGRADES
    );
    provider.succeed_first.notify_one();
    tokio::time::timeout(ACCEPT_BACKOFF_STEP / 2, handed_off.notified())
      .await
      .expect("an accepted upgrade must finish during raw accept backoff");
    task.release(false).await.unwrap().unwrap();
  }

  #[tokio::test(start_paused = true)]
  async fn accept_backoff_does_not_delay_stop() {
    let provider = stalled_listener();
    let task = confirming_listener(&provider);
    provider.full.notified().await;
    provider.fail_rest.notify_waiters();
    tokio::time::sleep(ACCEPT_BACKOFF_STEP / 4).await;
    provider.finish.notify_one();
    tokio::time::timeout(ACCEPT_BACKOFF_STEP / 2, task.release(true))
      .await
      .expect("stop must allow accept to acknowledge close during backoff")
      .unwrap()
      .unwrap();
  }

  #[tokio::test]
  async fn full_upgrade_queue_pauses_accept_but_still_acknowledges_stop() {
    let provider = stalled_listener();
    let task = confirming_listener(&provider);
    tokio::time::timeout(Duration::from_secs(2), async {
      provider.full.notified().await;
      assert_eq!(
        provider.accepts.load(Ordering::Relaxed),
        MAX_PENDING_UPGRADES
      );
      provider.finish.notify_one();
      task.release(true).await.unwrap().unwrap();
    })
    .await
    .expect("stop must resume accept for the provider's close confirmation");
    assert_eq!(
      provider.accepts.load(Ordering::Relaxed),
      MAX_PENDING_UPGRADES + 1
    );
    assert!(provider.completed.load(Ordering::Relaxed));
    assert_eq!(Arc::strong_count(&provider), 1);
  }

  #[tokio::test]
  async fn shutdown_drops_suspended_provider_close_and_joins_accept() {
    let provider = Arc::new(ConfirmingListener::default());
    let task = confirming_listener(&provider);
    tokio::time::timeout(Duration::from_secs(2), async {
      tokio::select! {
        _ = task.release(true) => panic!("close is still pending"),
        () = provider.consumed.notified() => {}
      }
      task.release(false).await.unwrap().unwrap();
    })
    .await
    .expect("shutdown must not wait for provider close");
    assert!(!provider.completed.load(Ordering::Relaxed));
    assert_eq!(Arc::strong_count(&provider), 1);
  }

  #[tokio::test]
  async fn panicking_close_unpublishes_and_reports_failure_even_after_a_cancelled_join() {
    let provider = ConfirmingListener {
      panic_on_close: true,
      ..Default::default()
    };
    assert_close_failure(provider, ErrorKind::Internal, "listener close panicked").await;
  }

  #[tokio::test]
  async fn provider_close_error_survives_a_cancelled_join_and_unpublishes() {
    let provider = ConfirmingListener {
      close_error: Some(ProviderErrorKind::Io),
      ..Default::default()
    };
    assert_close_failure(provider, ErrorKind::Io, "transport close").await;
  }

  async fn assert_close_failure(provider: ConfirmingListener, kind: ErrorKind, context: &str) {
    let provider = Arc::new(provider);
    for cancel_join in [false, true] {
      let task = confirming_listener(&provider);
      let id = ListenerId::parse("listener-000000000000000000001").unwrap();
      let endpoint = provider.local_endpoint();
      let published = super::PublishedEndpoints::default();
      published.add(&endpoint).unwrap();
      let listeners = Arc::new(Mutex::new(BTreeMap::from([(
        id.clone(),
        (endpoint, Arc::new(task)),
      )])));

      if cancel_join {
        // The first poll records the failure but accept cannot join until
        // this current-thread runtime yields. Leave must resume the join.
        tokio::select! {
          biased;
          _ = stop_listener(&listeners, &published, &id) => panic!("accept has not joined"),
          () = std::future::ready(()) => {}
        }
      }
      let error = stop_listener(&listeners, &published, &id)
        .await
        .unwrap_err();
      assert_eq!(error.kind(), kind);
      assert_eq!(error.context(), context);
      assert_eq!(Arc::strong_count(&provider), 1);
      assert!(listeners.lock().unwrap().is_empty());
      assert_eq!(published.snapshot().unwrap(), Some(Arc::default()));
      let retry = stop_listener(&listeners, &published, &id)
        .await
        .unwrap_err();
      assert_eq!(retry.kind(), ErrorKind::NotFound);
    }
  }

  #[tokio::test]
  async fn cancelled_stop_resumes_provider_close_after_consuming_its_only_confirmation() {
    let provider = Arc::new(ConfirmingListener::default());
    let task = confirming_listener(&provider);
    let id = ListenerId::parse("listener-000000000000000000001").unwrap();
    let endpoint = provider.local_endpoint();
    let published = super::PublishedEndpoints::default();
    published.add(&endpoint).unwrap();
    let listeners = Arc::new(Mutex::new(BTreeMap::from([(
      id.clone(),
      (endpoint, Arc::new(task)),
    )])));

    tokio::time::timeout(Duration::from_secs(2), async {
      tokio::select! {
        _ = stop_listener(&listeners, &published, &id) => panic!("close is still pending"),
        () = provider.consumed.notified() => {}
      }
      assert!(listeners.lock().unwrap().contains_key(&id));
      provider.finish.notify_one();
      // Resume the same close, then cancel again while joining accept.
      // A final stop (e.g. leave) must not poll the completed close.
      tokio::select! {
        biased;
        _ = stop_listener(&listeners, &published, &id) => panic!("accept has not joined"),
        () = std::future::ready(()) => {}
      }
      assert!(provider.completed.load(Ordering::Relaxed));
      stop_listener(&listeners, &published, &id).await.unwrap();
    })
    .await
    .expect("stop must not wait for a second confirmation");
    assert_eq!(Arc::strong_count(&provider), 1);
    assert!(listeners.lock().unwrap().is_empty());
    assert_eq!(published.snapshot().unwrap(), Some(Arc::default()));
  }

  /// A poisoned listener registry reports the registry's named internal
  /// error, so the lock-poison diagnostic stays uniform with the other
  /// shared tables.
  #[tokio::test]
  async fn stop_listener_reports_the_named_listener_registry_error_on_a_poisoned_registry() {
    let listeners: ListenerRegistry = Arc::new(Mutex::new(BTreeMap::new()));
    let poisoner = Arc::clone(&listeners);
    let _ = std::thread::spawn(move || {
      let _guard = poisoner.lock().expect("listener registry guard");
      panic!("poison the listener registry");
    })
    .join();
    let published = super::PublishedEndpoints::default();
    let listener = ListenerId::parse("listener-000000000000000000001").unwrap();

    let error = stop_listener(&listeners, &published, &listener)
      .await
      .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Internal);
    assert_eq!(error.context(), "listener registry");
  }
}
