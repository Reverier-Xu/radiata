//! The listener plane: binding advertised endpoints, the bounded-backoff
//! accept loop's backoff constants, and the shared teardown used by the
//! stop-listener effect and the leave teardown. The listen effect itself
//! lives in [`super::task_effects`] (`reconcile_listen`); both mutate the
//! one shared listener registry.

use std::{
  sync::{Arc, Mutex},
  time::Duration,
};

use minicbor::{Decode, Encode};

use super::supervisor::ListenerRegistry;
use crate::{
  Endpoint, Error, PageCursor, Result, TaskOutput,
  identity::id::{Id, IdFamily, IdGenerator, Sealed},
  task::output::{decode, decode_field, encode},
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

/// Tears one bound listener down: removes the registry entry, wakes and
/// aborts the accept loop, and unpublishes the advertised endpoint.
/// Shared by the stop-listener effect and the leave effect's network
/// teardown, so both mutate the one registry.
pub(super) async fn stop_listener(
  listeners: &ListenerRegistry, published_endpoints: &Arc<Mutex<Vec<Endpoint>>>,
  listener: &ListenerId,
) -> Result<()> {
  let removed = listeners
    .lock()
    .map_err(|_| Error::poisoned("listener registry"))?
    .remove(listener);
  let Some((endpoint, listener_handle, abort)) = removed else {
    return Err(Error::not_found("listener"));
  };
  // Close only wakes the pending accept so it observes the shutdown;
  // the address is released by dropping the listener: the removal
  // above and the aborted accept task drop the last owners, so a
  // later rebind on the same port works.
  let _ = listener_handle.close().await;
  abort.abort();
  if let Ok(mut endpoints) = published_endpoints.lock() {
    endpoints.retain(|candidate| candidate != &endpoint);
  }
  Ok(())
}

#[cfg(test)]
mod stop_listener_tests {
  use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
  };

  use super::stop_listener;
  use crate::{
    ErrorKind,
    runtime::{ListenerId, supervisor::ListenerRegistry},
  };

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
    let published = Arc::new(Mutex::new(Vec::new()));
    let listener = ListenerId::parse("listener-000000000000000000001").unwrap();

    let error = stop_listener(&listeners, &published, &listener)
      .await
      .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Internal);
    assert_eq!(error.context(), "listener registry");
  }
}
