use std::{
  future::Future,
  sync::Arc,
  task::{Context, Poll, Waker},
  time::Duration,
};

use radiata::{
  ErrorKind, EventOptions, EventReceive, EventTag, NodeBuilder, NodeHandle, NodeStatus,
  ReplaceIdentityAndDeleteOldCoreMetadata, ResourceChanged, ShutdownReason, TaskChanged,
  extension::{KeyProvider, StorageFactory},
};

mod common;

use common::{
  DropTracker, EventLog, KeyCall, MemoryStorageFactory, ScriptedKeys, SequenceEntropy,
  required_capabilities,
};

struct Providers {
  events: Arc<EventLog>,
  factory: Arc<MemoryStorageFactory>,
  keys: Arc<ScriptedKeys>,
  entropy: Arc<SequenceEntropy>,
  factory_drops: Arc<DropTracker>,
  storage_drops: Arc<DropTracker>,
  key_drops: Arc<DropTracker>,
}

impl Providers {
  fn new() -> Self {
    let events = Arc::new(EventLog::default());
    let factory_drops = Arc::new(DropTracker::default());
    let storage_drops = Arc::new(DropTracker::default());
    let key_drops = Arc::new(DropTracker::default());
    Self {
      factory: Arc::new(
        MemoryStorageFactory::new(required_capabilities())
          .with_events(Arc::clone(&events))
          .with_factory_drops(Arc::clone(&factory_drops))
          .with_storage_drops(Arc::clone(&storage_drops)),
      ),
      keys: Arc::new(
        ScriptedKeys::full()
          .with_events(Arc::clone(&events))
          .with_drops(Arc::clone(&key_drops)),
      ),
      entropy: Arc::new(SequenceEntropy::with_events(Arc::clone(&events))),
      events,
      factory_drops,
      storage_drops,
      key_drops,
    }
  }

  fn builder(&self) -> NodeBuilder {
    let factory: Arc<dyn StorageFactory> = Arc::<MemoryStorageFactory>::clone(&self.factory);
    let keys: Arc<dyn KeyProvider> = Arc::<ScriptedKeys>::clone(&self.keys);
    NodeBuilder::new(factory)
      .keys(keys)
      .entropy(Arc::<SequenceEntropy>::clone(&self.entropy))
  }

  async fn start(&self) -> NodeHandle {
    self.builder().start().await.unwrap()
  }
}

#[tokio::test]
async fn observe_stopped_node_event_streams_before_dropping_its_handle() {
  let node = Providers::new().start().await;
  let mut typed = node.watch::<ResourceChanged>(EventOptions::new()).unwrap();
  let tag = EventTag::parse("example.org/events/test").unwrap();
  let mut tagged = node
    .subscribe(tag.clone(), EventOptions::new().capacity(1).unwrap())
    .unwrap();
  node.publish(tag.clone(), Arc::from([0])).unwrap();
  node
    .publish(tag.clone(), Arc::from(b"buffered".as_slice()))
    .unwrap();
  node.shutdown().await.unwrap();
  assert_eq!(node.status(), NodeStatus::Stopped);
  assert!(matches!(
    tagged.try_recv().unwrap(),
    EventReceive::Lagged { missed: 1 }
  ));
  assert!(
    matches!(tagged.try_recv().unwrap(), EventReceive::Item(event) if event.payload().as_ref() == b"buffered")
  );
  assert!(matches!(typed.try_recv().unwrap(), EventReceive::Closed));
  assert!(matches!(tagged.try_recv().unwrap(), EventReceive::Closed));
  assert!(matches!(typed.recv().await.unwrap(), EventReceive::Closed));
  assert!(matches!(tagged.recv().await.unwrap(), EventReceive::Closed));
  assert!(matches!(
    node.watch::<ResourceChanged>(EventOptions::new()),
    Err(error) if error.kind() == ErrorKind::ShuttingDown
  ));
  assert!(matches!(
    node.subscribe(tag.clone(), EventOptions::new()),
    Err(error) if error.kind() == ErrorKind::ShuttingDown
  ));
  assert_eq!(
    node.publish(tag, Arc::from([1])).unwrap_err().kind(),
    ErrorKind::ShuttingDown
  );
}

#[tokio::test]
async fn leave_closes_both_streams_after_terminal_task_events_on_success_and_failure() {
  use futures_util::{FutureExt, StreamExt};

  let tag = EventTag::parse("example.org/events/test").unwrap();
  let peer = Providers::new().start().await;
  let mut live = peer.subscribe(tag.clone(), EventOptions::new()).unwrap();
  for fatal in [false, true] {
    let providers = Providers::new();
    let node = if fatal {
      // ScriptedKeys refuses deletion after network teardown.
      providers.start().await
    } else {
      NodeBuilder::new(providers.factory).start().await.unwrap()
    };
    let mut tasks = node.watch::<TaskChanged>(EventOptions::new()).unwrap();
    let mut tagged = node.subscribe(tag.clone(), EventOptions::new()).unwrap();
    assert!(tagged.next().now_or_never().is_none());
    let leave = node
      .leave(ReplaceIdentityAndDeleteOldCoreMetadata::new())
      .await
      .unwrap();
    let reason = tokio::time::timeout(Duration::from_secs(5), node.wait_for_shutdown())
      .await
      .unwrap()
      .unwrap();
    assert_eq!(node.status(), NodeStatus::Stopped);
    let mut terminal = Vec::new();
    loop {
      match tasks.next().now_or_never() {
        Some(Some(EventReceive::Item(change))) => {
          if change.task() == leave.id() && change.phase().is_terminal() {
            terminal.push(change.phase());
          }
        }
        Some(Some(EventReceive::Closed)) => break,
        _ => panic!("task stream must drain without lag and report closure"),
      }
    }
    assert_eq!(
      terminal,
      [if fatal {
        radiata::TaskPhase::Failed
      } else {
        radiata::TaskPhase::Succeeded
      }]
    );
    assert!(matches!(tasks.next().now_or_never(), Some(None)));
    assert!(matches!(
      tagged.next().now_or_never(),
      Some(Some(EventReceive::Closed))
    ));
    assert!(matches!(tagged.next().now_or_never(), Some(None)));
    if fatal {
      assert_eq!(
        reason,
        ShutdownReason::Fatal(leave.wait().await.unwrap_err().kind())
      );
    } else {
      leave.wait().await.unwrap();
      assert_eq!(reason, ShutdownReason::ActiveLeave);
    }
    peer.publish(tag.clone(), Arc::from([1])).unwrap();
    assert!(matches!(live.try_recv().unwrap(), EventReceive::Item(_)));
  }
  peer.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lifecycle_start_and_shutdown_provisions_identity_once() {
  let providers = Providers::new();
  let handle = providers.start().await;

  assert_eq!(handle.status(), NodeStatus::Running,);
  assert_eq!(
    providers.entropy.fills(),
    &[32, 14, 14, 14, 14, 14, 14],
    "startup fills the runtime seed, then generates node, operation, and transaction IDs (including the self-binding transaction); task ids draw entropy per admission",
  );
  let calls = providers.keys.take_calls();
  assert!(
    matches!(
      calls.as_slice(),
      [KeyCall::Create(_), KeyCall::PublicKey(_)]
    ),
    "startup provisions and verifies the local identity: {calls:?}",
  );
  assert_eq!(providers.factory.commit_calls(), 4);

  let outcome = handle.shutdown().await.unwrap();
  assert_eq!(outcome.reason(), &ShutdownReason::Explicit);
  assert_eq!(providers.entropy.fills().len(), 7);
  assert_eq!(providers.factory.commit_calls(), 4);
  assert_eq!(providers.keys.take_calls(), vec![]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lifecycle_cloned_handles_share_runtime_status() {
  let providers = Providers::new();
  let first = providers.start().await;
  let second = first.clone();

  assert_eq!(first.status(), second.status(),);
  first.shutdown().await.unwrap();
  assert_eq!(second.status(), NodeStatus::Stopped,);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lifecycle_shutdown_and_wait_are_idempotent() {
  let providers = Providers::new();
  let handle = providers.start().await;
  let waiter = handle.clone();
  let waiting = tokio::spawn(async move { waiter.wait_for_shutdown().await });
  tokio::task::yield_now().await;

  let first = handle.shutdown().await.unwrap();
  let reason = waiting.await.unwrap().unwrap();
  let second = handle.shutdown().await.unwrap();

  assert_eq!(first.reason(), &ShutdownReason::Explicit);
  assert_eq!(second.reason(), &ShutdownReason::Explicit);
  assert_eq!(reason, ShutdownReason::Explicit);
  assert_eq!(
    handle.wait_for_shutdown().await.unwrap(),
    ShutdownReason::Explicit,
  );
  assert_eq!(handle.status(), NodeStatus::Stopped,);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lifecycle_concurrent_shutdown_runs_one_drain() {
  let providers = Providers::new();
  let handle = providers.start().await;
  let barrier = Arc::new(tokio::sync::Barrier::new(16));
  let mut callers = Vec::new();
  for _ in 0..16 {
    let caller = handle.clone();
    let barrier = Arc::clone(&barrier);
    callers.push(tokio::spawn(async move {
      barrier.wait().await;
      caller.shutdown().await
    }));
  }

  for caller in callers {
    assert_eq!(
      caller.await.unwrap().unwrap().reason(),
      &ShutdownReason::Explicit,
    );
  }

  assert_eq!(
    providers.storage_drops.count(),
    1,
    "concurrent shutdown must run exactly one provider drain",
  );
  assert_eq!(providers.factory_drops.count(), 0);
  assert_eq!(providers.key_drops.count(), 0);
  drop(providers.factory);
  drop(providers.keys);
  assert_eq!(providers.factory_drops.count(), 1);
  assert_eq!(providers.key_drops.count(), 1);
}

#[test]
fn lifecycle_start_without_tokio_returns_not_ready_without_provider_calls() {
  let providers = Providers::new();
  let mut start = std::pin::pin!(providers.builder().start());
  let waker = Waker::noop();
  let mut context = Context::from_waker(waker);

  let result = Future::poll(start.as_mut(), &mut context);

  assert!(matches!(result, Poll::Ready(Err(error)) if error.kind() == ErrorKind::NotReady));
  assert_eq!(providers.entropy.fills(), &[] as &[usize]);
  assert_eq!(providers.events.events(), &[] as &[&str]);
  assert_eq!(providers.factory.open_calls(), 0);
  assert_eq!(providers.keys.take_calls(), vec![]);
}

#[test]
fn lifecycle_runtime_loss_publishes_failed_terminal_state() {
  let runtime = tokio::runtime::Builder::new_current_thread()
    .enable_all()
    .build()
    .unwrap();
  let providers = Providers::new();
  let handle = runtime.block_on(providers.start());
  let mut typed = handle
    .watch::<ResourceChanged>(EventOptions::new())
    .unwrap();
  let mut tagged = handle
    .subscribe(
      EventTag::parse("example.org/events/loss").unwrap(),
      EventOptions::new(),
    )
    .unwrap();
  let calls = providers.keys.take_calls();
  assert!(
    matches!(
      calls.as_slice(),
      [KeyCall::Create(_), KeyCall::PublicKey(_)]
    ),
    "startup provisions the identity before runtime loss: {calls:?}",
  );
  drop(runtime);

  let observer = tokio::runtime::Builder::new_current_thread()
    .enable_all()
    .build()
    .unwrap();
  observer.block_on(async {
    assert_eq!(handle.status(), NodeStatus::Failed);
    assert!(matches!(typed.try_recv().unwrap(), EventReceive::Closed));
    assert!(matches!(tagged.try_recv().unwrap(), EventReceive::Closed));
    assert_eq!(
      handle.wait_for_shutdown().await.unwrap(),
      ShutdownReason::Fatal(ErrorKind::Internal),
    );
  });
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lifecycle_last_handle_drop_stops_supervisor() {
  let providers = Providers::new();
  let handle = providers.start().await;

  drop(handle);
  tokio::time::timeout(Duration::from_secs(1), providers.storage_drops.wait_for(1))
    .await
    .unwrap();

  assert_eq!(providers.storage_drops.count(), 1);
  drop(providers.factory);
  drop(providers.keys);
  // The supervisor task tears down its driver after the storage release
  // resolves the wait above, so the remaining provider drops are awaited.
  tokio::time::timeout(Duration::from_secs(1), async {
    tokio::join!(
      providers.factory_drops.wait_for(1),
      providers.key_drops.wait_for(1),
    );
  })
  .await
  .unwrap();
  assert_eq!(providers.factory_drops.count(), 1);
  assert_eq!(providers.key_drops.count(), 1);
}

/// The sealed `SelectResources` query pages the local resource catalog
/// through the public handle; an empty catalog returns an empty bounded
/// page with no continuation.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn select_resources_pages_the_empty_catalog() {
  let providers = Providers::new();
  let handle = providers.start().await;

  let selector = radiata::Selector::parse("radiata.woooo.tech/resources/type=document").unwrap();
  let page = handle
    .resources()
    .select(selector, radiata::PageSpec::first(8).unwrap())
    .await
    .unwrap();
  assert!(page.items().is_empty());
  assert!(page.next().is_none());

  let outcome = handle.shutdown().await.unwrap();
  assert_eq!(outcome.reason(), &ShutdownReason::Explicit);
}

/// The lazy local-descriptor install is a member-set change: the first paged
/// member query on a node with no listener yet SCHEDULES the install off the
/// supervisor's select loop in a single flight, and the
/// scheduled install must still fire the paired `MemberChanged` event and
/// revision bump exactly once, so a watcher that subscribes before
/// acting never misses the local node joining its own member set. The
/// node's own page observes the install from the next read on (the one
/// kicking read answered from committed state only).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lazy_local_descriptor_install_fires_the_member_changed_pair() {
  let providers = Providers::new();
  let node = providers.start().await;
  let local = node.local_node().await.unwrap();
  let mut events = node
    .watch::<radiata::MemberChanged>(radiata::EventOptions::new())
    .unwrap();

  // No listener has ever published endpoints, so the anti-entropy loop
  // skips the ensure; this query schedules the install itself.
  node
    .members()
    .list(radiata::PageSpec::first(8).unwrap())
    .await
    .unwrap();
  let event = tokio::time::timeout(Duration::from_secs(5), events.recv())
    .await
    .unwrap()
    .unwrap();
  match event {
    radiata::EventReceive::Item(changed) => {
      assert_eq!(changed.node_id(), local.node_id());
    }
    _other => panic!("expected a member-changed event"),
  }

  // The event is paired with the committed install: the next read
  // observes the local node at its first revision.
  let page = node
    .members()
    .list(radiata::PageSpec::first(8).unwrap())
    .await
    .unwrap();
  let view = page
    .items()
    .iter()
    .find(|view| view.node_id() == local.node_id())
    .expect("the scheduled install is visible after its paired event");
  assert_eq!(view.owner_revision(), 1);

  // A steady later query changes nothing and fires nothing.
  node
    .members()
    .list(radiata::PageSpec::first(8).unwrap())
    .await
    .unwrap();
  assert!(
    matches!(events.try_recv(), Ok(radiata::EventReceive::Empty)),
    "an unchanged ensure must not announce"
  );

  node.shutdown().await.unwrap();
}

/// A caller-required feature outside the negotiation registry fails
/// `start()` with a typed error before drawing entropy, opening storage,
/// or provisioning keys.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lifecycle_start_fails_typed_when_a_required_feature_is_unregistered() {
  let providers = Providers::new();
  let feature = radiata::FeatureTag::parse("example.com/features/absent").unwrap();
  let error = match providers
    .builder()
    .config(radiata::NodeConfig::new().require_feature(feature).unwrap())
    .start()
    .await
  {
    Err(error) => error,
    Ok(_) => panic!("start must fail with a typed provisioning error"),
  };
  assert_eq!(error.kind(), ErrorKind::InvalidInput);
  assert_eq!(providers.factory.open_calls(), 0);
  assert_eq!(providers.factory.commit_calls(), 0);
  assert_eq!(providers.keys.take_calls(), vec![]);
  assert_eq!(providers.entropy.fills(), &[] as &[usize]);
}
