//! The trigger surface end to end: time triggers driven by `sched`
//! independently of the evaluation cadence, event triggers
//! matched against the live resource-change stream, the overlap policy,
//! the additive `TriggerFired` event, and controller passes observable
//! as bounded task records.

use std::{
  collections::BTreeMap,
  sync::{
    Arc, Mutex,
    atomic::{AtomicUsize, Ordering},
  },
  time::{Duration, Instant},
};

use radiata::{
  BoxFuture, CustomTaskSpec, Endpoint, Event, EventOptions, EventReceive, EventSubscription,
  ExtensionRegistry, LabelSet, LabelValue, NodeBuilder, NodeConfig, NodeHandle, PageSpec,
  QualifiedTag, ReconcileContext, ReconcileDecision, ResourceChanged, ResourceLabels, ResourceName,
  ResourceOrigin, ResourceUri, ResourceVersion, ResourceWrite, Result, Selector,
  SubscriptionPredicate, TaskChanged, TaskPhase, TaskReconciler, TriggerFired, TriggerSourceKind,
  extension::{KeyProvider, StorageFactory},
};
use tokio::sync::Notify;

mod common;

use common::{MemoryStorageFactory, ScriptedKeys};

const PROBE_KIND: &str = "example.org/tasks/v1/trigger-probe";

/// The counting probe used by the scheduling tests counts its runs and
/// optionally parks until released, so the overlap policy is observable.
#[derive(Debug)]
struct ProbeReconciler {
  runs: Arc<AtomicUsize>,
  park: Option<Arc<Notify>>,
}

impl ProbeReconciler {
  fn counting(runs: Arc<AtomicUsize>) -> Arc<Self> {
    Arc::new(Self { runs, park: None })
  }

  fn parking(runs: Arc<AtomicUsize>, park: Arc<Notify>) -> Arc<Self> {
    Arc::new(Self {
      runs,
      park: Some(park),
    })
  }
}

impl TaskReconciler for ProbeReconciler {
  fn reconcile<'a>(&'a self, ctx: ReconcileContext) -> BoxFuture<'a, Result<ReconcileDecision>> {
    let runs = Arc::clone(&self.runs);
    let park = self.park.clone();
    Box::pin(async move {
      runs.fetch_add(1, Ordering::SeqCst);
      if let Some(park) = park {
        if ctx.spec().resource_change().unwrap().name().domain() == "example.net" {
          return Err(radiata::Error::caller("marker failed"));
        }
        park.notified().await;
      } else {
        assert!(ctx.spec().resource_change().is_none());
      }
      Ok(ReconcileDecision::Succeeded)
    })
  }
}

fn probe_kind() -> QualifiedTag {
  QualifiedTag::parse(PROBE_KIND).expect("tag")
}

fn extensions_with(reconciler: Arc<dyn TaskReconciler>) -> ExtensionRegistry {
  let mut extensions = ExtensionRegistry::new();
  extensions
    .register_task_reconciler(probe_kind(), reconciler)
    .expect("register reconciler");
  extensions
}

async fn start_node(extensions: ExtensionRegistry) -> NodeHandle {
  start_on(
    Arc::new(MemoryStorageFactory::new(common::required_capabilities())),
    Arc::new(ScriptedKeys::full_at(9_100_000)),
    extensions,
  )
  .await
}

async fn start_on(
  storage: Arc<dyn StorageFactory>, keys: Arc<dyn KeyProvider>, extensions: ExtensionRegistry,
) -> NodeHandle {
  NodeBuilder::new(storage)
    .keys(keys)
    .extensions(extensions)
    .config(
      NodeConfig::new()
        .with_anti_entropy_schedule(EVERY_SECOND)
        .unwrap(),
    )
    .start()
    .await
    .expect("node starts")
}

/// The every-second UTC pattern: every wall-clock second matches, so
/// the `sched` table fires once per second (a tick that is already stale
/// at dispatch is skipped, never replayed).
const EVERY_SECOND: &str = "{*}-{*}-{*}T{*}:{*}:{*}Z";

/// A time trigger fires per its `sched` schedule through the runtime's
/// own dispatch engine (no manual pass). The engine unit test delays
/// dispatch; here we observe two distinct admissions and their outcomes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_time_trigger_admits_distinct_tasks_on_successive_fires() {
  let runs = Arc::new(AtomicUsize::new(0));
  let handle = start_node(extensions_with(ProbeReconciler::counting(Arc::clone(
    &runs,
  ))))
  .await;
  let mut fired = handle.watch::<TriggerFired>(EventOptions::new()).unwrap();

  let second_now = || std::time::UNIX_EPOCH.elapsed().unwrap().as_secs();
  let registered_after = second_now();
  handle
    .triggers()
    .register_time("every-second", EVERY_SECOND, probe_kind())
    .await
    .expect("registration")
    .wait()
    .await
    .expect("the durable registration lands");

  let first = next(&mut fired).await;
  let second = next(&mut fired).await;
  assert_ne!(first.task(), second.task());
  for event in [first, second] {
    assert_eq!(event.trigger(), "every-second");
    assert_eq!(event.source(), TriggerSourceKind::Time);
    assert!(event.resource_change().is_none());
    assert_eq!(
      terminal(&handle, event.task()).await.phase(),
      TaskPhase::Succeeded
    );
  }
  // Count the actual UTC boundaries since registration, not the elapsed
  // duration rounded down (the first boundary can be milliseconds away).
  tokio::time::sleep(Duration::from_secs(1)).await;
  let count = runs.load(Ordering::SeqCst) as u64;
  let windows = second_now() - registered_after;
  assert!(
    (2..=windows).contains(&count),
    "{count} runs across {windows} windows"
  );

  handle.shutdown().await.expect("shutdown");
}

/// An event trigger fires on a predicate match against the live
/// resource-change stream (the emit-side evaluation), and while the
/// target is in flight further matching events are skipped per the
/// overlap policy: one run, never a queue.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_event_trigger_matches_the_stream_and_skips_overlapping_fires() {
  let runs = Arc::new(AtomicUsize::new(0));
  let park = Arc::new(Notify::new());
  let handle = start_node(extensions_with(ProbeReconciler::parking(
    Arc::clone(&runs),
    Arc::clone(&park),
  )))
  .await;

  let predicate = SubscriptionPredicate::new().domain("example.org").unwrap();
  handle
    .triggers()
    .register_event("on-example-change", predicate, probe_kind())
    .await
    .expect("registration")
    .wait()
    .await
    .expect("the durable registration lands");

  handle
    .triggers()
    .register_event(
      "independent",
      SubscriptionPredicate::new().domain("example.net").unwrap(),
      probe_kind(),
    )
    .await
    .unwrap()
    .wait()
    .await
    .unwrap();
  wait_for_refresh(&handle).await;
  let mut fires = handle.watch::<TriggerFired>(EventOptions::new()).unwrap();

  // Two matching changes in a row: the first admits the parked target,
  // the second is skipped while that run is in flight. A non-matching
  // domain's change never fires the trigger.
  let other = ResourceName::parse("radiata.woooo.tech/resources/trigger-miss").unwrap();
  let name = ResourceName::parse("example.org/resources/trigger-hit").unwrap();
  write(&handle, &other, "document").await;
  let version = write(&handle, &name, "document").await;
  let first = next(&mut fires).await;
  assert_eq!(first.trigger(), "on-example-change");
  assert_eq!(first.resource_change().unwrap().version(), &version);
  write(&handle, &name, "document").await;
  // A different trigger name targeting the same kind is independent. Its
  // admission also proves the engine processed the intervening overlap.
  write(
    &handle,
    &ResourceName::parse("example.net/resources/marker").unwrap(),
    "document",
  )
  .await;
  let marker = next(&mut fires).await;
  assert_eq!(marker.trigger(), "independent");
  assert_ne!(first.task(), marker.task());
  assert!(matches!(fires.try_recv().unwrap(), EventReceive::Empty));
  let failed = terminal(&handle, marker.task()).await;
  assert_eq!(failed.phase(), TaskPhase::Failed);
  assert!(failed.output().is_none());
  park.notify_one();
  assert_eq!(
    terminal(&handle, first.task()).await.phase(),
    TaskPhase::Succeeded
  );
  assert_eq!(runs.load(Ordering::SeqCst), 2);
  handle.shutdown().await.expect("shutdown");
}

const DOCUMENTS: &str = "radiata.woooo.tech/resources/type=document";

/// Application state, deliberately separate from the replicated catalog.
#[derive(Debug, Default)]
struct ApplyDocuments {
  applied: Mutex<BTreeMap<ResourceName, ResourceVersion>>,
  before_read: Option<Notify>,
}

impl TaskReconciler for ApplyDocuments {
  fn reconcile<'a>(&'a self, ctx: ReconcileContext) -> BoxFuture<'a, Result<ReconcileDecision>> {
    Box::pin(async move {
      let resources = ctx.handle().resources();
      if let Some(change) = ctx.spec().resource_change() {
        if let Some(gate) = &self.before_read {
          gate.notified().await;
        }
        // The cause is immutable, but apply only the current desired state.
        let current = resources.get(change.name().clone()).await?;
        let mut applied = self.applied.lock().unwrap();
        if let Some(view) = current.filter(|v| v.labels().resource_type().as_str() == "document") {
          applied.insert(change.name().clone(), view.version().clone());
        } else {
          applied.remove(change.name());
        }
        return Ok(ReconcileDecision::SucceededWithOutput(
          change.version().digest().as_bytes().to_vec(),
        ));
      }
      // Manual and time runs reconcile the entire selection, including exits.
      let docs = resources
        .select(Selector::parse(DOCUMENTS)?, PageSpec::first(8)?)
        .await?;
      assert!(docs.next().is_none());
      *self.applied.lock().unwrap() = docs
        .items()
        .iter()
        .map(|v| (v.name().clone(), v.version().clone()))
        .collect();
      Ok(ReconcileDecision::Succeeded)
    })
  }
}

async fn next<E: Event>(events: &mut EventSubscription<E>) -> E {
  let EventReceive::Item(event) = tokio::time::timeout(Duration::from_secs(30), events.recv())
    .await
    .unwrap()
    .unwrap()
  else {
    panic!("expected a live event");
  };
  event
}

async fn terminal(node: &NodeHandle, task: &radiata::TaskId) -> radiata::TaskView {
  tokio::time::timeout(Duration::from_secs(30), node.tasks().wait(task.clone()))
    .await
    .unwrap()
    .unwrap()
}

async fn register_documents(node: &NodeHandle) {
  node
    .triggers()
    .register_event(
      "apply",
      SubscriptionPredicate::new().selector(DOCUMENTS).unwrap(),
      probe_kind(),
    )
    .await
    .unwrap()
    .wait()
    .await
    .unwrap();
  wait_for_refresh(node).await;
}

fn barrier_kind() -> QualifiedTag {
  QualifiedTag::parse("example.org/tasks/v1/barrier").unwrap()
}

fn with_barrier(mut extensions: ExtensionRegistry) -> ExtensionRegistry {
  extensions
    .register_task_reconciler(barrier_kind(), Arc::new(ApplyDocuments::default()))
    .unwrap();
  extensions
}

async fn register_barrier(node: &NodeHandle) {
  let marker = SubscriptionPredicate::new()
    .selector("radiata.woooo.tech/resources/type=marker")
    .unwrap();
  node
    .triggers()
    .register_event("barrier", marker, barrier_kind())
    .await
    .unwrap()
    .wait()
    .await
    .unwrap();
}

// The event loop dispatches in order. A marker admission proves that all
// preceding changes were handled, unlike a controller tick or an empty poll.
async fn expect_barrier(node: &NodeHandle, fires: &mut EventSubscription<TriggerFired>) {
  let name = ResourceName::parse("example.org/resources/barrier").unwrap();
  let version = write(node, &name, "marker").await;
  let marker = next(fires).await;
  assert_eq!(marker.trigger(), "barrier");
  assert_eq!(marker.resource_change().unwrap().version(), &version);
  assert_eq!(
    terminal(node, marker.task()).await.phase(),
    TaskPhase::Succeeded
  );
}

async fn wait_for_refresh(node: &NodeHandle) {
  // Wait for a fresh evaluation, not just durable registration.
  let mut changes = node.watch::<TaskChanged>(EventOptions::new()).unwrap();
  tokio::time::timeout(Duration::from_secs(30), async {
    loop {
      let task = next(&mut changes).await;
      if task.kind().as_str() == "radiata.woooo.tech/tasks/trigger-evaluation"
        && task.phase() == TaskPhase::Pending
      {
        assert_eq!(
          terminal(node, task.task()).await.phase(),
          TaskPhase::Succeeded
        );
        break;
      }
    }
  })
  .await
  .unwrap();
}

async fn check_application(
  node: &NodeHandle, fire: TriggerFired, name: &ResourceName, version: &ResourceVersion,
) {
  assert_eq!(fire.trigger(), "apply");
  assert_eq!(fire.source(), TriggerSourceKind::Event);
  let change = fire.resource_change().unwrap();
  assert_eq!(change.name(), name);
  assert_eq!(change.version(), version);
  let result = terminal(node, fire.task()).await;
  assert_eq!(result.kind().as_str(), PROBE_KIND);
  assert_eq!(result.phase(), TaskPhase::Succeeded, "{:?}", result.error());
  assert_eq!(
    result.output().unwrap().bytes(),
    version.digest().as_bytes()
  );
}

async fn write(node: &NodeHandle, name: &ResourceName, kind: &str) -> ResourceVersion {
  let labels = ResourceLabels::new(
    LabelValue::parse(kind).unwrap(),
    ResourceUri::parse("file:///same").unwrap(),
  );
  let result = node
    .resources()
    .put(ResourceWrite::new(name.clone(), labels))
    .await
    .unwrap()
    .wait()
    .await
    .unwrap();
  assert!(result.is_current_winner());
  result.accepted().version().clone()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn selector_preserves_opaque_values_in_queries_watches_and_restarted_triggers() {
  let keys = Arc::new(ScriptedKeys::full_at(9_500_000));
  let storage = Arc::new(MemoryStorageFactory::new(common::required_capabilities()));
  let extensions = || extensions_with(Arc::new(ApplyDocuments::default()));
  let predicate = SubscriptionPredicate::new()
    .selector("radiata.woooo.tech/resources/type = document\u{a0} ")
    .unwrap();
  {
    let node = start_on(storage.clone(), keys.clone(), extensions()).await;
    node
      .triggers()
      .register_event("apply", predicate.clone(), probe_kind())
      .await
      .unwrap()
      .wait()
      .await
      .unwrap();
    node.shutdown().await.unwrap();
  }

  let node = start_on(storage, keys, extensions()).await;
  wait_for_refresh(&node).await;
  let mut fires = node.watch::<TriggerFired>(EventOptions::new()).unwrap();
  let mut changes = node
    .watch::<ResourceChanged>(EventOptions::new().predicate(predicate.clone()))
    .unwrap();
  let plain = ResourceName::parse("example.org/resources/plain").unwrap();
  let exact = ResourceName::parse("example.org/resources/exact").unwrap();
  // The first event on each ordered stream must skip the plain value.
  write(&node, &plain, "document").await;
  let version = write(&node, &exact, "document\u{a0}").await;
  assert_eq!(next(&mut changes).await.resource(), &exact);
  check_application(&node, next(&mut fires).await, &exact, &version).await;
  let page = node
    .resources()
    .select(
      predicate.label_selector().unwrap().clone(),
      PageSpec::first(8).unwrap(),
    )
    .await
    .unwrap();
  assert_eq!(page.items().len(), 1);
  assert_eq!(page.items()[0].name(), &exact);
  node.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn one_task_kind_distinguishes_two_resources_with_identical_labels() {
  let app = Arc::new(ApplyDocuments::default());
  let node = start_node(extensions_with(app.clone())).await;
  let mut fires = node.watch::<TriggerFired>(EventOptions::new()).unwrap();
  register_documents(&node).await;
  let first = ResourceName::parse("example.org/resources/first").unwrap();
  let second = ResourceName::parse("example.org/resources/second").unwrap();
  let a = write(&node, &first, "document").await;
  check_application(&node, next(&mut fires).await, &first, &a).await;
  let b = write(&node, &second, "document").await;
  check_application(&node, next(&mut fires).await, &second, &b).await;
  assert_eq!(
    *app.applied.lock().unwrap(),
    BTreeMap::from([(first.clone(), a.clone()), (second.clone(), b.clone())])
  );

  let deletion = node
    .resources()
    .delete(first.clone(), a)
    .await
    .unwrap()
    .wait()
    .await
    .unwrap();
  assert!(deletion.accepted().version().is_removal());
  check_application(
    &node,
    next(&mut fires).await,
    &first,
    deletion.accepted().version(),
  )
  .await;
  assert_eq!(
    *app.applied.lock().unwrap(),
    BTreeMap::from([(second.clone(), b)])
  );

  // A selector exit does not fire. The next matching change is a recreation.
  write(&node, &second, "other").await;
  let recreated = write(&node, &first, "document").await;
  assert!(recreated.timestamp() > deletion.accepted().version().timestamp());
  check_application(&node, next(&mut fires).await, &first, &recreated).await;
  assert!(app.applied.lock().unwrap().contains_key(&second));
  node
    .tasks()
    .submit(CustomTaskSpec::new(probe_kind(), LabelSet::new()))
    .await
    .unwrap()
    .wait()
    .await
    .unwrap();
  assert_eq!(
    *app.applied.lock().unwrap(),
    BTreeMap::from([(first, recreated)])
  );
  assert!(matches!(fires.try_recv().unwrap(), EventReceive::Empty));
  node.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_retained_trigger_context_can_read_but_cannot_keep_the_node_alive() {
  #[derive(Debug)]
  struct Capture(tokio::sync::mpsc::Sender<ReconcileContext>);

  impl TaskReconciler for Capture {
    fn reconcile<'a>(&'a self, ctx: ReconcileContext) -> BoxFuture<'a, Result<ReconcileDecision>> {
      Box::pin(async move {
        self.0.send(ctx).await.unwrap();
        Ok(ReconcileDecision::Succeeded)
      })
    }
  }

  let (tx, mut rx) = tokio::sync::mpsc::channel(1);
  let node = start_node(extensions_with(Arc::new(Capture(tx)))).await;
  register_documents(&node).await;
  let name = ResourceName::parse("example.org/resources/held").unwrap();
  let version = write(&node, &name, "document").await;
  let ctx = tokio::time::timeout(Duration::from_secs(10), rx.recv())
    .await
    .unwrap()
    .unwrap();
  let resources = ctx.handle().resources();
  assert_eq!(
    resources
      .get(name.clone())
      .await
      .unwrap()
      .unwrap()
      .version(),
    &version
  );
  drop(node);
  let reason = tokio::time::timeout(Duration::from_secs(10), ctx.handle().wait_for_shutdown())
    .await
    .unwrap()
    .unwrap();
  assert_eq!(reason, radiata::ShutdownReason::Explicit);
  assert_eq!(
    resources.get(name).await.unwrap_err().kind(),
    radiata::ErrorKind::ShuttingDown
  );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_remote_change_runs_only_on_the_node_with_the_declaration() {
  let issuer = start_node(ExtensionRegistry::new()).await;
  let listener = issuer
    .listeners()
    .create(Endpoint::parse("wss://127.0.0.1:0").unwrap())
    .await
    .unwrap()
    .wait()
    .await
    .unwrap();
  let app = Arc::new(ApplyDocuments::default());
  let observer = Arc::new(ApplyDocuments::default());
  let join = async |seed, extensions| {
    let node = start_on(
      Arc::new(MemoryStorageFactory::new(common::required_capabilities())),
      Arc::new(ScriptedKeys::full_at(seed)),
      extensions,
    )
    .await;
    common::merge_with_retry(&node, &issuer, listener.endpoint().clone()).await;
    node
  };
  let worker = join(9_200_000, extensions_with(app.clone())).await;
  let passive = join(9_300_000, with_barrier(extensions_with(observer.clone()))).await;
  register_barrier(&passive).await;
  wait_for_refresh(&passive).await;
  let mut remote = worker
    .watch::<ResourceChanged>(EventOptions::new())
    .unwrap();
  let mut observed = passive
    .watch::<ResourceChanged>(EventOptions::new())
    .unwrap();
  let mut fired = worker.watch::<TriggerFired>(EventOptions::new()).unwrap();
  let mut passive_fires = passive.watch::<TriggerFired>(EventOptions::new()).unwrap();
  register_documents(&worker).await;
  let first = ResourceName::parse("example.org/resources/remote-one").unwrap();
  let second = ResourceName::parse("example.org/resources/remote-two").unwrap();
  let mut desired = BTreeMap::new();
  for name in [&first, &second, &first] {
    let version = write(&issuer, name, "document").await;
    for events in [&mut remote, &mut observed] {
      let event = next(events).await;
      assert_eq!(event.origin(), ResourceOrigin::Remote);
      assert_eq!(event.resource(), name);
      assert_eq!(event.version(), &version);
    }
    check_application(&worker, next(&mut fired).await, name, &version).await;
    desired.insert(name.clone(), version);
    assert_eq!(*app.applied.lock().unwrap(), desired);
  }
  expect_barrier(&passive, &mut passive_fires).await;
  assert!(observer.applied.lock().unwrap().is_empty());
  assert!(matches!(
    passive_fires.try_recv().unwrap(),
    EventReceive::Empty
  ));
  for node in [passive, worker, issuer] {
    node.shutdown().await.unwrap();
  }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn restarted_time_trigger_reconciles_the_latest_set_without_replaying_events() {
  let keys = Arc::new(ScriptedKeys::full_at(9_400_000));
  let storage = Arc::new(MemoryStorageFactory::new(common::required_capabilities()));
  let first = ResourceName::parse("example.org/resources/one").unwrap();
  let second = ResourceName::parse("example.org/resources/two").unwrap();
  {
    let app = Arc::new(ApplyDocuments {
      before_read: Some(Notify::new()),
      ..Default::default()
    });
    let node = start_on(
      storage.clone(),
      keys.clone(),
      with_barrier(extensions_with(app.clone())),
    )
    .await;
    register_barrier(&node).await;
    register_documents(&node).await;
    let mut fires = node.watch::<TriggerFired>(EventOptions::new()).unwrap();
    let cause = write(&node, &first, "document").await;
    let fire = next(&mut fires).await;
    let latest = write(&node, &first, "document").await;
    assert!(latest.timestamp() > cause.timestamp());
    write(&node, &second, "document").await;
    expect_barrier(&node, &mut fires).await;
    app.before_read.as_ref().unwrap().notify_one();
    check_application(&node, fire, &first, &cause).await;
    assert_eq!(
      *app.applied.lock().unwrap(),
      BTreeMap::from([(first.clone(), latest)])
    );
    assert!(matches!(fires.try_recv().unwrap(), EventReceive::Empty));
    node
      .triggers()
      .register_time("scan", EVERY_SECOND, probe_kind())
      .await
      .unwrap()
      .wait()
      .await
      .unwrap();
    node.shutdown().await.unwrap();
  }
  let (a, b) = {
    // Declarations alone cannot run without the implementation.
    let node = start_on(
      storage.clone(),
      keys.clone(),
      with_barrier(ExtensionRegistry::new()),
    )
    .await;
    let mut fires = node.watch::<TriggerFired>(EventOptions::new()).unwrap();
    wait_for_refresh(&node).await;
    let a = write(&node, &first, "document").await;
    let b = write(&node, &second, "document").await;
    expect_barrier(&node, &mut fires).await;
    assert!(matches!(fires.try_recv().unwrap(), EventReceive::Empty));
    node.shutdown().await.unwrap();
    (a, b)
  };
  let app = Arc::new(ApplyDocuments::default());
  let node = start_on(storage, keys, extensions_with(app.clone())).await;
  let mut fires = node.watch::<TriggerFired>(EventOptions::new()).unwrap();
  let scan = next(&mut fires).await;
  assert_eq!(scan.trigger(), "scan");
  assert_eq!(scan.source(), TriggerSourceKind::Time);
  assert!(scan.resource_change().is_none());
  assert_eq!(
    terminal(&node, scan.task()).await.phase(),
    TaskPhase::Succeeded
  );
  assert_eq!(
    *app.applied.lock().unwrap(),
    BTreeMap::from([(first.clone(), a), (second, b)])
  );
  let updated = write(&node, &first, "document").await;
  let event = tokio::time::timeout(Duration::from_secs(30), async {
    loop {
      let fire = next(&mut fires).await;
      if fire.source() == TriggerSourceKind::Event {
        break fire;
      }
    }
  })
  .await
  .unwrap();
  check_application(&node, event, &first, &updated).await;
  node.shutdown().await.unwrap();
}

/// Trigger evaluation passes appear as terminal task records, and the
/// bounded terminal history keeps the population capped.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn controller_passes_appear_as_bounded_observable_task_records() {
  let handle = start_node(ExtensionRegistry::new()).await;

  let deadline = Instant::now() + Duration::from_secs(30);
  loop {
    let page = handle
      .tasks()
      .list(radiata::PageSpec::first(512).unwrap())
      .await
      .expect("task page");
    let terminal_controller_passes = page
      .items()
      .iter()
      .filter(|view| {
        view.kind().as_str() == "radiata.woooo.tech/tasks/trigger-evaluation"
          && view.phase().is_terminal()
      })
      .count();
    if terminal_controller_passes >= 2 {
      // The whole population stays bounded by the terminal history cap.
      assert!(
        page.items().len() <= 256 + 8,
        "the task history stays bounded"
      );
      break;
    }
    assert!(
      Instant::now() < deadline,
      "controller passes never appeared as task records"
    );
    tokio::time::sleep(Duration::from_millis(500)).await;
  }

  // Shutdown drains cleanly with controller passes in flight.
  handle
    .shutdown()
    .await
    .expect("shutdown drains the controllers");
}
