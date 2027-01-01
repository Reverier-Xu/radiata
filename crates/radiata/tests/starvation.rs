//! Starvation regressions: reads and packet sends keep flowing while a
//! join effect is wedged on a silent peer, and reads, packet sends, and
//! local resource writes keep flowing while four wedged dials hold
//! every network execution slot.
//!
//! Every mutating verb runs as a task-manager effect off the
//! supervisor's select loop, so one slow join dial (the transport
//! deadline alone) cannot freeze reads, commands, or packet routing for the
//! whole dial. The dials draw from their own execution channel
//! ([`NodeConfig::with_task_reconcile_slots`]) while local work keeps
//! its own, so four wedged dials cannot freeze a local write. These
//! tests pin that the loop's own lanes (control reads
//! and the outbound packet pump) and the local channel answer promptly
//! mid-dial.

use std::{sync::Arc, time::Duration};

use radiata::{
  Endpoint, EventOptions, LabelValue, MergeCredential, NodeBuilder, NodeConfig, NodeHandle,
  PacketConsumer, ProtocolDefinition, ProtocolTag, ResourceLabels, ResourceName, ResourceUri,
  ResourceWrite, Result, RoutingPolicy, StreamPolicy, StreamTarget,
  extension::{KeyProvider, StorageFactory},
};
use tokio::time::Instant;

mod common;

use common::{DelayingFactory, MemoryStorageFactory, ScriptedKeys};

/// The dial deadline the wedged join pays: long enough that a read or
/// packet queued behind the dial would blow the probe boxes below, and
/// short enough that the retry ladder stays observable.
const DIAL_DEADLINE: Duration = Duration::from_secs(5);
/// The box every read probe must fit in while the dial is wedged.
const READ_BOX: Duration = Duration::from_secs(1);
/// The box the packet admission must fit in while the dial is wedged.
const PACKET_BOX: Duration = Duration::from_secs(2);
/// The box the local resource write must fit in while every network
/// slot sits inside a wedged dial: a shared pool would queue the write
/// until the first dial's deadline elapsed (seconds), so a tight
/// box is the discriminator.
const LOCAL_WRITE_BOX: Duration = Duration::from_secs(2);
/// The network slot budget for the saturation scenario: four wedged
/// dials fill the whole channel deterministically (the same shape a
/// shared pool would offer every effect).
const NETWORK_SLOTS: usize = 4;
/// The box the saturation drive (every connection accepted) and the
/// shutdown must fit in.
const DRIVE_BOX: Duration = Duration::from_secs(10);

const ECHO_PROTOCOL: &str = "example.org/protocols/starvation-echo";

/// A packet consumer that drains and counts echo bodies.
#[derive(Debug, Default)]
struct EchoCollector {
  packets: std::sync::Mutex<usize>,
}

impl PacketConsumer for EchoCollector {
  fn accept<'a>(
    &'a self, mut packet: radiata::IncomingStream,
  ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<()>> + Send + 'a>> {
    Box::pin(async move {
      let mut body = packet.body();
      while std::future::poll_fn(|cx| body.as_mut().poll_next(cx))
        .await
        .transpose()?
        .is_some()
      {}
      *self.packets.lock().unwrap() += 1;
      Ok(())
    })
  }
}

fn echo_body(
  chunk: &'static [u8],
) -> impl futures_core::Stream<Item = Result<Arc<[u8]>>> + Send + 'static {
  futures_util::stream::once(async move { Ok(Arc::from(chunk) as Arc<[u8]>) })
}

async fn start_with(seed: u64, config: NodeConfig) -> NodeHandle {
  let storage: Arc<dyn StorageFactory> =
    Arc::new(MemoryStorageFactory::new(common::required_capabilities()));
  let keys: Arc<dyn KeyProvider> = Arc::new(ScriptedKeys::full_at(6_000_000 + seed * 1_000));
  let mut extensions = radiata::ExtensionRegistry::new();
  extensions
    .register_protocol(
      ProtocolDefinition::new(
        ProtocolTag::parse(ECHO_PROTOCOL).unwrap(),
        radiata::FeatureTag::parse("radiata.woooo.tech/features/session-core").unwrap(),
      ),
      Arc::new(EchoCollector::default()),
    )
    .unwrap();
  NodeBuilder::new(storage)
    .keys(keys)
    .extensions(extensions)
    .config(config)
    .start()
    .await
    .unwrap()
}

async fn start(seed: u64) -> NodeHandle {
  start_with(
    seed,
    NodeConfig::new().with_dial_deadline(DIAL_DEADLINE).unwrap(),
  )
  .await
}

/// Join schedules local descriptor publication without waiting for its
/// commit. A nonempty page alone could be showing only the peer.
async fn wait_for_local_descriptor(node: &NodeHandle) {
  let local = node.local_node().await.unwrap().node_id().clone();
  tokio::time::timeout(Duration::from_secs(5), async {
    loop {
      let page = node
        .members()
        .list(radiata::PageSpec::first(8).unwrap())
        .await
        .unwrap();
      if page.items().iter().any(|view| view.node_id() == &local) {
        break;
      }
      tokio::time::sleep(Duration::from_millis(25)).await;
    }
  })
  .await
  .expect("the local descriptor must be committed before the starvation probes");
}

/// Hold the accepted socket without ever speaking TLS, so the transport
/// deadline rather than an early reset settles the dial.
async fn silent_peer() -> (Endpoint, tokio::net::TcpListener) {
  let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
  let endpoint = Endpoint::parse(&format!("wss://{}", listener.local_addr().unwrap())).unwrap();
  (endpoint, listener)
}

/// The first client has connected but has not started TLS yet. A second
/// client must be able to join without the listener evicting the first.
async fn join_while_first_upgrade_waits(address: &str) {
  let issuer = start(5).await;
  let member = start(6).await;
  let listener = issuer
    .listeners()
    .create(Endpoint::parse(address).unwrap())
    .await
    .unwrap()
    .wait()
    .await
    .unwrap();
  let endpoint = listener.endpoint();
  let (_, bound) = endpoint.as_str().split_once("://").unwrap();
  let first = tokio::net::TcpStream::connect(bound).await.unwrap();
  let mut byte = [0];
  let join = async {
    let credential = issuer
      .credentials()
      .rotate()
      .await
      .unwrap()
      .wait()
      .await
      .unwrap()
      .into_credential();
    member
      .merge(endpoint.clone(), credential)
      .await
      .unwrap()
      .wait()
      .await
      .unwrap();
  };
  tokio::select! {
    biased;
    result = first.peek(&mut byte) => panic!("first client must still be waiting: {result:?}"),
    joined = tokio::time::timeout(DIAL_DEADLINE, join) => {
      joined.expect("second client must join while the first upgrade is pending");
    }
  }

  // Stop owns the unfinished upgrade, not the established session.
  tokio::time::timeout(DRIVE_BOX, async {
    issuer
      .listeners()
      .delete(listener.id().clone())
      .await
      .unwrap()
      .wait()
      .await
      .unwrap();
    assert_eq!(first.peek(&mut byte).await.unwrap(), 0);
  })
  .await
  .expect("stop must close the first client without waiting for TLS");
  member.shutdown().await.unwrap();
  issuer.shutdown().await.unwrap();
}

#[tokio::test]
async fn tls_join_while_first_upgrade_waits() {
  join_while_first_upgrade_waits("tls://127.0.0.1:0").await;
}

#[tokio::test]
async fn wss_join_while_first_upgrade_waits() {
  join_while_first_upgrade_waits("wss://127.0.0.1:0").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reads_and_packets_flow_while_a_join_is_wedged_on_a_silent_peer() {
  common::init_tracing();
  let issuer = start(1).await;
  let member = start(2).await;

  let issued = issuer
    .credentials()
    .rotate()
    .await
    .unwrap()
    .wait()
    .await
    .unwrap();
  let secret = issued.credential().expose_secret();
  let credential = MergeCredential::parse(secret).unwrap();
  let listener = issuer
    .listeners()
    .create(Endpoint::parse("wss://127.0.0.1:0").unwrap())
    .await
    .unwrap()
    .wait()
    .await
    .unwrap();
  common::merge_with_secret_retry(&member, listener.endpoint().clone(), secret).await;
  let issuer_id = issuer.local_node().await.unwrap().node_id().clone();

  wait_for_local_descriptor(&member).await;

  // The wedge: a merge against a peer that accepts TCP and never speaks.
  let (wedged_endpoint, silent) = silent_peer().await;
  let mut join_events = member
    .watch::<radiata::TaskChanged>(EventOptions::new())
    .unwrap();
  let merge = member.merge(wedged_endpoint, credential).await.unwrap();
  let (held, _) = tokio::time::timeout(DRIVE_BOX, silent.accept())
    .await
    .expect("merge must reach the silent peer")
    .unwrap();
  drop(silent);

  // Drive to Running through the task event (value-based and exact,
  // no polling race): the dial is now wedged for the full deadline, and
  // every probe below must answer from the loop's own lanes. The
  // receive is scoped to the merge task's
  // own id: the core's controller passes share the stream by design.
  loop {
    let event = tokio::time::timeout(READ_BOX, join_events.recv())
      .await
      .unwrap()
      .unwrap();
    let radiata::EventReceive::Item(event) = event else {
      continue;
    };
    if event.task() != merge.id() {
      continue;
    }
    assert!(
      event.phase() == radiata::TaskPhase::Pending,
      "the admission transition must publish first"
    );
    break;
  }
  loop {
    let event = tokio::time::timeout(READ_BOX, join_events.recv())
      .await
      .unwrap()
      .unwrap();
    let radiata::EventReceive::Item(event) = event else {
      continue;
    };
    if event.task() != merge.id() {
      continue;
    }
    assert!(
      event.phase() == radiata::TaskPhase::Running,
      "the first reconcile spawn must publish running"
    );
    break;
  }
  let started = Instant::now();
  let members = tokio::time::timeout(
    READ_BOX,
    member.members().list(radiata::PageSpec::first(8).unwrap()),
  )
  .await
  .expect("a member read must not queue behind the wedged join dial")
  .unwrap();
  assert!(!members.items().is_empty());
  let read_elapsed = started.elapsed();
  assert!(
    read_elapsed < READ_BOX,
    "the member read took {read_elapsed:?} while the dial was wedged"
  );

  // The packet plane keeps admitting too: the same loop's packet arm
  // routes the stream to the issuer while the dial holds.
  let started = Instant::now();
  let ack = tokio::time::timeout(
    PACKET_BOX,
    member.send(
      StreamTarget::Exact(issuer_id.clone()),
      ProtocolTag::parse(ECHO_PROTOCOL).unwrap(),
      StreamPolicy::new(RoutingPolicy::DIRECT, 1).unwrap(),
      echo_body(b"still-flowing"),
    ),
  )
  .await
  .expect("packet admission must not queue behind the wedged join dial")
  .unwrap();
  assert_eq!(ack.destination(), &issuer_id);
  let packet_elapsed = started.elapsed();
  assert!(
    packet_elapsed < PACKET_BOX,
    "packet admission took {packet_elapsed:?} while the dial was wedged"
  );

  // The wedge really was a wedge: the dial spends its whole deadline
  // before the retry ladder advances (the first attempt failing fast
  // would mean no dial stall at all).
  let deadline = Instant::now() + DIAL_DEADLINE + Duration::from_secs(10);
  let attempts = loop {
    let view = member
      .tasks()
      .get(merge.id().clone())
      .await
      .unwrap()
      .unwrap();
    if view.attempts() >= 2 {
      break view.attempts();
    }
    assert!(
      Instant::now() < deadline,
      "the wedged dial never spent its deadline"
    );
    tokio::time::sleep(Duration::from_millis(50)).await;
  };
  assert!(
    attempts >= 2,
    "the retry ladder advanced past the first dial"
  );

  // Shutdown cancels the wedged join promptly.
  let started = Instant::now();
  member.shutdown().await.unwrap();
  assert!(
    started.elapsed() < Duration::from_secs(10),
    "shutdown drained the cancellable wedged join too slowly"
  );
  issuer.shutdown().await.unwrap();
  drop(held);
}

/// The saturation shape: four wedged network
/// dials holding every network slot at once. Reads, packet admission,
/// and a local resource write must all still answer inside their boxes:
/// a write queued behind the dials for a whole dial deadline is the
/// failure this shape pins.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reads_packets_and_local_writes_flow_while_four_dials_hold_every_network_slot() {
  common::init_tracing();
  let issuer = start_with(
    3,
    NodeConfig::new().with_dial_deadline(DIAL_DEADLINE).unwrap(),
  )
  .await;
  // Two local slots and exactly four network slots: the four wedged
  // dials below saturate the network channel deterministically.
  let member = start_with(
    4,
    NodeConfig::new()
      .with_dial_deadline(DIAL_DEADLINE)
      .unwrap()
      .with_task_reconcile_slots(2, NETWORK_SLOTS)
      .unwrap(),
  )
  .await;

  let listener = issuer
    .listeners()
    .create(Endpoint::parse("wss://127.0.0.1:0").unwrap())
    .await
    .unwrap()
    .wait()
    .await
    .unwrap();
  common::merge_with_retry(&member, &issuer, listener.endpoint().clone()).await;
  let issuer_id = issuer.local_node().await.unwrap().node_id().clone();

  wait_for_local_descriptor(&member).await;

  // Member dials resolve the binding before opening a socket. Admit
  // four distinct peers (no coalescing) and stop them without leaving.
  let bootstrap = member
    .listeners()
    .create(Endpoint::parse("wss://127.0.0.1:0").unwrap())
    .await
    .unwrap()
    .wait()
    .await
    .unwrap();
  let mut subjects = Vec::new();
  for index in 0..NETWORK_SLOTS {
    let peer = start(10 + index as u64).await;
    common::merge_with_retry(&peer, &member, bootstrap.endpoint().clone()).await;
    subjects.push(peer.local_node().await.unwrap().node_id().clone());
    peer.shutdown().await.unwrap();
  }
  let mut wedged = Vec::new();
  let mut held = Vec::new();
  tokio::time::timeout(DRIVE_BOX, async {
    for subject in subjects {
      let (endpoint, silent) = silent_peer().await;
      wedged.push(member.connect(endpoint, subject).await.unwrap());
      // Running also covers retry backoff. Only an accepted TCP connection
      // proves this attempt actually reached the silent TLS endpoint.
      held.push(silent.accept().await.unwrap().0);
    }
  })
  .await
  .expect("all four silent endpoints must accept a dial");

  // The read plane: a member read answers from the loop's own lane.
  let started = Instant::now();
  let members = tokio::time::timeout(
    READ_BOX,
    member.members().list(radiata::PageSpec::first(8).unwrap()),
  )
  .await
  .expect("a member read must not queue behind the wedged dials")
  .unwrap();
  assert!(!members.items().is_empty());
  assert!(
    started.elapsed() < READ_BOX,
    "the member read took {:?} while every network slot was wedged",
    started.elapsed()
  );

  // The packet plane: the same loop's packet arm routes the stream to
  // the issuer while the dials hold.
  let started = Instant::now();
  let ack = tokio::time::timeout(
    PACKET_BOX,
    member.send(
      StreamTarget::Exact(issuer_id.clone()),
      ProtocolTag::parse(ECHO_PROTOCOL).unwrap(),
      StreamPolicy::new(RoutingPolicy::DIRECT, 1).unwrap(),
      echo_body(b"still-flowing"),
    ),
  )
  .await
  .expect("packet admission must not queue behind the wedged dials")
  .unwrap();
  assert_eq!(ack.destination(), &issuer_id);
  assert!(
    started.elapsed() < PACKET_BOX,
    "packet admission took {:?} while every network slot was wedged",
    started.elapsed()
  );

  // The local plane: a resource write runs on the local channel,
  // inside the box, which is the probe a shared pool would queue
  // behind the dials.
  let write = ResourceWrite::new(
    ResourceName::parse("radiata.woooo.tech/resources/starvation-local-write").unwrap(),
    ResourceLabels::new(
      LabelValue::parse("document").unwrap(),
      ResourceUri::parse("file:///starvation/local-write").unwrap(),
    ),
  );
  let put = member.resources().put(write).await.unwrap();
  let started = Instant::now();
  tokio::time::timeout(LOCAL_WRITE_BOX, put.wait())
    .await
    .expect("the local write must not queue behind the wedged dials")
    .unwrap();
  assert!(
    started.elapsed() < LOCAL_WRITE_BOX,
    "the local write took {:?} while every network slot was wedged",
    started.elapsed()
  );

  // The saturation really held: every dial is still mid-flight, holding
  // its slot inside the deadline (none of them settled early).
  for task in &wedged {
    let view = member
      .tasks()
      .get(task.id().clone())
      .await
      .unwrap()
      .unwrap();
    assert_eq!(view.phase(), radiata::TaskPhase::Running);
    assert_eq!(
      view.attempts(),
      1,
      "the original attempt must still be wedged"
    );
  }

  // Shutdown cancels the wedged dials promptly
  // (boxed: a regression must fail here, not hang the harness).
  let started = Instant::now();
  tokio::time::timeout(DRIVE_BOX, member.shutdown())
    .await
    .expect("shutdown must cancel the wedged dials inside the box")
    .unwrap();
  assert!(
    started.elapsed() < DRIVE_BOX,
    "shutdown drained the cancellable wedged dials too slowly"
  );
  issuer.shutdown().await.unwrap();
  drop(held);
}

/// An echo consumer that counts completed deliveries, so the test can
/// await the peer's receipt before arming the slow device.
#[derive(Debug, Default)]
struct CountingEcho {
  delivered: std::sync::atomic::AtomicUsize,
}

impl CountingEcho {
  fn delivered(&self) -> usize {
    self.delivered.load(std::sync::atomic::Ordering::Relaxed)
  }
}

impl PacketConsumer for CountingEcho {
  fn accept<'a>(
    &'a self, mut packet: radiata::IncomingStream,
  ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<()>> + Send + 'a>> {
    Box::pin(async move {
      let mut body = packet.body();
      while std::future::poll_fn(|cx| body.as_mut().poll_next(cx))
        .await
        .transpose()?
        .is_some()
      {}
      self
        .delivered
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
      Ok(())
    })
  }
}

/// Starts one node over the caller's storage factory and config, with
/// the caller's echo consumer registered under the shared protocol tag.
async fn start_over(
  seed: u64, storage: Arc<dyn StorageFactory>, config: NodeConfig,
  consumer: Arc<dyn PacketConsumer>,
) -> NodeHandle {
  let keys: Arc<dyn KeyProvider> = Arc::new(ScriptedKeys::full_at(7_000_000 + seed * 1_000));
  let mut extensions = radiata::ExtensionRegistry::new();
  extensions
    .register_protocol(
      ProtocolDefinition::new(
        ProtocolTag::parse(ECHO_PROTOCOL).unwrap(),
        radiata::FeatureTag::parse("radiata.woooo.tech/features/session-core").unwrap(),
      ),
      consumer,
    )
    .unwrap();
  NodeBuilder::new(storage)
    .keys(keys)
    .extensions(extensions)
    .config(config)
    .start()
    .await
    .unwrap()
}

/// The periodic-tick lane of the starvation contract: while a recovery-tick
/// retention sweep commits against a slow device (every commit serialized
/// behind a 6s delay), the supervisor's own lanes must keep answering:
/// the storage-free recovery read, the member page (a read that commits
/// nothing), and packet admission. A sweep running inline in the
/// select loop would park reads and packet admission
/// behind it for the whole device delay; with the workers, only the
/// next tick waits.
///
/// Delete a resource and arm the slow device before the removal expires.
/// The public resource view hides removals immediately, so inspect the
/// backing store to distinguish the delete from the later sweep commit.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reads_and_packets_flow_while_a_retention_sweep_wedges_on_slow_storage() {
  common::init_tracing();
  const COMMIT_DELAY: Duration = Duration::from_secs(6);
  const WINDOW: Duration = Duration::from_secs(11);

  let memory = Arc::new(MemoryStorageFactory::new(common::required_capabilities()));
  let slow = Arc::new(DelayingFactory::new(Arc::clone(&memory)));
  // Keep periodic sync writes off the device gate during the sweep.
  let config = NodeConfig::new()
    .with_anti_entropy_schedule("{*}-{*}-{*}T{0}:{0}:{0}Z")
    .unwrap()
    .with_resource_removal_retention(Duration::from_secs(2), 0)
    .unwrap();
  let slow_config = config
    .clone()
    .with_recovery_schedule("{*}-{*}-{*}T{*}:{*}:{*}Z")
    .unwrap();
  let probe = start_over(
    21,
    Arc::clone(&slow) as Arc<dyn StorageFactory>,
    slow_config,
    Arc::new(EchoCollector::default()),
  )
  .await;
  let echo = Arc::new(CountingEcho::default());
  let peer = start_over(
    22,
    Arc::new(MemoryStorageFactory::new(common::required_capabilities())) as Arc<dyn StorageFactory>,
    config,
    Arc::clone(&echo) as Arc<dyn PacketConsumer>,
  )
  .await;

  // A two-node mesh: the probe's packets have a live direct session to
  // admit against.
  let listener = peer
    .listeners()
    .create(Endpoint::parse("wss://127.0.0.1:0").unwrap())
    .await
    .unwrap()
    .wait()
    .await
    .unwrap();
  common::merge_with_retry(&probe, &peer, listener.endpoint().clone()).await;
  let peer_id = peer.local_node().await.unwrap().node_id().clone();

  wait_for_local_descriptor(&probe).await;

  // Establish that the direct session delivers bodies before the stall.
  probe
    .send(
      StreamTarget::Exact(peer_id.clone()),
      ProtocolTag::parse(ECHO_PROTOCOL).unwrap(),
      StreamPolicy::new(RoutingPolicy::DIRECT, 1).unwrap(),
      echo_body(b"sweep-arm"),
    )
    .await
    .unwrap();
  tokio::time::timeout(Duration::from_secs(10), async {
    while echo.delivered() < 1 {
      tokio::time::sleep(Duration::from_millis(50)).await;
    }
  })
  .await
  .expect("the arming packet must be delivered");

  let name = ResourceName::parse("radiata.woooo.tech/resources/starvation-sweep").unwrap();
  let put = probe
    .resources()
    .put(ResourceWrite::new(
      name.clone(),
      ResourceLabels::new(
        LabelValue::parse("document").unwrap(),
        ResourceUri::parse("file:///starvation/sweep").unwrap(),
      ),
    ))
    .await
    .unwrap()
    .wait()
    .await
    .unwrap();
  let removal = probe
    .resources()
    .delete(name, put.accepted().version().clone())
    .await
    .unwrap()
    .wait()
    .await
    .unwrap();
  assert!(removal.is_current_winner() && removal.accepted().version().is_removal());
  slow.set_commit_delay(COMMIT_DELAY);
  let started = Instant::now();
  let records = common::namespace("radiata.woooo.tech/metadata/v1/resource-record");
  let removal_present = || {
    memory
      .entries()
      .keys()
      .any(|(namespace, _)| namespace == &records)
  };
  assert!(
    removal_present(),
    "the removal must be durable before the sweep"
  );

  // The window spans expiry (2s), a full recovery tick (1s), and the
  // device delay (6s). Keep the delay armed until we observe the commit.
  let deadline = started + WINDOW;
  let drain_deadline = deadline + Duration::from_secs(15);
  let mut probes = 0_usize;
  while Instant::now() < deadline || removal_present() {
    assert!(
      Instant::now() < drain_deadline,
      "the slow sweep never committed its delete"
    );
    if started.elapsed() < COMMIT_DELAY {
      assert!(removal_present(), "the sweep bypassed the device delay");
    }
    tokio::time::timeout(READ_BOX, probe.recovery())
      .await
      .expect("the storage-free recovery read must not queue behind a slow sweep")
      .unwrap();
    tokio::time::timeout(
      READ_BOX,
      probe.members().list(radiata::PageSpec::first(8).unwrap()),
    )
    .await
    .expect("the member read must not queue behind a slow sweep")
    .unwrap();
    tokio::time::timeout(
      PACKET_BOX,
      probe.send(
        StreamTarget::Exact(peer_id.clone()),
        ProtocolTag::parse(ECHO_PROTOCOL).unwrap(),
        StreamPolicy::new(RoutingPolicy::DIRECT, 1).unwrap(),
        echo_body(b"still-flowing"),
      ),
    )
    .await
    .expect("packet admission must not queue behind a slow sweep")
    .unwrap();
    probes += 1;
    tokio::time::sleep(Duration::from_millis(250)).await;
  }
  // The window's purpose is that every probe round completes inside its
  // boxes while a slow sweep is in flight; how many rounds fit is a
  // property of the runner's speed, not of the lane under test. Two
  // rounds is the floor that still proves the window spanned a sweep.
  assert!(
    probes >= 2,
    "the window must complete at least two probe rounds, ran {probes}"
  );

  slow.set_commit_delay(Duration::ZERO);

  tokio::time::timeout(Duration::from_secs(30), probe.shutdown())
    .await
    .expect("shutdown must not drain the slow device's queued commits")
    .unwrap();
  peer.shutdown().await.unwrap();
}

/// The lazy-publication lane of the starvation contract: a node that never
/// bound a listener publishes its local descriptor lazily, and that publication
/// is a COMMIT. Running it inline in the supervisor's select loop would make
/// the first member read await the descriptor commit itself, so on slow
/// storage the first member read (and every control operation queued
/// behind it in the loop) would park for the whole device delay. The read
/// path only SCHEDULES the publication (single flight, off the
/// loop) and answers from committed state: the read returns inside its
/// box while the publication pays the device delay, and the local node
/// becomes visible once the scheduled publication lands.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn first_member_read_on_a_listenerless_node_survives_slow_storage() {
  common::init_tracing();
  const COMMIT_DELAY: Duration = Duration::from_secs(6);

  let slow = Arc::new(DelayingFactory::new(Arc::new(MemoryStorageFactory::new(
    common::required_capabilities(),
  ))));
  let node = start_over(
    23,
    Arc::clone(&slow) as Arc<dyn StorageFactory>,
    NodeConfig::new(),
    Arc::new(EchoCollector::default()),
  )
  .await;
  // No listener ever binds, so the anti-entropy maintenance tick skips
  // the descriptor ensure by design and the lazy publication is the
  // read path's to schedule. The device is armed after the startup
  // commits (identity provisioning) so the descriptor commit is the
  // first one the read path would pay.
  slow.set_commit_delay(COMMIT_DELAY);
  let local = node.local_node().await.unwrap().node_id().clone();

  // The discriminating read: this call answers from committed state
  // inside the box while the ensure runs off the supervisor's select
  // loop.
  let started = Instant::now();
  let first = tokio::time::timeout(
    READ_BOX,
    node.members().list(radiata::PageSpec::first(8).unwrap()),
  )
  .await
  .expect("the first member read must not await the lazy descriptor commit")
  .unwrap();
  assert!(
    started.elapsed() < READ_BOX,
    "the first member read took {:?} while the descriptor commit paid the device delay",
    started.elapsed()
  );
  assert!(
    first.items().iter().all(|view| view.node_id() != &local),
    "the read observes committed state only; the scheduled publication has not landed"
  );

  // The scheduled publication is still in flight (its commit pays the
  // full delay): a second read stays a pure read of committed state.
  let second = tokio::time::timeout(
    READ_BOX,
    node.members().list(radiata::PageSpec::first(8).unwrap()),
  )
  .await
  .expect("a member read during the in-flight publication stays pure")
  .unwrap();
  assert!(second.items().iter().all(|view| view.node_id() != &local));

  // The scheduled publication still lands: once the device pays the
  // delay, the local node is visible at its first revision.
  let deadline = Instant::now() + COMMIT_DELAY + Duration::from_secs(10);
  loop {
    let page = node
      .members()
      .list(radiata::PageSpec::first(8).unwrap())
      .await
      .unwrap();
    if let Some(view) = page.items().iter().find(|view| view.node_id() == &local) {
      assert_eq!(view.owner_revision(), 1);
      break;
    }
    assert!(
      Instant::now() < deadline,
      "the scheduled descriptor publication never landed"
    );
    tokio::time::sleep(Duration::from_millis(100)).await;
  }

  tokio::time::timeout(Duration::from_secs(30), node.shutdown())
    .await
    .expect("shutdown must not drain the slow device's queued commits")
    .unwrap();
}
