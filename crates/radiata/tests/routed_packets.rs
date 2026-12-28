//! Multi-hop routed packet streams over real TLS, in two lanes.
//!
//! Most cases form a chain A-B-C-D with an additional A-C session.
//! The explicit policy pins the three-hop chain; the built-in
//! `DefaultNextHop` can also use the A-C shortcut. In either case the
//! body arrives in order at D's consumer, the acknowledgement names
//! the selected destination, and no intermediate consumer runs.

use std::{
  collections::{BTreeMap, BTreeSet},
  hash::{DefaultHasher, Hash, Hasher},
  sync::{Arc, Mutex},
  time::Duration,
};

use radiata::{
  ErrorKind, IncomingStream, NodeBuilder, NodeConfig, NodeHandle, PacketConsumer, ProtocolTag,
  QualifiedTag, RouteNextHop, RouteState, RoutingPolicy, StreamMetadata, StreamPolicy,
  StreamTarget,
};

mod common;

use common::{MemoryStorageFactory, ScriptedKeys, required_capabilities};

const POLICY_TAG: &str = "example.org/policies/linear";
const STREAM_POLICY_TAG: &str = "example.org/route-policies/linear-stream";
const EMPTY_POLICY_TAG: &str = "example.org/route-policies/linear-empty";
const PROTOCOL_TAG: &str = "example.org/protocols/test-echo";
const FEATURE_TAG: &str = "radiata.woooo.tech/features/session-core";

type SharedTable = Arc<Mutex<BTreeMap<String, String>>>;

/// The linear next-hop policy reading the harness topology at call time:
/// destination -> successor. Unknown destinations fail closed with the
/// provider-visible unsupported error.
#[derive(Debug)]
struct SharedPolicy {
  table: SharedTable,
}

impl RouteNextHop for SharedPolicy {
  fn plan<'a>(
    &'a self, view: radiata::NextHopView<'a>,
  ) -> std::pin::Pin<
    Box<
      dyn std::future::Future<Output = radiata::Result<Option<Vec<radiata::NodeId>>>> + Send + 'a,
    >,
  > {
    Box::pin(async move {
      // The topology is per-node: which neighbour leads toward the
      // destination depends on where the packet currently is. The policy
      // plans the rest of its linear walk from here to the destination.
      let guard = self.table.lock().unwrap();
      let mut path = Vec::new();
      let mut current = view.local().clone();
      while current != *view.destination() {
        let key = format!("{}|{}", current.as_str(), view.destination().as_str());
        let next = guard.get(&key).ok_or_else(|| {
          radiata::Error::provider(
            radiata::ProviderErrorKind::Unsupported,
            radiata::ProviderErrorContext::RoutingPolicy,
          )
        })?;
        current = radiata::NodeId::parse(next)?;
        path.push(current.clone());
        if path.len() > usize::try_from(view.remaining_hops()).unwrap_or(usize::MAX) {
          return Err(radiata::Error::caller("linear policy budget"));
        }
      }
      Ok(Some(path))
    })
  }
}

#[derive(Debug, Default)]
struct Collector {
  packets: Mutex<Vec<(String, Vec<u8>)>>,
  /// Typed body interruptions observed mid-stream (a relay leg dying):
  /// `(trace, error kind)`. A truncated body must surface here, never as
  /// a delivered packet.
  interruptions: Mutex<Vec<(String, ErrorKind)>>,
}

impl PacketConsumer for Collector {
  fn accept<'a>(
    &'a self, mut packet: IncomingStream,
  ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), radiata::Error>> + Send + 'a>>
  {
    Box::pin(async move {
      let trace = packet.trace_id().to_string();
      let mut body = Vec::new();
      let mut chunks = packet.body();
      loop {
        match std::future::poll_fn(|cx| chunks.as_mut().poll_next(cx)).await {
          Some(Ok(chunk)) => body.extend_from_slice(&chunk),
          Some(Err(error)) => {
            self
              .interruptions
              .lock()
              .unwrap()
              .push((trace, error.kind()));
            return Ok(());
          }
          None => break,
        }
      }
      self.packets.lock().unwrap().push((trace, body));
      Ok(())
    })
  }
}

/// A body stream yielding one caller chunk far larger than the wire's
/// chunk bound: the pump must re-chunk it into wire-legal slices, and
/// the receiver must reassemble the exact original sequence.
fn oversized_body(
  bytes: Vec<u8>,
) -> impl futures_core::Stream<Item = radiata::Result<Arc<[u8]>>> + Send + 'static {
  let chunk: Arc<[u8]> = Arc::from(bytes.into_boxed_slice());
  futures_util::stream::iter([Ok(chunk)])
}

/// A body stream that stalls after creation until released.
fn gated_body() -> (
  impl futures_core::Stream<Item = radiata::Result<Arc<[u8]>>> + Send + 'static,
  Arc<std::sync::atomic::AtomicBool>,
  Arc<tokio::sync::Notify>,
) {
  let open = Arc::new(std::sync::atomic::AtomicBool::new(false));
  let notify = Arc::new(tokio::sync::Notify::new());
  let released = Arc::clone(&open);
  let waiter = Arc::clone(&notify);
  let body = futures_util::stream::once(async move {
    while !released.load(std::sync::atomic::Ordering::SeqCst) {
      waiter.notified().await;
    }
    Ok(Arc::from(&b"held"[..]) as Arc<[u8]>)
  });
  (body, open, notify)
}

/// A body stream that yields each chunk in order.
fn vec_body(
  chunks: &[&'static [u8]],
) -> impl futures_core::Stream<Item = radiata::Result<Arc<[u8]>>> + Send + 'static {
  let items: Vec<radiata::Result<Arc<[u8]>>> = chunks
    .iter()
    .map(|chunk| Ok(Arc::from(*chunk) as Arc<[u8]>))
    .collect();
  futures_util::stream::iter(items)
}

struct Node {
  handle: NodeHandle,
  endpoint: Option<radiata::Endpoint>,
  id: Option<radiata::NodeId>,
  collector: Arc<Collector>,
}

impl Node {
  fn id(&self) -> &radiata::NodeId {
    self.id.as_ref().unwrap()
  }

  fn set_id(&mut self, id: radiata::NodeId) {
    self.id = Some(id);
  }
}

/// Starts one node. With `policy_table`, the node registers the shared
/// linear next-hop policy and selects it through the configuration (the
/// explicit-override lane); without one, the node runs with the default
/// configuration and no registered policy at all (the default lane).
async fn start_node(
  seed: u64, config: NodeConfig, policy_table: Option<SharedTable>, recovery_schedule: Option<&str>,
) -> Node {
  let collector = Arc::new(Collector::default());
  let keys = Arc::new(ScriptedKeys::full_at(800_000 + seed * 1_000));
  let factory: Arc<dyn radiata::extension::StorageFactory> =
    Arc::new(MemoryStorageFactory::new(required_capabilities()));
  let mut registry = radiata::ExtensionRegistry::new();
  let consumer: Arc<dyn PacketConsumer> = Arc::clone(&collector) as Arc<dyn PacketConsumer>;
  registry
    .register_protocol(
      radiata::ProtocolDefinition::new(
        ProtocolTag::parse(PROTOCOL_TAG).unwrap(),
        radiata::FeatureTag::parse(FEATURE_TAG).unwrap(),
      ),
      consumer,
    )
    .unwrap();
  // The degree plane is quieted, matching the sparse-topology and
  // membership suites: the derived target for four members is three, so
  // an unquieted maintenance tick (wall-clock anchored at :00/:30)
  // dials the chain's degree deficits back toward a mesh mid-settle on
  // a slow runner and the exact edge-set assertions never converge.
  // Every edge this file reasons about is dialed or cut explicitly, and
  // the five-minute bridge-probe bracket sits far outside the test
  // bound.
  let mut config = config.with_connection_degree(1);
  if let Some(schedule) = recovery_schedule {
    config = config.with_recovery_schedule(schedule).unwrap();
  }
  if let Some(table) = policy_table {
    registry
      .register_next_hop(
        QualifiedTag::parse(POLICY_TAG).unwrap(),
        Arc::new(SharedPolicy {
          table: Arc::clone(&table),
        }),
      )
      .unwrap();
    config = config.with_route_policy(QualifiedTag::parse(POLICY_TAG).unwrap());
    // The stream-level lanes of the same policy shape: one over the
    // shared linear table (the delivery lane of the routing-policy test)
    // and one over a permanently empty table (the typed-failure lane).
    registry
      .register_routing_policy(
        QualifiedTag::parse(STREAM_POLICY_TAG).unwrap(),
        Arc::new(SharedPolicy {
          table: Arc::clone(&table),
        }),
      )
      .unwrap();
    registry
      .register_routing_policy(
        QualifiedTag::parse(EMPTY_POLICY_TAG).unwrap(),
        Arc::new(SharedPolicy {
          table: Arc::default(),
        }),
      )
      .unwrap();
  }
  let handle = NodeBuilder::new(factory)
    .keys(keys)
    .config(config)
    .extensions(registry)
    .start()
    .await
    .unwrap();
  Node {
    handle,
    endpoint: None,
    id: None,
    collector,
  }
}

impl Node {
  async fn listen(&mut self) {
    let listener = self
      .handle
      .listeners()
      .create(radiata::Endpoint::parse("wss://127.0.0.1:0").unwrap())
      .await
      .unwrap()
      .wait()
      .await
      .unwrap();
    self.endpoint = Some(listener.endpoint().clone());
  }

  fn endpoint(&self) -> &radiata::Endpoint {
    self.endpoint.as_ref().unwrap()
  }

  /// Dials the peer, retrying transient handshake failures: under
  /// parallel test load a dial can race listener readiness, and one closed
  /// handshake is a retryable transport event.
  async fn connect_to(&self, peer: &Node) {
    let endpoint = peer.endpoint().clone();
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    loop {
      let connected = match self
        .handle
        .connect(endpoint.clone(), peer.id().clone())
        .await
      {
        Ok(task) => task.wait().await,
        Err(error) => Err(error),
      };
      match connected {
        Ok(_) => return,
        Err(error) => {
          assert!(
            std::time::Instant::now() < deadline,
            "connect to {} keeps failing: {error}",
            peer.id()
          );
          tokio::time::sleep(Duration::from_millis(50)).await;
        }
      }
    }
  }
}

async fn wait_for<F: FnMut() -> bool>(mut probe: F, timeout: Duration, what: &'static str) {
  let deadline = std::time::Instant::now() + timeout;
  while !probe() {
    assert!(
      std::time::Instant::now() < deadline,
      "{what} not reached within {timeout:?}"
    );
    tokio::time::sleep(Duration::from_millis(20)).await;
  }
}

fn init_tracing() {
  use std::sync::Once;
  static INIT: Once = Once::new();
  INIT.call_once(|| {
    tracing_subscriber::fmt()
      .with_env_filter(tracing_subscriber::EnvFilter::new("radiata=trace"))
      .with_test_writer()
      .init()
  });
}

async fn wait_until_streaming(handle: &NodeHandle, route: &radiata::RouteHandle) {
  wait_for(
    || match handle.routes().get(route) {
      Ok(view) => {
        assert!(
          !matches!(view.state(), RouteState::Failed(_)),
          "the stream failed before reaching its in-flight phase"
        );
        matches!(view.state(), RouteState::Streaming)
      }
      // The supervisor inserts the route asynchronously after send_async.
      Err(error) if error.kind() == ErrorKind::NotFound => false,
      Err(error) => panic!("route query failed: {error:?}"),
    },
    Duration::from_secs(15),
    "the stream's in-flight phase",
  )
  .await;
}

async fn wait_until_terminal(handle: &NodeHandle, route: &radiata::RouteHandle) -> RouteState {
  let deadline = std::time::Instant::now() + Duration::from_secs(30);
  loop {
    let state = match handle.routes().get(route) {
      Ok(view) => view.state().clone(),
      Err(_) => continue,
    };
    if matches!(state, RouteState::Failed(_) | RouteState::Delivered) {
      return state;
    }
    assert!(
      std::time::Instant::now() < deadline,
      "the route must reach an explicit terminal state"
    );
    tokio::time::sleep(Duration::from_millis(50)).await;
  }
}

async fn boot_linear_four(with_policy: bool) -> (Vec<Node>, SharedTable) {
  boot_star(4, with_policy, NodeConfig::new()).await
}

/// Merge every member into node 0, start listeners and converge trust.
async fn boot_star(
  count: usize, with_policy: bool, config: NodeConfig,
) -> (Vec<Node>, SharedTable) {
  let table: SharedTable = Arc::default();
  // The chain's tail never runs recovery: once the last leg is cut it is
  // the only isolated member, and the default ten-second cadence
  // re-dials the head of the chain on a slow runner before the
  // post-partition assertions run, which would hand the head a direct
  // route to the tail and defeat the "no route continues" contract. The
  // cadence names February 30th, a date that never exists, so the bound
  // schedule has no next occurrence and the controller never ticks.
  let never = "{*}-02-30T{*}:{*}:{*}Z";
  let mut nodes = Vec::new();
  for seed in 0..count {
    let policy_table = with_policy.then(|| Arc::clone(&table));
    let recovery = (seed + 1 == count).then_some(never);
    nodes.push(start_node(seed as u64, config.clone(), policy_table, recovery).await);
  }

  // Merge anchor: A's own identity comes from its local view; members
  // learn theirs from the merge view. Merges happen before the member
  // listeners come up and each merge reports the member's identity.
  let anchor_id = nodes[0]
    .handle
    .local_node()
    .await
    .unwrap()
    .node_id()
    .clone();
  nodes[0].set_id(anchor_id);
  nodes[0].listen().await;

  for member_index in 1..count {
    let issued = nodes[0]
      .handle
      .credentials()
      .rotate()
      .await
      .unwrap()
      .wait()
      .await
      .unwrap();
    let secret = issued.credential().expose_secret().to_owned();
    let deadline = std::time::Instant::now() + Duration::from_secs(90);
    let mut attempts = 0_u32;
    loop {
      attempts += 1;
      let result = match nodes[member_index]
        .handle
        .join(
          nodes[0].endpoint().clone(),
          radiata::MergeCredential::parse(&secret).unwrap(),
        )
        .await
      {
        Ok(task) => task.wait().await,
        Err(error) => Err(error),
      };
      match result {
        Ok(view) => {
          nodes[member_index].set_id(view.node().clone());
          break;
        }
        // Exponential pacing keeps the retries outside the fixed
        // per-source admission window (sixteen attempts per minute).
        Err(_) if std::time::Instant::now() < deadline => {
          tokio::time::sleep(
            Duration::from_millis(250u64.saturating_mul(1 << attempts.min(4)))
              .min(Duration::from_secs(4)),
          )
          .await;
        }
        Err(error) => panic!("join failed persistently (attempt {attempts}): {error:?}"),
      }
    }
  }
  for node in nodes.iter_mut().skip(1) {
    node.listen().await;
  }

  // Member-mode dials require the peer's durable trust binding, which
  // reaches every member through the join-star anti-entropy first.
  let deadline = std::time::Instant::now() + Duration::from_secs(30);
  loop {
    let mut complete = true;
    for node in &nodes {
      let page = node
        .handle
        .trust()
        .list(radiata::PageSpec::first(64).unwrap())
        .await;
      match page {
        Ok(page) if page.items().len() >= count => {}
        _ => complete = false,
      }
    }
    if complete {
      break;
    }
    assert!(
      std::time::Instant::now() < deadline,
      "every member must hold all trust bindings"
    );
    // Schedule the next convergence observation: one deterministic
    // anti-entropy round per node.
    for node in &nodes {
      node.handle.sync().await.unwrap();
    }
    tokio::time::sleep(Duration::from_millis(10)).await;
  }

  (nodes, table)
}

/// Wires the caller-session chain B-C and C-D and cuts the A-D leg from
/// both endpoints (an intentional disconnect is never re-healed by
/// recovery), so D is reachable only through the chain. Waits until the
/// live undirected topology settles to exactly {A-B, A-C, B-C, C-D} and
/// stays stable before any packet moves.
async fn settle_linear_chain(nodes: &[Node]) {
  nodes[1].connect_to(&nodes[2]).await;
  nodes[2].connect_to(&nodes[3]).await;
  cut_pair(&nodes[0], &nodes[3]).await;
  settle_edges(nodes, &[(0, 1), (0, 2), (1, 2), (2, 3)]).await;
}

async fn cut_pair(a: &Node, b: &Node) {
  for (node, peer) in [(a, b), (b, a)] {
    node
      .handle
      .disconnect(peer.id().clone())
      .await
      .unwrap()
      .wait()
      .await
      .unwrap();
  }
}

async fn settle_edges(nodes: &[Node], edges: &[(usize, usize)]) {
  let expected: BTreeSet<(String, String)> = edges
    .iter()
    .copied()
    .map(|(i, j)| {
      let (lo, hi) = if nodes[i].id().as_str() < nodes[j].id().as_str() {
        (nodes[i].id().as_str(), nodes[j].id().as_str())
      } else {
        (nodes[j].id().as_str(), nodes[i].id().as_str())
      };
      (lo.to_owned(), hi.to_owned())
    })
    .collect();
  let mut stable_samples = 0_u32;
  let settle_deadline = std::time::Instant::now() + Duration::from_secs(30);
  loop {
    let mut live = BTreeSet::new();
    for node in nodes {
      let page = node
        .handle
        .topology()
        .list(radiata::PageSpec::first(64).unwrap())
        .await
        .unwrap();
      for edge in page.items() {
        if !edge.connected() {
          continue;
        }
        let (x, y) = (edge.source().as_str(), edge.destination().as_str());
        let (lo, hi) = if x < y { (x, y) } else { (y, x) };
        live.insert((lo.to_owned(), hi.to_owned()));
      }
    }
    if live == expected {
      stable_samples += 1;
      if stable_samples >= 5 {
        break;
      }
    } else {
      stable_samples = 0;
    }
    assert!(
      std::time::Instant::now() < settle_deadline,
      "topology did not settle to the linear chain: {live:?}"
    );
    tokio::time::sleep(Duration::from_millis(100)).await;
  }
}

// Mirror the trace-keyed fallback so a lucky cold choice cannot pass a test.
fn cold_rank(trace: &radiata::TraceId, peer: &Node) -> u64 {
  let mut hash = DefaultHasher::new();
  (trace.as_str(), peer.id().as_str()).hash(&mut hash);
  hash.finish()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn one_default_send_escapes_a_cold_first_hop_dead_end() {
  let (nodes, _) = boot_linear_four(false).await;
  let destination = nodes[3].id().clone();
  let open = |target| {
    nodes[0]
      .handle
      .open_stream(
        target,
        ProtocolTag::parse(PROTOCOL_TAG).unwrap(),
        StreamPolicy::new(RoutingPolicy::DIRECT, 1).unwrap(),
        StreamMetadata::new(),
      )
      .unwrap()
  };
  let packet = open(StreamTarget::Exact(destination.clone()));
  let trace = packet.trace_id().clone();
  // Mirror DefaultNextHop's cold rank for this one allocated trace. Wire
  // only the other peer to D, rather than retrying until a trace fits.
  let rank = |i: usize| cold_rank(&trace, &nodes[i]);
  let (leaf, relay) = if rank(1) < rank(2) { (1, 2) } else { (2, 1) };
  assert!(rank(leaf) < rank(relay));
  nodes[relay].connect_to(&nodes[3]).await;
  cut_pair(&nodes[0], &nodes[3]).await;
  settle_edges(&nodes, &[(0, 1), (0, 2), (relay, 3)]).await;

  let ack = tokio::time::timeout(
    Duration::from_secs(10),
    packet.send_sync(vec_body(&[b"first", b"second", b"third"])),
  )
  .await
  .unwrap()
  .unwrap();
  assert_eq!(ack.trace_id(), &trace);
  assert_eq!(ack.destination(), &destination);
  let collector = &nodes[3].collector;
  wait_for(
    || !collector.packets.lock().unwrap().is_empty(),
    Duration::from_secs(10),
    "normal EOF on the only viable branch",
  )
  .await;
  // A named path through the same dead leaf must not escape it.
  wait_for_member_descriptors(&nodes).await;
  let pinned = open(StreamTarget::Path {
    destination: destination.clone(),
    path: vec![nodes[leaf].id().clone(), destination],
  });
  let error = pinned.send_sync(vec_body(&[b"never"])).await.unwrap_err();
  assert_eq!(error.kind(), ErrorKind::RouteUnavailable);
  assert_eq!(
    *collector.packets.lock().unwrap(),
    [(trace.to_string(), b"firstsecondthird".to_vec())]
  );
  for node in &nodes {
    assert!(node.collector.interruptions.lock().unwrap().is_empty());
    if node.id() != nodes[3].id() {
      assert!(node.collector.packets.lock().unwrap().is_empty());
    }
    node.handle.shutdown().await.unwrap();
  }
}

#[derive(Default)]
struct Decision(BTreeMap<String, String>);

impl tracing::field::Visit for Decision {
  fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
    self.0.insert(field.name().into(), value.into());
  }

  fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
    self.record_str(field, &format!("{value:?}"));
  }
}

#[derive(Clone, Default)]
struct Decisions(Arc<Mutex<Vec<Decision>>>);

impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for Decisions {
  fn on_event(&self, event: &tracing::Event<'_>, _: tracing_subscriber::layer::Context<'_, S>) {
    if event.metadata().target() == "radiata::route" {
      let mut row = Decision::default();
      event.record(&mut row);
      if matches!(
        row.0.get("stage").map(String::as_str),
        Some("selected" | "retry")
      ) {
        self.0.lock().unwrap().push(row);
      }
    }
  }
}

// Keep the subscriber local to this test and its current-thread runtime.
#[tokio::test]
async fn default_policy_prefers_the_shorter_advertised_path_on_the_first_send() {
  use tracing_subscriber::prelude::*;

  let decisions = Decisions::default();
  let _guard =
    tracing::subscriber::set_default(tracing_subscriber::registry().with(decisions.clone()));
  // Equal link costs: wall-clock pings must not turn scheduler jitter into a
  // cheaper detour.
  let config = NodeConfig::new()
    .with_session_liveness(Duration::from_secs(120), "", Duration::ZERO)
    .unwrap();
  let (nodes, _) = boot_star(5, false, config).await;
  let [leaf, source, b, c, destination] = nodes.as_slice() else {
    unreachable!()
  };
  // Source and destination joined the same anchor but were never peers.
  let packet = source
    .handle
    .open_stream(
      StreamTarget::Exact(destination.id().clone()),
      ProtocolTag::parse(PROTOCOL_TAG).unwrap(),
      StreamPolicy::direct(2).unwrap(),
      StreamMetadata::new(),
    )
    .unwrap();
  let trace = packet.trace_id().clone();
  let mut relays = [b, c];
  relays.sort_by_key(|peer| cold_rank(&trace, peer));
  let [long, short] = relays;
  assert!(cold_rank(&trace, long) < cold_rank(&trace, short));

  // Both S-long-short-D and S-short-D fit the budget. Leave the merge
  // anchor as a third (dead-end) choice, with only its session to S.
  source.connect_to(long).await;
  source.connect_to(short).await;
  long.connect_to(short).await;
  short.connect_to(destination).await;
  for peer in [long, short, destination] {
    cut_pair(leaf, peer).await;
  }
  let expected: BTreeSet<_> = [
    (source, leaf),
    (source, long),
    (source, short),
    (long, short),
    (short, destination),
  ]
  .into_iter()
  .flat_map(|(a, b)| [(a.id(), b.id()), (b.id(), a.id())])
  .collect();
  let deadline = std::time::Instant::now() + Duration::from_secs(30);
  loop {
    for node in &nodes {
      node.handle.sync().await.unwrap();
    }
    let page = source
      .handle
      .topology()
      .learned(radiata::PageSpec::first(64).unwrap())
      .await
      .unwrap();
    let edges: BTreeSet<_> = page
      .items()
      .iter()
      .map(|edge| (edge.source(), edge.destination()))
      .collect();
    if edges == expected {
      break;
    }
    assert!(
      std::time::Instant::now() < deadline,
      "source learned {edges:?}, expected {expected:?}"
    );
  }

  let ack = tokio::time::timeout(
    Duration::from_secs(10),
    packet.send_sync(vec_body(&[b"first", b"-send"])),
  )
  .await
  .unwrap()
  .unwrap();
  assert_eq!(ack.trace_id(), &trace);
  assert_eq!(ack.destination(), destination.id());
  wait_for(
    || !destination.collector.packets.lock().unwrap().is_empty(),
    Duration::from_secs(10),
    "complete delivery on the first send",
  )
  .await;
  assert_eq!(
    *destination.collector.packets.lock().unwrap(),
    [(trace.to_string(), b"first-send".to_vec())]
  );
  {
    let rows = decisions.0.lock().unwrap();
    let mut selected = Vec::new();
    for Decision(row) in rows
      .iter()
      .filter(|row| row.0["trace_id"] == trace.as_str())
    {
      assert_eq!(row["stage"], "selected", "unexpected retry: {row:?}");
      selected.push((row["node"].as_str(), row["next_hop"].as_str()));
    }
    let relay = short.id().as_str();
    assert_eq!(
      selected,
      [
        (source.id().as_str(), relay),
        (relay, destination.id().as_str())
      ]
    );
  }
  for node in &nodes {
    node.handle.shutdown().await.unwrap();
  }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn a_learned_first_hop_can_replace_its_stale_suffix_but_a_named_path_cannot() {
  let (nodes, _) = boot_linear_four(false).await;
  let [a, b, c, d] = nodes.as_slice() else {
    unreachable!()
  };
  b.connect_to(d).await;
  settle_edges(&nodes, &[(0, 1), (0, 2), (0, 3), (1, 3)]).await;
  wait_for_member_descriptors(&nodes).await;
  let open = |target| {
    a.handle
      .open_stream(
        target,
        ProtocolTag::parse(PROTOCOL_TAG).unwrap(),
        StreamPolicy::direct(2).unwrap(),
        StreamMetadata::new(),
      )
      .unwrap()
  };
  let named = StreamTarget::Path {
    destination: d.id().clone(),
    path: vec![b.id().clone(), d.id().clone()],
  };
  // Teach A the full route A-B-D. Then leave A with B as its ONLY
  // neighbour, but change the sole suffix from B-D to B-C-D.
  let warm = open(named.clone())
    .send_sync(vec_body(&[b"warm"]))
    .await
    .unwrap();
  wait_for(
    || !d.collector.packets.lock().unwrap().is_empty(),
    Duration::from_secs(10),
    "warm route",
  )
  .await;
  b.connect_to(c).await;
  c.connect_to(d).await;
  cut_pair(a, d).await;
  cut_pair(a, c).await;
  cut_pair(b, d).await;
  settle_edges(&nodes, &[(0, 1), (1, 2), (2, 3)]).await;
  let ack = open(StreamTarget::Exact(d.id().clone()))
    .send_sync(vec_body(&[b"new", b"suffix"]))
    .await
    .unwrap();
  wait_for(
    || d.collector.packets.lock().unwrap().len() == 2,
    Duration::from_secs(10),
    "changed suffix",
  )
  .await;
  let error = open(named)
    .send_sync(vec_body(&[b"never"]))
    .await
    .unwrap_err();
  assert_eq!(error.kind(), ErrorKind::RouteUnavailable);
  assert_eq!(
    *d.collector.packets.lock().unwrap(),
    [
      (warm.trace_id().to_string(), b"warm".to_vec()),
      (ack.trace_id().to_string(), b"newsuffix".to_vec()),
    ]
  );
  for node in &nodes {
    assert!(node.collector.interruptions.lock().unwrap().is_empty());
    if node.id() != d.id() {
      assert!(node.collector.packets.lock().unwrap().is_empty());
    }
    node.handle.shutdown().await.unwrap();
  }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn no_branch_does_not_override_a_stream_or_node_plugins_path() {
  let (nodes, table) = boot_linear_four(true).await;
  settle_linear_chain(&nodes).await;
  let [a, b, _, d] = nodes.as_slice() else {
    unreachable!()
  };
  // Both A-C-D and A-B-C-D work. Neither is the plugin's A-B-D.
  for (from, to) in [(a, b), (b, d)] {
    table
      .lock()
      .unwrap()
      .insert(format!("{}|{}", from.id(), d.id()), to.id().to_string());
  }
  for policy in [
    RoutingPolicy::DIRECT,
    RoutingPolicy::from(QualifiedTag::parse(STREAM_POLICY_TAG).unwrap()),
  ] {
    let packet = a
      .handle
      .open_stream(
        StreamTarget::Exact(d.id().clone()),
        ProtocolTag::parse(PROTOCOL_TAG).unwrap(),
        StreamPolicy::new(policy, 3).unwrap(),
        StreamMetadata::new(),
      )
      .unwrap();
    let error = packet.send_sync(vec_body(&[b"never"])).await.unwrap_err();
    assert_eq!(error.kind(), ErrorKind::RouteUnavailable);
  }
  for node in &nodes {
    assert!(node.collector.packets.lock().unwrap().is_empty());
    node.handle.shutdown().await.unwrap();
  }
}

/// Pin A-B-C-D despite the A-C shortcut: every route toward a later
/// member goes through the origin's right-hand neighbour.
async fn boot_pinned_chain() -> Vec<Node> {
  let (nodes, table) = boot_linear_four(true).await;
  {
    let mut guard = table.lock().unwrap();
    for (origin, node) in nodes.iter().enumerate() {
      for destination in &nodes[origin + 1..] {
        guard.insert(
          format!("{}|{}", node.id().as_str(), destination.id().as_str()),
          nodes[origin + 1].id().as_str().to_owned(),
        );
      }
    }
  }
  settle_linear_chain(&nodes).await;
  nodes
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn routed_packets_cross_three_hops_and_interrupt_explicitly() {
  init_tracing();
  let nodes = boot_pinned_chain().await;

  let protocol = ProtocolTag::parse(PROTOCOL_TAG).unwrap();
  let policy = StreamPolicy::new(RoutingPolicy::DIRECT, 8).unwrap();

  // ---- Successful three-hop delivery ----
  let packet = nodes[0]
    .handle
    .open_stream(
      StreamTarget::Exact(nodes[3].id().clone()),
      protocol.clone(),
      policy.clone(),
      StreamMetadata::new(),
    )
    .unwrap();
  let ack = packet.send_sync(vec_body(&[b"one", b"two"])).await.unwrap();
  assert_eq!(ack.destination(), nodes[3].id());

  wait_for(
    || {
      nodes[3]
        .collector
        .packets
        .lock()
        .unwrap()
        .first()
        .map(|(_, body)| body == &b"onetwo".to_vec())
        .unwrap_or(false)
    },
    Duration::from_secs(30),
    "the ordered body must reach D across three hops",
  )
  .await;

  // No intermediate consumer ran anywhere along the route.
  for node in &nodes[..3] {
    assert!(node.collector.packets.lock().unwrap().is_empty());
  }

  // ---- Explicit interruption of the last leg mid-stream ----
  let (body, open_flag, notify) = gated_body();
  let packet = nodes[0]
    .handle
    .open_stream(
      StreamTarget::Exact(nodes[3].id().clone()),
      protocol,
      policy,
      StreamMetadata::new(),
    )
    .unwrap();
  let route_handle = packet.send_async(body).unwrap();

  wait_until_streaming(&nodes[0].handle, &route_handle).await;

  // Break the last leg while the body is still gated.
  nodes[2]
    .handle
    .disconnect(nodes[3].id().clone())
    .await
    .unwrap()
    .wait()
    .await
    .unwrap();
  // The disconnect reply retires the session entry; the session task
  // and the forwarding hops it owns tear down asynchronously. Wait for
  // the far end to observe the connection closing before releasing the
  // body, or a fast runner can flush the whole stream through the dying
  // session and the interruption under test never happens.
  let leg_deadline = std::time::Instant::now() + Duration::from_secs(15);
  loop {
    let sessions = nodes[3]
      .handle
      .sessions()
      .list(radiata::PageSpec::first(64).unwrap())
      .await
      .unwrap();
    if sessions
      .items()
      .iter()
      .all(|session| session.peer() != nodes[2].id())
    {
      break;
    }
    assert!(
      std::time::Instant::now() < leg_deadline,
      "the far end never observed the last leg's teardown"
    );
    tokio::time::sleep(Duration::from_millis(5)).await;
  }

  // The gated body observes the release only now; whatever happens next,
  // the route must end explicitly and never continue.
  open_flag.store(true, std::sync::atomic::Ordering::SeqCst);
  notify.notify_waiters();

  let _terminal = wait_until_terminal(&nodes[0].handle, &route_handle).await;
  // Whatever the local enqueue race produced, the interrupted stream's
  // bytes must never surface at D, and no reopen path continues it.
  let delivered_to_d = nodes[3]
    .collector
    .packets
    .lock()
    .unwrap()
    .iter()
    .any(|(_, body)| body == &b"held".to_vec());
  assert!(
    !delivered_to_d,
    "an interrupted multi-hop stream must never deliver its body"
  );

  // A fresh synchronous send after the partition observes the typed
  // failure directly.
  let packet = nodes[0]
    .handle
    .open_stream(
      StreamTarget::Exact(nodes[3].id().clone()),
      ProtocolTag::parse(PROTOCOL_TAG).unwrap(),
      StreamPolicy::new(RoutingPolicy::DIRECT, 8).unwrap(),
      StreamMetadata::new(),
    )
    .unwrap();
  let error = packet.send_sync(vec_body(&[b"never"])).await.unwrap_err();
  assert!(
    matches!(
      error.kind(),
      ErrorKind::StreamInterrupted | ErrorKind::RouteUnavailable | ErrorKind::Unsupported
    ),
    "expected an explicit typed route failure, got {error:?}"
  );

  for node in &nodes {
    let _ = node.handle.shutdown().await;
  }
}

/// A caller-registered stream-level routing policy is authoritative for
/// its stream: registered under a caller-domain tag, selected through
/// `StreamPolicy::new(RoutingPolicy::from(tag), hops)`, it plans the
/// route its stream follows, and a policy over an empty table fails the
/// route with a typed delivery error.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn a_registered_stream_routing_policy_delivers_along_its_chain() {
  init_tracing();
  let nodes = boot_pinned_chain().await;

  let protocol = ProtocolTag::parse(PROTOCOL_TAG).unwrap();

  // The stream-level policy lane: A's policy plans the whole chain
  // A -> B -> C -> D and every hop follows it.
  let stream_policy = StreamPolicy::new(
    RoutingPolicy::from(QualifiedTag::parse(STREAM_POLICY_TAG).unwrap()),
    8,
  )
  .unwrap();
  let packet = nodes[0]
    .handle
    .open_stream(
      StreamTarget::Exact(nodes[3].id().clone()),
      protocol.clone(),
      stream_policy,
      StreamMetadata::new(),
    )
    .unwrap();
  let ack = packet.send_sync(vec_body(&[b"lane", b"d"])).await.unwrap();
  assert_eq!(ack.destination(), nodes[3].id());
  wait_for(
    || {
      nodes[3]
        .collector
        .packets
        .lock()
        .unwrap()
        .first()
        .map(|(_, body)| body == &b"laned".to_vec())
        .unwrap_or(false)
    },
    Duration::from_secs(30),
    "the stream policy's planned chain must deliver the body",
  )
  .await;
  // No intermediate consumer ran along the planned chain.
  for node in &nodes[..3] {
    assert!(node.collector.packets.lock().unwrap().is_empty());
  }
  let delivered_before_failure = nodes[3].collector.packets.lock().unwrap().len();

  // A stream policy is resolved at admission, not at open_stream.
  let missing = RoutingPolicy::parse("example.com/route-policies/unregistered").unwrap();
  let packet = nodes[0]
    .handle
    .open_stream(
      StreamTarget::Exact(nodes[3].id().clone()),
      protocol.clone(),
      StreamPolicy::new(missing, 8).unwrap(),
      StreamMetadata::new(),
    )
    .unwrap();
  let error = packet.send_sync(vec_body(&[b"missing"])).await.unwrap_err();
  assert_eq!(error.kind(), ErrorKind::InvalidInput);

  // A registered policy's own typed error reaches the caller unchanged.
  let empty_policy = StreamPolicy::new(
    RoutingPolicy::from(QualifiedTag::parse(EMPTY_POLICY_TAG).unwrap()),
    8,
  )
  .unwrap();
  let packet = nodes[0]
    .handle
    .open_stream(
      StreamTarget::Exact(nodes[3].id().clone()),
      protocol,
      empty_policy,
      StreamMetadata::new(),
    )
    .unwrap();
  let error = packet.send_sync(vec_body(&[b"never"])).await.unwrap_err();
  assert_eq!(error.kind(), ErrorKind::Unsupported);
  assert_eq!(
    nodes[3].collector.packets.lock().unwrap().len(),
    delivered_before_failure,
    "the failed lane must not deliver anything"
  );

  for node in &nodes {
    let _ = node.handle.shutdown().await;
  }
}

/// The default lane: with the default configuration (no
/// `with_route_policy`, no registered next-hop policy anywhere), a routed
/// packet to a non-adjacent destination still relays. The builder
/// registers the built-in `DefaultNextHop` under its well-known tag and
/// the node resolves that tag by default, so multi-hop relay works out
/// of the box.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn default_policy_relays_routed_packets_without_configuration() {
  init_tracing();
  let (nodes, _table) = boot_linear_four(false).await;
  settle_linear_chain(&nodes).await;

  let open = || {
    nodes[0]
      .handle
      .open_stream(
        StreamTarget::Exact(nodes[3].id().clone()),
        ProtocolTag::parse(PROTOCOL_TAG).unwrap(),
        StreamPolicy::new(RoutingPolicy::DIRECT, 8).unwrap(),
        StreamMetadata::new(),
      )
      .unwrap()
  };
  let ack = open().send_sync(vec_body(&[b"one", b"two"])).await.unwrap();
  assert_eq!(ack.destination(), nodes[3].id());

  wait_for(
    || {
      nodes[3]
        .collector
        .packets
        .lock()
        .unwrap()
        .first()
        .is_some_and(|(_, body)| body.as_slice() == b"onetwo")
    },
    Duration::from_secs(30),
    "the ordered body must reach D through the default policy",
  )
  .await;

  // One 300 KiB caller chunk becomes ten wire slices at the 32 KiB
  // bound. The position-derived pattern detects reordered slices.
  let expected: Vec<u8> = (0..300 * 1024).map(|i| (i % 251) as u8).collect();
  let ack = open()
    .send_sync(oversized_body(expected.clone()))
    .await
    .unwrap();
  assert_eq!(ack.destination(), nodes[3].id());

  wait_for(
    || {
      nodes[3]
        .collector
        .packets
        .lock()
        .unwrap()
        .get(1)
        .is_some_and(|(_, body)| body == &expected)
    },
    Duration::from_secs(60),
    "the re-chunked body must reach D byte-exact through the default policy",
  )
  .await;

  // No intermediate consumer ran anywhere along the route.
  for node in &nodes[..3] {
    assert!(node.collector.packets.lock().unwrap().is_empty());
  }

  for node in &nodes {
    let _ = node.handle.shutdown().await;
  }
}

/// When B-C dies, C must signal interruption to D and B must notify A
/// even while the body is paused. A must release the parked body itself.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn relay_leg_death_interrupts_both_ends_and_releases_a_parked_body() {
  assert_parked_body_interrupted(1, 2).await;
}

/// When A-B dies, no relay response can reach A to wake its parked pump.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn first_leg_death_interrupts_both_ends_and_releases_a_parked_body() {
  assert_parked_body_interrupted(0, 1).await;
}

async fn assert_parked_body_interrupted(upstream: usize, downstream: usize) {
  init_tracing();
  let nodes = boot_pinned_chain().await;

  let protocol = ProtocolTag::parse(PROTOCOL_TAG).unwrap();
  let policy = StreamPolicy::new(RoutingPolicy::DIRECT, 8).unwrap();
  let (polled, parked) = tokio::sync::oneshot::channel();
  let (held, released) = tokio::sync::oneshot::channel::<()>();
  let body = futures_util::stream::once(async move {
    let _held = held;
    let _ = polled.send(());
    std::future::pending::<radiata::Result<Arc<[u8]>>>().await
  });
  let packet = nodes[0]
    .handle
    .open_stream(
      StreamTarget::Exact(nodes[3].id().clone()),
      protocol,
      policy,
      StreamMetadata::new(),
    )
    .unwrap();
  let route_handle = packet.send_async(body).unwrap();

  // Streaming is published before polling the body. Wait for the actual
  // first poll too so the disconnect has to wake an already parked pump.
  wait_until_streaming(&nodes[0].handle, &route_handle).await;
  tokio::time::timeout(Duration::from_secs(15), parked)
    .await
    .expect("the pump never polled its body")
    .unwrap();

  // Break the selected leg from both sides while the origin stays parked.
  nodes[upstream]
    .handle
    .disconnect(nodes[downstream].id().clone())
    .await
    .unwrap()
    .wait()
    .await
    .unwrap();
  nodes[downstream]
    .handle
    .disconnect(nodes[upstream].id().clone())
    .await
    .unwrap()
    .wait()
    .await
    .unwrap();

  // D's consumer observes the typed interruption: the consumer-side
  // semantics of the same death.
  wait_for(
    || !nodes[3].collector.interruptions.lock().unwrap().is_empty(),
    Duration::from_secs(30),
    "the destination must observe the typed interruption",
  )
  .await;
  {
    let interruptions = nodes[3].collector.interruptions.lock().unwrap();
    assert_eq!(interruptions.len(), 1);
    assert_eq!(interruptions[0].1, ErrorKind::StreamInterrupted);
  }
  assert!(
    nodes[3].collector.packets.lock().unwrap().is_empty(),
    "an interrupted multi-hop stream must never deliver a body"
  );

  // No chunk has left A. Session teardown must wake the pump without
  // a subsequent attempt to forward a body frame.
  assert_eq!(
    wait_until_terminal(&nodes[0].handle, &route_handle).await,
    RouteState::Failed(ErrorKind::StreamInterrupted)
  );
  assert_eq!(
    nodes[0]
      .handle
      .routes()
      .get(&route_handle)
      .unwrap()
      .bytes_forwarded(),
    0
  );
  tokio::time::timeout(Duration::from_secs(5), released)
    .await
    .expect("the failed route must release the parked body before node shutdown")
    .unwrap_err();

  for node in &nodes {
    let _ = node.handle.shutdown().await;
  }
}

/// Waits until every member's descriptor has reached every node's store:
/// admission validates a caller-named path's hops against the origin's
/// descriptor store, so the path is only admissible once the members'
/// descriptors have converged.
async fn wait_for_member_descriptors(nodes: &[Node]) {
  let deadline = std::time::Instant::now() + Duration::from_secs(30);
  loop {
    let mut complete = true;
    for node in nodes {
      match node
        .handle
        .members()
        .list(radiata::PageSpec::first(64).unwrap())
        .await
      {
        Ok(page) if page.items().len() >= nodes.len() => {}
        _ => complete = false,
      }
    }
    if complete {
      return;
    }
    assert!(
      std::time::Instant::now() < deadline,
      "every member's descriptor must reach every node's store"
    );
    for node in nodes {
      let _ = node.handle.sync().await;
    }
    tokio::time::sleep(Duration::from_millis(10)).await;
  }
}

/// A caller-named path is authoritative: it decides the route the policy
/// would otherwise plan, and every hop follows it.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn a_caller_named_path_overrides_the_policy_and_delivers() {
  init_tracing();
  let (nodes, table) = boot_linear_four(true).await;

  // The explicit lane's policy is made unusable for this destination: it
  // plans a first hop that is not a live peer of the origin, so a
  // policy-driven send fails at admission. The caller's path below names
  // a usable route, which proves the caller's decision is the one taken.
  {
    let mut guard = table.lock().unwrap();
    guard.insert(
      format!("{}|{}", nodes[0].id().as_str(), nodes[3].id().as_str()),
      nodes[3].id().as_str().to_owned(),
    );
  }

  settle_linear_chain(&nodes).await;
  wait_for_member_descriptors(&nodes).await;

  let protocol = ProtocolTag::parse(PROTOCOL_TAG).unwrap();
  let policy = StreamPolicy::new(RoutingPolicy::DIRECT, 8).unwrap();

  // Without a caller path the policy's plan leaves along a node the origin
  // holds no session with: the route fails at admission.
  let packet = nodes[0]
    .handle
    .open_stream(
      StreamTarget::Exact(nodes[3].id().clone()),
      protocol.clone(),
      policy.clone(),
      StreamMetadata::new(),
    )
    .unwrap();
  let error = packet.send_sync(vec_body(&[b"policy"])).await.unwrap_err();
  assert_eq!(error.kind(), ErrorKind::RouteUnavailable);

  // A -> C -> D: C is a direct peer of A and D is the destination, so the
  // path is admissible and the stream crosses both hops.
  let packet = nodes[0]
    .handle
    .open_stream(
      StreamTarget::Path {
        destination: nodes[3].id().clone(),
        path: vec![nodes[2].id().clone(), nodes[3].id().clone()],
      },
      protocol.clone(),
      policy.clone(),
      StreamMetadata::new(),
    )
    .unwrap();
  let ack = packet
    .send_sync(vec_body(&[b"caller", b"-path"]))
    .await
    .unwrap();
  assert_eq!(ack.destination(), nodes[3].id());
  wait_for(
    || {
      nodes[3]
        .collector
        .packets
        .lock()
        .unwrap()
        .first()
        .map(|(_, body)| body == &b"caller-path".to_vec())
        .unwrap_or(false)
    },
    Duration::from_secs(30),
    "the caller-named path must deliver the body",
  )
  .await;
  // No intermediate consumer ran along the named path.
  for node in &nodes[..3] {
    assert!(node.collector.packets.lock().unwrap().is_empty());
  }

  // A three-hop caller path (B, C, D) is admissible too and delivers over
  // the same chain.
  let packet = nodes[0]
    .handle
    .open_stream(
      StreamTarget::Path {
        destination: nodes[3].id().clone(),
        path: vec![
          nodes[1].id().clone(),
          nodes[2].id().clone(),
          nodes[3].id().clone(),
        ],
      },
      protocol,
      policy,
      StreamMetadata::new(),
    )
    .unwrap();
  let ack = packet.send_sync(vec_body(&[b"three"])).await.unwrap();
  assert_eq!(ack.destination(), nodes[3].id());
  wait_for(
    || {
      nodes[3]
        .collector
        .packets
        .lock()
        .unwrap()
        .iter()
        .any(|(_, body)| body == &b"three".to_vec())
    },
    Duration::from_secs(30),
    "the three-hop caller-named path must deliver the body",
  )
  .await;
  for node in &nodes[..3] {
    assert!(node.collector.packets.lock().unwrap().is_empty());
  }

  for node in &nodes {
    let _ = node.handle.shutdown().await;
  }
}

/// The hop budget counts relays, not path entries: the origin's dispatch
/// consumes no budget and arrival is checked before it, so a path of
/// `relays + 1` entries (the relays plus the destination) is exactly what
/// a `max_hops = relays` budget carries. A one-relay caller-named path is
/// therefore admissible under `StreamPolicy::direct(1)` and delivers.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn a_one_relay_caller_path_fits_a_one_hop_budget() {
  init_tracing();
  let (nodes, _table) = boot_linear_four(false).await;
  settle_linear_chain(&nodes).await;
  wait_for_member_descriptors(&nodes).await;

  let protocol = ProtocolTag::parse(PROTOCOL_TAG).unwrap();
  // A -> C -> D: one relay, so the two-entry path fits `max_hops = 1`.
  let packet = nodes[0]
    .handle
    .open_stream(
      StreamTarget::Path {
        destination: nodes[3].id().clone(),
        path: vec![nodes[2].id().clone(), nodes[3].id().clone()],
      },
      protocol,
      StreamPolicy::direct(1).unwrap(),
      StreamMetadata::new(),
    )
    .unwrap();
  let ack = packet.send_sync(vec_body(&[b"one-relay"])).await.unwrap();
  assert_eq!(ack.destination(), nodes[3].id());
  wait_for(
    || {
      nodes[3]
        .collector
        .packets
        .lock()
        .unwrap()
        .iter()
        .any(|(_, body)| body == &b"one-relay".to_vec())
    },
    Duration::from_secs(30),
    "a one-relay caller path must fit a one-hop budget",
  )
  .await;
  // No intermediate consumer ran along the named path.
  for node in &nodes[..3] {
    assert!(node.collector.packets.lock().unwrap().is_empty());
  }

  for node in &nodes {
    let _ = node.handle.shutdown().await;
  }
}

/// Caller-named paths are validated: shape errors fail synchronously at
/// `open_stream`, and reachability errors fail typed at admission before
/// any frame moves.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn invalid_caller_paths_are_rejected() {
  init_tracing();
  let (nodes, _table) = boot_linear_four(false).await;
  settle_linear_chain(&nodes).await;
  wait_for_member_descriptors(&nodes).await;

  let protocol = ProtocolTag::parse(PROTOCOL_TAG).unwrap();
  let destination = nodes[3].id().clone();
  let policy = StreamPolicy::new(RoutingPolicy::DIRECT, 8).unwrap();
  let open = |path: Vec<radiata::NodeId>, policy: StreamPolicy| {
    nodes[0].handle.open_stream(
      StreamTarget::Path {
        destination: destination.clone(),
        path,
      },
      protocol.clone(),
      policy,
      StreamMetadata::new(),
    )
  };

  // A repeated node is not a route.
  let error = open(
    vec![
      nodes[1].id().clone(),
      nodes[1].id().clone(),
      destination.clone(),
    ],
    policy.clone(),
  )
  .unwrap_err();
  assert_eq!(error.kind(), ErrorKind::InvalidInput);
  // The path must end at the destination.
  let error = open(vec![nodes[1].id().clone()], policy.clone()).unwrap_err();
  assert_eq!(error.kind(), ErrorKind::InvalidInput);
  // The path is bounded by the caller's hop budget: the budget counts
  // relays, so a two-relay path (three entries) needs `max_hops = 2`.
  let error = open(
    vec![
      nodes[1].id().clone(),
      nodes[2].id().clone(),
      destination.clone(),
    ],
    StreamPolicy::direct(1).unwrap(),
  )
  .unwrap_err();
  assert_eq!(error.kind(), ErrorKind::ResourceExhausted);
  // An empty path is not a route.
  let error = open(Vec::new(), policy.clone()).unwrap_err();
  assert_eq!(error.kind(), ErrorKind::InvalidInput);

  // A hop that is not a known member fails at admission.
  let unknown = radiata::NodeId::parse("node-0000000000000000000zz").unwrap();
  let packet = open(
    vec![nodes[1].id().clone(), unknown, destination.clone()],
    policy.clone(),
  )
  .unwrap();
  let error = packet.send_sync(vec_body(&[b"unknown"])).await.unwrap_err();
  assert_eq!(error.kind(), ErrorKind::NotFound);

  // A first hop without a live session fails at admission: the origin can
  // only hand the frame to a node it holds a session with.
  let packet = open(vec![destination.clone()], policy).unwrap();
  let error = packet.send_sync(vec_body(&[b"direct"])).await.unwrap_err();
  assert_eq!(error.kind(), ErrorKind::RouteUnavailable);

  // Nothing reached the destination.
  assert!(nodes[3].collector.packets.lock().unwrap().is_empty());

  for node in &nodes {
    let _ = node.handle.shutdown().await;
  }
}
