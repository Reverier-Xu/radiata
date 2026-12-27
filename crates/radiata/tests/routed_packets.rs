//! Three-hop routed packet streams over real TLS, in two lanes.
//!
//! Four nodes form a linear topology A-B-C-D with sessions only
//! between adjacent members. The explicit lane registers a shared
//! next-hop policy and selects it through the configuration; the default
//! lane installs no policy anywhere and still relays through the
//! built-in `DefaultNextHop`. A synchronous send from A targeting D
//! crosses all three hops: the body arrives in order at D's consumer,
//! the acknowledgement names the selected destination, and no
//! intermediate consumer runs.

use std::{
  collections::{BTreeMap, BTreeSet},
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
  seed: u64, collector: Arc<Collector>, policy_table: Option<SharedTable>,
  recovery_schedule: Option<&str>,
) -> Node {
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
  let mut config = NodeConfig::new().with_connection_degree(1);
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

/// Boots four merged members of one cluster: node 0 is the merge anchor
/// and holds its identity from its local view, members 1..=3 join with
/// rotated credentials and learn theirs from the merge view, every member
/// listens, and every member converges to all four trust bindings.
async fn boot_linear_four(with_policy: bool) -> (Vec<Node>, SharedTable) {
  let table: SharedTable = Arc::default();
  let collectors: Vec<Arc<Collector>> = (0..4).map(|_| Arc::new(Collector::default())).collect();

  // Start all four nodes before identities exist to fill the policy map.
  // The chain's tail never runs recovery: once the last leg is cut it is
  // the only isolated member, and the default ten-second cadence
  // re-dials the head of the chain on a slow runner before the
  // post-partition assertions run, which would hand the head a direct
  // route to the tail and defeat the "no route continues" contract. The
  // cadence names February 30th, a date that never exists, so the bound
  // schedule has no next occurrence and the controller never ticks.
  let never = "{*}-02-30T{*}:{*}:{*}Z";
  let mut nodes = Vec::new();
  for (seed, collector) in collectors.iter().enumerate() {
    let policy_table = with_policy.then(|| Arc::clone(&table));
    let recovery = (seed == 3).then_some(never);
    nodes.push(start_node(seed as u64, Arc::clone(collector), policy_table, recovery).await);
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

  for member_index in 1..=3usize {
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
        Ok(page) if page.items().len() >= 4 => {}
        _ => complete = false,
      }
    }
    if complete {
      break;
    }
    assert!(
      std::time::Instant::now() < deadline,
      "every member must hold all four trust bindings"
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
  nodes[0]
    .handle
    .disconnect(nodes[3].id().clone())
    .await
    .unwrap()
    .wait()
    .await
    .unwrap();
  nodes[3]
    .handle
    .disconnect(nodes[0].id().clone())
    .await
    .unwrap()
    .wait()
    .await
    .unwrap();

  let expected: BTreeSet<(String, String)> = [(0usize, 1usize), (0, 2), (1, 2), (2, 3)]
    .into_iter()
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

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn routed_packets_cross_three_hops_and_interrupt_explicitly() {
  init_tracing();
  let (nodes, table) = boot_linear_four(true).await;

  // Per-node linear chain policy over the concrete identities: for every
  // origin, the way toward a later member is its right-hand neighbour.
  {
    let mut guard = table.lock().unwrap();
    for origin in 0..4_usize {
      for destination in (origin + 1)..4_usize {
        let next = origin + 1;
        guard.insert(
          format!(
            "{}|{}",
            nodes[origin].id().as_str(),
            nodes[destination].id.as_ref().unwrap().as_str()
          ),
          nodes[next].id().as_str().to_owned(),
        );
      }
    }
  }

  settle_linear_chain(&nodes).await;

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

  // Wait until the stream is observably in flight before breaking the
  // last leg: a fixed sleep races the scheduler, the route state is the
  // contract.
  let inflight_deadline = std::time::Instant::now() + Duration::from_secs(15);
  loop {
    // The supervisor inserts the route record asynchronously after
    // `send_async` queues the request; keep waiting until it exists.
    let view = match nodes[0].handle.routes().get(&route_handle) {
      Ok(view) => view,
      Err(error) if error.kind() == radiata::ErrorKind::NotFound => {
        assert!(
          std::time::Instant::now() < inflight_deadline,
          "the stream never reached its in-flight phase"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
        continue;
      }
      Err(error) => panic!("route query failed: {error:?}"),
    };
    if matches!(view.state(), radiata::RouteState::Streaming) {
      break;
    }
    assert!(
      !matches!(view.state(), radiata::RouteState::Failed(_)),
      "the stream failed before reaching its in-flight phase"
    );
    assert!(
      std::time::Instant::now() < inflight_deadline,
      "the stream never reached its in-flight phase"
    );
    tokio::time::sleep(Duration::from_millis(5)).await;
  }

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
  let (nodes, table) = boot_linear_four(true).await;

  // Per-node linear chain policy over the concrete identities: for every
  // origin, the way toward a later member is its right-hand neighbour.
  {
    let mut guard = table.lock().unwrap();
    for origin in 0..4_usize {
      for destination in (origin + 1)..4_usize {
        let next = origin + 1;
        guard.insert(
          format!(
            "{}|{}",
            nodes[origin].id().as_str(),
            nodes[destination].id.as_ref().unwrap().as_str()
          ),
          nodes[next].id().as_str().to_owned(),
        );
      }
    }
  }

  settle_linear_chain(&nodes).await;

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

  let protocol = ProtocolTag::parse(PROTOCOL_TAG).unwrap();
  let policy = StreamPolicy::new(RoutingPolicy::DIRECT, 8).unwrap();
  let packet = nodes[0]
    .handle
    .open_stream(
      StreamTarget::Exact(nodes[3].id().clone()),
      protocol,
      policy,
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
    "the ordered body must reach D through the default policy",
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

/// A caller body above the wire's 32 KiB chunk bound must cross three
/// hops byte-exact: the pump re-chunks it, every relay re-forwards the
/// ordered slices, and the receiver reassembles the original sequence.
/// The pattern is position-derived, so a dropped, duplicated, or
/// reordered slice cannot survive the comparison.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn a_body_above_the_chunk_bound_crosses_three_hops_byte_exact() {
  init_tracing();
  let (nodes, _table) = boot_linear_four(false).await;
  settle_linear_chain(&nodes).await;

  // 300 KiB in one caller chunk: ten wire slices at the 32 KiB bound.
  let expected: Vec<u8> = (0..300 * 1024).map(|i| (i % 251) as u8).collect();

  let protocol = ProtocolTag::parse(PROTOCOL_TAG).unwrap();
  let policy = StreamPolicy::new(RoutingPolicy::DIRECT, 8).unwrap();
  let packet = nodes[0]
    .handle
    .open_stream(
      StreamTarget::Exact(nodes[3].id().clone()),
      protocol,
      policy,
      StreamMetadata::new(),
    )
    .unwrap();
  let ack = packet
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
        .first()
        .map(|(_, body)| body.as_slice() == expected.as_slice())
        .unwrap_or(false)
    },
    Duration::from_secs(60),
    "the multi-chunk body must reach D byte-exact across three hops",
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

/// A mid-route relay leg death: while a gated
/// body is in flight from A toward D across the A-B-C-D chain, the B-C
/// leg dies. The relay at C must synthesize a typed *interrupted* end for
/// D. D's consumer observes exactly one typed `StreamInterrupted` and
/// no complete body, while the origin's route ends explicitly.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn relay_leg_death_surfaces_typed_interruption_at_the_destination() {
  init_tracing();
  let (nodes, table) = boot_linear_four(true).await;

  // Per-node linear chain policy over the concrete identities: for every
  // origin, the way toward a later member is its right-hand neighbour.
  // The default policy ranks peers by a per-trace hash, so the route (and
  // with it which leg is mid-route) would be random per stream; the
  // linear policy pins A->B->C->D deterministically for this scenario.
  {
    let mut guard = table.lock().unwrap();
    for origin in 0..4_usize {
      for destination in (origin + 1)..4_usize {
        let next = origin + 1;
        guard.insert(
          format!(
            "{}|{}",
            nodes[origin].id().as_str(),
            nodes[destination].id.as_ref().unwrap().as_str()
          ),
          nodes[next].id().as_str().to_owned(),
        );
      }
    }
  }

  settle_linear_chain(&nodes).await;

  let protocol = ProtocolTag::parse(PROTOCOL_TAG).unwrap();
  let policy = StreamPolicy::new(RoutingPolicy::DIRECT, 8).unwrap();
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

  // Wait until the stream is observably streaming (the admission ack
  // from D resolved), so the relay at C is a pure relay before the middle
  // leg dies; breaking earlier would exercise the pre-admission branch
  // search.
  let inflight_deadline = std::time::Instant::now() + Duration::from_secs(15);
  loop {
    let view = match nodes[0].handle.routes().get(&route_handle) {
      Ok(view) => view,
      Err(error) if error.kind() == radiata::ErrorKind::NotFound => {
        assert!(
          std::time::Instant::now() < inflight_deadline,
          "the stream never reached its in-flight phase"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
        continue;
      }
      Err(error) => panic!("route query failed: {error:?}"),
    };
    if matches!(view.state(), radiata::RouteState::Streaming) {
      break;
    }
    assert!(
      !matches!(view.state(), radiata::RouteState::Failed(_)),
      "the stream failed before reaching its in-flight phase"
    );
    assert!(
      std::time::Instant::now() < inflight_deadline,
      "the stream never reached its in-flight phase"
    );
    tokio::time::sleep(Duration::from_millis(5)).await;
  }

  // Break the middle leg B-C from both sides: the relay at C observes its
  // feeding session die mid-stream and synthesizes the typed interrupted
  // end for D.
  nodes[1]
    .handle
    .disconnect(nodes[2].id().clone())
    .await
    .unwrap()
    .wait()
    .await
    .unwrap();
  nodes[2]
    .handle
    .disconnect(nodes[1].id().clone())
    .await
    .unwrap()
    .wait()
    .await
    .unwrap();

  // D's consumer observes the typed interruption, so the truncated body
  // cannot masquerade as a complete one.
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

  // Release the gated body; whatever the origin-side enqueue race
  // produced, the route must end explicitly and never continue.
  open_flag.store(true, std::sync::atomic::Ordering::SeqCst);
  notify.notify_waiters();
  let _terminal = wait_until_terminal(&nodes[0].handle, &route_handle).await;

  for node in &nodes {
    let _ = node.handle.shutdown().await;
  }
}

/// The origin-side route record's terminal contract: the pump's end-of-stream
/// `Delivered` and the relay chain's late mid-flight failure report are two
/// writers on one record, and the route table's monotonic terminal machine must
/// converge them to one deterministic final answer. The realistic ordering is
/// pinned here: a post-admission failure is only reported upstream when the
/// surviving relay's chunk relay fails (`forward::relay_chunk` -> `fail_hop`),
/// so the pump's tail lands first and the failure report arrives late, and
/// must still override the recorded `Delivered`. The opposite ordering
/// (failure first) is exercised by the pump-side lib tests in
/// `src/routing/outbound.rs`.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn relay_leg_death_leaves_the_origin_record_failed_regardless_of_ordering() {
  init_tracing();
  let (nodes, table) = boot_linear_four(true).await;

  // Per-node linear chain policy over the concrete identities: for every
  // origin, the way toward a later member is its right-hand neighbour.
  {
    let mut guard = table.lock().unwrap();
    for origin in 0..4_usize {
      for destination in (origin + 1)..4_usize {
        let next = origin + 1;
        guard.insert(
          format!(
            "{}|{}",
            nodes[origin].id().as_str(),
            nodes[destination].id.as_ref().unwrap().as_str()
          ),
          nodes[next].id().as_str().to_owned(),
        );
      }
    }
  }

  settle_linear_chain(&nodes).await;

  let protocol = ProtocolTag::parse(PROTOCOL_TAG).unwrap();
  let policy = StreamPolicy::new(RoutingPolicy::DIRECT, 8).unwrap();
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

  // Wait until the stream is observably streaming (the admission ack
  // from D resolved), so the mid-leg death below is a mid-flight failure
  // report.
  let inflight_deadline = std::time::Instant::now() + Duration::from_secs(15);
  loop {
    let view = match nodes[0].handle.routes().get(&route_handle) {
      Ok(view) => view,
      Err(error) if error.kind() == radiata::ErrorKind::NotFound => {
        assert!(
          std::time::Instant::now() < inflight_deadline,
          "the stream never reached its in-flight phase"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
        continue;
      }
      Err(error) => panic!("route query failed: {error:?}"),
    };
    if matches!(view.state(), RouteState::Streaming) {
      break;
    }
    assert!(
      !matches!(view.state(), RouteState::Failed(_)),
      "the stream failed before reaching its in-flight phase"
    );
    assert!(
      std::time::Instant::now() < inflight_deadline,
      "the stream never reached its in-flight phase"
    );
    tokio::time::sleep(Duration::from_millis(5)).await;
  }

  // Break the middle leg B-C from both sides: the relay chain reports the
  // mid-flight failure upstream while the origin pump stays parked here.
  nodes[1]
    .handle
    .disconnect(nodes[2].id().clone())
    .await
    .unwrap()
    .wait()
    .await
    .unwrap();
  nodes[2]
    .handle
    .disconnect(nodes[1].id().clone())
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

  // Release the body: the pump finishes its tail (chunk and end frame
  // leave this node onto the still-alive origin leg) into a route whose
  // downstream legs are already dead. The chunk relay failure at the
  // surviving relay is what triggers the typed failure report upstream:
  // the pump's `Delivered` therefore lands first, the late failure second.
  open_flag.store(true, std::sync::atomic::Ordering::SeqCst);
  notify.notify_waiters();
  wait_for(
    || {
      nodes[0]
        .handle
        .routes()
        .get(&route_handle)
        .ok()
        .map(|view| view.bytes_forwarded())
        .unwrap_or(0)
        >= 4
    },
    Duration::from_secs(30),
    "the released body chunk must leave the origin",
  )
  .await;

  // The late mid-flight failure must override the recorded `Delivered`:
  // the origin's final terminal answer is `Failed(StreamInterrupted)`,
  // deterministically, whichever way the two writers interleave.
  wait_for(
    || {
      matches!(
        nodes[0]
          .handle
          .routes()
          .get(&route_handle)
          .ok()
          .map(|view| view.state().clone()),
        Some(RouteState::Failed(ErrorKind::StreamInterrupted))
      )
    },
    Duration::from_secs(30),
    "the late mid-flight failure must override the pump's Delivered at the origin",
  )
  .await;

  // The failure terminal must stay final: sample past the acknowledgement
  // window (loopback latency is milliseconds; the window is seconds) and
  // require `Failed(StreamInterrupted)` as the final answer throughout:
  // any `Delivered` here would resurrect the ordering race.
  let settle_deadline = std::time::Instant::now() + Duration::from_secs(2);
  while std::time::Instant::now() < settle_deadline {
    let state = nodes[0]
      .handle
      .routes()
      .get(&route_handle)
      .map(|view| view.state().clone());
    assert!(
      matches!(state, Ok(RouteState::Failed(ErrorKind::StreamInterrupted))),
      "the recorded failure must survive the pump's tail, got {state:?}"
    );
    tokio::time::sleep(Duration::from_millis(20)).await;
  }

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
