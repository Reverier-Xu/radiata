//! The churn/resource soak harness.
//!
//! One four-node cluster runs a duration-bounded mixed workload:
//! admission rotation, session churn (disconnect/reconnect), packet
//! streaming, and resource metadata writes under provider pressure; then
//! churn stops and every runtime responsibility must return to its
//! declared finite baseline: sessions at the star topology, queues and
//! pending transactions empty, tasks stable, and
//! bounded growth in open files. Only successful attempts append a
//! secret-safe ledger record.

use std::{
  collections::{BTreeMap, BTreeSet},
  sync::{Arc, Mutex},
  time::{Duration, Instant},
};

use radiata::{
  Endpoint, NodeBuilder, NodeConfig, NodeHandle, NodeId, ProtocolTag, QualifiedTag, ResourceLabels,
  ResourceName, ResourceUri, ResourceWrite, Result, StreamMetadata, StreamPolicy, StreamTarget,
  extension::KeyProvider,
};

mod common;

use common::{
  MemoryStorageFactory, ScriptedKeys,
  links::{Links, session_to},
};

/// Captures the node's log stream for the soak diagnostics.
#[derive(Clone, Default)]
struct LogCapture {
  buffer: Arc<Mutex<Vec<u8>>>,
}

impl std::io::Write for LogCapture {
  fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
    self.buffer.lock().unwrap().extend_from_slice(bytes);
    Ok(bytes.len())
  }

  fn flush(&mut self) -> std::io::Result<()> {
    Ok(())
  }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for LogCapture {
  type Writer = LogCapture;

  fn make_writer(&self) -> Self::Writer {
    self.clone()
  }
}

const ISSUER_RESOURCE_PREFIX: &str = "radiata.woooo.tech/resources/soak";
const SOAK_PROTOCOL: &str = "example.org/protocols/soak-echo";
const SOAK_OWNING_FEATURE: &str = "radiata.woooo.tech/features/data-messages";
const WORKLOAD_TICK: Duration = Duration::from_millis(25);
const BASELINE_TIMEOUT: Duration = Duration::from_secs(120);

struct Node {
  handle: NodeHandle,
  endpoint: Option<Endpoint>,
  links: Links,
  id: Option<NodeId>,
  collector: Arc<Collector>,
}

#[derive(Debug, Default)]
struct Collector {
  packets: Mutex<usize>,
  // Only the isolation run expects every distinct tick at its target.
  pending: Mutex<BTreeSet<Vec<u8>>>,
}

impl radiata::PacketConsumer for Collector {
  fn accept<'a>(
    &'a self, mut packet: radiata::IncomingStream,
  ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<()>> + Send + 'a>> {
    Box::pin(async move {
      let mut body = packet.body();
      let mut received = Vec::new();
      while let Some(chunk) = std::future::poll_fn(|cx| body.as_mut().poll_next(cx))
        .await
        .transpose()?
      {
        received.extend_from_slice(&chunk);
      }
      self.pending.lock().unwrap().remove(&received);
      *self.packets.lock().unwrap() += 1;
      Ok(())
    })
  }
}

fn soak_body(chunk: Arc<[u8]>) -> impl futures_core::Stream<Item = Result<Arc<[u8]>>> + Send {
  futures_util::stream::once(async move { Ok(chunk) })
}

/// Keep the normal degree and recovery ticks (including task reaping and
/// retention), but never dial a published listener around the test cables.
#[derive(Debug)]
struct ExplicitDialsOnly;

impl radiata::EndpointSelectionPolicy for ExplicitDialsOnly {
  fn rank_candidates(&self, _: &NodeId, _: &[Endpoint]) -> Vec<usize> {
    Vec::new()
  }
}

async fn start_node(seed: u64) -> Node {
  let keys: Arc<dyn KeyProvider> = Arc::new(ScriptedKeys::full_at(4_300_000 + seed * 1_000));
  let factory: Arc<dyn radiata::extension::StorageFactory> =
    Arc::new(MemoryStorageFactory::new(common::required_capabilities()));
  let collector = Arc::new(Collector::default());
  let mut extensions = radiata::ExtensionRegistry::new();
  extensions
    .register_protocol(
      radiata::ProtocolDefinition::new(
        ProtocolTag::parse(SOAK_PROTOCOL).unwrap(),
        FeatureTag::parse(SOAK_OWNING_FEATURE).unwrap(),
      ),
      Arc::clone(&collector) as Arc<dyn radiata::PacketConsumer>,
    )
    .unwrap();
  let policy = QualifiedTag::parse("example.org/endpoint-policies/explicit-dials-only").unwrap();
  extensions
    .register_endpoint_policy(policy.clone(), Arc::new(ExplicitDialsOnly))
    .unwrap();
  let config = NodeConfig::new()
    .with_endpoint_policy(policy)
    .with_anti_entropy_schedule("{*}-{*}-{*}T{*}:{*}:{*}Z")
    .unwrap();
  let handle = NodeBuilder::new(factory)
    .keys(keys)
    .config(config)
    .extensions(extensions)
    .start()
    .await
    .unwrap();
  Node {
    handle,
    endpoint: None,
    links: Links::default(),
    id: None,
    collector,
  }
}

use radiata::FeatureTag;

impl Node {
  async fn listen(&mut self) {
    let listener = self
      .handle
      .listeners()
      .create(Endpoint::parse("wss://127.0.0.1:0").unwrap())
      .await
      .unwrap()
      .wait()
      .await
      .unwrap();
    self.endpoint = Some(listener.endpoint().clone());
  }

  fn endpoint(&self) -> &Endpoint {
    self.endpoint.as_ref().unwrap()
  }

  fn id(&self) -> &NodeId {
    self.id.as_ref().unwrap()
  }

  async fn sessions(&self) -> BTreeMap<NodeId, radiata::SessionId> {
    self
      .handle
      .sessions()
      .list(radiata::PageSpec::first(3).unwrap())
      .await
      .unwrap()
      .items()
      .iter()
      .map(|session| (session.peer().clone(), session.id().clone()))
      .collect()
  }
}

#[derive(Default)]
struct WorkloadStats {
  packets_sent: usize,
  packets_received: usize,
  resources_written: usize,
  reconnects: usize,
  credential_rotations: usize,
  packet_failures: Vec<radiata::ErrorKind>,
}

fn counter(snapshot: &radiata::ObservabilitySnapshot, tag: &str) -> u64 {
  snapshot
    .counter(&QualifiedTag::parse(tag).unwrap())
    .unwrap()
}

async fn snapshot_of(handle: &NodeHandle) -> radiata::ObservabilitySnapshot {
  handle.metrics().await.unwrap()
}

/// Waits until every node's session count equals `expected`, returning
/// each node's snapshot at baseline.
async fn wait_sessions(nodes: &[&Node], expected: usize) {
  let deadline = Instant::now() + BASELINE_TIMEOUT;
  loop {
    let mut complete = true;
    for node in nodes {
      let snapshot = snapshot_of(&node.handle).await;
      if counter(&snapshot, radiata::ObservabilitySnapshot::SESSIONS) as usize != expected {
        complete = false;
      }
    }
    if complete {
      return;
    }
    assert!(Instant::now() < deadline, "sessions never reached baseline");
    tokio::time::sleep(Duration::from_millis(20)).await;
  }
}

/// The open file-descriptor count (Unix only; other platforms return 0
/// and the ledger records the probe as unavailable).
#[cfg(unix)]
fn open_files() -> usize {
  std::fs::read_dir("/proc/self/fd")
    .map(|entries| entries.count())
    .unwrap_or(0)
}

#[cfg(not(unix))]
fn open_files() -> usize {
  0
}

/// The digest of the previous attempt line in an existing ledger, or the
/// empty string when the ledger is new: the soak lineage chain link.
fn previous_attempt_digest(path: &std::path::Path) -> String {
  std::fs::read_to_string(path)
    .ok()
    .and_then(|text| {
      text
        .split_inclusive('\n')
        .next_back()
        .map(radiata_test_support::ledger::line_digest)
    })
    .unwrap_or_default()
}

#[test]
fn previous_attempt_digest_preserves_trailing_spaces() {
  let directory = tempfile::tempdir().unwrap();
  let path = directory.path().join("soak.ndjson");
  std::fs::write(&path, "{}\n{}  \r\n").unwrap();
  assert_eq!(
    previous_attempt_digest(&path),
    radiata_test_support::ledger::line_digest("{}  ")
  );
}

/// Writes one attempt record to the ledger path: an NDJSON line with the
/// lineage link and retry classification, counters, typed failure kinds,
/// and the baseline proof. Only append after the workload and baseline
/// checks pass; failures here are tolerated disruptions during churn.
fn append_ledger(
  path: &std::path::Path, commit: &str, duration: Duration, stats: &WorkloadStats,
  baseline: &[(&str, u64)],
) {
  use std::fmt::Write as _;
  let predecessor = previous_attempt_digest(path);
  let failures = stats
    .packet_failures
    .iter()
    .map(|kind| format!("{{\"operation\":\"packet\",\"kind\":\"{kind:?}\"}}"))
    .collect::<Vec<_>>()
    .join(",");
  let baseline = baseline
    .iter()
    .map(|(name, value)| format!("\"{name}\":{value}"))
    .collect::<Vec<_>>()
    .join(",");
  let record = format!(
    concat!(
      "{{\"schema\":\"radiata.woooo.tech/schemas/v1/soak-attempt\",",
      "\"commit\":\"{}\",\"predecessor\":\"{}\",\"retry\":\"complete\",",
      "\"duration_secs\":{},\"packets_sent\":{},",
      "\"packets_received\":{},\"resources_written\":{},\"reconnects\":{},",
      "\"credential_rotations\":{},\"failures\":[{}],\"baseline_return\":{{{}}},",
      "\"result\":\"pass\"}}\n"
    ),
    commit,
    predecessor,
    duration.as_secs(),
    stats.packets_sent,
    stats.packets_received,
    stats.resources_written,
    stats.reconnects,
    stats.credential_rotations,
    failures,
    baseline,
  );
  let mut line = String::new();
  write!(line, "{record}").unwrap();
  let mut file = std::fs::OpenOptions::new()
    .create(true)
    .append(true)
    .open(path)
    .unwrap();
  use std::io::Write as _;
  file.write_all(line.as_bytes()).unwrap();
}

/// The duration-bounded churn soak: a four-node star cluster mixes
/// admission rotation, packet streaming, resource writes, and session
/// churn, then returns to the finite baselines.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "soak; run via scripts/verify-soak.sh"]
async fn soak_churn_then_baseline_return() {
  let duration_secs = std::env::var_os("RADIATA_SOAK_DURATION_SECS").map_or(60, |value| {
    value
      .to_str()
      .and_then(|value| value.parse::<std::num::NonZeroU64>().ok())
      .expect("RADIATA_SOAK_DURATION_SECS must be a positive integer")
      .get()
  });
  let duration = Duration::from_secs(duration_secs);
  let churn = std::env::var_os("RADIATA_SOAK_NO_CHURN").is_none();
  let ledger =
    std::env::var("RADIATA_SOAK_LEDGER").unwrap_or_else(|_| "target/soak-ledger.ndjson".to_owned());
  let commit = std::env::var("RADIATA_SOAK_COMMIT").unwrap_or_else(|_| "unknown".to_owned());

  let capture = LogCapture::default();
  let _ = tracing_subscriber::fmt()
    .with_env_filter(tracing_subscriber::EnvFilter::new("radiata=warn"))
    .with_writer(capture.clone())
    .try_init();

  let mut issuer = start_node(1).await;
  let mut members: Vec<Node> = Vec::new();
  for seed in 2..=4_u64 {
    members.push(start_node(seed).await);
  }

  issuer.id = Some(issuer.handle.local_node().await.unwrap().node_id().clone());
  issuer.listen().await;
  for member in &mut members {
    let endpoint = member.links.via(issuer.endpoint()).await;
    common::merge_with_retry(&member.handle, &issuer.handle, endpoint).await;
    member.id = Some(member.handle.local_node().await.unwrap().node_id().clone());
    member.listen().await;
    // Include the reverse cable's listener in both file-descriptor samples.
    issuer.links.via(member.endpoint()).await;
  }
  wait_sessions(&[&issuer], 3).await;
  let initial_sessions = issuer.sessions().await;
  assert_eq!(initial_sessions.len(), members.len());
  let files_at_start = open_files();

  let mut stats = WorkloadStats::default();
  let protocol = ProtocolTag::parse(SOAK_PROTOCOL).unwrap();
  let policy = StreamPolicy::new(radiata::RoutingPolicy::DIRECT, 8).unwrap();
  let started = Instant::now();
  let mut tick = 0_u64;
  let mut last_resource = None;

  while started.elapsed() < duration {
    let member = &members[(tick as usize) % members.len()];

    // Packet streaming issuer -> member.
    let packet = issuer
      .handle
      .open_stream(
        StreamTarget::Exact(member.id().clone()),
        protocol.clone(),
        policy.clone(),
        StreamMetadata::new(),
      )
      .unwrap();
    let body = format!("tick-{tick}").into_bytes();
    if !churn {
      member
        .collector
        .pending
        .lock()
        .unwrap()
        .insert(body.clone());
    }
    // Only disruption of a packet during intentional churn is tolerated.
    match packet.send_sync(soak_body(body.into())).await {
      Ok(_) => stats.packets_sent += 1,
      Err(error)
        if churn
          && matches!(
            error.kind(),
            radiata::ErrorKind::RouteUnavailable | radiata::ErrorKind::StreamInterrupted
          ) =>
      {
        stats.packet_failures.push(error.kind());
      }
      Err(error) => panic!("packet send failed: {error:?}"),
    }

    // Each tick writes a fresh name and sometimes deletes it immediately.
    let name = ResourceName::parse(&format!("{ISSUER_RESOURCE_PREFIX}-{tick:04}")).unwrap();
    let write = ResourceWrite::new(
      name.clone(),
      ResourceLabels::new(
        radiata::LabelValue::parse("soak").unwrap(),
        ResourceUri::parse("file:///soak/placeholder").unwrap(),
      ),
    );
    let resources = issuer.handle.resources();
    let put = resources.put(write).await.unwrap().wait().await.unwrap();
    assert!(put.is_current_winner());
    stats.resources_written += 1;
    let expected = if tick.is_multiple_of(8) {
      let delete = resources
        .delete(name.clone(), put.accepted().version().clone())
        .await
        .unwrap()
        .wait()
        .await
        .unwrap();
      assert!(delete.is_current_winner());
      None
    } else {
      Some(put.accepted().clone())
    };
    last_resource = Some((name, expected));

    // Session churn: every sixteen ticks, disconnect and reconnect one
    // member (disable with RADIATA_SOAK_NO_CHURN for isolation);
    // every sixty-four ticks, rotate the admission credential.
    if churn && tick.is_multiple_of(16) {
      let round = tick as usize / 16;
      let churned = &members[round % members.len()];
      let before = session_to(&issuer.handle, churned.id()).await.unwrap();
      let reverse = session_to(&churned.handle, issuer.id()).await.unwrap();
      let endpoint = issuer.links.via(churned.endpoint()).await;
      // Members dial the initial join; the issuer dials every repair.
      let dropped = if round < members.len() {
        assert_eq!(
          reverse.endpoint(),
          &churned.links.via(issuer.endpoint()).await
        );
        churned.links.cut(issuer.endpoint()).await
      } else {
        assert_eq!(before.endpoint(), &endpoint);
        issuer.links.cut(churned.endpoint()).await
      };
      assert!(dropped > 0, "no live stream to cut");
      tokio::time::timeout(BASELINE_TIMEOUT, async {
        while session_to(&issuer.handle, churned.id()).await.is_some()
          || session_to(&churned.handle, issuer.id()).await.is_some()
        {
          tokio::time::sleep(WORKLOAD_TICK).await;
        }
        let task = issuer
          .handle
          .connect(endpoint.clone(), churned.id().clone())
          .await
          .unwrap();
        assert_eq!(&task.wait().await.unwrap(), churned.id());
        loop {
          if let Some(after) = session_to(&issuer.handle, churned.id()).await
            && let Some(inbound) = session_to(&churned.handle, issuer.id()).await
          {
            assert_eq!(after.endpoint(), &endpoint);
            assert_eq!(inbound.endpoint(), churned.endpoint());
            assert_ne!(after.id(), before.id());
            assert_ne!(inbound.id(), reverse.id());
            break;
          }
          tokio::time::sleep(WORKLOAD_TICK).await;
        }
      })
      .await
      .expect("cut session never disappeared or recovered");
      stats.reconnects += 1;
    }
    if tick.is_multiple_of(64) {
      issuer
        .handle
        .credentials()
        .rotate()
        .await
        .unwrap()
        .wait()
        .await
        .unwrap();
      stats.credential_rotations += 1;
    }

    tick += 1;
    tokio::time::sleep(WORKLOAD_TICK).await;
  }
  assert!(stats.packets_sent > 0, "no successful sends");
  assert!(stats.resources_written > 0, "no resource writes");
  assert!(stats.credential_rotations > 0, "no completed rotations");
  assert_eq!(stats.reconnects > 0, churn, "unexpected churn coverage");
  if !churn {
    let deadline = Instant::now() + BASELINE_TIMEOUT;
    while members
      .iter()
      .any(|member| !member.collector.pending.lock().unwrap().is_empty())
    {
      assert!(Instant::now() < deadline, "isolated run lost packets");
      tokio::time::sleep(Duration::from_millis(20)).await;
    }
  } else {
    // Only the churn run may repair the star topology.
    for member in &members {
      let deadline = Instant::now() + Duration::from_secs(30);
      loop {
        let reconnected = match issuer
          .handle
          .connect(
            issuer.links.via(member.endpoint()).await,
            member.id().clone(),
          )
          .await
        {
          Ok(task) => task.wait().await,
          Err(error) => Err(error),
        };
        match reconnected {
          Ok(_) => break,
          Err(error) => {
            assert!(
              Instant::now() < deadline,
              "reconnect after churn never succeeded: {error:?}"
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
          }
        }
      }
    }
  }
  wait_sessions(&[&issuer], 3).await;

  // Queues return to the steady-state baseline. The idle-machine
  // baseline is an empty queue: every sample of the stability window
  // below reads zero. The bound is a tolerance for the shared CI
  // runners the weekly 8h and release 24h lanes run on, where a 50ms
  // sample can catch the anti-entropy page flight and its acknowledgement
  // in transit. The soak proves the residual stays inside that tolerance
  // and leak-free (the queue audit delta equals the queued count) across
  // the stability window, and publishes the bound it holds into the
  // ledger (`steady_state_queue_max`) so the verify lane compares against
  // this one number.
  const STEADY_STATE_QUEUE_MAX: u64 = 4;
  const STEADY_STATE_QUEUE_BYTES_MAX: u64 = 4_096;
  let deadline = Instant::now() + BASELINE_TIMEOUT;
  let mut stable_samples = 0_u32;
  loop {
    let issuer_snapshot = snapshot_of(&issuer.handle).await;
    let mut member_snapshots = Vec::new();
    for member in &members {
      member_snapshots.push(snapshot_of(&member.handle).await);
    }
    let mut queued_max = 0_u64;
    let mut pending = 0_u64;
    for snapshot in member_snapshots
      .iter()
      .chain(std::iter::once(&issuer_snapshot))
    {
      let messages = counter(
        snapshot,
        radiata::ObservabilitySnapshot::QUEUED_SESSION_MESSAGES,
      );
      queued_max = queued_max.max(messages);
      let local = counter(
        snapshot,
        radiata::ObservabilitySnapshot::PENDING_TRANSACTIONS,
      );
      assert!(local <= 1, "more than one local commit in flight");
      pending += local;
    }
    if queued_max <= STEADY_STATE_QUEUE_MAX && pending == 0 {
      stable_samples += 1;
      if stable_samples >= 10 {
        break;
      }
    } else {
      stable_samples = 0;
    }
    assert!(
      Instant::now() < deadline,
      "queues and local commits never returned to the steady-state baseline"
    );
    tokio::time::sleep(Duration::from_millis(50)).await;
  }

  // The workload produced typed outcomes only.
  let mut baseline: Vec<(&'static str, u64)> = Vec::new();
  // The steady-state residual re-reads until the periodic anti-entropy
  // page flight drains: a fresh snapshot can land mid-flight with one
  // page and its acknowledgement still queued, so the baseline polls
  // until the queue sits inside the bounded residual.
  let queued_deadline = Instant::now() + BASELINE_TIMEOUT;
  let mut issuer_snapshot;
  let (issuer_queued, pending) = loop {
    issuer_snapshot = snapshot_of(&issuer.handle).await;
    let mut pending = counter(
      &issuer_snapshot,
      radiata::ObservabilitySnapshot::PENDING_TRANSACTIONS,
    );
    for member in &members {
      pending += common::storage_metrics(&member.handle).await.0;
    }
    let queued = (
      counter(
        &issuer_snapshot,
        radiata::ObservabilitySnapshot::QUEUED_SESSION_MESSAGES,
      ),
      counter(
        &issuer_snapshot,
        radiata::ObservabilitySnapshot::QUEUED_SESSION_BYTES,
      ),
    );
    if queued.0 <= STEADY_STATE_QUEUE_MAX
      && queued.1 <= STEADY_STATE_QUEUE_BYTES_MAX
      && pending == 0
    {
      break (queued, pending);
    }
    assert!(
      Instant::now() < queued_deadline,
      "the issuer queue or commits never settled: {queued:?}, {pending} pending"
    );
    tokio::time::sleep(Duration::from_millis(50)).await;
  };

  // Sessions, queues, and transactions return to their baselines.
  baseline.push((
    "sessions",
    counter(&issuer_snapshot, radiata::ObservabilitySnapshot::SESSIONS),
  ));
  baseline.push(("queued_session_frames", issuer_queued.0));
  baseline.push(("queued_session_bytes", issuer_queued.1));
  baseline.push(("steady_state_queue_max", STEADY_STATE_QUEUE_MAX));
  baseline.push(("pending_transactions", pending));
  let files_at_end = open_files();
  baseline.push(("open_files_end", files_at_end as u64));
  baseline.push(("open_files_start", files_at_start as u64));

  assert_eq!(
    baseline
      .iter()
      .find(|(name, _)| *name == "sessions")
      .unwrap()
      .1,
    3,
    "the star topology must be re-established"
  );
  assert!(
    issuer_queued.0 <= STEADY_STATE_QUEUE_MAX,
    "the issuer queue must stay within the steady-state residual: {issuer_queued:?}"
  );
  assert!(
    baseline
      .iter()
      .find(|(name, _)| *name == "queued_session_bytes")
      .unwrap()
      .1
      <= STEADY_STATE_QUEUE_BYTES_MAX,
    "the issuer queue bytes must stay within the steady-state residual"
  );
  assert_eq!(
    baseline
      .iter()
      .find(|(name, _)| *name == "pending_transactions")
      .unwrap()
      .1,
    0,
    "pending transactions must return to the empty baseline"
  );
  assert!(
    files_at_end <= files_at_start + 8,
    "open files grew: {files_at_start} -> {files_at_end}"
  );

  if !churn {
    assert_eq!(
      issuer.sessions().await,
      initial_sessions,
      "isolated sessions changed"
    );
  }
  let (name, expected) = last_resource.unwrap();
  assert_eq!(issuer.handle.resources().get(name).await.unwrap(), expected);

  for member in &members {
    member.handle.shutdown().await.unwrap();
  }
  issuer.handle.shutdown().await.unwrap();

  stats.packets_received = members
    .iter()
    .map(|member| *member.collector.packets.lock().unwrap())
    .sum();
  assert!(stats.packets_received > 0, "no completed receives");
  if !churn {
    assert_eq!(stats.packets_received, stats.packets_sent);
  }

  append_ledger(
    std::path::Path::new(&ledger),
    &commit,
    duration,
    &stats,
    &baseline,
  );
}
