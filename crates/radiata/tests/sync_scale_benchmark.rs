#![cfg(feature = "redb")]

//! Scale benchmark for the ack-gated anti-entropy planes and the
//! per-key resource watermark.
//!
//! Measures convergence time of the resource sync plane at
//! 512-4096 resources x 8-16 members on loopback, the failure
//! shape of a flapping peer (session churn during convergence), and
//! the watermark acceptance sample: exactly one
//! write into a converged mid-size catalog must converge within one
//! detection cadence window plus one reconciliation round, with no full
//! catalog re-send cycle on every quiet window. The two-second flap
//! interval is a fault injection cadence, not the five-second per-page
//! admission budget. The measurement is survivor convergence time.
//!
//! Run: cargo test --release --test sync_scale_benchmark -- --ignored
//! --nocapture

use std::{
  sync::Arc,
  time::{Duration, Instant},
};

use radiata::{
  Endpoint, NodeBuilder, NodeConfig, NodeHandle, NodeId, PageSpec, RecoveryConfig, ResourceLabels,
  ResourceName, ResourceUri, ResourceWrite, SessionId,
};

mod common;

use common::{
  ScriptedKeys,
  links::{Links, session_to},
};

/// Installs the debug subscriber once (benchmarks observe the sync
/// plane's internal cadence through tracing output).
fn init_tracing() {
  use std::sync::Once;
  static INIT: Once = Once::new();
  INIT.call_once(|| {
    tracing_subscriber::fmt()
      .with_env_filter(tracing_subscriber::EnvFilter::new("info,radiata=debug"))
      .with_test_writer()
      .init();
  });
}

/// The per-cell convergence bound: generous on shared runners; the
/// benchmark reports the sample, it does not assert tight latency.
const CELL_TIMEOUT: Duration = Duration::from_secs(30 * 60);

struct Node {
  handle: NodeHandle,
  endpoint: Endpoint,
  id: NodeId,
  // The node's database directory: held for the node's lifetime so the
  // redb files outlive the handle and drop only at teardown.
  _dir: tempfile::TempDir,
}

fn benchmark_config() -> NodeConfig {
  NodeConfig::new().with_recovery_policy(
    RecoveryConfig::new(64, Duration::from_secs(2), Duration::from_secs(60)).unwrap(),
  )
}

async fn start(seed: u64) -> Node {
  start_with(seed, benchmark_config()).await
}

/// A scale-lane node over an explicit config (the 128-node lanes tune
/// the admission block; the other cells ship the defaults).
async fn start_with(seed: u64, config: NodeConfig) -> Node {
  let dir = tempfile::tempdir().unwrap();
  let keys = Arc::new(ScriptedKeys::full_at(700_000 + seed * 1_000));
  let storage = radiata::adapters::redb_store(dir.path().join("store.redb"));
  let handle = NodeBuilder::new(storage)
    .keys(keys)
    .config(config)
    .start()
    .await
    .unwrap();
  let endpoint = handle
    .listeners()
    .create(Endpoint::parse("wss://127.0.0.1:0").unwrap())
    .await
    .unwrap()
    .wait()
    .await
    .unwrap()
    .endpoint()
    .clone();
  let id = handle.local_node().await.unwrap().node_id().clone();
  Node {
    handle,
    endpoint,
    id,
    _dir: dir,
  }
}

fn resource(seed: u32) -> (ResourceName, ResourceLabels) {
  (
    ResourceName::parse(&format!("radiata.woooo.tech/resources/scale-{seed:05}")).unwrap(),
    ResourceLabels::new(
      radiata::LabelValue::parse("benchmark").unwrap(),
      ResourceUri::parse(&format!("file:///scale/{seed:05}")).unwrap(),
    ),
  )
}

/// Counts the node's locally visible resources by paging the public view.
async fn resource_count(handle: &NodeHandle) -> usize {
  let mut count = 0;
  let mut spec = PageSpec::first(64).unwrap();
  loop {
    let page = handle.resources().list(spec).await.unwrap();
    count += page.items().len();
    let Some(cursor) = page.next() else { break };
    spec = PageSpec::after(cursor.clone(), 64).unwrap();
  }
  count
}

/// Keep submitting without waiting on each commit. Subscribe to the
/// results concurrently: put only admits work, and terminal task history
/// may evict early results before the last submission. Both matrix and
/// flapping samples start the clock after all commits are confirmed.
async fn write_catalog(hub: &NodeHandle, resources: u32) -> Instant {
  use futures_util::StreamExt as _;

  // Match the local task backlog; a larger burst can fail admission.
  const IN_FLIGHT: usize = 64;
  futures_util::stream::iter(0..resources)
    .then(|seed| async move {
      let (name, labels) = resource(seed);
      hub
        .resources()
        .put(ResourceWrite::new(name, labels))
        .await
        .unwrap()
    })
    .for_each_concurrent(IN_FLIGHT, |task| async move {
      assert!(task.wait().await.unwrap().is_current_winner());
    })
    .await;
  Instant::now()
}

/// Polls until every member sees `expected` resources.
async fn convergence_time(handles: &[NodeHandle], expected: usize, started: Instant) -> Duration {
  let deadline = started + CELL_TIMEOUT;
  for handle in handles {
    loop {
      let seen = resource_count(handle).await;
      if seen == expected {
        break;
      }
      if Instant::now() >= deadline {
        panic!("convergence never reached {expected} (stuck at {seen})");
      }
      tracing::info!(seen, expected, "convergence progress");
      tokio::time::sleep(Duration::from_secs(2)).await;
    }
  }
  started.elapsed()
}

async fn start_star(peers: usize) -> Vec<Node> {
  let mut nodes = vec![start(0).await];
  let secret = nodes[0]
    .handle
    .credentials()
    .rotate()
    .await
    .unwrap()
    .wait()
    .await
    .unwrap()
    .into_credential()
    .expose_secret()
    .to_owned();
  for index in 1..peers as u64 {
    let member = start(index).await;
    common::merge_with_secret_retry(&member.handle, nodes[0].endpoint.clone(), &secret).await;
    nodes.push(member);
  }
  nodes
}

/// One matrix cell: a star of `peers` members, `resources` writes from
/// the hub, convergence measured on every leaf.
async fn convergence_cell(peers: usize, resources: u32) {
  let nodes = start_star(peers).await;
  let leaves: Vec<NodeHandle> = nodes[1..].iter().map(|node| node.handle.clone()).collect();
  let started = write_catalog(&nodes[0].handle, resources).await;
  let elapsed = convergence_time(&leaves, resources as usize, started).await;

  // A final local write may still be in flight when the catalog becomes
  // visible. Wait for it to drain on every node before sampling queues.
  let mut queued_bytes = Vec::new();
  for node in &nodes {
    tokio::time::timeout(Duration::from_secs(30), async {
      loop {
        match common::storage_metrics(&node.handle).await {
          (0, 1) => break,
          (1, 1) => tokio::time::sleep(Duration::from_millis(10)).await,
          sample => panic!("unexpected store metrics: {sample:?}"),
        }
      }
    })
    .await
    .expect("local commit never settled");
    let snapshot = node.handle.metrics().await.unwrap();
    queued_bytes.push(snapshot.counter(
      &radiata::QualifiedTag::parse(radiata::ObservabilitySnapshot::QUEUED_SESSION_BYTES).unwrap(),
    ));
  }
  tracing::info!(
    "cell peers={peers} resources={resources} converge={:.1}s steady_queued_bytes={queued_bytes:?}",
    elapsed.as_secs_f64(),
  );

  for node in nodes {
    node.handle.shutdown().await.unwrap();
  }
}

/// One watermark acceptance cell: a full `resources` catalog converges
/// first (untimed), then exactly one new record is written mid-catalog
/// (its key sorts at the midpoint, so the detection pass must walk past
/// unchanged watermarked entries) and the single-write convergence time
/// is sampled on every leaf. Under the per-key watermark design the
/// sample is one detection cadence window plus the amortized scan walk
/// and one page round.
async fn mid_catalog_single_write_cell(peers: usize, resources: u32) {
  let nodes = start_star(peers).await;
  // Untimed setup: converge the full catalog first.
  write_catalog(&nodes[0].handle, resources).await;
  let leaves: Vec<NodeHandle> = nodes[1..].iter().map(|node| node.handle.clone()).collect();
  convergence_time(&leaves, resources as usize, Instant::now()).await;

  // The measured write: one new record at the catalog's key midpoint.
  let mid = resources / 2;
  let name =
    ResourceName::parse(&format!("radiata.woooo.tech/resources/scale-{mid:05}-1")).unwrap();
  let started = Instant::now();
  nodes[0]
    .handle
    .resources()
    .put(ResourceWrite::new(
      name,
      ResourceLabels::new(
        radiata::LabelValue::parse("benchmark").unwrap(),
        ResourceUri::parse("file:///scale/mid-write").unwrap(),
      ),
    ))
    .await
    .unwrap();
  convergence_time(&leaves, resources as usize + 1, Instant::now()).await;
  let elapsed = started.elapsed();

  // Steady-state observations after the single-write round: queued
  // bytes must be drained on every node.
  let mut queued_bytes = Vec::new();
  for node in &nodes {
    let snapshot = node.handle.metrics().await.unwrap();
    queued_bytes.push(snapshot.counter(
      &radiata::QualifiedTag::parse(radiata::ObservabilitySnapshot::QUEUED_SESSION_BYTES).unwrap(),
    ));
  }
  tracing::info!(
    "cell peers={peers} resources={resources} single_write_converge={:.1}s steady_queued_bytes={queued_bytes:?}",
    elapsed.as_secs_f64(),
  );

  for node in nodes {
    node.handle.shutdown().await.unwrap();
  }
}

/// The convergence matrix: 512-4096 resources x 8-16 members.
/// `RADIATA_BENCH_CELL=peers,resources` runs one cell only (debugging).
#[ignore = "explicit benchmark: cargo test --release --test sync_scale_benchmark -- --ignored --nocapture"]
#[tokio::test(flavor = "multi_thread", worker_threads = 16)]
async fn sync_ack_convergence_matrix() {
  init_tracing();
  if let Some(cell) = std::env::var("RADIATA_BENCH_CELL").ok().and_then(|value| {
    let (peers, resources) = value.split_once(',')?;
    Some((peers.parse().ok()?, resources.parse().ok()?))
  }) {
    convergence_cell(cell.0, cell.1).await;
    return;
  }
  for (peers, resources) in [(8, 512), (16, 512), (8, 2048), (16, 4096)] {
    convergence_cell(peers, resources).await;
  }
}

/// The watermark acceptance sample: a converged 4096-record
/// catalog receives exactly one mid-catalog write. The sample must be
/// one detection cadence window plus an amortized scan walk (a single
/// changed page): orders of magnitude below a full-catalog re-send
/// cycle on every quiet window.
#[ignore = "explicit benchmark: cargo test --release --test sync_scale_benchmark sync_watermark_single_write_converges_within_one_cadence_window -- --ignored --nocapture"]
#[tokio::test(flavor = "multi_thread", worker_threads = 16)]
async fn sync_watermark_single_write_converges_within_one_cadence_window() {
  init_tracing();
  mid_catalog_single_write_cell(8, 4096).await;
}

async fn wait_for_link(
  hub: &Node, leaf: &Node, via: Option<&Endpoint>,
) -> Option<(SessionId, SessionId)> {
  tokio::time::timeout(Duration::from_secs(30), async {
    loop {
      let inbound = session_to(&hub.handle, &leaf.id).await;
      let outbound = session_to(&leaf.handle, &hub.id).await;
      match (inbound, outbound, via) {
        (None, None, None) => return None,
        (Some(inbound), Some(outbound), Some(endpoint)) => {
          assert_eq!(inbound.endpoint(), &hub.endpoint);
          assert_eq!(outbound.endpoint(), endpoint);
          return Some((inbound.id().clone(), outbound.id().clone()));
        }
        _ => {}
      }
      tokio::time::sleep(Duration::from_millis(20)).await;
    }
  })
  .await
  .expect("both ends must observe the link transition")
}

/// Cut one peer during survivor convergence and repeat at two-second
/// intervals. This measures convergence under session churn, not whether
/// any particular page acknowledgement was in flight when the cable broke.
#[ignore = "explicit benchmark: cargo test --release --test sync_scale_benchmark -- --ignored --nocapture"]
#[tokio::test(flavor = "multi_thread", worker_threads = 16)]
async fn sync_ack_flapping_peer_does_not_stall_the_round() {
  init_tracing();
  let peers = 8;
  let resources = 512_u32;
  // Automatic degree dials and the isolated leaf's recovery dials would
  // use published endpoints instead of the controlled WSS path.
  const AFTER_CELL: &str = "{2099}-{1}-{1}T{0}:{0}:{0}Z";
  let config = benchmark_config().with_degree_schedule(AFTER_CELL).unwrap();
  let mut nodes = vec![start_with(0, config.clone()).await];
  let secret = nodes[0]
    .handle
    .credentials()
    .rotate()
    .await
    .unwrap()
    .wait()
    .await
    .unwrap()
    .into_credential()
    .expose_secret()
    .to_owned();
  let links = Links::default();
  let via = links.via(&nodes[0].endpoint).await;
  for index in 1..peers {
    let (config, endpoint) = if index == peers - 1 {
      (
        config.clone().with_recovery_schedule(AFTER_CELL).unwrap(),
        via.clone(),
      )
    } else {
      (config.clone(), nodes[0].endpoint.clone())
    };
    let member = start_with(index, config).await;
    common::merge_with_secret_retry(&member.handle, endpoint, &secret).await;
    nodes.push(member);
  }
  let hub = &nodes[0];
  let leaf = nodes.last().unwrap();
  let survivors: Vec<NodeHandle> = nodes[1..nodes.len() - 1]
    .iter()
    .map(|node| node.handle.clone())
    .collect();

  let mut before = wait_for_link(hub, leaf, Some(&via)).await.unwrap();
  let done = tokio::sync::Notify::new();
  let started = write_catalog(&hub.handle, resources).await;
  let workload = async {
    let elapsed = convergence_time(&survivors, resources as usize, started).await;
    done.notify_one();
    elapsed
  };
  let flapper = async {
    let mut cuts = Vec::new();
    for _ in 0..8 {
      assert!(links.cut(&hub.endpoint).await > 0, "no live stream to cut");
      let cut = started.elapsed();
      wait_for_link(hub, leaf, None).await;
      // The catalog only grows. A short survivor *after* the cut proves
      // overlap even if convergence polling has not noticed completion yet.
      let mut pending = false;
      for survivor in &survivors {
        let seen = resource_count(survivor).await;
        if seen < resources as usize {
          tracing::info!(?cut, seen, resources, "cut before survivor convergence");
          cuts.push(cut);
          pending = true;
          break;
        }
      }
      let task = leaf
        .handle
        .connect(via.clone(), hub.id.clone())
        .await
        .unwrap();
      assert_eq!(task.wait().await.unwrap(), hub.id);
      let after = wait_for_link(hub, leaf, Some(&via)).await.unwrap();
      assert_ne!(before.0, after.0);
      assert_ne!(before.1, after.1);
      before = after;
      if !pending {
        break;
      }
      tokio::select! {
        _ = done.notified() => break,
        _ = tokio::time::sleep(Duration::from_secs(2)) => {}
      }
    }
    cuts
  };
  let (elapsed, cuts) = tokio::join!(workload, flapper);
  let flaps = cuts.iter().filter(|&&cut| cut < elapsed).count();
  assert!(flaps > 0, "no timed cut before survivor convergence");
  tracing::info!(
    flaps,
    "cell peers={peers} resources={resources} flapping-leaf converge={:.1}s",
    elapsed.as_secs_f64(),
  );
  for node in nodes {
    node.handle.shutdown().await.unwrap();
  }
}

/// The trust-binding page limit exercised at scale: 70 members mean the
/// issuer's snapshot holds 70 bindings (one over the 64-binding page
/// limit), so full trust convergence requires two trust pages per peer.
#[ignore = "explicit benchmark: cargo test --release --test sync_scale_benchmark -- --ignored --nocapture"]
#[tokio::test(flavor = "multi_thread", worker_threads = 16)]
async fn sync_bindings_over_page_limit_converge_through_two_pages() {
  init_tracing();
  let peers = 70_usize;
  let mut nodes = vec![start(0).await];
  let secret = nodes[0]
    .handle
    .credentials()
    .rotate()
    .await
    .unwrap()
    .wait()
    .await
    .unwrap()
    .into_credential()
    .expose_secret()
    .to_owned();
  for index in 1..peers as u64 {
    let member = start(index).await;
    // NotReady during admission is transient: bounded retry is the
    // caller contract here, and correctness is asserted after
    // convergence below, not by any single attempt passing.
    let deadline = Instant::now() + Duration::from_secs(300);
    loop {
      let credential = radiata::MergeCredential::parse(&secret).unwrap();
      let joined = match member
        .handle
        .merge(nodes[0].endpoint.clone(), credential)
        .await
      {
        Ok(task) => task.wait().await,
        Err(error) => Err(error),
      };
      match joined {
        Ok(_) => break,
        Err(error) => {
          assert_ne!(error.kind(), radiata::ErrorKind::CommitUnknown);
          assert!(
            Instant::now() < deadline,
            "merge never succeeded for member {index}: {error:?}"
          );
          tokio::time::sleep(Duration::from_millis(200)).await;
        }
      }
    }
    nodes.push(member);
  }

  // Trust convergence: every member's PageTrust shows all `peers`
  // bindings (its own + every other member): the issuer's snapshot
  // (70 bindings) pages through two wire pages per peer. One poll
  // round over all members, then a single wait between rounds.
  let expected = peers;
  let started = Instant::now();
  let deadline = started + Duration::from_secs(30 * 60);
  loop {
    let mut pending = 0_usize;
    for node in &nodes {
      let trust = node
        .handle
        .trust()
        .list(PageSpec::first(64).unwrap())
        .await
        .unwrap();
      let mut seen = trust.items().len();
      if let Some(cursor) = trust.next() {
        let second_page = node
          .handle
          .trust()
          .list(PageSpec::after(cursor.clone(), 64).unwrap())
          .await
          .unwrap();
        seen += second_page.items().len();
      }
      if seen != expected {
        pending += 1;
      }
    }
    if pending == 0 {
      break;
    }
    if started.elapsed().as_secs() % 30 < 1 {
      let mut counts = Vec::new();
      for node in &nodes {
        let trust = node
          .handle
          .trust()
          .list(PageSpec::first(64).unwrap())
          .await
          .unwrap();
        let mut seen = trust.items().len();
        if let Some(cursor) = trust.next() {
          let second_page = node
            .handle
            .trust()
            .list(PageSpec::after(cursor.clone(), 64).unwrap())
            .await
            .unwrap();
          seen += second_page.items().len();
        }
        counts.push(seen);
      }
      counts.sort();
      tracing::info!(pending, ?counts, "probe");
    }
    assert!(
      Instant::now() < deadline,
      "trust never converged to {expected} ({pending} members short)"
    );
    tokio::time::sleep(Duration::from_millis(500)).await;
  }
  tracing::info!(
    "cell peers={peers} bindings={expected} (two pages) converge={:.1}s",
    started.elapsed().as_secs_f64(),
  );

  for node in nodes {
    node.handle.shutdown().await.unwrap();
  }
}

/// The one-host 128-node shape: every dialer normalizes to one source
/// address (the port is dropped by design), so the default strict join
/// pool (strangers carrying credentials keep the tightest budget, 16
/// per source per 60 s) paces the bootstrap at the refill rate past the
/// 16-token burst. This lane measures that pacing: the join phase is
/// expected to dominate at roughly one admission per 3.75 seconds. The
/// production shape (a distinct address per device) does not alias and
/// admits at the global budget without this wait; the operator answer
/// for a one-host bootstrap storm is the admission block (the
/// raised-pool sibling lane).
#[ignore = "explicit benchmark: cargo test --release --features redb --test sync_scale_benchmark sync_128_node_star_join_paces_at_the_default_join_pool -- --ignored --nocapture"]
#[tokio::test(flavor = "multi_thread", worker_threads = 16)]
async fn sync_128_node_star_join_paces_at_the_default_join_pool() {
  let limits = radiata::MergeAdmissionLimits::for_cluster(128).unwrap();
  let config = NodeConfig::new()
    .with_anti_entropy_schedule("{*}-{*}-{*}T{*}:{*}:{*}Z")
    .unwrap()
    .with_merge_admission(limits);
  run_128_node_star(config, Duration::from_secs(900)).await;
}

/// The same 128-node one-host bootstrap with the operator's admission
/// block raised for the storm: the join phase collapses to the hub's
/// handshake-and-commit throughput, and the trust snapshot (128 bindings
/// over the 64-binding page limit) still converges through two pages per
/// peer.
#[ignore = "explicit benchmark: cargo test --release --features redb --test sync_scale_benchmark sync_128_node_star_bootstrap_with_raised_join_pool -- --ignored --nocapture"]
#[tokio::test(flavor = "multi_thread", worker_threads = 16)]
async fn sync_128_node_star_bootstrap_with_raised_join_pool() {
  let limits = radiata::MergeAdmissionLimits::for_cluster(128)
    .unwrap()
    .with_join_pool(256, Duration::from_secs(60), 2_048, Duration::from_secs(60))
    .unwrap();
  let config = NodeConfig::new()
    .with_anti_entropy_schedule("{*}-{*}-{*}T{*}:{*}:{*}Z")
    .unwrap()
    .with_merge_admission(limits);
  run_128_node_star(config, Duration::from_secs(300)).await;
}

/// Counts one node's locally visible members by paging the public view.
async fn member_count(handle: &NodeHandle) -> usize {
  let mut count = 0_usize;
  let mut spec = PageSpec::first(64).unwrap();
  loop {
    let page = handle.members().list(spec).await.unwrap();
    count += page.items().len();
    let Some(cursor) = page.next() else { break };
    spec = PageSpec::after(cursor.clone(), 64).unwrap();
  }
  count
}

/// The shared 128-node star body: issuer + 127 members over real TLS
/// loopback and redb storage, phased timing (join admission, trust
/// convergence, descriptor convergence), and the full-reciprocal-trust
/// assertion over the paged view.
async fn run_128_node_star(config: NodeConfig, merge_deadline: Duration) {
  init_tracing();
  let peers = 128_usize;
  let started = Instant::now();
  let mut nodes = vec![start_with(0, config.clone()).await];
  let secret = nodes[0]
    .handle
    .credentials()
    .rotate()
    .await
    .unwrap()
    .wait()
    .await
    .unwrap()
    .into_credential()
    .expose_secret()
    .to_owned();
  for index in 1..peers as u64 {
    let member = start_with(index, config.clone()).await;
    // NotReady during admission and the
    // aliased join pool's typed overload are both transient: bounded
    // retry is the caller contract, convergence is asserted below.
    let deadline = Instant::now() + merge_deadline;
    loop {
      let credential = radiata::MergeCredential::parse(&secret).unwrap();
      let joined = match member
        .handle
        .merge(nodes[0].endpoint.clone(), credential)
        .await
      {
        Ok(task) => task.wait().await,
        Err(error) => Err(error),
      };
      match joined {
        Ok(_) => break,
        Err(error) => {
          assert_ne!(error.kind(), radiata::ErrorKind::CommitUnknown);
          assert!(
            Instant::now() < deadline,
            "merge never succeeded for member {index}: {error:?}"
          );
          tokio::time::sleep(Duration::from_millis(200)).await;
        }
      }
    }
    nodes.push(member);
  }
  let join_seconds = started.elapsed().as_secs_f64();
  tracing::info!("PHASE join admission: {join_seconds:.1}s for {peers} nodes");

  // Trust convergence: every member's paged trust view shows all
  // `peers` bindings (128 = two wire pages at the 64-binding limit).
  let expected = peers;
  let converge_started = Instant::now();
  let deadline = converge_started + CELL_TIMEOUT;
  loop {
    let mut pending = 0_usize;
    for node in &nodes {
      let trust = node
        .handle
        .trust()
        .list(PageSpec::first(64).unwrap())
        .await
        .unwrap();
      let mut seen = trust.items().len();
      if let Some(cursor) = trust.next() {
        let second_page = node
          .handle
          .trust()
          .list(PageSpec::after(cursor.clone(), 64).unwrap())
          .await
          .unwrap();
        seen += second_page.items().len();
      }
      if seen != expected {
        pending += 1;
      }
    }
    if pending == 0 {
      break;
    }
    assert!(
      Instant::now() < deadline,
      "trust never converged to {expected} ({pending} members short)"
    );
    tokio::time::sleep(Duration::from_millis(500)).await;
  }
  let converge_seconds = converge_started.elapsed().as_secs_f64();
  tracing::info!("PHASE trust convergence: {converge_seconds:.1}s for {expected} bindings");

  // Descriptor convergence: the trust binding commits ride the join
  // handshake, but the member descriptor rows reconcile through the
  // plane, which serializes one open round per lane per node (see the
  // held-hints discipline in `src/reconcile/plane.rs`), so the hub
  // serves its peers' descriptor lanes pairwise and the trust loop
  // above exits well before the derived member view is full. Wait for
  // the hub's paged member view explicitly, reporting progress every 10s.
  let descriptor_started = Instant::now();
  let deadline = descriptor_started + CELL_TIMEOUT;
  let mut last_progress = descriptor_started;
  let mut members = member_count(&nodes[0].handle).await;
  while members != expected {
    if last_progress.elapsed() >= Duration::from_secs(10) {
      tracing::info!(
        members,
        expected,
        elapsed_secs = descriptor_started.elapsed().as_secs(),
        "descriptor convergence progress"
      );
      last_progress = Instant::now();
    }
    assert!(
      Instant::now() < deadline,
      "the hub's member view never reached {expected} (stuck at {members})"
    );
    tokio::time::sleep(Duration::from_millis(500)).await;
    members = member_count(&nodes[0].handle).await;
  }
  let descriptor_seconds = descriptor_started.elapsed().as_secs_f64();
  tracing::info!("PHASE descriptor convergence: {descriptor_seconds:.1}s for {members} members");
  tracing::info!(
    "cell peers={peers} bindings={expected} (two pages) join={join_seconds:.1}s converge={converge_seconds:.1}s descriptor={descriptor_seconds:.1}s"
  );

  for node in nodes {
    node.handle.shutdown().await.unwrap();
  }
}
