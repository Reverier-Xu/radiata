//! Bounded runtime status and log observability.
//!
//! The status lane proves the public observation of the bounded runtime
//! responsibilities: lifecycle, sessions, listeners, tasks, queues,
//! pending transactions, and metadata storage.
//! The log-capture lane drives a full workflow with a captured writer and
//! proves the emitted log stream is real (non-empty) and that
//! cryptographic secret material (the credential secret) never enters it.
//! Contextual values (paths, addresses, labels, selectors, bodies,
//! non-secret identifiers) are allowed in logs by decision; only secret
//! bytes are forbidden.

#[cfg(all(test, unix))]
use std::sync::Mutex;
use std::{sync::Arc, time::Duration};

use radiata::{
  Endpoint, ErrorKind, NodeBuilder, NodeConfig, PacketConsumer, PageSpec, ProtocolDefinition,
  ProtocolTag, QualifiedTag, ResourceLabels, ResourceName, ResourceUri, ResourceWrite,
  RoutingPolicy, StreamMetadata, StreamPolicy, StreamTarget, extension::KeyProvider,
};

mod common;

use common::{MemoryStorageFactory, ScriptedKeys};

/// Captures every emitted log line for the log-capture scan.
#[cfg(all(test, unix))]
#[derive(Clone, Default)]
struct LogCapture {
  buffer: Arc<Mutex<Vec<u8>>>,
}

#[cfg(all(test, unix))]
impl std::io::Write for LogCapture {
  fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
    self.buffer.lock().unwrap().extend_from_slice(bytes);
    Ok(bytes.len())
  }

  fn flush(&mut self) -> std::io::Result<()> {
    Ok(())
  }
}

#[cfg(all(test, unix))]
impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for LogCapture {
  type Writer = LogCapture;

  fn make_writer(&self) -> Self::Writer {
    self.clone()
  }
}

struct Node {
  handle: radiata::NodeHandle,
  endpoint: Endpoint,
  id: Option<radiata::NodeId>,
}

async fn start_node(seed: u64) -> Node {
  let keys: Arc<dyn KeyProvider> = Arc::new(ScriptedKeys::full_at(3_700_000 + seed * 1_000));
  let factory: Arc<dyn radiata::extension::StorageFactory> =
    Arc::new(MemoryStorageFactory::new(common::required_capabilities()));
  let config = NodeConfig::new()
    .with_anti_entropy_schedule("{*}-{*}-{*}T{*}:{*}:{*}Z")
    .unwrap();
  let handle = NodeBuilder::new(factory)
    .keys(keys)
    .config(config)
    .start()
    .await
    .unwrap();
  Node {
    handle,
    endpoint: Endpoint::parse("wss://127.0.0.1:0").unwrap(),
    id: None,
  }
}

async fn listen(node: &mut Node) {
  let listener = node
    .handle
    .listeners()
    .create(node.endpoint.clone())
    .await
    .unwrap()
    .wait()
    .await
    .unwrap();
  node.endpoint = listener.endpoint().clone();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pending_transactions_tracks_the_in_flight_local_commit() {
  let factory = Arc::new(common::DelayingFactory::new(Arc::new(
    MemoryStorageFactory::new(common::required_capabilities()),
  )));
  let node = NodeBuilder::new(factory.clone())
    .keys(Arc::new(ScriptedKeys::full()))
    .start()
    .await
    .unwrap();
  assert_eq!(common::storage_metrics(&node).await, (0, 1));
  let gate = factory.hold_writes().await;
  let task = node
    .resources()
    .put(ResourceWrite::new(
      ResourceName::parse("radiata.woooo.tech/resources/in-flight").unwrap(),
      ResourceLabels::new(
        radiata::LabelValue::parse("value").unwrap(),
        ResourceUri::parse("file:///tmp/in-flight").unwrap(),
      ),
    ))
    .await
    .unwrap();
  tokio::time::timeout(Duration::from_secs(10), async {
    loop {
      match common::storage_metrics(&node).await {
        (0, 1) => tokio::task::yield_now().await,
        (1, 1) => break,
        sample => panic!("unexpected store metrics: {sample:?}"),
      }
    }
  })
  .await
  .expect("the gated commit must become observable");
  drop(gate);
  task.wait().await.unwrap();
  assert_eq!(common::storage_metrics(&node).await, (0, 1));
  node.shutdown().await.unwrap();
}

/// The observability snapshot covers the bounded
/// responsibilities with counters and flags only.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn observability_snapshot_covers_bounded_responsibilities() {
  let mut issuer = start_node(1).await;
  let mut member = start_node(2).await;
  issuer.id = Some(issuer.handle.local_node().await.unwrap().node_id().clone());
  listen(&mut issuer).await;
  common::merge_with_retry(&member.handle, &issuer.handle, issuer.endpoint.clone()).await;
  member.id = Some(member.handle.local_node().await.unwrap().node_id().clone());

  // Wait for the session to register on both sides.
  let deadline = std::time::Instant::now() + Duration::from_secs(30);
  loop {
    let sessions = member
      .handle
      .sessions()
      .list(PageSpec::first(8).unwrap())
      .await
      .unwrap();
    if !sessions.items().is_empty() {
      break;
    }
    assert!(
      std::time::Instant::now() < deadline,
      "no session registered"
    );
    tokio::time::sleep(Duration::from_millis(20)).await;
  }

  let counter = |snapshot: &radiata::ObservabilitySnapshot, tag: &str| {
    snapshot
      .counter(&QualifiedTag::parse(tag).unwrap())
      .unwrap()
  };
  for (node, listeners) in [(&issuer, 1_u64), (&member, 0)] {
    let status = node.handle.metrics().await.unwrap();
    assert_eq!(
      counter(&status, radiata::ObservabilitySnapshot::SESSIONS),
      1
    );
    assert_eq!(
      counter(&status, radiata::ObservabilitySnapshot::LISTENERS),
      listeners
    );
    assert!(counter(&status, radiata::ObservabilitySnapshot::BACKGROUND_TASKS) >= 1);
    // Sync may still be committing the remote descriptor.
    assert!(
      counter(
        &status,
        radiata::ObservabilitySnapshot::PENDING_TRANSACTIONS
      ) <= 1
    );
    assert_eq!(
      counter(
        &status,
        radiata::ObservabilitySnapshot::METADATA_STORE_AVAILABLE
      ),
      1
    );
    assert!(status.captured_at() <= std::time::SystemTime::now());
  }

  // Session queues return to the empty baseline after the sync traffic
  // drains.
  let drain = std::time::Instant::now() + Duration::from_secs(30);
  loop {
    let issuer_status = issuer.handle.metrics().await.unwrap();
    let member_status = member.handle.metrics().await.unwrap();
    let drained = [issuer_status, member_status].iter().all(|status| {
      counter(
        status,
        radiata::ObservabilitySnapshot::QUEUED_SESSION_MESSAGES,
      ) == 0
        && counter(status, radiata::ObservabilitySnapshot::QUEUED_SESSION_BYTES) == 0
        && counter(status, radiata::ObservabilitySnapshot::PENDING_TRANSACTIONS) == 0
    });
    if drained {
      break;
    }
    assert!(std::time::Instant::now() < drain, "queues never drained");
    tokio::time::sleep(Duration::from_millis(20)).await;
  }

  // A failing route leaves no queue residue after the typed interruption.
  let unknown = issuer.handle.metrics().await.unwrap();
  let result = issuer.handle.open_stream(
    StreamTarget::Exact(member.id.clone().unwrap()),
    ProtocolTag::parse("radiata.woooo.tech/protocols/unregistered").unwrap(),
    StreamPolicy::new(radiata::RoutingPolicy::DIRECT, 8).unwrap(),
    StreamMetadata::new(),
  );
  match result {
    Ok(packet) => {
      let error = packet
        .send_sync(futures_util::stream::empty())
        .await
        .unwrap_err();
      let _ = error.kind();
    }
    Err(error) => assert_eq!(error.kind(), ErrorKind::Unsupported),
  }
  // No queue residue after the typed interruption: the anti-entropy
  // driver may enqueue its own frame concurrently, so the baseline is
  // observed through the same bounded drain window as above.
  let residue = std::time::Instant::now() + Duration::from_secs(30);
  loop {
    let after = issuer.handle.metrics().await.unwrap();
    if counter(
      &after,
      radiata::ObservabilitySnapshot::QUEUED_SESSION_MESSAGES,
    ) == 0
      && counter(&after, radiata::ObservabilitySnapshot::QUEUED_SESSION_BYTES) == 0
    {
      assert_eq!(
        counter(&after, radiata::ObservabilitySnapshot::SESSIONS),
        counter(&unknown, radiata::ObservabilitySnapshot::SESSIONS)
      );
      break;
    }
    assert!(
      std::time::Instant::now() < residue,
      "queue residue never drained"
    );
    tokio::time::sleep(Duration::from_millis(20)).await;
  }

  issuer.handle.shutdown().await.unwrap();
  member.handle.shutdown().await.unwrap();
}

/// A full node workflow emits a real log stream, and cryptographic
/// secret material (the issued credential secret) never enters it.
/// Contextual values (paths, addresses, bodies, labels, selectors) may
/// appear by decision; only secret bytes are forbidden.
///
/// The lane runs the full node workflow on the in-memory adapter; the
/// unix gate is the full-node open's platform requirement.
#[cfg(all(test, unix))]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn credential_secrets_never_enter_the_emitted_log_stream() {
  let capture = LogCapture::default();
  tracing_subscriber::fmt()
    .with_env_filter(tracing_subscriber::EnvFilter::new("radiata=trace"))
    .with_writer(capture.clone())
    .try_init()
    .unwrap();

  let mut issuer = start_node(1).await;
  let mut member = start_node(3).await;

  issuer.id = Some(issuer.handle.local_node().await.unwrap().node_id().clone());
  listen(&mut issuer).await;

  // Injected workflow material: the issued credential secret, a packet
  // body, a label value, and a selector.
  let issued = issuer
    .handle
    .credentials()
    .rotate()
    .await
    .unwrap()
    .wait()
    .await
    .unwrap();
  let credential_secret = issued.credential().expose_secret();
  let body_marker: Arc<[u8]> = Arc::from(b"WORKFLOW-BODY-9w4e".as_slice());
  let label_value = "workflow\nlabel\x00value";
  let selector_text = "radiata.woooo.tech/labels/workflow-selector-x1q9";

  common::merge_with_secret_retry(&member.handle, issuer.endpoint.clone(), credential_secret).await;
  member.id = Some(member.handle.local_node().await.unwrap().node_id().clone());
  listen(&mut member).await;
  let deadline = std::time::Instant::now() + Duration::from_secs(30);
  loop {
    let sessions = member
      .handle
      .sessions()
      .list(PageSpec::first(8).unwrap())
      .await
      .unwrap();
    if !sessions.items().is_empty() {
      break;
    }
    assert!(
      std::time::Instant::now() < deadline,
      "no session registered"
    );
    tokio::time::sleep(Duration::from_millis(20)).await;
  }

  // Packet bodies stay inside the stream.
  let packet = member.handle.open_stream(
    StreamTarget::Exact(issuer.id.clone().unwrap()),
    ProtocolTag::parse("radiata.woooo.tech/protocols/unregistered-marker").unwrap(),
    StreamPolicy::new(radiata::RoutingPolicy::DIRECT, 8).unwrap(),
    StreamMetadata::new(),
  );
  match packet {
    Ok(packet) => {
      let _ = packet.send_sync(marker_body(body_marker.clone())).await;
    }
    Err(error) => assert_eq!(error.kind(), ErrorKind::Unsupported),
  }

  // A resource write with a label value and a selector probe.
  let write = ResourceWrite::new(
    ResourceName::parse("radiata.woooo.tech/resources/log-lane").unwrap(),
    ResourceLabels::new(
      radiata::LabelValue::parse("value").unwrap(),
      ResourceUri::parse("file:///tmp/log-lane").unwrap(),
    )
    .custom(
      radiata::LabelKey::parse("example.org/labels/owner").unwrap(),
      radiata::LabelValue::parse(label_value).unwrap(),
    )
    .unwrap(),
  );
  let _ = member
    .handle
    .resources()
    .put(write)
    .await
    .unwrap()
    .wait()
    .await;
  let _ = member
    .handle
    .resources()
    .list(PageSpec::first(8).unwrap())
    .await;
  let _ = member
    .handle
    .resources()
    .select(
      radiata::Selector::parse(selector_text).unwrap(),
      PageSpec::first(8).unwrap(),
    )
    .await;

  // Include session teardown and both nodes' shutdown logs in the scan.
  member.handle.shutdown().await.unwrap();
  issuer.handle.shutdown().await.unwrap();

  let captured = String::from_utf8_lossy(&capture.buffer.lock().unwrap()).to_string();
  assert!(!captured.is_empty(), "the workflow emitted no log events");
  // Cryptographic secret material is the one forbidden class: the issued
  // credential secret never enters the log stream.
  assert!(
    !captured.contains(credential_secret),
    "the credential secret leaked into the log stream"
  );
}

#[cfg(all(test, unix))]
fn marker_body(
  marker: Arc<[u8]>,
) -> impl futures_core::Stream<Item = radiata::Result<Arc<[u8]>>> + Send {
  futures_util::stream::once(async move { Ok(marker) })
}

/// A packet consumer that drains every body to completion.
#[derive(Debug)]
struct DrainAll;

impl PacketConsumer for DrainAll {
  fn accept<'a>(
    &'a self, mut packet: radiata::IncomingStream,
  ) -> std::pin::Pin<Box<dyn std::future::Future<Output = radiata::Result<()>> + Send + 'a>> {
    Box::pin(async move {
      let mut body = packet.body();
      while std::future::poll_fn(|cx| body.as_mut().poll_next(cx))
        .await
        .transpose()?
        .is_some()
      {}
      Ok(())
    })
  }
}

/// a finished packet pump is reaped from the
/// supervisor's task set as it completes, so the background-task counter
/// returns to its baseline once the streams complete.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn finished_packet_pumps_are_reaped_from_the_task_set() {
  const REAP_PROTOCOL: &str = "example.org/protocols/observability-reap";
  const SEND_COUNT: usize = 8;

  let start_with_protocol = async |seed: u64| {
    let keys: Arc<dyn KeyProvider> = Arc::new(ScriptedKeys::full_at(9_100_000 + seed * 1_000));
    let factory: Arc<dyn radiata::extension::StorageFactory> =
      Arc::new(MemoryStorageFactory::new(common::required_capabilities()));
    let mut extensions = radiata::ExtensionRegistry::new();
    extensions
      .register_protocol(
        ProtocolDefinition::new(
          ProtocolTag::parse(REAP_PROTOCOL).unwrap(),
          radiata::FeatureTag::parse("radiata.woooo.tech/features/session-core").unwrap(),
        ),
        Arc::new(DrainAll),
      )
      .unwrap();
    Node {
      handle: NodeBuilder::new(factory)
        .keys(keys)
        .extensions(extensions)
        .start()
        .await
        .unwrap(),
      endpoint: Endpoint::parse("wss://127.0.0.1:0").unwrap(),
      id: None,
    }
  };
  let mut issuer = start_with_protocol(1).await;
  listen(&mut issuer).await;
  issuer.id = Some(issuer.handle.local_node().await.unwrap().node_id().clone());
  let issuer_id = issuer.id.clone().unwrap();

  let member = start_with_protocol(2).await;
  common::merge_with_retry(&member.handle, &issuer.handle, issuer.endpoint.clone()).await;

  // Wait for the session so the steady-state task population settles.
  let deadline = std::time::Instant::now() + Duration::from_secs(30);
  loop {
    let sessions = member
      .handle
      .sessions()
      .list(PageSpec::first(8).unwrap())
      .await
      .unwrap();
    if !sessions.items().is_empty() {
      break;
    }
    assert!(
      std::time::Instant::now() < deadline,
      "no session registered"
    );
    tokio::time::sleep(Duration::from_millis(20)).await;
  }

  let counter = |snapshot: &radiata::ObservabilitySnapshot| {
    snapshot
      .counter(&QualifiedTag::parse(radiata::ObservabilitySnapshot::BACKGROUND_TASKS).unwrap())
      .unwrap()
  };
  let baseline = counter(&member.handle.metrics().await.unwrap());

  // Each send opens a stream whose outbound pump task ends with the
  // stream; the receiver drains every body so the streams complete.
  for index in 0..SEND_COUNT {
    let chunk: Arc<[u8]> = Arc::from(format!("reap-{index}").into_bytes().into_boxed_slice());
    member
      .handle
      .send(
        StreamTarget::Exact(issuer_id.clone()),
        ProtocolTag::parse(REAP_PROTOCOL).unwrap(),
        StreamPolicy::new(RoutingPolicy::DIRECT, 1).unwrap(),
        futures_util::stream::once(async move { Ok(chunk) }),
      )
      .await
      .unwrap();
  }

  // Without the reaping arm every finished pump stays in the set and
  // the counter sits at baseline + SEND_COUNT; with reaping it returns
  // to the baseline once the streams end.
  let deadline = std::time::Instant::now() + Duration::from_secs(10);
  let mut observed = counter(&member.handle.metrics().await.unwrap());
  while observed > baseline {
    assert!(
      std::time::Instant::now() < deadline,
      "finished pumps were never reaped: background tasks stayed at {observed} (baseline {baseline})"
    );
    tokio::time::sleep(Duration::from_millis(25)).await;
    observed = counter(&member.handle.metrics().await.unwrap());
  }

  member.handle.shutdown().await.unwrap();
  issuer.handle.shutdown().await.unwrap();
}
