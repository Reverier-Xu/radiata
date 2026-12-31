//! Two outbound-only members lose their sole entry point. Restoring the
//! listener must restore both metadata sync and ordinary target-only sends.

use std::{sync::Arc, time::Duration};

use futures_util::StreamExt;
use radiata::{
  BoxFuture, Endpoint, ErrorKind, ExtensionRegistry, FeatureTag, IncomingStream, LabelValue,
  MemberStatus, NodeBuilder, NodeConfig, NodeHandle, NodeId, PacketConsumer, PageSpec,
  ProtocolDefinition, ProtocolTag, ResourceLabels, ResourceName, ResourceUri, ResourceWrite,
  Result, StreamMetadata, StreamPolicy, StreamTarget,
};
use tokio::{sync::mpsc, time::timeout};

mod common;

use common::{MemoryStorageFactory, merge_with_retry, required_capabilities};

const PROTOCOL: &str = "example.org/protocols/recovery";

#[derive(Debug)]
struct Receiver(mpsc::Sender<Vec<u8>>);

impl PacketConsumer for Receiver {
  fn accept(&self, mut packet: IncomingStream) -> BoxFuture<'_, Result<()>> {
    Box::pin(async move {
      let mut bytes = Vec::new();
      while let Some(chunk) = packet.body().next().await {
        bytes.extend_from_slice(&chunk?);
      }
      self.0.send(bytes).await.unwrap();
      Ok(())
    })
  }
}

async fn start(store: Arc<MemoryStorageFactory>) -> (NodeHandle, mpsc::Receiver<Vec<u8>>) {
  start_with(store, NodeConfig::new()).await
}

async fn start_with(
  store: Arc<MemoryStorageFactory>, config: NodeConfig,
) -> (NodeHandle, mpsc::Receiver<Vec<u8>>) {
  let (tx, rx) = mpsc::channel(4);
  let mut extensions = ExtensionRegistry::new();
  extensions
    .register_protocol(
      ProtocolDefinition::new(
        ProtocolTag::parse(PROTOCOL).unwrap(),
        FeatureTag::parse("radiata.woooo.tech/features/session-core").unwrap(),
      ),
      Arc::new(Receiver(tx)),
    )
    .unwrap();
  let node = NodeBuilder::new(store)
    .config(config)
    .extensions(extensions)
    .start()
    .await
    .unwrap();
  (node, rx)
}

async fn listen(node: &NodeHandle, endpoint: Endpoint) -> Endpoint {
  let listener = node
    .listeners()
    .create(endpoint)
    .await
    .unwrap()
    .wait()
    .await
    .unwrap();
  listener.endpoint().clone()
}

async fn wait_for(what: &str, ready: impl AsyncFn() -> bool) {
  timeout(Duration::from_secs(60), async {
    while !ready().await {
      tokio::time::sleep(Duration::from_millis(100)).await;
    }
  })
  .await
  .unwrap_or_else(|_| panic!("timed out waiting for {what}"));
}

async fn send(source: &NodeHandle, target: &NodeId, bytes: &[u8]) -> Result<()> {
  let stream = source.open_stream(
    StreamTarget::Exact(target.clone()),
    ProtocolTag::parse(PROTOCOL).unwrap(),
    StreamPolicy::direct(4).unwrap(),
    StreamMetadata::new(),
  )?;
  let ack = stream
    .send_sync(futures_util::stream::iter([Ok(Arc::from(bytes))]))
    .await?;
  assert_eq!(ack.destination(), target);
  Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn manual_recovery_observes_and_schedules_without_a_periodic_tick() {
  let _gate = radiata_test_support::cluster_gate().await;
  let store = || Arc::new(MemoryStorageFactory::new(required_capabilities()));
  // No automatic dials by either node. The sole manual round must
  // discover the outage and schedule the member-mode dial itself.
  let never = "{*}-02-30T{*}:{*}:{*}Z";
  let config = NodeConfig::new()
    .with_recovery_schedule(never)
    .unwrap()
    .with_degree_schedule(never)
    .unwrap();
  let (entry, mut received) = start_with(store(), config.clone()).await;
  let (leaf, _) = start_with(store(), config).await;
  let endpoint = listen(&entry, Endpoint::parse("wss://127.0.0.1:0").unwrap()).await;
  let links = common::links::Links::default();
  merge_with_retry(&leaf, &entry, links.via(&endpoint).await).await;
  let id = entry.local_node().await.unwrap().node_id().clone();
  wait_for("known recovery endpoint", async || {
    leaf
      .members()
      .get(id.clone())
      .await
      .unwrap()
      .is_some_and(|m| m.endpoints().contains(&endpoint))
  })
  .await;
  assert_eq!(links.cut(&endpoint).await, 1);
  wait_for("lost transport", async || {
    leaf
      .sessions()
      .list(PageSpec::first(4).unwrap())
      .await
      .unwrap()
      .items()
      .is_empty()
  })
  .await;
  let view = leaf.start_recovery().await.unwrap().wait().await.unwrap();
  assert!(!view.is_connected());
  assert_eq!(view.unreachable_members(), 1);
  assert!(view.next_attempt_at().is_some());
  wait_for("member session after the single request", async || {
    leaf
      .sessions()
      .list(PageSpec::first(4).unwrap())
      .await
      .unwrap()
      .items()
      .iter()
      .any(|s| s.peer() == &id)
  })
  .await;
  send(&leaf, &id, b"manual recovery").await.unwrap();
  assert_eq!(
    timeout(Duration::from_secs(5), received.recv())
      .await
      .unwrap()
      .unwrap(),
    b"manual recovery"
  );
  let view = leaf.start_recovery().await.unwrap().wait().await.unwrap();
  assert!(view.is_connected());
  assert_eq!(leaf.recovery().await.unwrap(), view);
  leaf.shutdown().await.unwrap();
  entry.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_one_way_transfer_outlives_idle_then_the_quiet_session_closes() {
  let _gate = radiata_test_support::cluster_gate().await;
  let store = || Arc::new(MemoryStorageFactory::new(required_capabilities()));
  let never = "{*}-02-30T{*}:{*}:{*}Z";
  let config = NodeConfig::new()
    .with_session_liveness(Duration::from_secs(3), "", Duration::ZERO)
    .unwrap()
    .with_anti_entropy_schedule(never)
    .unwrap()
    .with_recovery_schedule(never)
    .unwrap()
    .with_degree_schedule(never)
    .unwrap();
  let (entry, mut received) = start_with(store(), config.clone()).await;
  let (leaf, _) = start_with(store(), config).await;
  let endpoint = listen(&entry, Endpoint::parse("wss://127.0.0.1:0").unwrap()).await;
  merge_with_retry(&leaf, &entry, endpoint).await;
  let id = entry.local_node().await.unwrap().node_id().clone();
  let body = futures_util::stream::iter(0..24_u8).then(|value| async move {
    tokio::time::sleep(Duration::from_millis(250)).await;
    Ok(Arc::<[u8]>::from([value]))
  });
  let send = leaf
    .open_stream(
      StreamTarget::Exact(id),
      ProtocolTag::parse(PROTOCOL).unwrap(),
      StreamPolicy::direct(4).unwrap(),
      StreamMetadata::new(),
    )
    .unwrap();
  send.send_sync(Box::pin(body)).await.unwrap();
  assert_eq!(
    timeout(Duration::from_secs(20), received.recv())
      .await
      .unwrap()
      .unwrap(),
    (0..24_u8).collect::<Vec<_>>()
  );
  wait_for("idle close after the last write", async || {
    leaf
      .sessions()
      .list(PageSpec::first(4).unwrap())
      .await
      .unwrap()
      .items()
      .is_empty()
  })
  .await;
  leaf.shutdown().await.unwrap();
  entry.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn entry_restart_restores_sync_and_delivery_without_manual_repair() {
  common::init_tracing();
  let _gate = radiata_test_support::cluster_gate().await;
  timeout(Duration::from_secs(180), exercise_recovery())
    .await
    .expect("recovery scenario stalled");
}

async fn exercise_recovery() {
  let store = || Arc::new(MemoryStorageFactory::new(required_capabilities()));
  let entry_store = store();
  let (entry, _entry_rx) = start(entry_store.clone()).await;
  let (source, _source_rx) = start(store()).await;
  let (target, mut received) = start(store()).await;
  let endpoint = listen(&entry, Endpoint::parse("wss://127.0.0.1:0").unwrap()).await;
  for leaf in [&source, &target] {
    merge_with_retry(leaf, &entry, endpoint.clone()).await;
  }
  let entry_id = entry.local_node().await.unwrap().node_id().clone();
  let source_id = source.local_node().await.unwrap().node_id().clone();
  let target_id = target.local_node().await.unwrap().node_id().clone();
  let name = ResourceName::parse("example.org/resources/config").unwrap();
  let write = |uri: &str| {
    ResourceWrite::new(
      name.clone(),
      ResourceLabels::new(
        LabelValue::parse("config").unwrap(),
        ResourceUri::parse(uri).unwrap(),
      ),
    )
  };
  let target_uri = async || {
    target
      .resources()
      .get(name.clone())
      .await
      .unwrap()
      .map(|view| view.labels().uri().as_str().to_owned())
  };
  // Observe only at the entry: a member query on either listenerless leaf
  // would itself schedule publication and hide a missing session-time kick.
  let active = async |observer: &NodeHandle| {
    let sender = observer.members().get(source_id.clone()).await.unwrap();
    let recipient = observer.members().get(target_id.clone()).await.unwrap();
    [sender, recipient]
      .into_iter()
      .all(|view| view.is_some_and(|member| member.status() == MemberStatus::Active))
  };

  wait_for("both listenerless members at entry", async || {
    active(&entry).await
  })
  .await;
  wait_for("target membership at source", async || {
    source
      .members()
      .get(target_id.clone())
      .await
      .unwrap()
      .is_some_and(|member| member.status() == MemberStatus::Active)
  })
  .await;
  common::put_resource_with_retry(&source, || write("file:///before")).await;
  wait_for("baseline resource", async || {
    target_uri().await.as_deref() == Some("file:///before")
  })
  .await;
  let mut deliver = async |body: &[u8]| {
    timeout(Duration::from_secs(30), async {
      send(&source, &target_id, body).await.unwrap();
      assert_eq!(received.recv().await.unwrap(), body);
    })
    .await
    .expect("end-to-end delivery stalled");
  };
  deliver(b"baseline").await;

  entry.shutdown().await.unwrap();
  entry.wait_for_shutdown().await.unwrap();
  // Idle also reports disconnected, including before the first recovery
  // tick. A send racing the old session's teardown can be interrupted;
  // only an empty session table and active recovery prove isolation here.
  let isolated = async |leaf: &NodeHandle| {
    let recovery = leaf.recovery().await.unwrap();
    !recovery.is_connected()
      && recovery.next_attempt_at().is_some()
      && leaf
        .sessions()
        .list(PageSpec::first(1).unwrap())
        .await
        .unwrap()
        .items()
        .is_empty()
  };
  wait_for("both leaves isolated", async || {
    isolated(&source).await && isolated(&target).await
  })
  .await;
  timeout(Duration::from_secs(10), async {
    let committed = source
      .resources()
      .put(write("file:///latest"))
      .await
      .unwrap()
      .wait()
      .await
      .unwrap();
    assert!(committed.is_current_winner());
    assert_eq!(target_uri().await.as_deref(), Some("file:///before"));
    let error = send(&source, &target_id, b"partitioned").await.unwrap_err();
    assert_eq!(error.kind(), ErrorKind::RouteUnavailable);
  })
  .await
  .expect("local write or partitioned send blocked");

  // Restore only the old listener, not the sessions. Neither leaf listens,
  // so both must independently rediscover and dial the original entry.
  let (restarted, _restarted_rx) = start(entry_store).await;
  assert_eq!(restarted.local_node().await.unwrap().node_id(), &entry_id);
  assert_eq!(listen(&restarted, endpoint.clone()).await, endpoint);
  wait_for("automatic reconnection", async || {
    source.recovery().await.unwrap().is_connected()
      && target.recovery().await.unwrap().is_connected()
  })
  .await;
  wait_for("latest resource on target", async || {
    target_uri().await.as_deref() == Some("file:///latest")
  })
  .await;
  assert!(active(&restarted).await);
  deliver(b"after restart").await;
  for node in [source, target, restarted] {
    node.shutdown().await.unwrap();
    node.wait_for_shutdown().await.unwrap();
  }
}
