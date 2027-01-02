//! Runtime-level atomic merge and reopen lane.
//!
//! Drives the full node stack through `NodeBuilder` with a fault-injecting
//! storage factory: an indeterminate merge commit stops metadata writes and
//! blocks credential rotation, reuse, and new listening until an
//! authoritative reopen reads the durable business records; a definite
//! pre-commit abort releases the generation for one later attempt. Test
//! names are prefixed `admission_runtime_`.

use std::sync::Arc;

use radiata::{
  Endpoint, ErrorKind, LabelValue, MergeCredential, NodeBuilder, NodeConfig, NodeHandle, NodeId,
  ResourceLabels, ResourceName, ResourceUri, ResourceWrite, StoreKey, StoreNamespace, StoreValue,
  extension::StorageFactory,
};

mod common;

use common::{
  CREDENTIAL_USE_NAMESPACE, CommitFault, DelayingFactory, FaultingFactory,
  IDENTITY_BINDING_NAMESPACE, MERGE_GRANT_NAMESPACE, MemoryStorageFactory, ScriptedKeys,
  required_capabilities, storage_metrics,
};

struct Node {
  handle: NodeHandle,
  keys: Arc<ScriptedKeys>,
}

async fn start_configured(
  factory: Arc<dyn StorageFactory>, keys: Arc<ScriptedKeys>, config: NodeConfig,
) -> Node {
  common::init_tracing();
  // The runtime default entropy (system randomness) keeps every node's id
  // unique; deterministic entropy would collide across nodes. The open is
  // un-retried: a `StorageLocked` after graceful shutdown is a regression.
  let handle = NodeBuilder::new(factory.clone())
    .keys(keys.clone())
    .config(config.clone())
    .start()
    .await
    .unwrap();
  Node {
    handle,
    keys: keys.clone(),
  }
}

/// Bounds a node shutdown so a stuck teardown fails the lane with a
/// name before the job exceeds its budget (the windows-runner hang
/// shape).
async fn stop(node: &Node, what: &'static str) {
  tokio::time::timeout(std::time::Duration::from_secs(120), node.handle.shutdown())
    .await
    .unwrap_or_else(|_| panic!("{what}: shutdown never completed"))
    .unwrap();
}

async fn start(factory: Arc<dyn StorageFactory>, keys: Arc<ScriptedKeys>) -> Node {
  start_configured(factory, keys, NodeConfig::new()).await
}

/// A node whose anti-entropy driver ticks hourly: the slow-flash lanes
/// measure the ADMISSION path against the gated device, and a stray
/// driver commit queued on the same gate would sit inside the measured
/// deadline (verdict settlement leaves the tick path, so no implicit
/// spacing holds).
fn quiet_driver_config() -> NodeConfig {
  NodeConfig::new()
    .with_anti_entropy_schedule("{*}-{*}-{*}T{0}:{0}:{0}Z")
    .unwrap()
}

fn keys_at(seed: u64) -> Arc<ScriptedKeys> {
  Arc::new(ScriptedKeys::full_at(seed))
}

async fn merge(
  node: &Node, endpoint: &Endpoint, credential: MergeCredential,
) -> radiata::Result<radiata::MergeView> {
  node
    .handle
    .merge(endpoint.clone(), credential)
    .await?
    .wait()
    .await
}

/// Retry only transient contention during setup, never an unknown commit.
async fn rotate_with_retry(issuer: &Node) -> radiata::IssuedMergeCredential {
  let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
  loop {
    // The retry ladder covers both halves of the rotation: the
    // admission (a stopping node refuses admission typed) and the effect
    // (the store race, observed through the once-only secret's wait).
    let rotated = match issuer.handle.credentials().rotate().await {
      Ok(task) => task.wait().await,
      Err(error) => Err(error),
    };
    match rotated {
      Ok(issued) => return issued,
      Err(error) if error.kind() == ErrorKind::NotReady && std::time::Instant::now() < deadline => {
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
      }
      Err(error) => panic!("merge credential rotation failed persistently: {error:?}"),
    }
  }
}

async fn fresh_node(seed: u64) -> (Node, Arc<MemoryStorageFactory>) {
  let memory = Arc::new(MemoryStorageFactory::new(required_capabilities()));
  let provider: Arc<dyn StorageFactory> = memory.clone();
  let node = start(provider, keys_at(seed)).await;
  (node, memory)
}

/// On an otherwise singleton node, inspect just the rows belonging to
/// the first merge. The issuer stores a use record; the adopter does not.
fn merge_records(
  memory: &MemoryStorageFactory, peer: &NodeId,
) -> Vec<((StoreNamespace, StoreKey), StoreValue)> {
  memory
    .entries()
    .into_iter()
    .filter(|((namespace, key), _)| match namespace.as_str() {
      IDENTITY_BINDING_NAMESPACE => key.as_bytes() == peer.as_str().as_bytes(),
      CREDENTIAL_USE_NAMESPACE | MERGE_GRANT_NAMESPACE => true,
      _ => false,
    })
    .collect()
}

/// The reloaded public trust view must agree with the durable binding.
async fn assert_reopened_trust(node: &Node, peer: &radiata::LocalNodeView, fault: CommitFault) {
  let trust = node
    .handle
    .trust()
    .list(radiata::PageSpec::first(8).unwrap())
    .await
    .unwrap();
  assert!(trust.next().is_none());
  let binding = trust
    .items()
    .iter()
    .find(|view| view.node_id() == peer.node_id());
  assert_eq!(
    binding.map(|view| view.public_key()),
    (fault == CommitFault::UnknownApplied).then_some(peer.public_key())
  );
}

/// An indeterminate merge commit blocks metadata writes; every
/// merge-sensitive operation (rotation, reuse, new listening) is
/// blocked with `NotReady`, no new signing work happens, and an
/// authoritative reopen observes either all three records or none.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn admission_runtime_indeterminate_blocks_rotation_reuse_and_listening() {
  for fault in [CommitFault::UnknownApplied, CommitFault::UnknownNotApplied] {
    indeterminate_admission(fault).await;
  }
}

async fn indeterminate_admission(fault: CommitFault) {
  let memory = Arc::new(MemoryStorageFactory::new(required_capabilities()));
  let provider = Arc::new(FaultingFactory::for_merges(
    Arc::clone(&memory),
    vec![fault],
  ));
  let receiver = start(provider.clone(), keys_at(1_000)).await;
  let issued = rotate_with_retry(&receiver).await;
  let listener = receiver
    .handle
    .listeners()
    .create(Endpoint::parse("wss://127.0.0.1:0").unwrap())
    .await
    .unwrap()
    .wait()
    .await
    .unwrap();

  let (joiner, _) = fresh_node(2_000).await;
  let joiner_identity = joiner.handle.local_node().await.unwrap();
  let peer = joiner_identity.node_id().clone();
  assert!(merge_records(&memory, &peer).is_empty());
  let gate_credential = MergeCredential::parse(issued.credential().expose_secret()).unwrap();
  let error = merge(&joiner, listener.endpoint(), issued.into_credential())
    .await
    .unwrap_err();
  assert_eq!(error.kind(), ErrorKind::AuthenticationFailed);
  let records = merge_records(&memory, &peer);
  if fault == CommitFault::UnknownApplied {
    assert_eq!(records.len(), 3);
    for family in [
      IDENTITY_BINDING_NAMESPACE,
      CREDENTIAL_USE_NAMESPACE,
      MERGE_GRANT_NAMESPACE,
    ] {
      assert!(
        records
          .iter()
          .any(|((namespace, _), _)| namespace.as_str() == family)
      );
    }
  } else {
    assert!(records.is_empty());
  }
  let commits = memory.commit_calls();
  joiner.handle.shutdown().await.unwrap();

  assert_eq!(storage_metrics(&receiver.handle).await, (1, 0));
  // Credential rotation and new listening are blocked with NotReady, and
  // a merge attempt is refused before any signing work.
  receiver.keys.take_calls();
  let rotation = match receiver.handle.credentials().rotate().await {
    Ok(task) => task.wait().await,
    Err(error) => Err(error),
  }
  .unwrap_err();
  assert_eq!(rotation.kind(), ErrorKind::NotReady);
  let listen = receiver
    .handle
    .listeners()
    .create(Endpoint::parse("wss://127.0.0.1:0").unwrap())
    .await
    // The blocked-store gate is effect-time: the typed NotReady
    // surfaces on the admitted task's wait.
    .unwrap()
    .wait()
    .await
    .unwrap_err();
  assert_eq!(listen.kind(), ErrorKind::NotReady);
  let (fresh_joiner, _) = fresh_node(3_000).await;
  // Retry with the actual issued credential, not a malformed secret.
  let rejected = merge(&fresh_joiner, listener.endpoint(), gate_credential)
    .await
    .unwrap_err();
  assert_eq!(rejected.kind(), ErrorKind::AuthenticationFailed);
  assert!(
    receiver.keys.take_calls().is_empty(),
    "blocked operations must not sign"
  );
  fresh_joiner.handle.shutdown().await.unwrap();
  receiver.handle.shutdown().await.unwrap();

  assert_eq!(
    memory.commit_calls(),
    commits,
    "the blocked store must stop writing"
  );
  let receiver = start(provider.clone(), receiver.keys).await;
  assert_eq!(storage_metrics(&receiver.handle).await, (0, 1));
  assert_eq!(provider.attempts(), 1, "reopen must not resubmit the grant");
  assert_eq!(merge_records(&memory, &peer), records);
  assert_reopened_trust(&receiver, &joiner_identity, fault).await;
  let issued = rotate_with_retry(&receiver).await;
  let listener = receiver
    .handle
    .listeners()
    .create(Endpoint::parse("wss://127.0.0.1:0").unwrap())
    .await
    .unwrap()
    .wait()
    .await
    .unwrap();
  let (later, _) = fresh_node(4_000).await;
  let merge = merge(&later, listener.endpoint(), issued.into_credential())
    .await
    .unwrap();
  let local = later.handle.local_node().await.unwrap();
  assert_eq!(local.node_id(), merge.node());
  later.handle.shutdown().await.unwrap();
  receiver.handle.shutdown().await.unwrap();
}

/// A local grant adoption can fail after the issuer delivered its grant.
/// The joining task must surface the actual provider uncertainty in either
/// case, even if a read would already find the complete adopted grant.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn admission_runtime_unknown_adoption_requires_reopen_without_retry() {
  for fault in [CommitFault::UnknownApplied, CommitFault::UnknownNotApplied] {
    let (issuer, _) = fresh_node(5_000).await;
    let issuer_identity = issuer.handle.local_node().await.unwrap();
    let peer = issuer_identity.node_id().clone();
    let issued = rotate_with_retry(&issuer).await;
    let listener = issuer
      .handle
      .listeners()
      .create(Endpoint::parse("wss://127.0.0.1:0").unwrap())
      .await
      .unwrap()
      .wait()
      .await
      .unwrap();
    let memory = Arc::new(MemoryStorageFactory::new(required_capabilities()));
    let provider = Arc::new(FaultingFactory::for_merges(
      Arc::clone(&memory),
      vec![fault],
    ));
    let joiner = start(provider.clone(), keys_at(6_000)).await;
    let error = merge(&joiner, listener.endpoint(), issued.into_credential())
      .await
      .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::CommitUnknown);
    assert_eq!(storage_metrics(&joiner.handle).await, (1, 0));
    let records = merge_records(&memory, &peer);
    if fault == CommitFault::UnknownApplied {
      assert_eq!(records.len(), 2);
      for family in [IDENTITY_BINDING_NAMESPACE, MERGE_GRANT_NAMESPACE] {
        assert!(
          records
            .iter()
            .any(|((namespace, _), _)| namespace.as_str() == family)
        );
      }
    } else {
      assert!(records.is_empty());
    }
    let commits = memory.commit_calls();
    let blocked = match joiner.handle.credentials().rotate().await {
      Ok(task) => task.wait().await,
      Err(error) => Err(error),
    }
    .unwrap_err();
    assert_eq!(blocked.kind(), ErrorKind::NotReady);
    // A write unrelated to admission must also stop at the local gate.
    let write = || {
      ResourceWrite::new(
        ResourceName::parse("radiata.woooo.tech/resources/after-adoption").unwrap(),
        ResourceLabels::new(
          LabelValue::parse("document").unwrap(),
          ResourceUri::parse("file:///tmp/after-adoption").unwrap(),
        ),
      )
    };
    let blocked = joiner
      .handle
      .resources()
      .put(write())
      .await
      .unwrap()
      .wait()
      .await
      .unwrap_err();
    assert_eq!(blocked.kind(), ErrorKind::NotReady);
    assert_eq!(storage_metrics(&joiner.handle).await, (1, 0));
    joiner.handle.shutdown().await.unwrap();
    assert_eq!(memory.commit_calls(), commits);
    let reopened = start(provider.clone(), joiner.keys).await;
    assert_eq!(storage_metrics(&reopened.handle).await, (0, 1));
    assert_eq!(provider.attempts(), 1, "reopen must not resubmit adoption");
    assert_eq!(merge_records(&memory, &peer), records);
    assert_reopened_trust(&reopened, &issuer_identity, fault).await;
    rotate_with_retry(&reopened).await;
    reopened
      .handle
      .resources()
      .put(write())
      .await
      .unwrap()
      .wait()
      .await
      .unwrap();
    assert_eq!(storage_metrics(&reopened.handle).await, (0, 1));
    reopened.handle.shutdown().await.unwrap();
    issuer.handle.shutdown().await.unwrap();
  }
}

/// A definite pre-commit abort leaves the node unblocked and
/// releases the credential generation for one later merge attempt.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn admission_runtime_definite_abort_unblocks_and_allows_later_merge() {
  let memory = Arc::new(MemoryStorageFactory::new(required_capabilities()));
  let fault = Arc::new(FaultingFactory::for_merges(
    Arc::clone(&memory),
    vec![CommitFault::Aborted],
  ));
  let receiver = start(fault.clone(), keys_at(1_100)).await;
  let issued = rotate_with_retry(&receiver).await;
  let listener = receiver
    .handle
    .listeners()
    .create(Endpoint::parse("wss://127.0.0.1:0").unwrap())
    .await
    .unwrap()
    .wait()
    .await
    .unwrap();

  let (joiner, _) = fresh_node(2_100).await;
  let peer = joiner.handle.local_node().await.unwrap().node_id().clone();
  let credential = MergeCredential::parse(issued.credential().expose_secret()).unwrap();
  let error = merge(&joiner, listener.endpoint(), credential)
    .await
    .unwrap_err();
  assert_eq!(error.kind(), ErrorKind::AuthenticationFailed);
  // Prove the abort was final before the later attempt: no evidence of
  // the abandoned merge survives.
  assert!(merge_records(&memory, &peer).is_empty());
  assert_eq!(fault.attempts(), 1);
  assert_eq!(storage_metrics(&receiver.handle).await, (0, 1));

  // A later explicit attempt succeeds without rotating the credential.
  let merged = merge(&joiner, listener.endpoint(), issued.into_credential())
    .await
    .unwrap();
  assert_eq!(&peer, merged.node());
  assert_eq!(fault.attempts(), 2);
  assert_eq!(merge_records(&memory, &peer).len(), 3);
  joiner.handle.shutdown().await.unwrap();
  receiver.handle.shutdown().await.unwrap();
}

/// Slow-flash commit injection (the starvation gate's slow-storage
/// dimension and the deadline-calibration acceptance): the join-mode
/// admission path commits binding, credential use and grant in one
/// atomic device write. A 12 s injected write exceeds the former 10 s
/// deadline but fits inside the recalibrated 30 s default.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn admission_runtime_slow_flash_commits_admit_under_the_calibrated_deadline() {
  // Each device write pays 12 s once armed: a tightened deadline cannot
  // admit the write; the default admits it with headroom.
  let commit_delay = std::time::Duration::from_secs(12);

  // Phase A: a tightened deadline expires while its commit is still on
  // the slow device: the persistent-failure shape the calibration
  // removes.
  let slow_a = Arc::new(DelayingFactory::new(Arc::new(MemoryStorageFactory::new(
    required_capabilities(),
  ))));
  let issuer_a = start_configured(
    Arc::clone(&slow_a) as Arc<dyn StorageFactory>,
    keys_at(4_000),
    quiet_driver_config(),
  )
  .await;
  let issued_a = rotate_with_retry(&issuer_a).await;
  let listener_a = issuer_a
    .handle
    .listeners()
    .create(Endpoint::parse("wss://127.0.0.1:0").unwrap())
    .await
    .unwrap()
    .wait()
    .await
    .unwrap();
  // Let the sync driver's startup descriptor ensure land unwrapped:
  // arming before it would measure a stray first tick, not the join
  // path.
  tokio::time::sleep(std::time::Duration::from_secs(1)).await;
  slow_a.set_commit_delay(commit_delay);
  let tightened = NodeConfig::new()
    .with_authentication_deadline(std::time::Duration::from_millis(1_500))
    .unwrap();
  let joiner_a = start_configured(
    Arc::new(MemoryStorageFactory::new(required_capabilities())),
    keys_at(4_100),
    tightened,
  )
  .await;
  let error = tokio::time::timeout(
    std::time::Duration::from_secs(120),
    merge(&joiner_a, listener_a.endpoint(), issued_a.into_credential()),
  )
  .await
  .expect("the tightened-deadline merge must resolve at the hub's 1.5s expiry")
  .unwrap_err();
  assert_eq!(
    error.kind(),
    ErrorKind::NotReady,
    "a commit latency beyond the tightened deadline must expire it into the retryable category"
  );
  stop(&joiner_a, "phase a joiner").await;
  stop(&issuer_a, "phase a issuer").await;

  // Phase B: the same injected write under the recalibrated default.
  let slow_b = Arc::new(DelayingFactory::new(Arc::new(MemoryStorageFactory::new(
    required_capabilities(),
  ))));
  let issuer_b = start_configured(
    Arc::clone(&slow_b) as Arc<dyn StorageFactory>,
    keys_at(5_000),
    quiet_driver_config(),
  )
  .await;
  let issued_b = rotate_with_retry(&issuer_b).await;
  let listener_b = issuer_b
    .handle
    .listeners()
    .create(Endpoint::parse("wss://127.0.0.1:0").unwrap())
    .await
    .unwrap()
    .wait()
    .await
    .unwrap();
  tokio::time::sleep(std::time::Duration::from_secs(1)).await;
  slow_b.set_commit_delay(commit_delay);
  let joiner_b = start(
    Arc::new(MemoryStorageFactory::new(required_capabilities())),
    keys_at(5_100),
  )
  .await;
  let view = tokio::time::timeout(
    std::time::Duration::from_secs(120),
    merge(&joiner_b, listener_b.endpoint(), issued_b.into_credential()),
  )
  .await
  .expect("the calibrated-deadline merge must resolve after the gated write")
  .unwrap_or_else(|error| {
    panic!("the calibrated default must admit the slow admission write: {error:?}")
  });
  let local = joiner_b.handle.local_node().await.unwrap();
  assert_eq!(local.node_id(), view.node());
  stop(&joiner_b, "phase b joiner").await;
  stop(&issuer_b, "phase b issuer").await;
}
