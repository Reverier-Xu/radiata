//! Public-API integration tests for the dead-node cleanup family.
//!
//! Every test drives the facade only: `CleanupNode` issues a convergent
//! issuer-signed removal tombstone that syncs to every member, excludes
//! the subject from new sessions and re-merges, and keeps the subject's
//! binding as verification evidence until checkpoint GC; `PurgeRevocation`
//! clears a local revocation record explicitly.

use std::{sync::Arc, time::Duration};

use radiata::{
  Endpoint, ErrorKind, MemberStatus, MergeCredential, NodeBuilder, NodeConfig, NodeHandle, NodeId,
  PageSpec, extension::KeyProvider,
};

mod common;

use common::{MemoryStorageFactory, ScriptedKeys};

const SYNC_SCHEDULE: &str = "{*}-{*}-{*}T{*}:{*}:{*}Z";

struct Node {
  handle: NodeHandle,
  endpoint: Endpoint,
  factory: Arc<MemoryStorageFactory>,
}

async fn start_node(seed: u64) -> Node {
  {
    use std::sync::Once;
    static INIT: Once = Once::new();
    INIT.call_once(|| {
      tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::new("radiata=trace"))
        .with_test_writer()
        .init();
    });
  }
  let storage = Arc::new(MemoryStorageFactory::new(common::required_capabilities()));
  let keys: Arc<dyn KeyProvider> = Arc::new(ScriptedKeys::full_at(900_000 + seed * 1_000));
  let config = NodeConfig::new()
    .with_anti_entropy_schedule(SYNC_SCHEDULE)
    .unwrap();
  let handle = NodeBuilder::new(storage.clone())
    .keys(keys)
    .config(config)
    .start()
    .await
    .unwrap();
  Node {
    handle,
    endpoint: Endpoint::parse("wss://127.0.0.1:0").unwrap(),
    factory: storage,
  }
}

async fn listen(node: &Node) -> Endpoint {
  let listener = node
    .handle
    .listeners()
    .create(node.endpoint.clone())
    .await
    .unwrap()
    .wait()
    .await
    .unwrap();
  listener.endpoint().clone()
}

async fn local_id(node: &NodeHandle) -> NodeId {
  node.local_node().await.unwrap().node_id().clone()
}

/// The member's trusted public key as the issuer observes it, polled with
/// a bound (bindings converge through the merge and ordinary sync).
async fn trusted_key(issuer: &NodeHandle, member: &NodeId) -> radiata::PublicKey {
  // The bound covers loaded CI runners (the macOS lane shares one box
  // with the whole suite), where convergence samples are starved for
  // tens of seconds.
  let deadline = std::time::Instant::now() + Duration::from_secs(90);
  loop {
    // Schedule the next convergence observation: one deterministic
    // anti-entropy round on the observer.
    issuer.sync().await.unwrap();
    let page = issuer
      .trust()
      .list(PageSpec::first(64).unwrap())
      .await
      .unwrap();
    if let Some(view) = page.items().iter().find(|view| view.node_id() == member) {
      return view.public_key().clone();
    }
    assert!(
      deadline.elapsed() < Duration::from_secs(90),
      "member {member} must be trusted"
    );
    tokio::time::sleep(Duration::from_millis(5)).await;
  }
}

/// One member's annotated status as the node observes it, polled with a
/// bound (descriptors and removal records converge through the merge and
/// ordinary sync): the checkpoint guard's enumeration source is the
/// node's own descriptor store, so the tests wait for that view.
async fn wait_member_status(node: &NodeHandle, member: &NodeId, expected: MemberStatus) {
  let deadline = std::time::Instant::now() + Duration::from_secs(90);
  loop {
    // Schedule the next convergence observation: one deterministic
    // anti-entropy round on the observer.
    node.sync().await.unwrap();
    let status = node
      .members()
      .get(member.clone())
      .await
      .unwrap()
      .map(|view| view.status());
    if status == Some(expected) {
      return;
    }
    assert!(
      deadline.elapsed() < Duration::from_secs(90),
      "member {member} never reached {expected:?} on the member table"
    );
    tokio::time::sleep(Duration::from_millis(5)).await;
  }
}

/// One cleanup tombstone converges to an observer through
/// ordinary sync, the subject's binding stays as permanent evidence, the
/// subject is refused new member sessions and re-merges everywhere, and
/// cleaning an unknown or the own node fails with a typed error.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn cleanup_converges_and_excludes_the_subject() {
  let issuer = start_node(1).await;
  let issuer_endpoint = listen(&issuer).await;
  let issuer_id = local_id(&issuer.handle).await;

  let subject = start_node(2).await;
  let subject_endpoint = listen(&subject).await;
  common::merge_with_retry(&subject.handle, &issuer.handle, issuer_endpoint.clone()).await;
  let subject_id = local_id(&subject.handle).await;
  let subject_key = trusted_key(&issuer.handle, &subject_id).await;

  let observer = start_node(3).await;
  common::merge_with_retry(&observer.handle, &issuer.handle, issuer_endpoint.clone()).await;
  // The observer converges the subject's binding before the cleanup, so
  // the tombstone applies on arrival.
  trusted_key(&observer.handle, &subject_id).await;

  // Self-cleanup and unknown-subject cleanup fail with typed errors.
  assert_eq!(
    issuer
      .handle
      .cleanup(issuer_id.clone())
      .await
      .unwrap()
      .wait()
      .await
      .unwrap_err()
      .kind(),
    ErrorKind::InvalidInput
  );
  let stranger = NodeId::parse("node-999999999999999999999").unwrap();
  assert_eq!(
    issuer
      .handle
      .cleanup(stranger)
      .await
      .unwrap()
      .wait()
      .await
      .unwrap_err()
      .kind(),
    ErrorKind::NotFound
  );

  issuer
    .handle
    .cleanup(subject_id.clone())
    .await
    .unwrap()
    .wait()
    .await
    .unwrap();

  // The tombstone converges to the observer through ordinary sync: a new
  // member session to the cleaned subject is refused once the record
  // arrives (the refusal happens before any dial).
  let deadline = std::time::Instant::now() + Duration::from_secs(30);
  loop {
    let refused = match observer
      .handle
      .connect(subject_endpoint.clone(), subject_id.clone())
      .await
    {
      Ok(task) => task.wait().await,
      Err(error) => Err(error),
    }
    .is_err_and(|error| error.kind() == ErrorKind::NotTrusted);
    if refused {
      break;
    }
    assert!(
      deadline.elapsed() < Duration::from_secs(30),
      "observer never refused the cleaned subject"
    );
    // The tombstone converges through ordinary sync: schedule the next
    // observation round on the observer.
    observer.handle.sync().await.unwrap();
    tokio::time::sleep(Duration::from_millis(5)).await;
  }

  // The member page annotates the cleaned subject: the record is on the
  // observer, so the page must report Cleaned, never Active.
  let annotated = tokio::time::timeout(Duration::from_secs(10), async {
    loop {
      let status = observer
        .handle
        .members()
        .list(PageSpec::first(64).unwrap())
        .await
        .unwrap()
        .items()
        .iter()
        .find(|member| member.node_id() == &subject_id)
        .map(|member| member.status());
      if status == Some(MemberStatus::Cleaned) {
        break;
      }
      assert!(
        status != Some(MemberStatus::Active),
        "the cleaned subject is still reported as an active member"
      );
      tokio::time::sleep(Duration::from_millis(50)).await;
    }
  })
  .await;
  assert!(
    annotated.is_ok(),
    "the cleaned subject never surfaced as Cleaned on the member page"
  );

  // The issuer refuses the cleaned subject's re-merge even with a fresh
  // credential.
  let issued = issuer
    .handle
    .credentials()
    .rotate()
    .await
    .unwrap()
    .wait()
    .await
    .unwrap();
  let secret = issued.credential().expose_secret().to_owned();
  let error = subject
    .handle
    .join(
      issuer_endpoint.clone(),
      MergeCredential::parse(&secret).unwrap(),
    )
    .await
    .unwrap()
    .wait()
    .await
    .unwrap_err();
  // The responder's cleaned-subject rejection crosses the wire as the
  // generic authentication failure (no handshake detail leaks).
  assert_eq!(error.kind(), ErrorKind::AuthenticationFailed);

  // Both sides retain the binding as evidence until checkpoint GC retires it.
  for node in [&issuer, &observer] {
    let page = node
      .handle
      .trust()
      .list(PageSpec::first(64).unwrap())
      .await
      .unwrap();
    assert!(
      page
        .items()
        .iter()
        .any(|view| { view.node_id() == &subject_id && view.public_key() == &subject_key })
    );
  }

  for node in [&issuer, &subject, &observer] {
    node.handle.shutdown().await.unwrap();
  }
}

/// `purge_revocation` clears the local revocation record
/// explicitly and idempotently; the revoked member's sessions work again
/// afterwards (fat-finger recovery).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn purge_revocation_clears_the_local_boundary() {
  let issuer = start_node(11).await;
  let issuer_endpoint = listen(&issuer).await;

  let member = start_node(12).await;
  let member_endpoint = listen(&member).await;
  common::merge_with_retry(&member.handle, &issuer.handle, issuer_endpoint.clone()).await;
  let member_id = local_id(&member.handle).await;
  let member_key = trusted_key(&issuer.handle, &member_id).await;

  issuer
    .handle
    .revoke(member_id.clone(), member_key)
    .await
    .unwrap()
    .wait()
    .await
    .unwrap();
  let error = issuer
    .handle
    .connect(member_endpoint.clone(), member_id.clone())
    .await
    .unwrap()
    .wait()
    .await
    .unwrap_err();
  assert_eq!(error.kind(), ErrorKind::Revoked);

  // Purge is idempotent and restores the local boundary.
  issuer
    .handle
    .purge_revocation(member_id.clone())
    .await
    .unwrap()
    .wait()
    .await
    .unwrap();
  issuer
    .handle
    .purge_revocation(member_id.clone())
    .await
    .unwrap()
    .wait()
    .await
    .unwrap();
  issuer
    .handle
    .connect(member_endpoint.clone(), member_id)
    .await
    .unwrap()
    .wait()
    .await
    .unwrap();

  issuer.handle.shutdown().await.unwrap();
  member.handle.shutdown().await.unwrap();
}

/// The issuer cleans a member and starts the GC epoch;
/// the checkpoint command is idempotent under max-wins, and the cluster
/// stays fully compositional afterwards (a later merge still converges).
/// The sweep and filter mechanics themselves are unit-covered; through
/// the facade the observable contract is that checkpointing never breaks
/// convergence and never gates live entries. The issue precondition is
/// satisfied up front: every non-terminal member holds a live session.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn checkpoint_converges_and_keeps_the_cluster_compositional() {
  let issuer = start_node(21).await;
  let issuer_endpoint = listen(&issuer).await;

  let subject = start_node(22).await;
  // The subject publishes a listener so its descriptor exists and pages
  // to the issuer: the guard enumerates members from that store.
  let _subject_endpoint = listen(&subject).await;
  common::merge_with_retry(&subject.handle, &issuer.handle, issuer_endpoint.clone()).await;
  let subject_id = local_id(&subject.handle).await;

  let observer = start_node(23).await;
  let _observer_endpoint = listen(&observer).await;
  common::merge_with_retry(&observer.handle, &issuer.handle, issuer_endpoint.clone()).await;
  let observer_id = local_id(&observer.handle).await;

  // The issuer's guard enumerates members from its descriptor store, so
  // both members' descriptors must be converged before the epoch starts:
  // each holds a live merge session back to the issuer.
  wait_member_status(&issuer.handle, &subject_id, MemberStatus::Active).await;
  wait_member_status(&issuer.handle, &observer_id, MemberStatus::Active).await;

  // Clean the subject, then converge the tombstone to the observer
  // BEFORE starting the epoch: the checkpoint's GC sweeps the collected
  // record off the issuer, so the epoch must not start while a member is
  // still owed the delivery, which is exactly what the precondition
  // enforces.
  issuer
    .handle
    .cleanup(subject_id.clone())
    .await
    .unwrap()
    .wait()
    .await
    .unwrap();
  wait_member_status(&observer.handle, &subject_id, MemberStatus::Cleaned).await;

  // Start the epoch. Max-wins: the second issue never rolls the watermark
  // back.
  let first = issuer
    .handle
    .issue_cleanup_checkpoint()
    .await
    .unwrap()
    .wait()
    .await
    .unwrap();
  let second = issuer
    .handle
    .issue_cleanup_checkpoint()
    .await
    .unwrap()
    .wait()
    .await
    .unwrap();
  assert!(second >= first, "the watermark is monotonic");

  // The observer also issues: the cleaned subject is terminal locally, so
  // the precondition is satisfied with the live issuer session alone. The
  // epoch converges through sync and stays monotonic across issuers (any
  // member may checkpoint).
  let on_observer = observer
    .handle
    .issue_cleanup_checkpoint()
    .await
    .unwrap()
    .wait()
    .await
    .unwrap();
  assert!(on_observer >= first);

  // The cluster stays compositional after checkpointing: a fresh node
  // still merges in and converges.
  let late = start_node(24).await;
  common::merge_with_retry(&late.handle, &issuer.handle, issuer_endpoint.clone()).await;
  let late_id = local_id(&late.handle).await;
  trusted_key(&observer.handle, &late_id).await;

  for node in [&issuer, &subject, &observer, &late] {
    node.handle.shutdown().await.unwrap();
  }
}

/// With the subject offline, no peer can reintroduce stale state. Collecting
/// the cleanup tombstone must not turn its descriptor back into a live member.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn checkpoint_gc_does_not_reactivate_a_cleaned_member() {
  let issuer = start_node(25).await;
  let endpoint = listen(&issuer).await;
  let subject = start_node(26).await;
  listen(&subject).await;
  common::merge_with_retry(&subject.handle, &issuer.handle, endpoint).await;
  let subject_id = local_id(&subject.handle).await;
  let node = &issuer.handle;
  wait_member_status(node, &subject_id, MemberStatus::Active).await;
  trusted_key(node, &subject_id).await;
  subject.handle.shutdown().await.unwrap();

  node
    .cleanup(subject_id.clone())
    .await
    .unwrap()
    .wait()
    .await
    .unwrap();
  wait_member_status(node, &subject_id, MemberStatus::Cleaned).await;
  trusted_key(node, &subject_id).await;
  // The cleanup task has finished and the subject is offline. Subscribe
  // now so its earlier transition to Cleaned cannot satisfy the GC checks.
  let mut changes = node
    .watch::<radiata::MemberChanged>(radiata::EventOptions::new())
    .unwrap();
  let mut revisions = node.member_revision();
  let before_gc = revisions.current();
  let first = node
    .issue_cleanup_checkpoint()
    .await
    .unwrap()
    .wait()
    .await
    .unwrap();
  tokio::time::timeout(Duration::from_secs(90), async {
    while node
      .trust()
      .list(PageSpec::first(8).unwrap())
      .await
      .unwrap()
      .items()
      .iter()
      .any(|binding| binding.node_id() == &subject_id)
    {
      node.sync().await.unwrap();
      tokio::time::sleep(Duration::from_millis(100)).await;
    }
  })
  .await
  .expect("checkpoint GC did not collect the cleaned binding");

  let member = node.members().get(subject_id.clone()).await.unwrap();
  assert!(member.is_none());
  let revision = tokio::time::timeout(Duration::from_secs(5), revisions.changed())
    .await
    .expect("descriptor GC did not advance the member revision")
    .unwrap();
  assert_eq!(revision, before_gc + 1);
  assert!(matches!(
    changes.try_recv().unwrap(),
    radiata::EventReceive::Item(change) if change.node_id() == &subject_id
  ));
  let next = node.issue_cleanup_checkpoint().await.unwrap().wait().await;
  assert!(next.as_ref().is_ok_and(|watermark| watermark >= &first));
  node.shutdown().await.unwrap();
}

/// A singleton node holds no other member, so the issue precondition
/// passes trivially and the epoch starts (max-wins keeps re-issues
/// monotonic).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn checkpoint_issues_on_a_singleton_node() {
  let node = start_node(31).await;
  let first = node
    .handle
    .issue_cleanup_checkpoint()
    .await
    .unwrap()
    .wait()
    .await
    .unwrap();
  let second = node
    .handle
    .issue_cleanup_checkpoint()
    .await
    .unwrap()
    .wait()
    .await
    .unwrap();
  assert!(second >= first, "the watermark is monotonic");
  node.handle.shutdown().await.unwrap();
}

/// A known non-terminal member without a live session blocks the issue
/// with the typed refusal, and the refused issue writes no epoch record.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn checkpoint_refuses_an_unreachable_member_without_writing_an_epoch() {
  let issuer = start_node(32).await;
  let issuer_endpoint = listen(&issuer).await;

  let member = start_node(33).await;
  let _member_endpoint = listen(&member).await;
  common::merge_with_retry(&member.handle, &issuer.handle, issuer_endpoint.clone()).await;
  let member_id = local_id(&member.handle).await;
  // The guard enumerates members from the issuer's descriptor store, so
  // the member's descriptor must be converged before the shutdown.
  wait_member_status(&issuer.handle, &member_id, MemberStatus::Active).await;

  // The member leaves the mesh without a terminal record: its descriptor
  // stays an active member, its session tears down.
  member.handle.shutdown().await.unwrap();
  let deadline = std::time::Instant::now() + Duration::from_secs(30);
  loop {
    let connected = issuer
      .handle
      .sessions()
      .list(PageSpec::first(64).unwrap())
      .await
      .unwrap()
      .items()
      .iter()
      .any(|view| view.peer() == &member_id);
    if !connected {
      break;
    }
    assert!(
      deadline.elapsed() < Duration::from_secs(30),
      "the departed member's session never tore down"
    );
    tokio::time::sleep(Duration::from_millis(50)).await;
  }

  // The precondition rejects the issue while the member is unreachable.
  let error = issuer
    .handle
    .issue_cleanup_checkpoint()
    .await
    .unwrap()
    .wait()
    .await
    .unwrap_err();
  assert_eq!(error.kind(), ErrorKind::NotReady);

  // No epoch record may exist behind the refusal: the cleanup-checkpoint
  // tag comes from the integration-side catalog mirror in `common`.
  let checkpoint_namespace = common::namespace(common::CHECKPOINT_NAMESPACE);
  assert!(
    issuer
      .factory
      .entries()
      .keys()
      .all(|(namespace, _)| *namespace != checkpoint_namespace),
    "the refused issue must not write a checkpoint"
  );

  issuer.handle.shutdown().await.unwrap();
}
