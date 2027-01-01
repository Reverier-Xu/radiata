//! A peer-issued Leave excludes a member until checkpoint collection.
//! Only the subject's own `leave` can replace its identity or wipe its data.

use std::{sync::Arc, time::Duration};

use radiata::{
  Endpoint, ErrorKind, MemberStatus, MergeCredential, NodeBuilder, NodeConfig, NodeHandle, NodeId,
  PageSpec, ResourceLabels, ResourceName, ResourceUri, ResourceWrite, Selector,
  extension::KeyProvider,
};

mod common;

use common::{MemoryStorageFactory, ScriptedKeys, wait_member_status};

const SYNC_SCHEDULE: &str = "{*}-{*}-{*}T{*}:{*}:{*}Z";

struct Node {
  handle: NodeHandle,
  endpoint: Endpoint,
  factory: Arc<MemoryStorageFactory>,
}

async fn start_node(seed: u64) -> Node {
  start_with_keys(Arc::new(ScriptedKeys::full_at(900_000 + seed * 1_000))).await
}

async fn start_with_keys(keys: Arc<dyn KeyProvider>) -> Node {
  common::init_tracing();
  let storage = Arc::new(MemoryStorageFactory::new(common::required_capabilities()));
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
      std::time::Instant::now() < deadline,
      "member {member} must be trusted"
    );
    tokio::time::sleep(Duration::from_millis(5)).await;
  }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn remove_refuses_self_and_unknown_subjects() {
  let issuer = start_node(0).await;
  let issuer_id = local_id(&issuer.handle).await;
  assert_eq!(
    issuer
      .handle
      .remove(issuer_id)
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
      .remove(stranger)
      .await
      .unwrap()
      .wait()
      .await
      .unwrap_err()
      .kind(),
    ErrorKind::NotFound
  );
  issuer.handle.shutdown().await.unwrap();
}

async fn connected(node: &NodeHandle, subject: &NodeId) -> bool {
  node
    .sessions()
    .list(PageSpec::first(64).unwrap())
    .await
    .unwrap()
    .items()
    .iter()
    .any(|session| session.peer() == subject)
}

async fn wait_disconnected(node: &NodeHandle, subject: &NodeId) {
  tokio::time::timeout(Duration::from_secs(30), async {
    while connected(node, subject).await {
      tokio::time::sleep(Duration::from_millis(50)).await;
    }
  })
  .await
  .expect("the departed member's session never tore down");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn remove_disconnects_and_excludes_the_subject_through_ordinary_sync() {
  let issuer = start_node(1).await;
  let issuer_endpoint = listen(&issuer).await;
  let subject = start_node(2).await;
  let subject_endpoint = listen(&subject).await;
  common::merge_with_retry(&subject.handle, &issuer.handle, issuer_endpoint.clone()).await;
  let subject_id = local_id(&subject.handle).await;
  let subject_key = trusted_key(&issuer.handle, &subject_id).await;

  let observer = start_node(3).await;
  common::merge_with_retry(&observer.handle, &issuer.handle, issuer_endpoint.clone()).await;
  for node in [&issuer, &observer] {
    wait_member_status(&node.handle, &subject_id, MemberStatus::Active).await;
  }
  assert!(connected(&issuer.handle, &subject_id).await);
  let removal = issuer.handle.remove(subject_id.clone()).await.unwrap();
  assert_eq!(removal.kind(), &radiata::TaskKind::REMOVE);
  removal.wait().await.unwrap();
  assert!(!connected(&issuer.handle, &subject_id).await);

  for node in [&issuer, &observer] {
    wait_member_status(&node.handle, &subject_id, MemberStatus::Left).await;
    let members = node
      .handle
      .members()
      .list(PageSpec::first(8).unwrap())
      .await
      .unwrap();
    assert!(
      members
        .items()
        .iter()
        .any(|view| view.node_id() == &subject_id && view.status() == MemberStatus::Left)
    );
    let error = node
      .handle
      .connect(subject_endpoint.clone(), subject_id.clone())
      .await
      .unwrap()
      .wait()
      .await
      .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::NotTrusted);
    assert!(!connected(&node.handle, &subject_id).await);
  }

  // The issuer refuses a re-merge even with a fresh credential.
  let issued = issuer
    .handle
    .credentials()
    .rotate()
    .await
    .unwrap()
    .wait()
    .await
    .unwrap();
  let credential = MergeCredential::parse(issued.credential().expose_secret()).unwrap();
  let error = subject
    .handle
    .merge(issuer_endpoint, credential)
    .await
    .unwrap()
    .wait()
    .await
    .unwrap_err();
  // The responder's rejection crosses the wire as a generic authentication
  // failure.
  assert_eq!(error.kind(), ErrorKind::AuthenticationFailed);

  // Both sides retain the binding as evidence until checkpoint GC retires it.
  for node in [&issuer, &observer] {
    assert_eq!(trusted_key(&node.handle, &subject_id).await, subject_key);
    assert!(!connected(&node.handle, &subject_id).await);
  }

  for node in [&issuer, &subject, &observer] {
    node.handle.shutdown().await.unwrap();
  }
}

async fn wait_forgotten(node: &NodeHandle, subject: &NodeId) {
  tokio::time::timeout(Duration::from_secs(90), async {
    while node
      .trust()
      .list(PageSpec::first(8).unwrap())
      .await
      .unwrap()
      .items()
      .iter()
      .any(|binding| binding.node_id() == subject)
    {
      node.sync().await.unwrap();
      tokio::time::sleep(Duration::from_millis(100)).await;
    }
  })
  .await
  .expect("checkpoint GC did not collect the binding");
  assert!(node.members().get(subject.clone()).await.unwrap().is_none());
  assert!(
    node
      .members()
      .list(PageSpec::first(8).unwrap())
      .await
      .unwrap()
      .items()
      .iter()
      .all(|view| view.node_id() != subject)
  );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn checkpoint_gc_allows_fresh_admission_of_the_same_identity() {
  let issuer = start_node(11).await;
  let endpoint = listen(&issuer).await;
  let keys = Arc::new(common::LeaveCapableKeys::default());
  let member = start_with_keys(keys.clone()).await;
  listen(&member).await;
  let node = &issuer.handle;
  common::merge_with_retry(&member.handle, node, endpoint.clone()).await;
  let id = local_id(&member.handle).await;
  wait_member_status(node, &id, MemberStatus::Active).await;
  let key = trusted_key(node, &id).await;

  node.remove(id.clone()).await.unwrap().wait().await.unwrap();
  wait_member_status(node, &id, MemberStatus::Left).await;
  node
    .issue_cleanup_checkpoint()
    .await
    .unwrap()
    .wait()
    .await
    .unwrap();
  wait_forgotten(node, &id).await;

  // The remote operation never asked the member to replace or delete its key.
  assert_eq!(keys.deleted_count(), 0);
  assert_eq!(local_id(&member.handle).await, id);
  assert!(!connected(node, &id).await);
  // GC retires the membership, not the issuer's past credential use.
  // Reusing that generation cannot silently re-activate the old grant.
  let spent = node
    .credentials()
    .issue()
    .await
    .unwrap()
    .wait()
    .await
    .unwrap();
  let credential = MergeCredential::parse(spent.credential().expose_secret()).unwrap();
  let rejected = member
    .handle
    .merge(endpoint.clone(), credential)
    .await
    .unwrap()
    .wait()
    .await
    .unwrap_err();
  assert_eq!(rejected.kind(), ErrorKind::AuthenticationFailed);
  assert!(!connected(node, &id).await);
  let fresh = node
    .credentials()
    .rotate()
    .await
    .unwrap()
    .wait()
    .await
    .unwrap();
  let credential = MergeCredential::parse(fresh.credential().expose_secret()).unwrap();
  let admitted = member
    .handle
    .merge(endpoint, credential)
    .await
    .unwrap()
    .wait()
    .await
    .unwrap();
  assert_eq!(admitted.node(), &id);
  wait_member_status(node, &id, MemberStatus::Active).await;
  assert_eq!(trusted_key(node, &id).await, key);
  assert!(connected(node, &id).await);
  node.shutdown().await.unwrap();
  member.handle.shutdown().await.unwrap();
}

async fn wait_resource(node: &NodeHandle, name: &ResourceName) {
  let selector = Selector::parse("radiata.woooo.tech/resources/type").unwrap();
  tokio::time::timeout(Duration::from_secs(30), async {
    loop {
      let page = node
        .resources()
        .select(selector.clone(), PageSpec::first(8).unwrap())
        .await
        .unwrap();
      if page.items().iter().any(|view| view.name() == name) {
        break;
      }
      node.sync().await.unwrap();
      tokio::time::sleep(Duration::from_millis(10)).await;
    }
  })
  .await
  .expect("committed resource must converge");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn late_joiner_receives_the_leave_and_the_writers_prior_metadata() {
  let issuer = start_node(12).await;
  let endpoint = listen(&issuer).await;
  let writer = start_node(13).await;
  listen(&writer).await;
  common::merge_with_retry(&writer.handle, &issuer.handle, endpoint.clone()).await;
  let id = local_id(&writer.handle).await;
  let key = trusted_key(&issuer.handle, &id).await;
  let name = ResourceName::parse("radiata.woooo.tech/resources/document").unwrap();
  common::put_resource_with_retry(&writer.handle, || {
    ResourceWrite::new(
      name.clone(),
      ResourceLabels::new(
        radiata::LabelValue::parse("document").unwrap(),
        ResourceUri::parse("file:///document").unwrap(),
      ),
    )
  })
  .await;
  wait_resource(&issuer.handle, &name).await;
  wait_member_status(&issuer.handle, &id, MemberStatus::Active).await;
  issuer
    .handle
    .remove(id.clone())
    .await
    .unwrap()
    .wait()
    .await
    .unwrap();
  wait_resource(&writer.handle, &name).await;
  writer.handle.shutdown().await.unwrap();

  let late = start_node(14).await;
  common::merge_with_retry(&late.handle, &issuer.handle, endpoint).await;
  wait_member_status(&late.handle, &id, MemberStatus::Left).await;
  assert_eq!(trusted_key(&late.handle, &id).await, key);
  wait_resource(&late.handle, &name).await;
  issuer.handle.shutdown().await.unwrap();
  late.handle.shutdown().await.unwrap();
}

/// A peer can remove a member admitted by another node. Both remaining
/// members collect the Leave and can continue admitting new members.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn checkpoint_converges_and_keeps_the_cluster_compositional() {
  let issuer = start_node(21).await;
  let issuer_endpoint = listen(&issuer).await;

  let subject = start_node(22).await;
  // The subject publishes a listener so its descriptor exists and pages
  // to the issuer: the guard enumerates members from that store.
  listen(&subject).await;
  common::merge_with_retry(&subject.handle, &issuer.handle, issuer_endpoint.clone()).await;
  let subject_id = local_id(&subject.handle).await;

  let observer = start_node(23).await;
  listen(&observer).await;
  common::merge_with_retry(&observer.handle, &issuer.handle, issuer_endpoint.clone()).await;
  let observer_id = local_id(&observer.handle).await;

  // The issuer's guard enumerates members from its descriptor store, so
  // both members' descriptors must be converged before the epoch starts:
  // each holds a live merge session back to the issuer.
  wait_member_status(&issuer.handle, &subject_id, MemberStatus::Active).await;
  wait_member_status(&issuer.handle, &observer_id, MemberStatus::Active).await;

  // The observer only knows the subject through ordinary sync. The node
  // that originally admitted the subject must also honor this Leave.
  wait_member_status(&observer.handle, &subject_id, MemberStatus::Active).await;
  observer
    .handle
    .remove(subject_id.clone())
    .await
    .unwrap()
    .wait()
    .await
    .unwrap();
  wait_member_status(&issuer.handle, &subject_id, MemberStatus::Left).await;
  wait_disconnected(&issuer.handle, &subject_id).await;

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

  wait_forgotten(&observer.handle, &subject_id).await;
  wait_forgotten(&issuer.handle, &subject_id).await;

  // The observer also issues: the removed subject is forgotten locally, so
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

/// A repeated removal must not emit a second member transition. Collection
/// later removes the offline member's descriptor and emits its own change.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn offline_removal_is_idempotent_until_checkpoint_gc() {
  let issuer = start_node(25).await;
  let endpoint = listen(&issuer).await;
  let subject = start_node(26).await;
  let offline = listen(&subject).await;
  common::merge_with_retry(&subject.handle, &issuer.handle, endpoint).await;
  let subject_id = local_id(&subject.handle).await;
  let node = &issuer.handle;
  wait_member_status(node, &subject_id, MemberStatus::Active).await;
  trusted_key(node, &subject_id).await;
  subject.handle.shutdown().await.unwrap();
  wait_disconnected(node, &subject_id).await;

  let mut changes = node
    .watch::<radiata::MemberChanged>(radiata::EventOptions::new())
    .unwrap();
  node
    .remove(subject_id.clone())
    .await
    .unwrap()
    .wait()
    .await
    .unwrap();
  wait_member_status(node, &subject_id, MemberStatus::Left).await;
  assert!(
    matches!(changes.try_recv().unwrap(), radiata::EventReceive::Item(change) if change.node_id() == &subject_id)
  );
  // A local departure decision takes precedence over the now-closed
  // listener. It must not spend the network retry budget.
  let dial = node.connect(offline, subject_id.clone()).await.unwrap();
  let id = dial.id().clone();
  let error = dial.wait().await.unwrap_err();
  let attempts = node.tasks().get(id).await.unwrap().unwrap().attempts();
  assert_eq!((error.kind(), attempts), (ErrorKind::NotTrusted, 1));
  let mut revisions = node.member_revision();
  let before_gc = revisions.current();
  node
    .remove(subject_id.clone())
    .await
    .unwrap()
    .wait()
    .await
    .unwrap();
  assert_eq!(revisions.current(), before_gc);
  assert!(matches!(
    changes.try_recv().unwrap(),
    radiata::EventReceive::Empty
  ));
  trusted_key(node, &subject_id).await;
  let first = node
    .issue_cleanup_checkpoint()
    .await
    .unwrap()
    .wait()
    .await
    .unwrap();
  wait_forgotten(node, &subject_id).await;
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
  wait_disconnected(&issuer.handle, &member_id).await;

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
