//! Public-API integration tests for active leave and identity rotation.
//!
//! Every test drives the facade only: an acknowledged `LeaveCluster`
//! replaces the identity, deletes the old key and the old identity's core
//! metadata, emits one `IdentityReplaced`, and shuts the node down with
//! `ShutdownReason::ActiveLeave`; a restart on either backend shows only
//! the replacement identity and never the old cluster's metadata.

use std::{
  collections::BTreeMap,
  sync::{Arc, Mutex},
  time::Duration,
};

use radiata::{
  BoxFuture, Endpoint, Error, EventOptions, EventReceive, IdentityReplaced, KeyCapabilities,
  KeyCreateState, KeyDeleteState, KeyHandle, KeyOperationId, MemberStatus, NodeBuilder, NodeHandle,
  NodeId, PageSpec, PublicKey, ReplaceIdentityAndDeleteOldCoreMetadata, ResourceLabels,
  ResourceName, ResourceUri, ResourceWrite, Result, ShutdownReason, Signature,
  extension::KeyProvider,
};
#[cfg(feature = "redb")]
use radiata::{Selector, extension::StorageFactory};

mod common;

/// A deterministic key provider with working deletion and a call log
/// (the shared scripted providers intentionally fail deletes, so the
/// leave's custody lane needs its own).
#[derive(Debug, Default)]
struct LeaveKeys {
  records: Mutex<BTreeMap<Vec<u8>, common::ScriptedSigningKey>>,
  operations: Mutex<BTreeMap<Vec<u8>, Vec<u8>>>,
  deleted: Mutex<Vec<Vec<u8>>>,
  reconciled_deletes: Mutex<Vec<Vec<u8>>>,
  next: Mutex<u64>,
  handle_len: Option<usize>,
  bare_slots: bool,
  unknown_after_delete: bool,
}

impl LeaveKeys {
  /// A provider whose generated keys start from `base`, so two providers
  /// in one test never collide on an identity.
  fn with_base(base: u64) -> Self {
    let provider = Self::default();
    *provider.next.lock().unwrap() = base;
    provider
  }

  fn seed_for(base: u64) -> common::ScriptedSigningKey {
    common::ScriptedSigningKey::from_seed(base.to_le_bytes().repeat(4)[..32].try_into().unwrap())
  }

  fn create_at(&self, operation: &KeyOperationId) -> KeyCreateState {
    let mut operations = self.operations.lock().unwrap();
    if let Some(handle) = operations.get(operation.as_str().as_bytes()) {
      let records = self.records.lock().unwrap();
      let signing = &records[handle];
      return KeyCreateState::Present(radiata::CreatedKey::new(
        KeyHandle::from_provider_bytes(Arc::from(handle.clone())).unwrap(),
        signing.public_key(),
      ));
    }
    let mut next = self.next.lock().unwrap();
    let index = *next;
    *next += 1;
    let signing = Self::seed_for(index + 1);
    // Alternate between two physical slots. Only the negative control
    // omits the generation from the provider's handle.
    let slot = if index.is_multiple_of(2) { b'A' } else { b'B' };
    let mut handle = vec![slot];
    if !self.bare_slots {
      handle.extend_from_slice((index / 2).to_string().as_bytes());
    }
    if let Some(len) = self.handle_len {
      handle.resize(len, 0xFF);
    }
    let created = radiata::CreatedKey::new(
      KeyHandle::from_provider_bytes(Arc::from(handle.clone())).unwrap(),
      signing.public_key(),
    );
    operations.insert(operation.as_str().as_bytes().to_vec(), handle.clone());
    let mut records = self.records.lock().unwrap();
    assert!(records.keys().all(|live| live[0] != slot), "slot occupied");
    records.insert(handle, signing);
    KeyCreateState::Present(created)
  }

  #[cfg(feature = "redb")]
  fn deleted_count(&self) -> usize {
    self.deleted.lock().unwrap().len()
  }
}

impl KeyProvider for LeaveKeys {
  fn capabilities(&self) -> KeyCapabilities {
    KeyCapabilities::new()
      .signature_algorithm(radiata::SignatureAlgorithmId::ml_dsa_65())
      .reconciliation(true)
      .deletion(true)
  }

  fn create<'a>(
    &'a self, operation: &'a KeyOperationId, _algorithm: radiata::SignatureAlgorithmId,
  ) -> BoxFuture<'a, Result<KeyCreateState>> {
    Box::pin(async move { Ok(self.create_at(operation)) })
  }

  fn reconcile_create<'a>(
    &'a self, operation: &'a KeyOperationId,
  ) -> BoxFuture<'a, Result<KeyCreateState>> {
    Box::pin(async move {
      let operations = self.operations.lock().unwrap();
      let Some(handle) = operations.get(operation.as_str().as_bytes()) else {
        return Ok(KeyCreateState::Absent);
      };
      let records = self.records.lock().unwrap();
      let Some(signing) = records.get(handle) else {
        return Ok(KeyCreateState::Absent);
      };
      Ok(KeyCreateState::Present(radiata::CreatedKey::new(
        KeyHandle::from_provider_bytes(Arc::from(handle.clone())).unwrap(),
        signing.public_key(),
      )))
    })
  }

  fn public_key<'a>(&'a self, handle: &'a KeyHandle) -> BoxFuture<'a, Result<PublicKey>> {
    let result = self
      .records
      .lock()
      .unwrap()
      .get(handle.expose_provider_handle())
      .map(|signing| signing.public_key())
      .ok_or_else(|| {
        Error::provider(
          radiata::ProviderErrorKind::Internal,
          radiata::ProviderErrorContext::KeyPublicKey,
        )
      });
    Box::pin(async move { result })
  }

  fn sign<'a>(
    &'a self, handle: &'a KeyHandle, message: &'a [u8],
  ) -> BoxFuture<'a, Result<Signature>> {
    let result = self
      .records
      .lock()
      .unwrap()
      .get(handle.expose_provider_handle())
      .map(|signing| signing.sign(message))
      .ok_or_else(|| {
        Error::provider(
          radiata::ProviderErrorKind::Internal,
          radiata::ProviderErrorContext::KeySign,
        )
      });
    Box::pin(async move { result })
  }

  fn delete<'a>(
    &'a self, _operation: &'a KeyOperationId, handle: &'a KeyHandle,
  ) -> BoxFuture<'a, Result<KeyDeleteState>> {
    let removed = self
      .records
      .lock()
      .unwrap()
      .remove(handle.expose_provider_handle());
    if removed.is_some() {
      self
        .deleted
        .lock()
        .unwrap()
        .push(handle.expose_provider_handle().to_vec());
    }
    Box::pin(async move {
      Ok(if self.unknown_after_delete {
        KeyDeleteState::Unknown
      } else {
        KeyDeleteState::Absent
      })
    })
  }

  fn reconcile_delete<'a>(
    &'a self, _operation: &'a KeyOperationId, handle: &'a KeyHandle,
  ) -> BoxFuture<'a, Result<KeyDeleteState>> {
    self
      .reconciled_deletes
      .lock()
      .unwrap()
      .push(handle.expose_provider_handle().to_vec());
    let present = self
      .records
      .lock()
      .unwrap()
      .contains_key(handle.expose_provider_handle());
    Box::pin(async move {
      Ok(if present {
        KeyDeleteState::Present
      } else {
        KeyDeleteState::Absent
      })
    })
  }
}

#[tokio::test]
async fn leave_reuses_two_physical_slots_with_generation_handles_across_restarts() {
  let storage = Arc::new(common::MemoryStorageFactory::new(
    common::required_capabilities(),
  ));
  let keys = Arc::new(LeaveKeys::default());
  let start = || NodeBuilder::new(storage.clone()).keys(keys.clone()).start();
  let mut node = start().await.unwrap();
  let mut deleted = Vec::new();
  let mut former_keys = Vec::new();
  for (old, new) in [
    (b"A0", b"B0"),
    (b"B0", b"A1"),
    (b"A1", b"B1"),
    (b"B1", b"A2"),
  ] {
    let former = node.local_node().await.unwrap();
    let outcome = node
      .leave(ReplaceIdentityAndDeleteOldCoreMetadata::new())
      .await
      .unwrap()
      .wait()
      .await
      .unwrap();
    assert_eq!(outcome.former_identity(), former.node_id());
    assert_eq!(
      node.wait_for_shutdown().await.unwrap(),
      ShutdownReason::ActiveLeave
    );
    drop(node);

    node = start().await.unwrap();
    let replacement = node.local_node().await.unwrap();
    assert_eq!(replacement.node_id(), outcome.replacement_identity());
    assert_ne!(replacement.node_id(), former.node_id());
    former_keys.push(former.public_key().clone());
    assert!(!former_keys.contains(replacement.public_key()));
    deleted.push(old.to_vec());
    assert_eq!(*keys.deleted.lock().unwrap(), deleted);
    let records = keys.records.lock().unwrap();
    assert_eq!(records.len(), 1);
    assert_eq!(
      &records[new.as_slice()].public_key(),
      replacement.public_key()
    );
  }
  node.shutdown().await.unwrap();
}

#[tokio::test]
async fn leave_rejects_bare_slot_reuse_without_deleting_the_new_key_even_on_restart() {
  let storage = Arc::new(common::MemoryStorageFactory::new(
    common::required_capabilities(),
  ));
  let keys = Arc::new(LeaveKeys {
    bare_slots: true,
    ..LeaveKeys::default()
  });
  let start = || NodeBuilder::new(storage.clone()).keys(keys.clone()).start();
  let node = start().await.unwrap();
  let first = node.local_node().await.unwrap();
  let outcome = node
    .leave(ReplaceIdentityAndDeleteOldCoreMetadata::new())
    .await
    .unwrap()
    .wait()
    .await
    .unwrap();
  assert_eq!(
    node.wait_for_shutdown().await.unwrap(),
    ShutdownReason::ActiveLeave
  );
  drop(node);

  let node = start().await.unwrap();
  let second = node.local_node().await.unwrap();
  assert_eq!(second.node_id(), outcome.replacement_identity());
  let failure = node
    .leave(ReplaceIdentityAndDeleteOldCoreMetadata::new())
    .await
    .unwrap()
    .wait()
    .await
    .unwrap_err();
  assert_eq!(failure.kind(), radiata::ErrorKind::Conflict);
  assert_eq!(
    node.wait_for_shutdown().await.unwrap(),
    ShutdownReason::Fatal(radiata::ErrorKind::Conflict)
  );
  drop(node);

  // The replacement exists under the tombstoned bytes of the first key.
  // Replaying the leave cannot distinguish generations or repair custody.
  let replacement = keys.records.lock().unwrap()[b"A".as_slice()].public_key();
  assert_ne!(&replacement, first.public_key());
  assert_ne!(&replacement, second.public_key());
  let Err(error) = start().await else {
    panic!("restart accepted a reused key handle");
  };
  assert_eq!(error.kind(), radiata::ErrorKind::Conflict);
  assert_eq!(error.context(), "key handle reuse");
  assert_eq!(*keys.deleted.lock().unwrap(), [b"A".to_vec()]);
  let records = keys.records.lock().unwrap();
  assert_eq!(records[b"A".as_slice()].public_key(), replacement);
  assert_eq!(&records[b"B".as_slice()].public_key(), second.public_key());
}

fn write(name_seed: u8) -> ResourceWrite {
  ResourceWrite::new(
    ResourceName::parse(&format!(
      "radiata.woooo.tech/resources/leave-{name_seed:03}"
    ))
    .unwrap(),
    ResourceLabels::new(
      radiata::LabelValue::parse("document").unwrap(),
      ResourceUri::parse(&format!("file:///leave/{name_seed:03}")).unwrap(),
    ),
  )
}

/// With no connected peers, active leave binds the exact former and
/// replacement identities, emits one IdentityReplaced, and shuts the node
/// down with the ActiveLeave reason.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn leave_replaces_identity_and_shuts_down_with_active_leave() {
  let storage = Arc::new(common::MemoryStorageFactory::new(
    common::required_capabilities(),
  ));
  let keys: Arc<dyn KeyProvider> = Arc::new(LeaveKeys::default());
  let handle = NodeBuilder::new(storage).keys(keys).start().await.unwrap();
  handle
    .listeners()
    .create(Endpoint::parse("wss://127.0.0.1:0").unwrap())
    .await
    .unwrap();
  common::put_resource_with_retry(&handle, || write(1)).await;
  let former = handle.local_node().await.unwrap().node_id().clone();
  let mut events = handle
    .watch::<IdentityReplaced>(EventOptions::new())
    .unwrap();

  let outcome = handle
    .leave(ReplaceIdentityAndDeleteOldCoreMetadata::new())
    .await
    .unwrap()
    .wait()
    .await
    .unwrap();
  assert_eq!(outcome.former_identity(), &former);
  assert_ne!(outcome.former_identity(), outcome.replacement_identity());

  // Exactly one replacement event naming both identities.
  let event = tokio::time::timeout(Duration::from_secs(5), events.recv())
    .await
    .unwrap()
    .unwrap();
  match event {
    EventReceive::Item(replaced) => {
      assert_eq!(replaced.former_identity(), &former);
      assert_eq!(
        replaced.replacement_identity(),
        outcome.replacement_identity()
      );
    }
    _ => panic!("expected the identity replacement event"),
  }
  assert!(matches!(
    events.try_recv().unwrap(),
    EventReceive::Empty | EventReceive::Closed
  ));

  // The node shuts down with the active-leave reason.
  let reason = handle.wait_for_shutdown().await.unwrap();
  assert_eq!(reason, ShutdownReason::ActiveLeave);
  assert_eq!(handle.status(), radiata::NodeStatus::Stopped);
}

#[tokio::test(start_paused = true)]
async fn shutdown_draining_an_admitted_leave_reports_its_terminal_reason() {
  for interrupted in [false, true] {
    let storage = Arc::new(common::DelayingFactory::new(Arc::new(
      common::MemoryStorageFactory::new(common::required_capabilities()),
    )));
    let keys = Arc::new(LeaveKeys {
      unknown_after_delete: interrupted,
      ..LeaveKeys::default()
    });
    let handle = NodeBuilder::new(storage.clone())
      .keys(keys)
      .start()
      .await
      .unwrap();
    // Keep the journaled work in flight until shutdown starts draining.
    storage.set_commit_delay(Duration::from_millis(10));
    let leave = handle
      .leave(ReplaceIdentityAndDeleteOldCoreMetadata::new())
      .await
      .unwrap();
    let shutdown = handle.shutdown().await.unwrap();
    let result = leave.wait().await;
    let reason = if interrupted {
      assert_eq!(
        result.unwrap_err().kind(),
        radiata::ErrorKind::CommitUnknown
      );
      ShutdownReason::Fatal(radiata::ErrorKind::CommitUnknown)
    } else {
      let outcome = result.unwrap();
      assert_ne!(outcome.former_identity(), outcome.replacement_identity());
      ShutdownReason::ActiveLeave
    };
    assert_eq!(shutdown.reason(), &reason);
    assert_eq!(handle.wait_for_shutdown().await.unwrap(), reason);
  }
}

async fn has_binding(node: &NodeHandle, member: &NodeId) -> bool {
  node
    .trust()
    .list(PageSpec::first(8).unwrap())
    .await
    .unwrap()
    .items()
    .iter()
    .any(|binding| binding.node_id() == member)
}

async fn member_status(node: &NodeHandle, member: &NodeId) -> Option<MemberStatus> {
  node
    .members()
    .get(member.clone())
    .await
    .unwrap()
    .map(|view| view.status())
}

async fn assert_forgotten_after_gc(node: &NodeHandle, former: &NodeId) {
  assert!(!has_binding(node, former).await);
  let status = member_status(node, former).await;
  let page = node
    .members()
    .list(PageSpec::first(8).unwrap())
    .await
    .unwrap();
  let listed = page
    .items()
    .iter()
    .find(|view| view.node_id() == former)
    .map(|view| view.status());
  let next = node.issue_cleanup_checkpoint().await.unwrap().wait().await;
  assert!(
    status.is_none() && listed.is_none() && next.is_ok(),
    "after checkpoint GC: get={status:?}, list={listed:?}, next={next:?}"
  );
}

/// The leaver announces its owner-signed leave record before rotating.
/// The peer sees Left before checkpoint GC and forgets the former
/// identity afterwards, even across restart.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn leave_announces_to_connected_peers_before_rotating() {
  {
    use std::sync::Once;
    static INIT: Once = Once::new();
    INIT.call_once(|| {
      // Tolerant of another test in this binary initializing the global
      // subscriber first: only the first initialization wins.
      let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::new("radiata=trace"))
        .with_test_writer()
        .try_init();
    });
  }
  let listener_storage = Arc::new(common::MemoryStorageFactory::new(
    common::required_capabilities(),
  ));
  let leaver_storage = Arc::new(common::MemoryStorageFactory::new(
    common::required_capabilities(),
  ));
  let listener_keys: Arc<dyn KeyProvider> = Arc::new(LeaveKeys::with_base(100));
  let listener = NodeBuilder::new(listener_storage.clone())
    .keys(listener_keys.clone())
    .start()
    .await
    .unwrap();
  let leaver = NodeBuilder::new(leaver_storage)
    .keys(Arc::new(LeaveKeys::with_base(200)) as Arc<dyn KeyProvider>)
    .start()
    .await
    .unwrap();
  let endpoint = listener
    .listeners()
    .create(Endpoint::parse("wss://127.0.0.1:0").unwrap())
    .await
    .unwrap()
    .wait()
    .await
    .unwrap()
    .endpoint()
    .clone();
  common::merge_with_retry(&leaver, &listener, endpoint).await;
  let former = leaver.local_node().await.unwrap().node_id().clone();
  let listener_id = listener.local_node().await.unwrap().node_id().clone();
  tokio::time::timeout(Duration::from_secs(90), async {
    while member_status(&listener, &former).await != Some(MemberStatus::Active)
      || !has_binding(&listener, &former).await
    {
      leaver.sync().await.unwrap();
      tokio::time::sleep(Duration::from_millis(50)).await;
    }
  })
  .await
  .expect("the listener never acquired the active descriptor and binding");
  let mut member_events = listener
    .watch::<radiata::MemberChanged>(EventOptions::new())
    .unwrap();

  let started = std::time::Instant::now();
  let outcome = leaver
    .leave(ReplaceIdentityAndDeleteOldCoreMetadata::new())
    .await
    .unwrap()
    .wait()
    .await
    .unwrap();
  assert_eq!(outcome.former_identity(), &former);
  // The first admission acknowledgement arrived well inside the bound.
  assert!(started.elapsed() < Duration::from_secs(5));

  assert_eq!(
    leaver.wait_for_shutdown().await.unwrap(),
    ShutdownReason::ActiveLeave
  );

  // A notification is only a wakeup; the member view must actually say Left.
  tokio::time::timeout(Duration::from_secs(60), async {
    while member_status(&listener, &former).await != Some(MemberStatus::Left) {
      let _ = tokio::time::timeout(Duration::from_millis(200), member_events.recv()).await;
    }
  })
  .await
  .expect("the peer never observed the leave");
  drop(member_events);
  assert!(has_binding(&listener, &former).await);
  let page = listener
    .members()
    .list(PageSpec::first(8).unwrap())
    .await
    .unwrap();
  assert!(
    page
      .items()
      .iter()
      .any(|member| member.node_id() == &former && member.status() == MemberStatus::Left)
  );

  let mut revisions = listener.member_revision();
  let before_gc = revisions.current();
  // Issuance only starts the epoch. Wait for the sweep to remove the
  // previously observed binding before testing the post-GC contract.
  listener
    .issue_cleanup_checkpoint()
    .await
    .unwrap()
    .wait()
    .await
    .unwrap();
  tokio::time::timeout(Duration::from_secs(90), async {
    while has_binding(&listener, &former).await {
      listener.sync().await.unwrap();
      tokio::time::sleep(Duration::from_millis(100)).await;
    }
  })
  .await
  .expect("checkpoint GC did not collect the former binding");
  assert_eq!(member_status(&listener, &former).await, None);
  let revision = tokio::time::timeout(Duration::from_secs(5), revisions.changed())
    .await
    .expect("descriptor GC did not advance the member revision")
    .unwrap();
  assert!(revision > before_gc);
  assert_forgotten_after_gc(&listener, &former).await;
  listener.shutdown().await.unwrap();
  drop(listener);

  let restarted = NodeBuilder::new(listener_storage)
    .keys(listener_keys)
    .start()
    .await
    .unwrap();
  assert_eq!(
    restarted.local_node().await.unwrap().node_id(),
    &listener_id
  );
  assert_forgotten_after_gc(&restarted, &former).await;
  restarted.shutdown().await.unwrap();
}

/// Recovery must treat a departed member as forgotten: the surviving
/// peers observe one Recovering
/// transition when the departed member's session drops, then quiesce
/// (connected) once the departed identity is pruned from the recovery
/// plane. A controller stuck in Recovering would grow its attempts
/// without bound and peg the dial backoff at its maximum for every
/// future partition.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovery_quiesces_after_a_member_departs() {
  {
    use std::sync::Once;
    static INIT: Once = Once::new();
    INIT.call_once(|| {
      // Tolerant of the file's other test initializing the global
      // subscriber first: only the first initialization wins.
      let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::new("radiata=debug"))
        .with_test_writer()
        .try_init();
    });
  }
  let a_storage = Arc::new(common::MemoryStorageFactory::new(
    common::required_capabilities(),
  ));
  let b_storage = Arc::new(common::MemoryStorageFactory::new(
    common::required_capabilities(),
  ));
  let c_storage = Arc::new(common::MemoryStorageFactory::new(
    common::required_capabilities(),
  ));
  let a = NodeBuilder::new(a_storage)
    .keys(Arc::new(LeaveKeys::with_base(300)) as Arc<dyn KeyProvider>)
    .start()
    .await
    .unwrap();
  let b = NodeBuilder::new(b_storage)
    .keys(Arc::new(LeaveKeys::with_base(400)) as Arc<dyn KeyProvider>)
    .start()
    .await
    .unwrap();
  let c = NodeBuilder::new(c_storage)
    .keys(Arc::new(LeaveKeys::with_base(500)) as Arc<dyn KeyProvider>)
    .start()
    .await
    .unwrap();
  let a_endpoint = a
    .listeners()
    .create(Endpoint::parse("wss://127.0.0.1:0").unwrap())
    .await
    .unwrap()
    .wait()
    .await
    .unwrap()
    .endpoint()
    .clone();
  common::merge_with_retry(&b, &a, a_endpoint.clone()).await;
  common::merge_with_retry(&c, &a, a_endpoint).await;
  // Let at least one recovery tick observe the connected c, so the
  // controller's history genuinely contains the identity that departs
  // next (otherwise the assertion below races the tick and passes
  // vacuously).
  tokio::time::sleep(Duration::from_secs(5)).await;

  c.leave(ReplaceIdentityAndDeleteOldCoreMetadata::new())
    .await
    .unwrap()
    .wait()
    .await
    .unwrap();

  // The decisive invariant is the pull view: the departed member must
  // never appear as unreachable. Across several recovery ticks after
  // the departure (long enough for the tick that observes the dead
  // session), the controller must report zero unreachable members.
  // Without the pruning it would hold the departed identity pending
  // forever, stay Recovering, grow attempts without bound, and peg the
  // dial backoff at its maximum for every future partition.
  let quiesced = tokio::time::timeout(Duration::from_secs(30), async {
    let mut settled = 0_u32;
    loop {
      let view = a.recovery().await.unwrap();
      assert_eq!(
        view.unreachable_members(),
        0,
        "the departed member is pending as unreachable"
      );
      settled += 1;
      if settled >= 6 {
        break;
      }
      tokio::time::sleep(Duration::from_secs(1)).await;
    }
  })
  .await;
  assert!(
    quiesced.is_ok(),
    "the recovery view was not observable after the departure"
  );

  a.shutdown().await.unwrap();
  b.shutdown().await.unwrap();
}

/// Losing a transport is not a leave. The same identities can reconnect
/// without a credential, and once the peer publishes an endpoint a second
/// outage is healed automatically, with no stale session or retry pending.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovery_heals_a_peer_after_repeated_transport_loss() {
  let a_storage = Arc::new(common::MemoryStorageFactory::new(
    common::required_capabilities(),
  ));
  let b_storage = Arc::new(common::MemoryStorageFactory::new(
    common::required_capabilities(),
  ));
  let a = NodeBuilder::new(a_storage)
    .config(
      radiata::NodeConfig::new()
        .with_recovery_schedule("{*}-{*}-{*}T{*}:{*}:{*}Z")
        .unwrap(),
    )
    .keys(Arc::new(LeaveKeys::with_base(600)) as Arc<dyn KeyProvider>)
    .start()
    .await
    .unwrap();
  // February 30 never ticks: b cannot race a's recovery with its own dial.
  let b = NodeBuilder::new(b_storage)
    .config(
      radiata::NodeConfig::new()
        .with_recovery_schedule("{*}-02-30T{*}:{*}:{*}Z")
        .unwrap(),
    )
    .keys(Arc::new(LeaveKeys::with_base(700)) as Arc<dyn KeyProvider>)
    .start()
    .await
    .unwrap();
  let a_endpoint = a
    .listeners()
    .create(Endpoint::parse("wss://127.0.0.1:0").unwrap())
    .await
    .unwrap()
    .wait()
    .await
    .unwrap()
    .endpoint()
    .clone();
  let links = common::links::Links::default();
  let via_a = links.via(&a_endpoint).await;
  common::merge_with_retry(&b, &a, via_a.clone()).await;
  let a_id = a.local_node().await.unwrap().node_id().clone();
  let b_id = b.local_node().await.unwrap().node_id().clone();
  common::wait_member_status(&a, &b_id, MemberStatus::Active).await;
  common::wait_member_status(&b, &a_id, MemberStatus::Active).await;

  // With no listener on b yet, a cannot dial it during the first outage.
  assert!(links.cut(&a_endpoint).await > 0);
  for (node, peer) in [(&a, &b_id), (&b, &a_id)] {
    tokio::time::timeout(Duration::from_secs(30), async {
      while !node
        .sessions()
        .list(PageSpec::first(8).unwrap())
        .await
        .unwrap()
        .items()
        .is_empty()
      {
        tokio::time::sleep(Duration::from_millis(50)).await;
      }
    })
    .await
    .expect("the failed transport left a live session");
    assert!(has_binding(node, peer).await);
    assert_eq!(member_status(node, peer).await, Some(MemberStatus::Active));
  }

  b.connect(via_a, a_id.clone())
    .await
    .unwrap()
    .wait()
    .await
    .unwrap();
  let listener = b
    .listeners()
    .create(Endpoint::parse("wss://127.0.0.1:0").unwrap())
    .await
    .unwrap()
    .wait()
    .await
    .unwrap();
  tokio::time::timeout(Duration::from_secs(30), async {
    loop {
      if a
        .members()
        .get(b_id.clone())
        .await
        .unwrap()
        .is_some_and(|view| view.endpoints().contains(listener.endpoint()))
        && a.recovery().await.unwrap().is_connected()
      {
        break;
      }
      tokio::time::sleep(Duration::from_millis(50)).await;
    }
  })
  .await
  .expect("the reconnected peer never published its listener");
  let before = a
    .sessions()
    .list(PageSpec::first(8).unwrap())
    .await
    .unwrap();
  assert_eq!(before.items().len(), 1);
  assert_eq!(before.items()[0].peer(), &b_id);

  // Capture even a one-tick outage, then verify the settled pull view.
  let mut changes = a
    .watch::<radiata::RecoveryChanged>(EventOptions::new())
    .unwrap();
  assert_eq!(links.cut(&a_endpoint).await, 1);
  tokio::time::timeout(Duration::from_secs(60), async {
    loop {
      let EventReceive::Item(change) = changes.recv().await.unwrap() else {
        panic!("lost the recovery transition");
      };
      if change.recovery().unreachable_members() == 1 {
        assert!(!change.recovery().is_connected());
        break;
      }
    }
    loop {
      let view = a.recovery().await.unwrap();
      if view.is_connected() {
        assert_eq!(view.unreachable_members(), 0);
        assert_eq!(view.next_attempt_at(), None);
        break;
      }
      tokio::time::sleep(Duration::from_millis(50)).await;
    }
  })
  .await
  .expect("recovery never observed and healed the second outage");
  let after = a
    .sessions()
    .list(PageSpec::first(8).unwrap())
    .await
    .unwrap();
  assert_eq!(after.items().len(), 1);
  assert_ne!(after.items()[0].id(), before.items()[0].id());
  assert_eq!(after.items()[0].peer(), &b_id);
  assert_eq!(after.items()[0].endpoint(), listener.endpoint());
  assert_eq!(a.local_node().await.unwrap().node_id(), &a_id);
  assert_eq!(b.local_node().await.unwrap().node_id(), &b_id);

  a.shutdown().await.unwrap();
  b.shutdown().await.unwrap();
}

/// After the leave and a restart, the store shows no old
/// identity metadata (no cluster, members, trust, or resources) while
/// the replacement identity runs and the old key is provider-deleted.
#[cfg(feature = "redb")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn redb_leave_restart_shows_only_the_replacement() {
  let directory = tempfile::tempdir().unwrap();
  leave_restart_shows_only_the_replacement(radiata::adapters::redb_store(
    directory.path().join("store.redb"),
  ))
  .await;
}

#[cfg(feature = "redb")]
#[tokio::test]
async fn redb_leave_with_58_byte_provider_handle() {
  leave_with_provider_handle(58).await;
}

#[cfg(feature = "redb")]
#[tokio::test]
async fn redb_leave_with_long_provider_handles() {
  // Deletion journals carry the handle in keys and a sealed tombstone.
  // The last identity fits in 64 KiB but the leave intent also needs
  // replacement coordinates, pushing that intent past a single frame.
  for len in [59, 64, 16 * 1024, 60 * 1024, 63_400] {
    leave_with_provider_handle(len).await;
  }
}

#[cfg(feature = "redb")]
async fn leave_with_provider_handle(len: usize) {
  for interrupted in [false, true] {
    let directory = tempfile::tempdir().unwrap();
    let storage = radiata::adapters::redb_store(directory.path().join("store.redb"));
    let keys = Arc::new(LeaveKeys {
      handle_len: Some(len),
      unknown_after_delete: interrupted,
      ..LeaveKeys::default()
    });
    let start = || NodeBuilder::new(storage.clone()).keys(keys.clone()).start();
    let node = start().await.unwrap();
    let former = node.local_node().await.unwrap().node_id().clone();
    let old_key = keys.records.lock().unwrap().keys().next().unwrap().clone();
    assert_eq!(old_key.len(), len);
    common::put_resource_with_retry(&node, || write(1)).await;
    let result = node
      .leave(ReplaceIdentityAndDeleteOldCoreMetadata::new())
      .await
      .unwrap()
      .wait()
      .await;
    let reason = node.wait_for_shutdown().await.unwrap();
    drop(node);

    // When the provider reported Unknown after removing the key, only
    // reconciliation on reopen can finish the interrupted leave.
    let reopened = start()
      .await
      .unwrap_or_else(|error| panic!("leave: {result:?}, reopen: {error:?}"));
    let replacement = reopened.local_node().await.unwrap().node_id().clone();
    assert_ne!(replacement, former);
    if interrupted {
      assert!(result.is_err());
      assert_eq!(
        reason,
        ShutdownReason::Fatal(radiata::ErrorKind::CommitUnknown)
      );
      assert_eq!(
        keys.reconciled_deletes.lock().unwrap().as_slice(),
        std::slice::from_ref(&old_key)
      );
    } else {
      let outcome = result.unwrap();
      assert_eq!(outcome.former_identity(), &former);
      assert_eq!(outcome.replacement_identity(), &replacement);
      assert_eq!(reason, ShutdownReason::ActiveLeave);
    }
    assert_eq!(*keys.deleted.lock().unwrap(), [old_key]);
    assert!(
      reopened
        .resources()
        .get(write(1).name().clone())
        .await
        .unwrap()
        .is_none()
    );
    common::put_resource_with_retry(&reopened, || write(2)).await;
    reopened.shutdown().await.unwrap();

    // Another restart must not replay the wipe over replacement data.
    let again = start().await.unwrap();
    assert_eq!(again.local_node().await.unwrap().node_id(), &replacement);
    assert!(
      again
        .resources()
        .get(write(2).name().clone())
        .await
        .unwrap()
        .is_some()
    );
    assert_eq!(keys.deleted_count(), 1);
    assert_eq!(keys.records.lock().unwrap().len(), 1);
    again.shutdown().await.unwrap();
  }
}

/// A restarted node must passively rejoin connectivity: its persisted
/// descriptors behind trusted bindings seed the recovery plane once, so
/// the node dials its known members without operator action. No listener is
/// opened on the restarted node: the healing is entirely its own outbound
/// dial. Past the reconnect, the lane is the runtime recovery-evidence
/// channel (evidence class `E2e` in the test-support `ProducerKind`
/// taxonomy, which covers real nodes, real TLS transport, and a durable
/// reopen): both ends' public views converge
/// back to reciprocal trust, one descriptor digest per member, and the
/// restarted member observed as `Active` and `Connected`, never a
/// leave.
#[cfg(feature = "redb")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn redb_restarted_node_passively_reconnects() {
  let peer_directory = tempfile::tempdir().unwrap();
  let directory = tempfile::tempdir().unwrap();
  restarted_node_passively_reconnects(
    radiata::adapters::redb_store(peer_directory.path().join("store.redb")),
    radiata::adapters::redb_store(directory.path().join("store.redb")),
  )
  .await;
}

#[cfg(feature = "redb")]
async fn restarted_node_passively_reconnects(
  peer_storage: Arc<dyn StorageFactory>, storage: Arc<dyn StorageFactory>,
) {
  let peer = NodeBuilder::new(peer_storage)
    .keys(Arc::new(LeaveKeys::with_base(600)) as Arc<dyn KeyProvider>)
    .start()
    .await
    .unwrap();
  let peer_endpoint = peer
    .listeners()
    .create(Endpoint::parse("wss://127.0.0.1:0").unwrap())
    .await
    .unwrap()
    .wait()
    .await
    .unwrap()
    .endpoint()
    .clone();

  // The restarting node: durable storage, merges into the peer, then
  // shuts down. Its store keeps the peer's descriptor and binding. The
  // key provider instance is shared across the restart so the scripted
  // keys reproduce the persisted identity.
  let keys: Arc<dyn KeyProvider> = Arc::new(LeaveKeys::with_base(700));
  let node = NodeBuilder::new(Arc::clone(&storage))
    .keys(keys.clone())
    .start()
    .await
    .unwrap();
  common::merge_with_retry(&node, &peer, peer_endpoint.clone()).await;
  let node_id = node.local_node().await.unwrap().node_id().clone();
  let peer_id = peer.local_node().await.unwrap().node_id().clone();

  // The passive reconnect seeds from persisted descriptors, so wait for
  // the peer's descriptor (with its dialable endpoint) to converge into
  // the node's store before shutting down.
  let deadline = std::time::Instant::now() + Duration::from_secs(30);
  loop {
    let converged = node
      .members()
      .get(peer_id.clone())
      .await
      .unwrap()
      .is_some_and(|view| !view.endpoints().is_empty());
    if converged {
      break;
    }
    assert!(
      std::time::Instant::now() < deadline,
      "the peer descriptor never converged into the node's store"
    );
    tokio::time::sleep(Duration::from_millis(100)).await;
  }
  node.shutdown().await.unwrap();

  // Restart on the SAME durable store: no Listen, no join, no connect;
  // the only path back is recovery seeding from the persisted evidence.
  // The storage shutdown barrier covers every execution that could hold
  // the store's lock past the reply, so the
  // restart opens directly with no retry.
  let restarted = NodeBuilder::new(storage.clone())
    .keys(keys.clone())
    .start()
    .await
    .unwrap();
  assert_eq!(
    restarted.local_node().await.unwrap().node_id(),
    &node_id,
    "the restart must resume the persisted identity"
  );

  // The recovery plane seeds the peer from the persisted evidence and
  // dials it; the session forms without any operator action.
  let deadline = std::time::Instant::now() + Duration::from_secs(30);
  loop {
    let reconnected = restarted
      .sessions()
      .list(PageSpec::first(8).unwrap())
      .await
      .unwrap()
      .items()
      .iter()
      .any(|session| session.peer() == &peer_id);
    if reconnected {
      break;
    }
    assert!(
      std::time::Instant::now() < deadline,
      "the restarted node never passively reconnected to its known peer"
    );
    tokio::time::sleep(Duration::from_millis(200)).await;
  }

  // Metadata convergence after the reopen: the recovery-seeded session
  // plus the deterministic anti-entropy rounds must restore BOTH ends'
  // public views of the two-member cluster. The restarted end's views
  // read the reopened durable store, so the agreement is the
  // disk-reopen proof for the metadata plane, complementing the
  // identity-resumption and reconnect proofs above.
  let deadline = std::time::Instant::now() + Duration::from_secs(30);
  loop {
    restarted.sync().await.unwrap();
    peer.sync().await.unwrap();
    if restart_views_agree(&restarted, &peer, &node_id, &peer_id).await {
      break;
    }
    assert!(
      std::time::Instant::now() < deadline,
      "the restarted node's membership never converged after the reopen"
    );
    tokio::time::sleep(Duration::from_millis(100)).await;
  }

  restarted.shutdown().await.unwrap();
  peer.shutdown().await.unwrap();
}

/// Whether both ends' public views of the two-member cluster agree
/// after the reopen: for each member, the two trust pages name one
/// NodeId-to-key binding and the two member views carry the identical
/// descriptor digest; the peer additionally observes the restarted
/// member as `Active` (an unannounced outage is not a leave) and
/// `Connected` (the recovery-seeded session is live in its metadata
/// plane).
#[cfg(feature = "redb")]
async fn restart_views_agree(
  restarted: &NodeHandle, peer: &NodeHandle, restarted_id: &radiata::NodeId,
  peer_id: &radiata::NodeId,
) -> bool {
  for target in [restarted_id, peer_id] {
    let Some(restarted_trust) = trust_view_of(restarted, target).await else {
      return false;
    };
    let Some(peer_trust) = trust_view_of(peer, target).await else {
      return false;
    };
    if restarted_trust.public_key() != peer_trust.public_key() {
      return false;
    }
    let Some(restarted_member) = member_view_of(restarted, target).await else {
      return false;
    };
    let Some(peer_member) = member_view_of(peer, target).await else {
      return false;
    };
    if restarted_member.digest() != peer_member.digest() {
      return false;
    }
    if target == restarted_id
      && (peer_member.status() != radiata::MemberStatus::Active
        || peer_member.connectivity() != radiata::ConnectivityStatus::Connected)
    {
      return false;
    }
  }
  true
}

/// One end's trust binding for `target`, if its trust page holds it.
#[cfg(feature = "redb")]
async fn trust_view_of(
  handle: &NodeHandle, target: &radiata::NodeId,
) -> Option<radiata::TrustedIdentityView> {
  handle
    .trust()
    .list(PageSpec::first(8).unwrap())
    .await
    .unwrap()
    .items()
    .iter()
    .find(|view| view.node_id() == target)
    .cloned()
}

/// One end's member view of `target`, if its reopened store holds it.
#[cfg(feature = "redb")]
async fn member_view_of(
  handle: &NodeHandle, target: &radiata::NodeId,
) -> Option<radiata::MemberView> {
  handle.members().get(target.clone()).await.unwrap()
}

#[cfg(feature = "redb")]
async fn leave_restart_shows_only_the_replacement(storage: Arc<dyn StorageFactory>) {
  let keys = Arc::new(LeaveKeys::default());
  let provider: Arc<dyn KeyProvider> = keys.clone();
  let former_handle_bytes;
  let replacement;
  {
    let handle = NodeBuilder::new(Arc::clone(&storage))
      .keys(provider.clone())
      .start()
      .await
      .unwrap();
    handle
      .listeners()
      .create(Endpoint::parse("wss://127.0.0.1:0").unwrap())
      .await
      .unwrap()
      .wait()
      .await
      .unwrap();
    common::put_resource_with_retry(&handle, || write(2)).await;
    let former = handle.local_node().await.unwrap().node_id().clone();
    former_handle_bytes = former.clone();
    let outcome = handle
      .leave(ReplaceIdentityAndDeleteOldCoreMetadata::new())
      .await
      .unwrap()
      .wait()
      .await
      .unwrap();
    assert_eq!(outcome.former_identity(), &former_handle_bytes);
    replacement = outcome.replacement_identity().clone();
    let reason = handle.wait_for_shutdown().await.unwrap();
    assert_eq!(reason, ShutdownReason::ActiveLeave);
    // The former identity's key passed the custody protocol exactly once.
    assert_eq!(keys.deleted_count(), 1);
  }

  // Restart on the same store: members, trust, and resources are wiped;
  // the replacement identity is born with its own singleton cluster, so
  // the local view resolves to exactly the replacement. The previous
  // node's shutdown reply returned only after the storage execution
  // barrier drained every database-holding execution (commits and
  // snapshots), so the reopen is immediate and
  // un-retried: a `StorageLocked` here is a regression.
  let handle = NodeBuilder::new(Arc::clone(&storage))
    .keys(Arc::clone(&provider))
    .start()
    .await
    .unwrap();
  let local = handle.local_node().await.unwrap();
  assert_eq!(local.node_id(), &replacement);
  assert_ne!(local.node_id(), &former_handle_bytes);
  assert!(
    handle
      .resources()
      .select(
        Selector::parse("radiata.woooo.tech/resources/type").unwrap(),
        PageSpec::first(8).unwrap(),
      )
      .await
      .unwrap()
      .items()
      .is_empty()
  );
  // The member page can carry only the restarted node's own descriptor;
  // the old cluster's members (including the former identity) are gone.
  let members = handle
    .members()
    .list(PageSpec::first(8).unwrap())
    .await
    .unwrap();
  assert!(members.items().len() <= 1, "old membership must be wiped");
  assert!(
    members
      .items()
      .iter()
      .all(|member| member.node_id() == &replacement),
    "only the replacement identity may appear"
  );
  // The trust view reads the single identity-binding family: the wipe
  // removed the old cluster's bindings, leaving at most the restarted
  // node's own born-with-cluster binding.
  let trust = handle
    .trust()
    .list(PageSpec::first(8).unwrap())
    .await
    .unwrap();
  assert!(
    trust.items().len() <= 1,
    "old cluster trust metadata must be wiped"
  );
  assert!(
    trust
      .items()
      .iter()
      .all(|view| view.node_id() == &replacement),
    "only the replacement's own binding may remain"
  );

  // The old identity never returns: the restarted node is exactly the
  // replacement identity's singleton cluster (asserted above).

  handle.shutdown().await.unwrap();
}
