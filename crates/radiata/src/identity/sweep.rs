//! Collect leave records covered by the operator's checkpoint. The record,
//! matching descriptor and exact identity binding retire in one transaction.
//! A pending local leave keeps its journal and former identity for recovery.

use super::{
  leave::{
    LEAVE_NAMESPACE, LeaveRecord, discover_leave_intent_in, leave_key, leave_record_key,
    superseded_key,
  },
  records,
};
use crate::{
  Digest, LabelKey, NodeId, PublicKey, Result, StoreNamespace, StoreOperation, TransactionId,
  api::Entropy,
  membership::store::descriptor_retirement,
  provider::StoreSnapshot,
  storage::{
    MetadataStore, RowEnvelope,
    families::{self, FamilyCleanup},
  },
};

/// Only eligible records count toward the limit, so a fresh prefix never
/// hides a collectible tail.
pub(crate) const TOMBSTONE_GC_BATCH: usize = 64;

struct CollectibleRow {
  /// Pins the entire scanned envelope, including its cleanup policy.
  digest: Digest,
  key: crate::StoreKey,
  /// A superseded proof is local history; its subject is active again.
  retire: Option<(NodeId, PublicKey)>,
}

#[cfg(test)]
pub(crate) async fn collect_checkpoint_watermark(
  store: &MetadataStore, entropy: &dyn Entropy, watermark: i64,
) -> Result<usize> {
  collect_checkpoint_watermark_with_retirements(store, entropy, watermark, |_| {}).await
}

#[cfg(test)]
pub(crate) async fn collect_checkpoint_watermark_with_retirements(
  store: &MetadataStore, entropy: &dyn Entropy, watermark: i64, on_retire: impl FnMut(NodeId),
) -> Result<usize> {
  sweep_checkpoint(store, entropy, watermark, |_| {}, on_retire).await
}

/// Scan before acquiring the writer permit. Report each confirmed
/// retirement immediately: a later error cannot roll back that commit.
pub(crate) async fn sweep_checkpoint(
  store: &MetadataStore, entropy: &dyn Entropy, watermark: i64,
  mut invalidate_origin: impl FnMut(&NodeId), mut on_retire: impl FnMut(NodeId),
) -> Result<usize> {
  let namespace = families::namespace(LEAVE_NAMESPACE)?;
  let rows = collectible_rows(store, &namespace, watermark).await?;
  let _permit = store.write_permit().await?;
  let mut collected = 0;
  for row in rows {
    if collect_row(store, entropy, &namespace, &row, &mut invalidate_origin).await? {
      // Left is keyed by node, even when a replacement descriptor survives.
      if let Some((subject, _)) = row.retire {
        on_retire(subject);
      }
      collected += 1;
    }
  }
  Ok(collected)
}

async fn collectible_rows(
  store: &MetadataStore, namespace: &StoreNamespace, watermark: i64,
) -> Result<Vec<CollectibleRow>> {
  let declared = families::family_policy(namespace)?.cleanup();
  let policy_key = LabelKey::parse(families::CLEANUP_POLICY_LABEL_KEY)?;
  let snapshot = store.snapshot().await?;
  // Exclude recovery evidence from the batch budget. The delete also
  // checks its own snapshot in case an intent appeared after the scan.
  let journal_key = discover_leave_intent_in(snapshot.as_ref())
    .await?
    .map(|(_, intent)| leave_record_key(intent.former_node()));
  let intent = leave_key();
  let mut scan = snapshot.scan(namespace, &[]).await?;
  let mut rows = Vec::new();
  while let Some(entry) = scan.next().await? {
    if *entry.key() == intent || journal_key.as_ref() == Some(entry.key()) {
      continue;
    }
    let envelope = RowEnvelope::decode(entry.value().as_bytes())?;
    let policy = match envelope.labels().get(&policy_key) {
      Some(value) => FamilyCleanup::from_label_value(value.as_str()),
      None => Some(declared),
    };
    // Unknown or reassigned classes stay retained.
    if policy != Some(FamilyCleanup::CheckpointCollected) {
      continue;
    }
    let record = LeaveRecord::decode(envelope.payload())?;
    if record.timestamp_millis() > watermark {
      continue;
    }
    let retire = if entry.key() == &leave_record_key(record.node()) {
      Some((record.node().clone(), record.public_key().clone()))
    } else if entry.key() == &superseded_key(envelope.payload()) {
      None
    } else {
      continue;
    };
    rows.push(CollectibleRow {
      digest: entry.value().digest().clone(),
      key: entry.key().clone(),
      retire,
    });
    if rows.len() >= TOMBSTONE_GC_BATCH {
      break;
    }
  }
  Ok(rows)
}

async fn collect_row(
  store: &MetadataStore, entropy: &dyn Entropy, namespace: &StoreNamespace, row: &CollectibleRow,
  invalidate_origin: impl FnOnce(&NodeId),
) -> Result<bool> {
  let snapshot = store.snapshot().await?;
  let mut operations = vec![StoreOperation::Delete {
    namespace: namespace.clone(),
    key: row.key.clone(),
    expected: row.digest.clone(),
  }];
  if let Some((subject, pinned_key)) = &row.retire {
    // Recheck the scanned leave and its policy before invalidating the origin.
    if snapshot
      .get(namespace, &row.key)
      .await?
      .is_none_or(|value| value.digest() != &row.digest)
    {
      return Ok(false);
    }
    if discover_leave_intent_in(snapshot.as_ref())
      .await?
      .is_some_and(|(_, intent)| intent.former_node() == subject)
    {
      return Ok(false);
    }
    if let Some(retire) = descriptor_retirement(snapshot.as_ref(), subject, pinned_key).await? {
      operations.push(retire);
    }
    if let Some(retire) = pinned_binding_retirement(snapshot.as_ref(), subject, pinned_key).await? {
      operations.push(retire);
    }
  }
  let revision = snapshot.revision().clone();
  drop(snapshot);
  let transaction =
    store.prepare_core_verb_transaction(TransactionId::generate(entropy)?, revision, operations)?;
  // The delete can become visible even if the commit is cancelled or unknown.
  if let Some((subject, _)) = &row.retire {
    invalidate_origin(subject);
  }
  store.commit_sweep_deletes(transaction).await
}

/// Retire only the binding named by this leave. A replacement binding is
/// independent of the record, and corrupt payloads remain for typed readers.
async fn pinned_binding_retirement(
  snapshot: &dyn StoreSnapshot, subject: &NodeId, pinned_key: &PublicKey,
) -> Result<Option<StoreOperation>> {
  let (namespace, key) = records::identity_binding_key(subject)?;
  let Some(binding) = snapshot.get(&namespace, &key).await? else {
    return Ok(None);
  };
  let Ok(decoded) = records::IdentityBinding::decode(&RowEnvelope::open(binding.as_bytes())?)
  else {
    tracing::debug!(subject = %subject, "leave collection skipped undecodable binding");
    return Ok(None);
  };
  if decoded.node() != subject || decoded.public_key() != pinned_key {
    return Ok(None);
  }
  Ok(Some(StoreOperation::Delete {
    namespace,
    key,
    expected: binding.digest().clone(),
  }))
}

#[cfg(test)]
mod tests {
  use std::sync::Arc;

  use super::*;
  use crate::{
    ErrorKind, KeyCreateState, KeyDeleteState, KeyOperationId, StoreExpectation, StoreKey,
    StoreValue,
    identity::{
      cleanup::{CleanupCheckpoint, latest_checkpoint_millis, persist_checkpoint},
      leave::{
        LEAVE_RECORD_DOMAIN, TerminalInstall, is_left, journal_leave, persist_leave_record,
        wipe_namespaces,
      },
      lifecycle::{LocalIdentityContext, ensure_self_binding},
      signature::signature_message,
      testing::{
        CommitFault, FaultingFactory, ScriptedKeys, SequenceEntropy, fresh_reference,
        inject_enveloped_entry, node, open_context, remove_entry, scripted_public_key,
      },
      trust::store::{adopt_binding, trusted_binding, trusted_bindings},
    },
    keys::metadata::{KEY_SEED_NAMESPACE, MetadataKeyStore},
    membership::{
      NodeDescriptor,
      store::{read_descriptor, store_descriptor},
    },
    provider::{KeyProvider as _, StorageFactory},
  };

  async fn open_bound_context(
    factory: &Arc<dyn StorageFactory>,
  ) -> (
    LocalIdentityContext,
    Arc<ScriptedKeys>,
    Arc<SequenceEntropy>,
  ) {
    let keys = ScriptedKeys::full();
    let entropy = Arc::new(SequenceEntropy::default());
    let context = open_context(factory, &keys, &entropy).await.unwrap();
    ensure_self_binding(&context, entropy.as_ref())
      .await
      .unwrap();
    (context, keys, entropy)
  }

  /// Install a locally signed leave with a deterministic removal stamp.
  async fn install_leave(
    context: &LocalIdentityContext, keys: &Arc<ScriptedKeys>, entropy: &dyn Entropy,
    subject: &NodeId, subject_key: &PublicKey, stamp: i64,
  ) -> LeaveRecord {
    adopt_binding(context.store(), entropy, subject, subject_key)
      .await
      .unwrap();
    let identity = context.identity();
    let body =
      LeaveRecord::encode_signed_body(subject, subject_key, identity.node(), stamp).unwrap();
    let signature = keys
      .as_provider()
      .sign(
        identity.handle(),
        &signature_message(LEAVE_RECORD_DOMAIN, &body),
      )
      .await
      .unwrap();
    let record = LeaveRecord::new(
      subject.clone(),
      subject_key.clone(),
      identity.node().clone(),
      stamp,
      signature,
    );
    assert_eq!(
      persist_leave_record(context.store(), entropy, &record)
        .await
        .unwrap(),
      TerminalInstall::Installed
    );
    record
  }

  #[test]
  fn only_leave_records_are_checkpoint_collected() {
    let collected: Vec<_> = families::families()
      .filter(|family| family.policy().cleanup() == FamilyCleanup::CheckpointCollected)
      .map(|family| family.namespace_tag())
      .collect();
    assert_eq!(collected, [LEAVE_NAMESPACE]);
  }

  #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
  async fn checkpoint_forgets_covered_leave_atomically_and_allows_reauthorization() {
    use crate::identity::{
      credential::GenerationId,
      merge::{MergeId, MergeProposal, commit_merge},
    };

    let (_, factory) = fresh_reference();
    let (context, keys, entropy) = open_bound_context(&factory).await;
    let store = context.store();
    let entropy = entropy.as_ref();
    let subject = node(7_800);
    let old = scripted_public_key(78);
    let covered = install_leave(&context, &keys, entropy, &subject, &old, 1_000).await;
    let newer = node(7_801);
    let newer_key = scripted_public_key(80);
    install_leave(&context, &keys, entropy, &newer, &newer_key, 1_001).await;
    persist_checkpoint(
      store,
      entropy,
      &CleanupCheckpoint::new(1_000, context.identity().node().clone()),
    )
    .await
    .unwrap();
    let watermark = latest_checkpoint_millis(store).await.unwrap().unwrap();
    assert_eq!(
      trusted_binding(store, &subject).await.unwrap_err().kind(),
      ErrorKind::NotTrusted
    );
    // Admission may observe either side of the commit, never the old key
    // with its leave already deleted.
    let (collected, ()) = tokio::join!(
      collect_checkpoint_watermark(store, entropy, watermark),
      async {
        for _ in 0..16 {
          assert!(matches!(
            trusted_binding(store, &subject).await.unwrap_err().kind(),
            ErrorKind::NotTrusted | ErrorKind::NotFound
          ));
          tokio::task::yield_now().await;
        }
      }
    );
    assert_eq!(collected.unwrap(), 1);
    assert!(!is_left(store, &subject).await.unwrap());
    assert_eq!(
      trusted_binding(store, &subject).await.unwrap_err().kind(),
      ErrorKind::NotFound
    );
    assert!(is_left(store, &newer).await.unwrap());
    assert_eq!(
      trusted_bindings(store).await.unwrap().get(&newer),
      Some(&newer_key)
    );

    // A fresh grant may authorize even the same key. Replaying the old
    // removal must not turn this new admission back into a departure.
    let rebind = MergeProposal::new(
      subject.clone(),
      old.clone(),
      GenerationId::generate(entropy).unwrap(),
      MergeId::generate(entropy).unwrap(),
    );
    commit_merge(&context, &keys.as_provider(), entropy, &rebind)
      .await
      .unwrap();
    assert_eq!(
      persist_leave_record(store, entropy, &covered)
        .await
        .unwrap(),
      TerminalInstall::Collected
    );
    assert!(!is_left(store, &subject).await.unwrap());
    assert_eq!(trusted_binding(store, &subject).await.unwrap(), old);
  }

  /// Emulate a foreign binary's label: local sealing refuses unknown values.
  async fn relabel_leave(
    store: &MetadataStore, entropy: &dyn Entropy, record: &LeaveRecord, policy: &str,
  ) {
    let namespace = families::namespace(LEAVE_NAMESPACE).unwrap();
    let key = leave_record_key(record.node());
    let snapshot = store.snapshot().await.unwrap();
    let existing = snapshot.get(&namespace, &key).await.unwrap().unwrap();
    let mut encoder = minicbor::Encoder::new(Vec::new());
    encoder.array(7).unwrap();
    encoder
      .str(crate::storage::row::ROW_ENVELOPE_SCHEMA)
      .unwrap();
    encoder.u16(1).unwrap();
    encoder.str(namespace.as_str()).unwrap();
    encoder.bytes(key.as_bytes()).unwrap();
    encoder.array(1).unwrap();
    encoder.array(2).unwrap();
    encoder.str(families::CLEANUP_POLICY_LABEL_KEY).unwrap();
    encoder.str(policy).unwrap();
    encoder.bytes(snapshot.revision().as_bytes()).unwrap();
    encoder.bytes(&record.encode().unwrap()).unwrap();
    let transaction = store
      .prepare_core_verb_transaction(
        TransactionId::generate(entropy).unwrap(),
        snapshot.revision().clone(),
        vec![StoreOperation::Put {
          namespace,
          key,
          expected: StoreExpectation::Exact(existing.digest().clone()),
          value: StoreValue::new(Arc::from(encoder.into_writer().as_slice())),
        }],
      )
      .unwrap();
    assert!(matches!(
      store.commit(transaction).await.unwrap(),
      crate::CommitOutcome::Committed(_)
    ));
  }

  #[tokio::test]
  async fn unknown_or_relabeled_policy_rows_are_never_swept() {
    let (_, factory) = fresh_reference();
    let (context, keys, entropy) = open_bound_context(&factory).await;
    let store = context.store();
    let entropy = entropy.as_ref();
    for (subject, policy) in [
      (node(9_500), "future-class"),
      (node(9_510), "storage-internal"),
    ] {
      let record = install_leave(
        &context,
        &keys,
        entropy,
        &subject,
        &scripted_public_key(9_501),
        1_000,
      )
      .await;
      relabel_leave(store, entropy, &record, policy).await;
    }
    let collected = node(9_520);
    install_leave(
      &context,
      &keys,
      entropy,
      &collected,
      &scripted_public_key(9_501),
      1_000,
    )
    .await;
    // A shared public key does not make the other origins eligible.
    let mut invalidated = Vec::new();
    assert_eq!(
      sweep_checkpoint(
        store,
        entropy,
        5_000,
        |node| invalidated.push(node.clone()),
        |_| {}
      )
      .await
      .unwrap(),
      1
    );
    assert!(is_left(store, &node(9_500)).await.unwrap());
    assert!(is_left(store, &node(9_510)).await.unwrap());
    assert!(!is_left(store, &collected).await.unwrap());
    assert_eq!(invalidated, [collected]);
  }

  #[tokio::test]
  async fn checkpoint_matches_descriptor_and_binding_owners_independently() {
    let (reference, factory) = fresh_reference();
    let (context, keys, entropy) = open_bound_context(&factory).await;
    let entropy = entropy.as_ref();
    let store = context.store();
    let old = scripted_public_key(501);
    let replacement = scripted_public_key(502);
    for (subject, owner, binding) in [
      (node(11), &old, None),
      (node(12), &replacement, Some(&old)),
      (node(13), &old, Some(&replacement)),
    ] {
      let descriptor = NodeDescriptor::new(subject.clone(), owner.clone(), vec![], 1, 1);
      store_descriptor(store, entropy, &descriptor).await.unwrap();
      install_leave(&context, &keys, entropy, &subject, &old, 1_000).await;
      // Model a binding that disappeared or changed before collection.
      let (namespace, key) = records::identity_binding_key(&subject).unwrap();
      match binding {
        Some(current) if current != &old => inject_enveloped_entry(
          &reference,
          &namespace,
          &key,
          records::IdentityBinding::new(subject.clone(), current.clone())
            .encode()
            .unwrap(),
        ),
        None => remove_entry(&reference, &namespace, &key),
        Some(_) => {}
      }
      let mut changed = None;
      let collected =
        collect_checkpoint_watermark_with_retirements(store, entropy, 1_000, |node| {
          assert!(changed.replace(node).is_none());
        })
        .await
        .unwrap();
      assert_eq!(collected, 1);
      assert!(!is_left(store, &subject).await.unwrap());
      assert_eq!(changed.as_ref(), Some(&subject));
      assert_eq!(
        read_descriptor(store, &subject).await.unwrap(),
        (owner != &old).then_some(descriptor)
      );
      assert_eq!(
        trusted_bindings(store).await.unwrap().get(&subject),
        binding.filter(|key| *key != &old)
      );
    }
  }

  #[tokio::test]
  async fn collect_checkpoint_watermark_distinguishes_unknown_from_rejection() {
    for fault in [
      CommitFault::PureConflict,
      CommitFault::PureAborted,
      CommitFault::UnknownApplied,
      CommitFault::UnknownNotApplied,
    ] {
      let (reference, factory) = fresh_reference();
      let (context, keys, entropy) = open_bound_context(&factory).await;
      let entropy = entropy.as_ref();
      let subject = node(9_540);
      let key = scripted_public_key(9_541);
      let descriptor = NodeDescriptor::new(subject.clone(), key.clone(), vec![], 1, 1);
      store_descriptor(context.store(), entropy, &descriptor)
        .await
        .unwrap();
      install_leave(&context, &keys, entropy, &subject, &key, 1_000).await;
      drop(context);

      let faults = FaultingFactory::new(&reference, vec![fault]);
      let store = MetadataStore::open(&faults.as_factory()).await.unwrap();
      let epoch = store.register_epoch();
      let result = collect_checkpoint_watermark_with_retirements(&store, entropy, 5_000, |_| {
        panic!("unconfirmed commit reported a terminal-record retirement");
      })
      .await;
      assert_eq!(faults.committed_ops().len(), 1);
      let applied = fault == CommitFault::UnknownApplied;
      if matches!(fault, CommitFault::PureConflict | CommitFault::PureAborted) {
        assert_eq!(result.unwrap(), 0);
        assert_eq!(store.register_epoch(), epoch);
      } else {
        assert_eq!(result.unwrap_err().kind(), ErrorKind::CommitUnknown);
        assert!(store.is_blocked().unwrap());
        assert!(store.write_permit().await.is_err());
        let changes = store.dirty_namespaces_since(epoch);
        for namespace in [
          families::namespace(LEAVE_NAMESPACE).unwrap(),
          families::namespace(records::IDENTITY_BINDING_NAMESPACE).unwrap(),
          crate::membership::descriptor_namespace().unwrap(),
        ] {
          assert!(changes.namespaces.contains(&namespace));
        }
      }
      drop(store);
      let store = MetadataStore::open(&faults.as_factory()).await.unwrap();
      assert_eq!(is_left(&store, &subject).await.unwrap(), !applied);
      assert_eq!(
        read_descriptor(&store, &subject).await.unwrap(),
        (!applied).then_some(descriptor)
      );
      let bindings = trusted_bindings(&store).await.unwrap();
      assert_eq!(bindings.get(&subject), (!applied).then_some(&key));
      let collected = collect_checkpoint_watermark(&store, entropy, 5_000)
        .await
        .unwrap();
      assert_eq!(collected, usize::from(!applied));
      assert_eq!(faults.committed_ops().len(), 1 + collected);
    }
  }

  #[tokio::test]
  async fn collect_checkpoint_watermark_reports_retirement_before_a_later_error() {
    let (reference, factory) = fresh_reference();
    let (context, keys, entropy) = open_bound_context(&factory).await;
    let entropy = entropy.as_ref();
    for subject in [node(11), node(12)] {
      let key = scripted_public_key(501);
      let descriptor = NodeDescriptor::new(subject.clone(), key.clone(), vec![], 1, 1);
      store_descriptor(context.store(), entropy, &descriptor)
        .await
        .unwrap();
      install_leave(&context, &keys, entropy, &subject, &key, 1_000).await;
    }
    drop(context);

    let faults = FaultingFactory::new(
      &reference,
      vec![CommitFault::Pass, CommitFault::UnknownNotApplied],
    );
    let store = MetadataStore::open(&faults.as_factory()).await.unwrap();
    let mut retired = Vec::new();
    let result = collect_checkpoint_watermark_with_retirements(&store, entropy, 1_000, |node| {
      retired.push(node);
    })
    .await;
    assert_eq!(result.unwrap_err().kind(), ErrorKind::CommitUnknown);
    assert_eq!(retired.len(), 1);
    assert!(store.is_blocked().unwrap());
    drop(store);
    let store = MetadataStore::open(&factory).await.unwrap();
    for subject in [node(11), node(12)] {
      let descriptor = read_descriptor(&store, &subject).await.unwrap();
      assert_eq!(descriptor.is_none(), retired.contains(&subject));
    }
  }

  #[tokio::test]
  async fn pending_leave_after_scan_protects_the_journal_and_binding() {
    let (_, factory) = fresh_reference();
    let (context, keys, entropy) = open_bound_context(&factory).await;
    let entropy = entropy.as_ref();
    let store = context.store();
    let subject = context.identity().node();
    let key = context.identity().public_key();
    let descriptor = NodeDescriptor::new(subject.clone(), key.clone(), vec![], 1, 1);
    store_descriptor(store, entropy, &descriptor).await.unwrap();
    install_leave(&context, &keys, entropy, subject, key, 1_000).await;
    let namespace = families::namespace(LEAVE_NAMESPACE).unwrap();
    let rows = collectible_rows(store, &namespace, 1_000).await.unwrap();
    assert_eq!(rows.len(), 1);

    // The intent arrives between the scan and the delete's writer permit.
    journal_leave(&context, &keys.as_provider(), entropy)
      .await
      .unwrap();
    let _permit = store.write_permit().await.unwrap();
    assert!(
      !collect_row(store, entropy, &namespace, &rows[0], |_| panic!(
        "pending leave invalidated"
      ))
      .await
      .unwrap()
    );
    assert!(is_left(store, subject).await.unwrap());
    assert_eq!(
      read_descriptor(store, subject).await.unwrap(),
      Some(descriptor)
    );
    assert_eq!(
      trusted_bindings(store).await.unwrap().get(subject),
      Some(key)
    );
  }

  #[tokio::test]
  async fn relabel_after_scan_preserves_the_leave_and_its_binding() {
    let (_, factory) = fresh_reference();
    let (context, keys, entropy) = open_bound_context(&factory).await;
    let entropy = entropy.as_ref();
    let store = context.store();
    let subject = node(9_530);
    let key = scripted_public_key(9_531);
    let descriptor = NodeDescriptor::new(subject.clone(), key.clone(), vec![], 1, 1);
    store_descriptor(store, entropy, &descriptor).await.unwrap();
    let record = install_leave(&context, &keys, entropy, &subject, &key, 1_000).await;
    let namespace = families::namespace(LEAVE_NAMESPACE).unwrap();
    let rows = collectible_rows(store, &namespace, 5_000).await.unwrap();
    assert_eq!(rows.len(), 1);
    relabel_leave(store, entropy, &record, "storage-internal").await;
    let _permit = store.write_permit().await.unwrap();
    assert!(
      !collect_row(store, entropy, &namespace, &rows[0], |_| panic!(
        "relabeled leave invalidated"
      ))
      .await
      .unwrap()
    );
    assert!(is_left(store, &subject).await.unwrap());
    assert_eq!(
      read_descriptor(store, &subject).await.unwrap(),
      Some(descriptor)
    );
    assert_eq!(
      trusted_bindings(store).await.unwrap().get(&subject),
      Some(&key)
    );
  }

  #[tokio::test]
  async fn provider_seed_rows_are_swept_only_by_the_provider_flow() {
    use crate::StoreRequirements;

    let (_, factory) = fresh_reference();
    let operation = KeyOperationId::parse("keyop-000000000000000000001").unwrap();
    let handle = {
      let storage: Arc<dyn crate::provider::Storage> = factory
        .open(StoreRequirements::metadata())
        .await
        .unwrap()
        .into();
      let seed_store = MetadataKeyStore::new(storage);
      match seed_store
        .create(&operation, crate::SignatureAlgorithmId::ml_dsa_65())
        .await
        .unwrap()
      {
        KeyCreateState::Present(created) => created.handle().clone(),
        other => panic!("expected a created seed, got {other:?}"),
      }
    };

    {
      let (context, keys, entropy) = open_bound_context(&factory).await;
      let store = context.store();
      let entropy = entropy.as_ref();
      install_leave(
        &context,
        &keys,
        entropy,
        &node(9_600),
        &scripted_public_key(9_601),
        1_000,
      )
      .await;
      assert_eq!(
        collect_checkpoint_watermark(store, entropy, 5_000)
          .await
          .unwrap(),
        1
      );
      let seed_namespace = families::namespace(KEY_SEED_NAMESPACE).unwrap();
      let seed_key = StoreKey::new(handle.expose_provider_handle().into());
      assert!(
        store
          .snapshot()
          .await
          .unwrap()
          .get(&seed_namespace, &seed_key)
          .await
          .unwrap()
          .is_some()
      );
      assert!(!wipe_namespaces().contains(&KEY_SEED_NAMESPACE));
    }

    let storage: Arc<dyn crate::provider::Storage> = factory
      .open(StoreRequirements::metadata())
      .await
      .unwrap()
      .into();
    let seed_store = MetadataKeyStore::new(storage);
    assert_eq!(
      seed_store
        .reconcile_delete(&operation, &handle)
        .await
        .unwrap(),
      KeyDeleteState::Present
    );
    assert_eq!(
      seed_store.delete(&operation, &handle).await.unwrap(),
      KeyDeleteState::Present
    );
    assert_eq!(
      seed_store
        .reconcile_delete(&operation, &handle)
        .await
        .unwrap(),
      KeyDeleteState::Absent
    );
  }
}
