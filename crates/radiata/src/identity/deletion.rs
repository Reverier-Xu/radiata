//! Key deletion intents over atomic metadata storage.
//!
//! Deletion first installs a target-bound `KeyDeletionIntent` after a fresh
//! snapshot proves no committed generation references the handle. The intent
//! makes every later transaction that would add a reference conflict (the
//! identity finalization path refuses handles with an intent or tombstone).
//! The provider then deletes under the intent's durable operation ID and the
//! outcome reconciles idempotently. Once the key is provably absent, one
//! atomic transaction replaces the intent with a `KeyDeleted` tombstone. A
//! handle is never reused and a referenced handle is never deleted.

use std::sync::Arc;

use super::{
  lifecycle::{discover_local_identity, discovery_corrupt},
  records::{KeyDeleted, KeyDeletionIntent, key_deleted_key, key_deletion_intent_key},
};
use crate::{
  Error, KeyDeleteState, KeyHandle, KeyOperationId, LabelSet, ProviderErrorContext,
  ProviderErrorKind, Result, StoreExpectation, StoreOperation, StoreValue, TransactionId,
  api::Entropy,
  provider::{KeyProvider, commit_verdict},
  storage::{MetadataStore, RowEnvelope, WriterPermit},
};

/// Deletes one unreferenced provider handle with exact crash recovery.
///
/// The provider delete is driven under the key's own create `operation`:
/// the built-in key stores validate that pairing (the handle names that
/// operation), so a freshly generated id would be rejected as an input
/// error and the key would never leave the provider.
///
/// The call is idempotent: replaying after success performs no provider or
/// storage mutation. A handle referenced by the local identity conflicts
/// without any mutation. A key provider `Unknown` leaves the intent for
/// `reconcile_delete`. An uncertain storage commit requires reopening the
/// store.
///
/// Runs inside the caller's writer section (the leave pipeline holds it
/// across its whole phase sequence) and receives the permit; the
/// section's inner steps share it.
pub(crate) async fn delete_unreferenced_key(
  _permit: &WriterPermit<'_>, store: &MetadataStore, keys: &Arc<dyn KeyProvider>,
  entropy: &dyn Entropy, operation: &KeyOperationId, handle: &KeyHandle,
) -> Result<()> {
  let intent = KeyDeletionIntent::new(operation.clone(), handle.clone());
  let snapshot = store.snapshot().await?;
  let (deleted_namespace, deleted_key) = key_deleted_key(handle)?;
  let (intent_namespace, intent_key) = key_deletion_intent_key(handle)?;
  let existing = snapshot.get(&intent_namespace, &intent_key).await?;
  if let Some(value) = snapshot.get(&deleted_namespace, &deleted_key).await? {
    if existing.is_some() {
      return Err(discovery_corrupt());
    }
    return verify_tombstone(&value, &KeyDeleted::new(operation.clone(), handle.clone()));
  }
  let local_identity = discover_local_identity(snapshot.as_ref()).await?;
  if let Some((_, identity)) = &local_identity
    && identity.handle() == handle
  {
    return Err(Error::conflict("referenced key handle"));
  }
  let (stored_intent, resumed) = match existing {
    Some(stored) => {
      drop(snapshot);
      let decoded = KeyDeletionIntent::decode(
        &RowEnvelope::open(stored.as_bytes()).map_err(|_| discovery_corrupt())?,
      )
      .map_err(|_| discovery_corrupt())?;
      if decoded != intent {
        return Err(discovery_corrupt());
      }
      (stored, true)
    }
    None => {
      let value = RowEnvelope::seal(
        &intent_namespace,
        &intent_key,
        snapshot.revision(),
        &LabelSet::new(),
        Arc::from(intent.encode()?),
      )?;
      // Transactional guard: pin the exact local-identity record this
      // snapshot proved unreferenced, so a concurrent finalization that
      // changes it aborts the intent install.
      let caller_operations = intent.install_caller_operations(
        local_identity
          .as_ref()
          .map(|(stored_identity, _)| stored_identity),
        &value,
      )?;
      let prepared = store.prepare_core_verb_transaction(
        TransactionId::generate(entropy)?,
        snapshot.revision().clone(),
        caller_operations,
      )?;
      drop(snapshot);
      commit_verdict(store.commit(prepared).await?, "key deletion intent")?;
      (value, false)
    }
  };
  delete_provider_step(store, keys, entropy, &stored_intent, &intent, resumed).await
}

/// Drives the provider delete/reconcile step and the tombstone finalization
/// for an installed deletion intent, still inside the caller's writer
/// section.
async fn delete_provider_step(
  store: &MetadataStore, keys: &Arc<dyn KeyProvider>, entropy: &dyn Entropy,
  stored_intent: &StoreValue, intent: &KeyDeletionIntent, resumed: bool,
) -> Result<()> {
  let outcome = if resumed {
    keys
      .reconcile_delete(intent.operation(), intent.handle())
      .await?
  } else {
    keys.delete(intent.operation(), intent.handle()).await?
  };
  match outcome {
    // The reconcile reports the removal did not land: issue one fresh
    // delete under the same durable operation id.
    KeyDeleteState::Present if resumed => {
      match keys.delete(intent.operation(), intent.handle()).await? {
        KeyDeleteState::Absent | KeyDeleteState::Present => {}
        KeyDeleteState::Unknown => {
          return Err(Error::provider(
            ProviderErrorKind::CommitUnknown,
            ProviderErrorContext::KeyDelete,
          ));
        }
      }
    }
    // The post-state rule: `Absent` (nothing to remove) and `Present`
    // (existed and was deleted by this call) both prove the key left the
    // provider, and the intent finalizes into the tombstone either way.
    KeyDeleteState::Absent | KeyDeleteState::Present => {}
    KeyDeleteState::Unknown => {
      return Err(Error::provider(
        ProviderErrorKind::CommitUnknown,
        ProviderErrorContext::KeyDelete,
      ));
    }
  }

  let snapshot = store.snapshot().await?;
  let (intent_namespace, intent_key) = key_deletion_intent_key(intent.handle())?;
  let current = snapshot
    .get(&intent_namespace, &intent_key)
    .await?
    .ok_or_else(discovery_corrupt)?;
  if current.digest() != stored_intent.digest() {
    return Err(discovery_corrupt());
  }
  let tombstone = KeyDeleted::new(intent.operation().clone(), intent.handle().clone());
  let (deleted_namespace, deleted_key) = key_deleted_key(tombstone.handle())?;
  let prepared = store.prepare_core_verb_transaction(
    TransactionId::generate(entropy)?,
    snapshot.revision().clone(),
    vec![
      StoreOperation::Delete {
        namespace: intent_namespace,
        key: intent_key,
        expected: current.digest().clone(),
      },
      StoreOperation::Put {
        namespace: deleted_namespace.clone(),
        key: deleted_key.clone(),
        expected: StoreExpectation::Absent,
        value: RowEnvelope::seal(
          &deleted_namespace,
          &deleted_key,
          snapshot.revision(),
          &LabelSet::new(),
          Arc::from(tombstone.encode()?),
        )?,
      },
    ],
  )?;
  drop(snapshot);
  commit_verdict(store.commit(prepared).await?, "key deletion tombstone")
}

fn verify_tombstone(value: &StoreValue, tombstone: &KeyDeleted) -> Result<()> {
  let stored =
    KeyDeleted::decode(&RowEnvelope::open(value.as_bytes()).map_err(|_| discovery_corrupt())?)
      .map_err(|_| discovery_corrupt())?;
  if &stored != tombstone {
    return Err(discovery_corrupt());
  }
  Ok(())
}

/// Test entry point: the deletion section is inner to the leave flow, so
/// the test owns the writer permit that flow would hold and passes it in.
#[cfg(test)]
async fn delete_under_permit(
  store: &crate::storage::MetadataStore, keys: &Arc<dyn KeyProvider>, entropy: &dyn Entropy,
  operation: &KeyOperationId, handle: &KeyHandle,
) -> Result<()> {
  let permit = store.write_permit().await?;
  delete_unreferenced_key(&permit, store, keys, entropy, operation, handle).await
}

#[cfg(test)]
mod tests {
  use std::sync::Arc;

  use tokio::sync::Notify;

  use super::delete_under_permit;
  use crate::{
    ErrorKind, KeyOperationId,
    identity::{
      lifecycle::LocalIdentityContext,
      records::{
        KeyDeleted, KeyDeletionIntent, key_deleted_key, key_deletion_intent_key, local_identity_key,
      },
      testing::{
        CommitFault, DeleteScript, FaultingFactory, KeyCall, ScriptedKeys, SequenceEntropy,
        commit_calls, entry, fresh_reference, inject_enveloped_entry, open_context,
      },
    },
    provider::KeyProvider,
  };

  struct Fixture {
    reference: Arc<crate::storage::contract::ReferenceFactory>,
    keys: Arc<ScriptedKeys>,
    entropy: Arc<SequenceEntropy>,
    context: LocalIdentityContext,
  }

  async fn fixture() -> Fixture {
    let (reference, factory) = fresh_reference();
    let keys = ScriptedKeys::full();
    let entropy = Arc::new(SequenceEntropy::default());
    let context = open_context(&factory, &keys, &entropy).await.unwrap();
    Fixture {
      reference,
      keys,
      entropy,
      context,
    }
  }

  fn detached_pair(fixture: &Fixture, index: u64) -> (KeyOperationId, crate::KeyHandle) {
    let operation = KeyOperationId::parse(&format!("keyop-{:021}", 10_000 + index)).unwrap();
    let handle = fixture.keys.create_detached(&operation).handle().clone();
    (operation, handle)
  }

  fn tombstone_present(
    reference: &Arc<crate::storage::contract::ReferenceFactory>, handle: &crate::KeyHandle,
  ) -> bool {
    let (namespace, key) = key_deleted_key(handle).unwrap();
    entry(reference, &namespace, &key).is_some()
  }

  fn intent_present(
    reference: &Arc<crate::storage::contract::ReferenceFactory>, handle: &crate::KeyHandle,
  ) -> bool {
    let (namespace, key) = key_deletion_intent_key(handle).unwrap();
    entry(reference, &namespace, &key).is_some()
  }

  #[tokio::test]
  async fn key_intent_delete_unreferenced_handle_installs_tombstone_atomically() {
    let fixture = fixture().await;
    let (operation, handle) = detached_pair(&fixture, 1);
    assert!(fixture.keys.has_handle(&handle));

    delete_under_permit(
      fixture.context.store(),
      &fixture.keys.as_provider(),
      fixture.entropy.as_ref(),
      &operation,
      &handle,
    )
    .await
    .unwrap();

    assert!(!fixture.keys.has_handle(&handle));
    assert!(!intent_present(&fixture.reference, &handle));
    assert!(tombstone_present(&fixture.reference, &handle));
    assert_never_deleted_partially(&fixture.keys);

    // Idempotent replay performs no mutation.
    let commits_before = commit_calls(&fixture.reference);
    let calls_before = fixture.keys.all_calls().len();
    delete_under_permit(
      fixture.context.store(),
      &fixture.keys.as_provider(),
      fixture.entropy.as_ref(),
      &operation,
      &handle,
    )
    .await
    .unwrap();
    assert_eq!(commit_calls(&fixture.reference), commits_before);
    assert_eq!(fixture.keys.all_calls().len(), calls_before);
  }

  #[tokio::test]
  async fn key_intent_referenced_local_identity_handle_is_never_deleted() {
    let fixture = fixture().await;
    let identity = fixture.context.identity();
    let operation = identity.operation().clone();
    let handle = identity.handle().clone();
    let commits_before = commit_calls(&fixture.reference);
    let calls_before = fixture.keys.all_calls().len();

    let error = delete_under_permit(
      fixture.context.store(),
      &fixture.keys.as_provider(),
      fixture.entropy.as_ref(),
      &operation,
      &handle,
    )
    .await
    .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Conflict);
    assert_eq!(commit_calls(&fixture.reference), commits_before);
    assert_eq!(fixture.keys.all_calls().len(), calls_before);
    assert!(fixture.keys.has_handle(&handle));
    assert!(!intent_present(&fixture.reference, &handle));
    assert!(!tombstone_present(&fixture.reference, &handle));
  }

  #[tokio::test]
  async fn key_intent_unknown_delete_reconciles_idempotently() {
    let fixture = fixture().await;
    let (operation, handle) = detached_pair(&fixture, 3);
    fixture.keys.push_delete_script(DeleteScript::Unknown);

    let error = delete_under_permit(
      fixture.context.store(),
      &fixture.keys.as_provider(),
      fixture.entropy.as_ref(),
      &operation,
      &handle,
    )
    .await
    .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::CommitUnknown);
    assert!(intent_present(&fixture.reference, &handle));
    assert!(fixture.keys.has_handle(&handle));

    // Resume: reconcile_delete reports the handle still present, one delete
    // under the same operation completes, and the tombstone commits.
    delete_under_permit(
      fixture.context.store(),
      &fixture.keys.as_provider(),
      fixture.entropy.as_ref(),
      &operation,
      &handle,
    )
    .await
    .unwrap();
    assert!(tombstone_present(&fixture.reference, &handle));
    assert!(!fixture.keys.has_handle(&handle));
    assert!(!intent_present(&fixture.reference, &handle));
    assert!(fixture.keys.all_calls().ends_with(&[
      KeyCall::Delete,
      KeyCall::ReconcileDelete,
      KeyCall::Delete
    ]));
  }

  #[tokio::test]
  async fn key_intent_recovery_rejects_another_operation_before_provider_calls() {
    for tombstone in [false, true] {
      let fixture = fixture().await;
      let (operation, handle) = detached_pair(&fixture, 8);
      let other = fixture.context.identity().operation().clone();
      let ((namespace, key), payload) = if tombstone {
        (
          key_deleted_key(&handle).unwrap(),
          KeyDeleted::new(other, handle.clone()).encode().unwrap(),
        )
      } else {
        (
          key_deletion_intent_key(&handle).unwrap(),
          KeyDeletionIntent::new(other, handle.clone())
            .encode()
            .unwrap(),
        )
      };
      inject_enveloped_entry(&fixture.reference, &namespace, &key, payload);
      let commits_before = commit_calls(&fixture.reference);
      let calls_before = fixture.keys.all_calls();
      let error = delete_under_permit(
        fixture.context.store(),
        &fixture.keys.as_provider(),
        fixture.entropy.as_ref(),
        &operation,
        &handle,
      )
      .await
      .unwrap_err();
      assert_eq!(error.kind(), ErrorKind::StorageCorrupt);
      assert_eq!(commit_calls(&fixture.reference), commits_before);
      assert_eq!(fixture.keys.all_calls(), calls_before);
      assert!(fixture.keys.has_handle(&handle));
    }
  }

  #[tokio::test]
  async fn key_intent_storage_faults_recover_exactly() {
    for (at_intent, fault) in [
      (true, CommitFault::PureAborted),
      (true, CommitFault::PureConflict),
      (false, CommitFault::PureAborted),
      (false, CommitFault::PureConflict),
      (true, CommitFault::UnknownApplied),
      (true, CommitFault::UnknownNotApplied),
      (false, CommitFault::UnknownApplied),
      (false, CommitFault::UnknownNotApplied),
    ] {
      let (reference, factory) = fresh_reference();
      let faulting = FaultingFactory::new(&reference, vec![]);
      let keys = ScriptedKeys::full();
      let entropy = Arc::new(SequenceEntropy::default());
      let context = open_context(&faulting.as_factory(), &keys, &entropy)
        .await
        .unwrap();
      let operation = KeyOperationId::parse("keyop-000000000000000000099").unwrap();
      let handle = keys.create_detached(&operation).handle().clone();
      if !at_intent {
        faulting.push_commit_fault(CommitFault::Pass);
      }
      faulting.push_commit_fault(fault);
      let attempts = faulting.committed_ops().len();
      let error = delete_under_permit(
        context.store(),
        &keys.as_provider(),
        entropy.as_ref(),
        &operation,
        &handle,
      )
      .await
      .unwrap_err();
      let rejected = matches!(fault, CommitFault::PureAborted | CommitFault::PureConflict);
      assert_eq!(
        faulting.committed_ops().len() - attempts,
        if at_intent { 1 } else { 2 }
      );
      assert_eq!(context.store().is_blocked().unwrap(), !rejected);
      if rejected {
        assert_eq!(error.kind(), ErrorKind::Conflict);
      } else {
        assert_eq!(error.kind(), ErrorKind::CommitUnknown);
        assert_eq!(error.context(), "storage commit");
      }
      let applied = fault == CommitFault::UnknownApplied;
      let intent_survives = if at_intent { applied } else { !applied };
      assert_eq!(intent_present(&reference, &handle), intent_survives);
      assert_eq!(
        tombstone_present(&reference, &handle),
        !at_intent && applied
      );
      assert_eq!(keys.has_handle(&handle), at_intent);
      if !rejected {
        let calls_before = keys.all_calls();
        let attempts_before = faulting.committed_ops().len();
        delete_under_permit(
          context.store(),
          &keys.as_provider(),
          entropy.as_ref(),
          &operation,
          &handle,
        )
        .await
        .unwrap_err();
        assert_eq!(keys.all_calls(), calls_before);
        assert_eq!(faulting.committed_ops().len(), attempts_before);
      }
      drop(context);

      let reopened = open_context(&factory, &keys, &entropy).await.unwrap();
      delete_under_permit(
        reopened.store(),
        &keys.as_provider(),
        entropy.as_ref(),
        &operation,
        &handle,
      )
      .await
      .unwrap();
      assert!(tombstone_present(&reference, &handle));
      assert!(!intent_present(&reference, &handle));
      assert!(!keys.has_handle(&handle));
      assert!(keys.has_handle(reopened.identity().handle()));
      assert_never_deleted_partially(&keys);
      let reconciles = keys
        .all_calls()
        .iter()
        .filter(|call| matches!(call, KeyCall::ReconcileDelete))
        .count();
      assert_eq!(reconciles, usize::from(intent_survives));
    }
  }

  #[tokio::test]
  async fn key_intent_cancelled_tombstone_commit_recovers_after_reopen() {
    let (reference, factory) = fresh_reference();
    let faulting = FaultingFactory::new(&reference, vec![]);
    let keys = ScriptedKeys::full();
    let entropy = Arc::new(SequenceEntropy::default());
    let context = open_context(&faulting.as_factory(), &keys, &entropy)
      .await
      .unwrap();
    let operation = KeyOperationId::parse("keyop-000000000000000000098").unwrap();
    let handle = keys.create_detached(&operation).handle().clone();

    faulting.push_commit_fault(CommitFault::Pass);
    faulting.push_commit_fault(CommitFault::HangApplied);
    faulting.pad_hooks(1);
    let committing = Arc::new(Notify::new());
    {
      let committing = Arc::clone(&committing);
      faulting.push_hook(Box::new(move || committing.notify_one()));
    }
    let provider = keys.as_provider();
    tokio::select! {
      result = delete_under_permit(context.store(), &provider, entropy.as_ref(), &operation, &handle) => {
        panic!("expected suspended tombstone commit, got {result:?}");
      }
      () = committing.notified() => {}
    }
    assert!(context.store().is_blocked().unwrap());
    assert!(tombstone_present(&reference, &handle));
    assert!(!intent_present(&reference, &handle));
    drop(context);

    let context = open_context(&factory, &keys, &entropy).await.unwrap();
    let calls_before = keys.all_calls();
    let commits_before = commit_calls(&reference);
    delete_under_permit(
      context.store(),
      &keys.as_provider(),
      entropy.as_ref(),
      &operation,
      &handle,
    )
    .await
    .unwrap();
    assert!(tombstone_present(&reference, &handle));
    assert_eq!(keys.all_calls(), calls_before);
    assert_eq!(commit_calls(&reference), commits_before);
  }

  #[tokio::test]
  async fn key_intent_deletion_records_block_identity_reference_reuse() {
    for inject_tombstone in [false, true] {
      let (reference, factory) = fresh_reference();
      let keys = ScriptedKeys::full();
      let entropy = Arc::new(SequenceEntropy::default());
      let expected_handle = {
        // ScriptedKeys allocates scripted-handle-0 for the first operation.
        crate::KeyHandle::from_provider_bytes(Arc::from(b"scripted-handle-0".as_slice())).unwrap()
      };
      if inject_tombstone {
        let (namespace, key) = key_deleted_key(&expected_handle).unwrap();
        let tombstone = KeyDeleted::new(
          KeyOperationId::parse("keyop-000000000000000000002").unwrap(),
          expected_handle.clone(),
        );
        inject_enveloped_entry(&reference, &namespace, &key, tombstone.encode().unwrap());
      } else {
        let (namespace, key) = key_deletion_intent_key(&expected_handle).unwrap();
        let intent = KeyDeletionIntent::new(
          KeyOperationId::parse("keyop-000000000000000000002").unwrap(),
          expected_handle.clone(),
        );
        inject_enveloped_entry(&reference, &namespace, &key, intent.encode().unwrap());
      }

      let error = open_context(&factory, &keys, &entropy).await.unwrap_err();
      assert_eq!(
        error.kind(),
        ErrorKind::Conflict,
        "tombstone={inject_tombstone}"
      );
      assert!(fixtureless_local_identity_absent(&reference));
    }
  }

  fn fixtureless_local_identity_absent(
    reference: &Arc<crate::storage::contract::ReferenceFactory>,
  ) -> bool {
    let (namespace, key) = local_identity_key().unwrap();
    entry(reference, &namespace, &key).is_none()
  }

  fn assert_never_deleted_partially(keys: &ScriptedKeys) {
    // The deletion protocol must drive exactly one Delete per handle; no
    // identity lifecycle call may ever issue one implicitly beyond the
    // explicit deletions above.
    let deletes = keys
      .all_calls()
      .into_iter()
      .filter(|call| matches!(call, KeyCall::Delete))
      .count();
    assert_eq!(deletes, 1);
  }

  #[tokio::test]
  async fn key_intent_real_file_provider_delete_pairs_with_the_create_operation() {
    // The built-in file key store validates the delete pairing against
    // the key's create operation. This pins the regression where the
    // deletion intent drove the provider delete under a freshly
    // generated operation id: the provider rejected it as an input error
    // and the former identity key never left the provider.
    let (reference, factory) = fresh_reference();
    let directory = tempfile::tempdir().unwrap();
    let keys: Arc<dyn KeyProvider> = Arc::new(crate::keys::file::FileKeyStore::new(
      directory.path().to_path_buf(),
    ));
    let entropy = Arc::new(SequenceEntropy::default());
    let context =
      crate::identity::lifecycle::open_local_identity(&factory, Some(&keys), entropy.as_ref())
        .await
        .unwrap();

    // A detached key created through the real provider, deleted the way
    // the leave pipeline deletes the former identity key: under the
    // create operation the intent carries.
    let operation = KeyOperationId::parse("keyop-000000000000000000077").unwrap();
    let handle = match keys
      .create(&operation, crate::SignatureAlgorithmId::ml_dsa_65())
      .await
      .unwrap()
    {
      crate::KeyCreateState::Present(created) => created.handle().clone(),
      state => panic!("unexpected create state: {state:?}"),
    };

    delete_under_permit(
      context.store(),
      &keys,
      entropy.as_ref(),
      &operation,
      &handle,
    )
    .await
    .unwrap();
    assert!(!intent_present(&reference, &handle));
    assert!(tombstone_present(&reference, &handle));
    assert_eq!(
      keys.reconcile_delete(&operation, &handle).await.unwrap(),
      crate::KeyDeleteState::Absent
    );
  }
}

#[cfg(test)]
mod guard_tests {
  use std::sync::Arc;

  use super::*;
  use crate::{
    StoreOperation,
    identity::{
      records::{key_deleted_namespace, key_deletion_intent_namespace, local_identity_key},
      testing::{FaultingFactory, ScriptedKeys, SequenceEntropy, fresh_reference, open_context},
    },
  };

  #[tokio::test]
  async fn key_intent_install_transaction_pins_local_identity_digest() {
    let (reference, _factory) = fresh_reference();
    let faulting = FaultingFactory::new(&reference, vec![]);
    let keys = ScriptedKeys::full();
    let entropy = Arc::new(SequenceEntropy::default());
    let context = open_context(&faulting.as_factory(), &keys, &entropy)
      .await
      .unwrap();
    let commits_before = faulting.committed_ops().len();
    let operation = KeyOperationId::parse("keyop-000000000000000000055").unwrap();
    let handle = keys.create_detached(&operation).handle().clone();

    delete_under_permit(
      context.store(),
      &keys.as_provider(),
      entropy.as_ref(),
      &operation,
      &handle,
    )
    .await
    .unwrap();

    let committed = faulting.committed_ops();
    let [install, finalize] = &committed[commits_before..] else {
      panic!("expected only intent installation and tombstone finalization");
    };
    let (local_namespace, local_key) = local_identity_key().unwrap();
    assert!(
      install.iter().any(|operation| {
        matches!(
          operation,
          StoreOperation::Check {
            namespace,
            key,
            expected: StoreExpectation::Exact(_),
          } if namespace == &local_namespace && key == &local_key
        )
      }),
      "intent install must pin the exact local identity record"
    );
    let (intent_namespace, intent_key) = key_deletion_intent_key(&handle).unwrap();
    let (deleted_namespace, deleted_key) = key_deleted_key(&handle).unwrap();
    let installed = install
      .iter()
      .find_map(|op| match op {
        StoreOperation::Put {
          namespace,
          key,
          expected: StoreExpectation::Absent,
          value,
        } if namespace == &intent_namespace && key == &intent_key => Some(value),
        _ => None,
      })
      .unwrap();
    assert!(matches!(finalize.as_slice(), [
      StoreOperation::Delete { namespace, key, expected },
      StoreOperation::Put { namespace: target, key: target_key, expected: StoreExpectation::Absent, .. },
    ] if namespace == &intent_namespace && key == &intent_key && expected == installed.digest()
      && target == &deleted_namespace && target_key == &deleted_key));
  }

  #[tokio::test]
  async fn key_intent_finalize_transaction_checks_deletion_namespaces_absent() {
    let (reference, _factory) = fresh_reference();
    let faulting = FaultingFactory::new(&reference, vec![]);
    let keys = ScriptedKeys::full();
    let entropy = Arc::new(SequenceEntropy::default());
    open_context(&faulting.as_factory(), &keys, &entropy)
      .await
      .unwrap();

    let committed = faulting.committed_ops();
    let finalize = &committed[1];
    let deletion_namespace = key_deletion_intent_namespace().unwrap();
    let deleted_namespace = key_deleted_namespace().unwrap();
    for namespace in [deletion_namespace, deleted_namespace] {
      assert!(
        finalize.iter().any(|operation| {
          matches!(
            operation,
            StoreOperation::Check {
              namespace: actual,
              expected: StoreExpectation::Absent,
              ..
            } if actual == &namespace
          )
        }),
        "finalize must check {namespace:?} absent"
      );
    }
  }
}
