//! Operator-issued cleanup checkpoints.
//!
//! Every peer adopts the maximum UNIX millisecond watermark it has seen.
//! Merging clusters uses this same rule during ordinary synchronization:
//! one watermark covers both histories. Equal timestamps have the same GC
//! effect regardless of issuer. The merge handshake issues no checkpoint.
//! Before issuing one, the host must ensure that all members have converged
//! on the leave decisions, that clocks agree within one second, and that
//! the watermark covers those decisions. Collecting a leave also forgets
//! its matching binding, which may have verified other leave records.

use std::sync::Arc;

use minicbor::{Decode, Encode};

use super::{
  canonical::canonical_record, lifecycle::LocalIdentityContext, records::FLAT_RECORD_LIMITS,
};
use crate::{
  CommitOutcome, Error, LabelSet, NodeId, Result, StoreExpectation, StoreKey, StoreNamespace,
  StoreOperation, TaskOutput, TransactionId,
  api::Entropy,
  provider::StoreSnapshot,
  storage::{
    MetadataStore, RowEnvelope,
    families::{self, FamilyCleanup, FamilyContest, MetadataDomain, MetadataFamily},
  },
  task::output::{decode, encode},
  time::now_millis,
};

crate::task::declare_core_tasks! {
  ISSUE_CLEANUP_CHECKPOINT, TASK_ISSUE_CLEANUP_CHECKPOINT_TAG, "radiata.woooo.tech/tasks/issue-cleanup-checkpoint", Local, false, Once, None;
  TOMBSTONE_COLLECTION, TASK_TOMBSTONE_COLLECTION_TAG, "radiata.woooo.tech/tasks/tombstone-collection", Controller, false, Once, None;
}

/// The cleanup-checkpoint result: the issued epoch watermark.
pub(crate) fn encode_checkpoint(watermark: i64) -> Result<TaskOutput> {
  encode(&watermark)
}

pub(crate) fn decode_checkpoint(bytes: &[u8]) -> Result<i64> {
  decode(bytes)
}

pub(crate) const CHECKPOINT_NAMESPACE: &str = "radiata.woooo.tech/metadata/v1/cleanup-checkpoint";
pub(crate) const FAMILIES: &[MetadataFamily] = &[MetadataFamily::new(
  MetadataDomain::Identity,
  CHECKPOINT_NAMESPACE,
  families::default_policy(FamilyContest::MonotoneMax, FamilyCleanup::StoreHygiene),
)];

pub(crate) const CHECKPOINT_SCHEMA: &str = "radiata.woooo.tech/schemas/v1/cleanup-checkpoint";

canonical_record! {
  wire CheckpointWire for CleanupCheckpoint vis [pub(crate)] {
    schema CHECKPOINT_SCHEMA,
    version u16 1,
    limits FLAT_RECORD_LIMITS,
    decode [strict remap "cleanup checkpoint", canonical "cleanup checkpoint canonical form", header_err "cleanup checkpoint schema"]
    fields {
      /// Leave records stamped at or before this watermark are collected.
      #[n(2)] watermark_millis = watermark_millis: i64 => stamp()
      /// Provenance only: the checkpoint is unsigned.
      #[n(3)] issuer = issuer: String => node()
    }
  }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct CleanupCheckpoint {
  watermark_millis: i64,
  issuer: NodeId,
}

impl CleanupCheckpoint {
  pub(crate) const fn new(watermark_millis: i64, issuer: NodeId) -> Self {
    Self {
      watermark_millis,
      issuer,
    }
  }
}

pub(crate) const CHECKPOINT_KEY: &str = "checkpoint";

pub(crate) fn checkpoint_key() -> StoreKey {
  StoreKey::new(Arc::from(CHECKPOINT_KEY.as_bytes()))
}

fn checkpoint_namespace() -> Result<StoreNamespace> {
  families::namespace(CHECKPOINT_NAMESPACE)
}

#[cfg(test)]
pub(crate) async fn issue_checkpoint(
  context: &LocalIdentityContext, entropy: &dyn Entropy,
) -> Result<i64> {
  issue_checked_checkpoint(context, entropy, context.store().snapshot().await?).await
}

/// Bind issuance to the revision checked by the runtime. A concurrent
/// join must conflict, not advance a watermark over an unchecked member.
pub(crate) async fn issue_checked_checkpoint(
  context: &LocalIdentityContext, entropy: &dyn Entropy, checked: Box<dyn StoreSnapshot>,
) -> Result<i64> {
  let checkpoint = CleanupCheckpoint::new(now_millis(), context.identity().node().clone());
  let permit = context.store().write_permit().await?;
  persist_under(&permit, context.store(), entropy, &checkpoint, checked).await
}

/// Local and received checkpoints advance the same max-wins watermark.
pub(crate) async fn persist_checkpoint(
  store: &MetadataStore, entropy: &dyn Entropy, checkpoint: &CleanupCheckpoint,
) -> Result<i64> {
  let permit = store.write_permit().await?;
  persist_under(&permit, store, entropy, checkpoint, store.snapshot().await?).await
}

async fn persist_under(
  _permit: &crate::storage::WriterPermit<'_>, store: &MetadataStore, entropy: &dyn Entropy,
  checkpoint: &CleanupCheckpoint, snapshot: Box<dyn StoreSnapshot>,
) -> Result<i64> {
  let requested = checkpoint.watermark_millis;
  let namespace = checkpoint_namespace()?;
  let key = checkpoint_key();
  let existing = snapshot.get(&namespace, &key).await?;
  if let Some(value) = &existing {
    let stored = CleanupCheckpoint::decode(&RowEnvelope::open(value.as_bytes())?)?;
    if stored.watermark_millis >= requested {
      return Ok(stored.watermark_millis);
    }
  }
  let expected = StoreExpectation::from_snapshot_value(existing.as_ref());
  let transaction = store.prepare_core_verb_transaction(
    TransactionId::generate(entropy)?,
    snapshot.revision().clone(),
    vec![StoreOperation::Put {
      namespace: namespace.clone(),
      key: key.clone(),
      expected,
      value: RowEnvelope::seal(
        &namespace,
        &key,
        snapshot.revision(),
        &LabelSet::new(),
        Arc::from(checkpoint.encode()?),
      )?,
    }],
  )?;
  drop(snapshot);
  match store.commit(transaction.indexed(namespace)).await? {
    // The checked snapshot may predate the writer permit. A concurrent
    // winner already invalidated the index; never claim a second write.
    CommitOutcome::Conflict => match latest_checkpoint_millis(store).await? {
      Some(stored) if stored >= requested => Ok(stored),
      _ => Err(Error::conflict("cleanup checkpoint")),
    },
    CommitOutcome::Aborted => Err(Error::conflict("cleanup checkpoint")),
    CommitOutcome::Committed(_) => Ok(requested),
  }
}

/// Reads the watermark from the same snapshot as the leave records it gates.
pub(crate) async fn latest_checkpoint_millis_in(
  snapshot: &(dyn StoreSnapshot + '_),
) -> Result<Option<i64>> {
  let Some(value) = snapshot
    .get(&checkpoint_namespace()?, &checkpoint_key())
    .await?
  else {
    return Ok(None);
  };
  Ok(Some(
    CleanupCheckpoint::decode(&RowEnvelope::open(value.as_bytes())?)?.watermark_millis,
  ))
}

pub(crate) async fn latest_checkpoint_millis(store: &MetadataStore) -> Result<Option<i64>> {
  latest_checkpoint_millis_in(store.snapshot().await?.as_ref()).await
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::identity::testing::{
    ScriptedKeys, SequenceEntropy, fresh_reference, node, open_context,
  };

  #[tokio::test]
  async fn checkpoint_notices_cover_uncertainty_and_confirmed_conflicts() {
    use crate::identity::testing::{CommitFault, FaultingFactory};
    for fault in [
      CommitFault::UnknownApplied,
      CommitFault::UnknownNotApplied,
      CommitFault::PureAborted,
      CommitFault::PureConflict,
    ] {
      let (reference, _) = fresh_reference();
      let faults = FaultingFactory::new(&reference, vec![]);
      let entropy = Arc::new(SequenceEntropy::default());
      let context = open_context(&faults.as_factory(), &ScriptedKeys::full(), &entropy)
        .await
        .unwrap();
      let store = context.store();
      let epoch = store.register_epoch();
      let before = faults.committed_ops().len();
      faults.push_commit_fault(fault);
      let result = persist_checkpoint(
        store,
        entropy.as_ref(),
        &CleanupCheckpoint::new(123, node(9)),
      )
      .await;
      assert_eq!(faults.committed_ops().len(), before + 1);
      assert_eq!(
        store.register_epoch() > epoch,
        matches!(
          fault,
          CommitFault::UnknownApplied | CommitFault::UnknownNotApplied
        ),
        "{fault:?}"
      );
      match fault {
        CommitFault::PureConflict | CommitFault::PureAborted => {
          assert_eq!(result.unwrap_err().kind(), crate::ErrorKind::Conflict)
        }
        _ => {
          assert_eq!(result.unwrap_err().kind(), crate::ErrorKind::CommitUnknown);
          assert!(store.is_blocked().unwrap());
          assert!(store.write_permit().await.is_err());
          assert!(
            store
              .dirty_namespaces_since(epoch)
              .namespaces
              .contains(&checkpoint_namespace().unwrap())
          );
        }
      }
      let applied = fault == CommitFault::UnknownApplied;
      drop(context);
      let reopened = MetadataStore::open(&faults.as_factory()).await.unwrap();
      assert_eq!(
        latest_checkpoint_millis(&reopened).await.unwrap(),
        applied.then_some(123)
      );
    }
  }

  #[tokio::test]
  async fn a_checked_snapshot_losing_to_a_later_watermark_does_not_claim_another_write() {
    let (_, factory) = fresh_reference();
    let store = MetadataStore::open(&factory).await.unwrap();
    let entropy = SequenceEntropy::default();
    let checked = store.snapshot().await.unwrap();
    persist_checkpoint(&store, &entropy, &CleanupCheckpoint::new(200, node(1)))
      .await
      .unwrap();
    let epoch = store.register_epoch();
    let permit = store.write_permit().await.unwrap();
    let winner = persist_under(
      &permit,
      &store,
      &entropy,
      &CleanupCheckpoint::new(100, node(2)),
      checked,
    )
    .await
    .unwrap();
    assert_eq!(winner, 200);
    assert_eq!(store.register_epoch(), epoch);
    assert_eq!(latest_checkpoint_millis(&store).await.unwrap(), Some(200));
  }

  #[tokio::test]
  async fn local_and_received_checkpoints_share_a_monotone_watermark() {
    let (_, factory) = fresh_reference();
    let keys = ScriptedKeys::full();
    let entropy = Arc::new(SequenceEntropy::default());
    let context = open_context(&factory, &keys, &entropy).await.unwrap();
    let store = context.store();
    let entropy = entropy.as_ref();
    assert_eq!(latest_checkpoint_millis(store).await.unwrap(), None);
    let issued = issue_checkpoint(&context, entropy).await.unwrap();
    assert_eq!(latest_checkpoint_millis(store).await.unwrap(), Some(issued));

    let peer = node(7_000);
    for stamp in [i64::MAX, issued, i64::MAX] {
      persist_checkpoint(store, entropy, &CleanupCheckpoint::new(stamp, peer.clone()))
        .await
        .unwrap();
      assert_eq!(
        latest_checkpoint_millis(store).await.unwrap(),
        Some(i64::MAX)
      );
    }
    assert_eq!(issue_checkpoint(&context, entropy).await.unwrap(), i64::MAX);
  }
}
