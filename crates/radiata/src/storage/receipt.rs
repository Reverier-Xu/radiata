use std::{
  collections::BTreeSet,
  sync::{Arc, Mutex},
  time::{Duration, SystemTime, UNIX_EPOCH},
};

use minicbor::{Decode, Encode};
use sha2::{Digest as ShaDigest, Sha256};

use super::MetadataStore;
/// Storage-internal receipt markers and reference anchors.
pub(crate) const INTERNAL_NAMESPACE: &str = "radiata.woooo.tech/metadata/v1/receipt-internal";

crate::task::declare_core_tasks! {
  APPLY_RECEIPT_RETENTION, TASK_APPLY_RECEIPT_RETENTION_TAG, "radiata.woooo.tech/tasks/apply-receipt-retention", Local, false, Once, None;
  RECEIPT_RETENTION, TASK_RECEIPT_RETENTION_TAG, "radiata.woooo.tech/tasks/receipt-retention", Controller, false, Once, None;
}

pub(crate) const FAMILIES: &[super::families::MetadataFamily] =
  &[super::families::MetadataFamily::new(
    super::families::MetadataDomain::Receipt,
    INTERNAL_NAMESPACE,
    super::families::default_policy(
      super::families::FamilyContest::GuardedSingleRecord,
      super::families::FamilyCleanup::StorageInternal,
    ),
  )];
use crate::{
  CommitOutcome, CommitReceipt, Digest, Error, ProviderErrorContext, Result, StoreExpectation,
  StoreKey, StoreNamespace, StoreOperation, StoreRevision, StoreTransaction, StoreValue,
  TaskOutput, TransactionId,
  provider::{StoreSnapshot, commit_verdict},
  task::output::{decode, encode},
};

/// The outcome of one receipt-retention pass: how many anchored receipts
/// the pass forgot and whether it stopped at one of its internal bounds
/// with eligible receipts left.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReceiptRetentionReport {
  forgotten: u64,
  remaining: bool,
}

impl ReceiptRetentionReport {
  /// Anchored receipts whose retention deadline had elapsed and whose
  /// forget transaction committed.
  pub const fn forgotten(&self) -> u64 {
    self.forgotten
  }

  /// The pass stopped at one of its internal bounds with anchored
  /// receipts or retention candidates left; issue the command again to
  /// continue.
  pub const fn remaining(&self) -> bool {
    self.remaining
  }

  pub(crate) const fn new(forgotten: u64, remaining: bool) -> Self {
    Self {
      forgotten,
      remaining,
    }
  }
}

/// The receipt-retention result: the pass report.
pub(crate) fn encode_receipt_retention(report: &ReceiptRetentionReport) -> Result<TaskOutput> {
  encode(&ReceiptRetentionReportWire {
    forgotten: report.forgotten(),
    remaining: report.remaining(),
  })
}

pub(crate) fn decode_receipt_retention(bytes: &[u8]) -> Result<ReceiptRetentionReport> {
  let wire: ReceiptRetentionReportWire = decode(bytes)?;
  Ok(ReceiptRetentionReport::new(wire.forgotten, wire.remaining))
}

#[derive(Decode, Encode)]
#[cbor(array)]
struct ReceiptRetentionReportWire {
  #[n(0)]
  forgotten: u64,
  #[n(1)]
  remaining: bool,
}
const USED_ID_TAG: &[u8] = b"\x01used-id";
pub(crate) const ACTIVE_MARKER_VALUE: &[u8] = b"";
pub(crate) const FORGOTTEN_MARKER_VALUE: &[u8] = b"\x01forgotten";
pub(crate) const REFERENCE_HEAD_TAG: &[u8] = b"\x02reference-head";
const REFERENCE_EDGE_TAG: &[u8] = b"\x03reference-edge";
const ELIGIBILITY_ANCHOR_TAG: &[u8] = b"\x04eligibility-anchor";
/// The retention-candidate key family (v1 layout: the tag, then the
/// target receipt's transaction id, exactly like the other internal
/// transaction tags; the value is exactly the 32-byte operation digest).
/// One marker is written by the interrupted-flow resolution that removes
/// the target's last reference (see [`FinalRemovalAction`]), so the
/// eligibility sweep can rebuild the full `ReceiptIdentity` from durable
/// state alone: the digest otherwise lives only inside the provider's
/// private receipt table.
const RETENTION_CANDIDATE_TAG: &[u8] = b"\x05retention-candidate";
const RECORD_REFERENCE_DOMAIN: &str = "radiata.woooo.tech/receipt-reference/metadata-record/v1";
const RETENTION_SWEEP_DOMAIN: &str = "radiata.woooo.tech/receipt-retention/sweep-operation/v1";
const ELIGIBILITY_SWEEP_DOMAIN: &str = "radiata.woooo.tech/receipt-eligibility/sweep-operation/v1";
const ORPHANED_CANDIDATE_DOMAIN: &str =
  "radiata.woooo.tech/receipt-eligibility/orphaned-candidate/v1";
/// The upper bound on entries each of a retention sweep's two scans
/// examines (due or not), so one host call stays latency-bounded no
/// matter how large the anchored or candidate population grows; the
/// report says whether either scan stopped at the bound.
pub(crate) const RETENTION_SWEEP_BOUND: usize = 4096;

/// One of the two eligibility scans the retention pass drives: the
/// anchor scan reaches every anchored receipt, the candidate scan
/// reaches every receipt whose reference state machine left a
/// retention-candidate marker behind. Each scan keeps its own
/// resumption position in [`RetentionScanCursor`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum EligibilityScan {
  Anchors,
  Candidates,
}

impl EligibilityScan {
  /// The key prefix of this scan's family: the eligible entries of one
  /// scan are exactly the internal keys under this prefix.
  const fn prefix(self) -> &'static [u8] {
    match self {
      Self::Anchors => ELIGIBILITY_ANCHOR_TAG,
      Self::Candidates => RETENTION_CANDIDATE_TAG,
    }
  }
}

/// One receipt whose reference state machine removed its last
/// reference: the candidate marker carries the receipt's operation
/// digest, the only durable source of the identity the eligibility
/// sweep must rebuild (see [`RETENTION_CANDIDATE_TAG`]).
struct RetentionCandidate {
  target: ReceiptIdentity,
  /// The candidate value's content digest: the exact expectation the
  /// marker consumption deletes against.
  marker_digest: Digest,
}

/// The in-memory resumption cursor of the bounded retention scans: for
/// each scan family, the last key one pass examined, so the next pass
/// resumes strictly after it. A pass whose scan runs to its natural end
/// resets that scan's cursor, so the rotation keeps every receipt of
/// both families reachable and a long not-yet-due prefix can never
/// starve the due entries behind it. In-memory by design: a durable
/// cursor would commit
/// one permanent used-ID receipt per pass, defeating the retention it
/// drives.
#[derive(Debug, Default)]
pub(crate) struct RetentionScanCursor {
  anchors: Mutex<Option<Vec<u8>>>,
  candidates: Mutex<Option<Vec<u8>>>,
}

impl RetentionScanCursor {
  /// The position slot of one scan family.
  fn slot(&self, scan: EligibilityScan) -> &Mutex<Option<Vec<u8>>> {
    match scan {
      EligibilityScan::Anchors => &self.anchors,
      EligibilityScan::Candidates => &self.candidates,
    }
  }

  /// Reads one scan's resumption position; a poisoned lock degrades to a
  /// fresh scan from the prefix head, which is correct and only less
  /// efficient.
  fn position(&self, scan: EligibilityScan) -> Option<Vec<u8>> {
    self.slot(scan).lock().ok().and_then(|guard| guard.clone())
  }

  /// Advances one scan's position: the last examined key when the pass
  /// stopped at its bound, or `None` to restart from the head once the
  /// scan ran to its end.
  fn advance(&self, scan: EligibilityScan, position: Option<Vec<u8>>) {
    if let Ok(mut guard) = self.slot(scan).lock() {
      *guard = position;
    }
  }
}

const REFERENCE_TOKEN_WIDTH: usize = 32;
const WALL_TIME_WIDTH: usize = 13;
const NANOS_PER_SECOND: u32 = 1_000_000_000;

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct PreparedTransaction {
  pub(super) transaction: StoreTransaction,
  pub(super) registers: Vec<StoreNamespace>,
}

impl PreparedTransaction {
  /// Attach volatile index invalidation to this exact submission, not to
  /// the provider's durable operations or receipt digest.
  pub(crate) fn indexed(mut self, namespace: StoreNamespace) -> Self {
    self.registers.push(namespace);
    self
  }

  pub(super) fn id(&self) -> &TransactionId {
    self.transaction.id()
  }

  pub(super) fn operation_digest(&self) -> &Digest {
    self.transaction.operation_digest()
  }

  #[cfg(test)]
  pub(super) fn operations(&self) -> &[StoreOperation] {
    self.transaction.operations()
  }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ReceiptIdentity {
  transaction: TransactionId,
  operation_digest: Digest,
}

impl ReceiptIdentity {
  /// Rebuilds the identity of a committed transaction (contract-suite
  /// fixtures; production paths carry identities explicitly).
  #[cfg(any(test, fuzzing))]
  pub(super) fn from_receipt(receipt: &CommitReceipt) -> Self {
    Self {
      transaction: receipt.transaction().clone(),
      operation_digest: receipt.operation_digest().clone(),
    }
  }

  pub(super) const fn from_parts(transaction: TransactionId, operation_digest: Digest) -> Self {
    Self {
      transaction,
      operation_digest,
    }
  }

  pub(crate) fn transaction(&self) -> &TransactionId {
    &self.transaction
  }

  pub(crate) fn operation_digest(&self) -> &Digest {
    &self.operation_digest
  }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ReceiptReferenceToken(Digest);

impl ReceiptReferenceToken {
  /// Derives the opaque receipt-reference token for an owner record.
  ///
  /// The token commits only to the exact record namespace and key bytes under
  /// a dedicated domain with unambiguous length separation. Record values and
  /// provider handles are never hashed or exposed.
  pub(crate) fn for_record(namespace: &StoreNamespace, key: &StoreKey) -> Self {
    let namespace = namespace.as_str().as_bytes();
    let key = key.as_bytes();
    let mut hasher = Sha256::new();
    hasher.update(RECORD_REFERENCE_DOMAIN.as_bytes());
    hasher.update((namespace.len() as u64).to_be_bytes());
    hasher.update(namespace);
    hasher.update((key.len() as u64).to_be_bytes());
    hasher.update(key);
    Self(Digest::from_bytes(hasher.finalize().into()))
  }

  #[cfg(test)]
  pub(super) const fn from_digest(digest: Digest) -> Self {
    Self(digest)
  }
}

/// A grouped receipt-reference change applied atomically with a prepared
/// metadata transaction.
///
/// Each change carries every token for one target so the prepared transaction
/// emits at most one final head operation and one anchor operation per target.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum ReceiptReferenceChange {
  /// Adds tokens to the fresh transaction's own receipt.
  AddSelf(Vec<ReceiptReferenceToken>),
  /// Adds tokens to a prior active receipt target (test-only direct
  /// reference paths; production references flow through `AddSelf` and
  /// `Remove`).
  #[cfg(test)]
  Add {
    target: ReceiptIdentity,
    tokens: Vec<ReceiptReferenceToken>,
  },
  /// Removes tokens from a prior active receipt target.
  Remove {
    target: ReceiptIdentity,
    tokens: Vec<ReceiptReferenceToken>,
  },
}

/// What the transaction that removes a receipt's last reference does
/// with the target receipt. Deterministic completion paths (the
/// journaled finalize and the pending cleanup) pick
/// [`Self::ForgetInline`]: the same transaction drives the cleanup
/// state machine's forget arm, so a normally completed flow leaves no
/// background retention work and the node's first retention tick stays
/// storage-quiet (the same discipline the reconcile tick's quiescence
/// probe enforces). The interrupted-flow resolution (a frozen journal
/// declared uncommitted, whose durable evidence is indeterminate)
/// picks [`Self::RetentionCandidate`] and leaves the marker the
/// eligibility sweep collects later (see [`RETENTION_CANDIDATE_TAG`]).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum FinalRemovalAction {
  /// Flip the target's used-ID marker to forgotten and drop its provider
  /// receipt row inside the removing transaction itself.
  ForgetInline,
  /// Leave the retention-candidate marker for the eligibility sweep.
  RetentionCandidate,
}

impl ReceiptReferenceChange {
  fn tokens(&self) -> &[ReceiptReferenceToken] {
    match self {
      Self::AddSelf(tokens) | Self::Remove { tokens, .. } => tokens,
      #[cfg(test)]
      Self::Add { tokens, .. } => tokens,
    }
  }
}

/// The direct reference-commit classification (test-only: production
/// committers read the `CommitOutcome` directly).
#[cfg(test)]
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) enum ReceiptReferenceOutcome {
  Applied(CommitReceipt),
  Aborted,
  Conflict,
  Unknown(ReceiptIdentity),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) enum ReceiptCleanupOutcome {
  Referenced,
  Anchored(CommitReceipt),
  Retained,
  Forgotten(CommitReceipt),
  Aborted,
  Conflict,
}

impl MetadataStore {
  /// The external-shape write entry: prepares one transaction whose
  /// operations may touch only the families whose declared admission
  /// permits a non-core-verb writer (the multiwriter and node-local
  /// families). Every core-verb-gated family, and every namespace
  /// outside the closed family catalog, refuses with the typed
  /// admission denial, fail-closed: an external write attempt on a core
  /// family changes nothing. Core flows (the crate's own verbs) enter
  /// through [`Self::prepare_core_verb_transaction`]; the receipt and
  /// journal machinery ([`Self::prepare_transaction_with_receipt_changes`],
  /// [`Self::prepare_journaled_transaction`]) is core-only by construction
  /// and never faces an external-shape writer.
  pub(crate) fn prepare_transaction(
    &self, id: TransactionId, base_revision: StoreRevision, caller_operations: Vec<StoreOperation>,
  ) -> crate::Result<PreparedTransaction> {
    if caller_operations
      .iter()
      .any(operation_uses_reserved_namespace)
    {
      return Err(Error::invalid_input("metadata storage reserved namespace"));
    }
    if caller_operations
      .iter()
      .any(|operation| !operation_externally_admitted(operation))
    {
      return Err(Error::permission_denied("metadata family admission"));
    }
    prepare_internal_transaction(id, base_revision, caller_operations)
  }

  /// The core-verb write entry: the same preparation as the external
  /// shape, plus the core verbs' authority over every catalog family.
  /// The name is the capability: a write to a core-verb-gated family
  /// must state its core-verb context here, so the gate cannot be
  /// bypassed by a caller that reaches for the plain entry. The type is
  /// crate-private end to end (the store, the entries, and the
  /// operations are all `pub(crate)`), so no public-API caller can
  /// reach either entry.
  pub(crate) fn prepare_core_verb_transaction(
    &self, id: TransactionId, base_revision: StoreRevision, caller_operations: Vec<StoreOperation>,
  ) -> crate::Result<PreparedTransaction> {
    if caller_operations
      .iter()
      .any(operation_uses_reserved_namespace)
    {
      return Err(Error::invalid_input("metadata storage reserved namespace"));
    }
    prepare_internal_transaction(id, base_revision, caller_operations)
  }

  /// Prepares one transaction combining caller operations with grouped
  /// receipt-reference changes against an existing immutable snapshot.
  ///
  /// The caller controls the base revision through the snapshot, so a family
  /// can read record state and prepare the referencing transaction from the
  /// same revision without a time-of-check gap. Final head, edge, and anchor
  /// operations are built in the same transaction as the caller operations
  /// and the permanent used-ID marker.
  pub(crate) async fn prepare_transaction_with_receipt_changes(
    &self, snapshot: &dyn StoreSnapshot, id: TransactionId, caller_operations: Vec<StoreOperation>,
    changes: Vec<ReceiptReferenceChange>,
  ) -> crate::Result<PreparedTransaction> {
    if caller_operations
      .iter()
      .any(operation_uses_reserved_namespace)
    {
      return Err(Error::invalid_input("metadata storage reserved namespace"));
    }
    let namespace = internal_namespace()?;
    let mut operations = caller_operations;
    extend_with_receipt_change_operations(snapshot, &namespace, &id, changes, &mut operations)
      .await?;
    prepare_internal_transaction(id, snapshot.revision().clone(), operations)
  }

  /// Adds one edge token to a prior active receipt in one conditional
  /// transaction. Test-only: production reference changes are journaled
  /// through `prepare_transaction_with_receipt_changes`, while the
  /// contract suite exercises the direct state machine here.
  #[cfg(test)]
  pub(super) async fn add_receipt_reference(
    &self, target: &ReceiptIdentity, token: &ReceiptReferenceToken, operation_id: TransactionId,
  ) -> crate::Result<ReceiptReferenceOutcome> {
    let snapshot = self.snapshot().await?;
    let namespace = internal_namespace()?;
    match verify_live_marker(snapshot.as_ref(), &namespace, target.transaction()).await? {
      LiveMarker::Active(_) => {}
      LiveMarker::Forgotten => return Ok(ReceiptReferenceOutcome::Conflict),
    };
    let state = load_reference_state(
      snapshot.as_ref(),
      &namespace,
      target.transaction(),
      Some(token),
    )
    .await?;
    let edge_key = state
      .edge_key
      .ok_or_else(|| super::storage_corrupt(ProviderErrorContext::StorageSnapshot))?;

    if state.edge.is_some() {
      return Ok(ReceiptReferenceOutcome::Conflict);
    }

    let (head_expectation, next_count) = match state.head.as_ref() {
      Some(value) => {
        let count = decode_reference_count(value)?;
        let next = increment_reference_count(count)?;
        (StoreExpectation::Exact(value.digest().clone()), next)
      }
      None => (StoreExpectation::Absent, 1),
    };

    let mut operations = Vec::new();
    operations
      .try_reserve_exact(2 + usize::from(state.anchor.is_some()))
      .map_err(|_| Error::resource_exhausted("receipt reference transaction"))?;
    operations.push(StoreOperation::Put {
      namespace: namespace.clone(),
      key: state.head_key,
      expected: head_expectation,
      value: encode_reference_count(next_count),
    });
    operations.push(StoreOperation::Put {
      namespace: namespace.clone(),
      key: edge_key,
      expected: StoreExpectation::Absent,
      value: StoreValue::new(Arc::from([])),
    });
    if let Some(anchor) = state.anchor {
      decode_anchor_value(anchor.as_bytes())?;
      operations.push(StoreOperation::Delete {
        namespace,
        key: state.anchor_key,
        expected: anchor.digest().clone(),
      });
    }

    let prepared =
      prepare_internal_transaction(operation_id, snapshot.revision().clone(), operations)?;
    map_reference_outcome(self.commit(prepared).await?)
  }

  /// Removes one edge token from a prior active receipt in one
  /// conditional transaction. Test-only: production removals flow
  /// through the journaled prepare path (pending cleanup) or the
  /// retention sweep.
  #[cfg(test)]
  pub(super) async fn remove_receipt_reference(
    &self, target: &ReceiptIdentity, token: &ReceiptReferenceToken, operation_id: TransactionId,
  ) -> crate::Result<ReceiptReferenceOutcome> {
    let snapshot = self.snapshot().await?;
    let namespace = internal_namespace()?;
    match verify_live_marker(snapshot.as_ref(), &namespace, target.transaction()).await? {
      LiveMarker::Active(_) => {}
      LiveMarker::Forgotten => return Ok(ReceiptReferenceOutcome::Conflict),
    }
    let state = load_reference_state(
      snapshot.as_ref(),
      &namespace,
      target.transaction(),
      Some(token),
    )
    .await?;
    let edge_key = state
      .edge_key
      .ok_or_else(|| super::storage_corrupt(ProviderErrorContext::StorageSnapshot))?;
    let edge = state.edge;

    let Some(edge) = edge else {
      return Ok(ReceiptReferenceOutcome::Conflict);
    };
    let head = state
      .head
      .ok_or_else(|| super::storage_corrupt(ProviderErrorContext::StorageSnapshot))?;
    let count = decode_reference_count(&head)?;

    let mut operations = Vec::new();
    operations
      .try_reserve_exact(2)
      .map_err(|_| Error::resource_exhausted("receipt reference transaction"))?;
    operations.push(StoreOperation::Delete {
      namespace: namespace.clone(),
      key: edge_key,
      expected: edge.digest().clone(),
    });
    if count == 1 {
      operations.push(StoreOperation::Delete {
        namespace,
        key: state.head_key,
        expected: head.digest().clone(),
      });
    } else {
      operations.push(StoreOperation::Put {
        namespace,
        key: state.head_key,
        expected: StoreExpectation::Exact(head.digest().clone()),
        value: encode_reference_count(count - 1),
      });
    }

    let prepared =
      prepare_internal_transaction(operation_id, snapshot.revision().clone(), operations)?;
    map_reference_outcome(self.commit(prepared).await?)
  }

  /// A previous writer may have frozen the store while cleanup queued.
  /// Do not hold the writer needed for recovery through a commit timeout.
  async fn retention_writer(&self) -> Result<super::WriterPermit<'_>> {
    let permit = self.write_permit().await?;
    if self.is_blocked()? {
      return Err(Error::not_ready("receipt retention"));
    }
    Ok(permit)
  }

  pub(super) async fn cleanup_receipt(
    &self, target: &ReceiptIdentity, operation_id: TransactionId,
  ) -> crate::Result<ReceiptCleanupOutcome> {
    // Scans only nominate targets. Recheck live references and deadlines
    // under the writer permit for this decision, not the whole sweep.
    let _permit = self.retention_writer().await?;
    let snapshot = self.snapshot().await?;
    let namespace = internal_namespace()?;
    let active_marker =
      match verify_live_marker(snapshot.as_ref(), &namespace, target.transaction()).await? {
        LiveMarker::Active(marker) => marker,
        LiveMarker::Forgotten => return Ok(ReceiptCleanupOutcome::Conflict),
      };

    let state =
      load_reference_state(snapshot.as_ref(), &namespace, target.transaction(), None).await?;
    let marker_key = used_id_key(target.transaction())?;

    if state.audited_count > 0 {
      return Ok(ReceiptCleanupOutcome::Referenced);
    }

    let now = self.clock.now();
    // The semantic outcome is decided by the branch, never inferred from
    // the operation count: anchoring installs the eligibility anchor,
    // forgetting retires the receipt past its retention deadline. Each
    // arm carries its anchoring flag alongside its operations.
    let (anchoring, operations) = match state.anchor {
      None => (
        true,
        vec![
          StoreOperation::Check {
            namespace: namespace.clone(),
            key: state.head_key,
            expected: StoreExpectation::Absent,
          },
          StoreOperation::Put {
            namespace,
            key: state.anchor_key,
            expected: StoreExpectation::Absent,
            value: StoreValue::new(Arc::from(encode_anchor_value(
              now,
              target.operation_digest(),
            ))),
          },
        ],
      ),
      Some(anchor) => {
        let (anchored_at, _) = decode_anchor_value(anchor.as_bytes())?;
        // The scan reads the same verdict: an anchor whose deadline
        // leaves the representable clock domain is retained, never a
        // storage fault (a fault verdict would wedge every sweep pass
        // at the same cursor position).
        let Some(deadline) = retention_deadline(anchored_at, self.receipt_retention) else {
          return Ok(ReceiptCleanupOutcome::Retained);
        };
        if now < deadline {
          return Ok(ReceiptCleanupOutcome::Retained);
        }
        (
          false,
          vec![
            StoreOperation::Check {
              namespace: namespace.clone(),
              key: state.head_key,
              expected: StoreExpectation::Absent,
            },
            StoreOperation::Delete {
              namespace: namespace.clone(),
              key: state.anchor_key,
              expected: anchor.digest().clone(),
            },
            StoreOperation::Put {
              namespace,
              key: marker_key,
              expected: StoreExpectation::Exact(active_marker.digest().clone()),
              value: marker_value(FORGOTTEN_MARKER_VALUE),
            },
            StoreOperation::ForgetReceipt {
              transaction: target.transaction().clone(),
              expected_operation_digest: target.operation_digest().clone(),
            },
          ],
        )
      }
    };
    let prepared =
      prepare_internal_transaction(operation_id, snapshot.revision().clone(), operations)?;
    drop(snapshot);
    let receipt = match self.commit(prepared).await? {
      CommitOutcome::Aborted => return Ok(ReceiptCleanupOutcome::Aborted),
      CommitOutcome::Conflict => return Ok(ReceiptCleanupOutcome::Conflict),
      outcome => commit_verdict(outcome, "receipt cleanup")?,
    };
    Ok(if anchoring {
      ReceiptCleanupOutcome::Anchored(receipt)
    } else {
      ReceiptCleanupOutcome::Forgotten(receipt)
    })
  }

  /// Applies receipt retention over the two eligibility key families.
  ///
  /// Anchored receipts: the cleanup state machine forgets the ones past
  /// their deadline and retains the rest, so one explicit host-triggered
  /// pass advances the anchored population one idempotent step.
  ///
  /// Retention candidates: the interrupted-flow resolution leaves a
  /// candidate marker carrying the operation digest behind when it
  /// removes a receipt's last reference (see
  /// [`RETENTION_CANDIDATE_TAG`] and [`FinalRemovalAction`]), because
  /// nothing else durable names that receipt's identity; deterministic
  /// completions forget their receipts inline instead, so this family
  /// only ever holds crash and interruption leftovers. This pass drives
  /// each candidate through the same cleanup state machine, which
  /// anchors it, and deletes the marker in the same pass: the anchor (or
  /// the forgotten used-ID marker) is the durable driver from then on,
  /// so the candidate population cannot outlive its purpose. The state
  /// machine's own audit still refuses to anchor any receipt that
  /// carries an owner reference.
  ///
  /// Each scan examines at most [`RETENTION_SWEEP_BOUND`] entries (due
  /// or not) and resumes strictly after the last examined key (see
  /// [`RetentionScanCursor`]), so neither scan nor a long not-yet-due
  /// prefix can starve the entries behind it.
  pub(crate) async fn apply_receipt_retention(&self) -> crate::Result<ReceiptRetentionReport> {
    let namespace = internal_namespace()?;
    let (targets, anchors_remaining) = self.scan_due_anchors(&namespace).await?;
    let (candidates, candidates_remaining) = self.scan_retention_candidates(&namespace).await?;

    let mut forgotten = 0_u64;
    for target in &targets {
      let operation_id = retention_sweep_operation_id(&target.transaction)?;
      if let ReceiptCleanupOutcome::Forgotten(_) =
        self.cleanup_receipt(target, operation_id).await?
      {
        forgotten = forgotten
          .checked_add(1)
          .ok_or_else(|| Error::resource_exhausted("retention sweep count"))?;
      }
    }
    for candidate in &candidates {
      self.drive_retention_candidate(candidate).await?;
    }
    Ok(ReceiptRetentionReport::new(
      forgotten,
      anchors_remaining || candidates_remaining,
    ))
  }

  /// The bounded, cursor-rotated scan skeleton shared by the two
  /// eligibility scans: reads the scan family's cursor position, streams
  /// at most [`RETENTION_SWEEP_BOUND`] entries with the last-examined-key
  /// tracking, and advances the cursor only when the pass stopped at its
  /// bound. Per-entry semantics stay in `visit`, a synchronous callback
  /// (both scans decide per entry without further awaits) that either
  /// collects one item or returns `None`: the established per-entry
  /// corruption skip: the cursor still advances past the key, so a bad
  /// entry is examined once per rotation, never forever. Callbacks use
  /// `?` over `scan_entry` to express the skip, and store faults from
  /// the scan itself still fail the pass: they are real read failures,
  /// not corrupt input.
  async fn bounded_scan<T>(
    &self, namespace: &StoreNamespace, scan: EligibilityScan, label: &'static str,
    mut visit: impl FnMut(&crate::provider::StoreEntry) -> Option<T>,
  ) -> crate::Result<(Vec<T>, bool)> {
    let snapshot = self.snapshot().await?;
    let mut collected = Vec::new();
    let mut examined = 0_usize;
    let mut last_examined: Option<Vec<u8>> = None;
    let mut stopped_at_bound = false;
    let cursor = self.retention_scan_cursor.position(scan);
    let mut stream = snapshot
      .scan_from(namespace, scan.prefix(), cursor.as_deref())
      .await?;
    while let Some(entry) = stream.next().await? {
      if examined >= RETENTION_SWEEP_BOUND {
        // The pass stays latency-bounded over every scanned entry, due
        // or not: the already-collected items still reach their cleanup
        // loop, and the cursor makes the next pass resume here instead
        // of rescanning the same retained prefix.
        tracing::debug!(
          examined,
          collected = collected.len(),
          "{label} scan stopped at sweep bound"
        );
        stopped_at_bound = true;
        break;
      }
      let key = entry.key().as_bytes();
      last_examined = Some(key.to_vec());
      examined += 1;
      if let Some(item) = visit(&entry) {
        collected.push(item);
      }
    }
    drop(stream);
    drop(snapshot);
    // The cursor advances before the caller's cleanup loop on purpose:
    // a failing cleanup must not pin the sweep to one segment forever,
    // and the rotation revisits skipped entries on later passes.
    self.retention_scan_cursor.advance(
      scan,
      if stopped_at_bound {
        last_examined
      } else {
        None
      },
    );
    Ok((collected, stopped_at_bound))
  }

  /// Collects the anchored receipts whose retention deadline elapsed,
  /// inside one bounded, cursor-rotated scan of the anchor family.
  async fn scan_due_anchors(
    &self, namespace: &StoreNamespace,
  ) -> crate::Result<(Vec<ReceiptIdentity>, bool)> {
    self
      .bounded_scan(
        namespace,
        EligibilityScan::Anchors,
        "receipt retention",
        |entry| {
          // Per-entry corruption skips (a `None` from the shared scan
          // decoder), never fails the scan: the skeleton still advances
          // the cursor past this key, so a bad entry is examined once per
          // rotation.
          let (transaction, (anchored_at, operation_digest)) = scan_entry(
            entry,
            EligibilityScan::Anchors.prefix(),
            decode_anchor_value,
          )?;
          // The cleanup state machine retains an anchor whose deadline
          // overflows the clock domain; the scan reads the same verdict, so
          // such an anchor is not-due.
          let Some(deadline) = retention_deadline(anchored_at, self.receipt_retention) else {
            tracing::debug!(
              transaction = transaction.as_str(),
              "receipt retention skipped an anchor whose deadline overflows"
            );
            return None;
          };
          // Only receipts whose deadline has passed leave the scan; the
          // state machine re-verifies everything for the ones that remain.
          if self.clock.now() < deadline {
            return None;
          }
          Some(ReceiptIdentity::from_parts(transaction, operation_digest))
        },
      )
      .await
  }

  /// Collects the retention candidates into their rebuilt identities,
  /// inside one bounded, cursor-rotated scan of the candidate family.
  async fn scan_retention_candidates(
    &self, namespace: &StoreNamespace,
  ) -> crate::Result<(Vec<RetentionCandidate>, bool)> {
    self
      .bounded_scan(
        namespace,
        EligibilityScan::Candidates,
        "receipt retention candidate",
        |entry| {
          let (transaction, operation_digest) = scan_entry(
            entry,
            EligibilityScan::Candidates.prefix(),
            decode_candidate_value,
          )?;
          Some(RetentionCandidate {
            target: ReceiptIdentity::from_parts(transaction, operation_digest),
            marker_digest: entry.value().digest().clone(),
          })
        },
      )
      .await
  }

  /// Drives one retention candidate through the cleanup state machine
  /// and consumes its marker once the receipt is forgotten.
  async fn drive_retention_candidate(&self, candidate: &RetentionCandidate) -> crate::Result<()> {
    let operation_id = eligibility_sweep_operation_id(candidate.target.transaction())?;
    let consume = match self
      .cleanup_receipt(&candidate.target, operation_id)
      .await?
    {
      // Anchored by this pass, or already anchored by an earlier pass
      // whose marker consumption did not commit: the durable anchor
      // already drives the receipt, so the marker is redundant.
      ReceiptCleanupOutcome::Anchored(_) | ReceiptCleanupOutcome::Retained => true,
      // Forgotten: the receipt is gone.
      ReceiptCleanupOutcome::Forgotten(_) => true,
      // Conflict is ambiguous: a concurrent commit only bumps the store
      // revision, so only the used-ID marker says whether the receipt
      // was already forgotten and the marker is stale.
      ReceiptCleanupOutcome::Conflict => self.receipt_forgotten(&candidate.target).await?,
      // No write occurred; retain the marker for another pass.
      ReceiptCleanupOutcome::Referenced | ReceiptCleanupOutcome::Aborted => false,
    };
    if consume && self.consume_retention_candidate(candidate).await? {
      tracing::debug!(
        transaction = candidate.target.transaction().as_str(),
        "receipt retention candidate consumed"
      );
    }
    Ok(())
  }

  /// Reads the permanent used-ID marker of one receipt: `true` once the
  /// cleanup state machine forgot it.
  async fn receipt_forgotten(&self, target: &ReceiptIdentity) -> crate::Result<bool> {
    let snapshot = self.snapshot().await?;
    let namespace = internal_namespace()?;
    Ok(matches!(
      verify_live_marker(snapshot.as_ref(), &namespace, target.transaction()).await?,
      LiveMarker::Forgotten
    ))
  }

  /// Deletes one retention-candidate marker by exact conditional delete;
  /// `false` means the delete did not commit (a concurrent revision bump,
  /// or the marker is already gone), so a later pass retries it.
  async fn consume_retention_candidate(
    &self, candidate: &RetentionCandidate,
  ) -> crate::Result<bool> {
    let _permit = self.retention_writer().await?;
    let snapshot = self.snapshot().await?;
    let mut operations = Vec::new();
    operations
      .try_reserve_exact(1)
      .map_err(|_| Error::resource_exhausted("retention candidate consumption"))?;
    operations.push(StoreOperation::Delete {
      namespace: internal_namespace()?,
      key: retention_candidate_key(candidate.target.transaction())?,
      expected: candidate.marker_digest.clone(),
    });
    let prepared = prepare_internal_transaction(
      orphaned_candidate_operation_id(candidate.target.transaction())?,
      snapshot.revision().clone(),
      operations,
    )?;
    drop(snapshot);
    match self.commit(prepared).await? {
      CommitOutcome::Aborted | CommitOutcome::Conflict => Ok(false),
      outcome => commit_verdict(outcome, "retention candidate consumption").map(|_| true),
    }
  }
}

/// Parses the transaction id of one tagged internal key: the family tag,
/// then the transaction id.
fn decode_tagged_transaction<'a>(key: &'a [u8], tag: &[u8]) -> crate::Result<&'a str> {
  let transaction = key
    .strip_prefix(tag)
    .ok_or_else(|| super::storage_corrupt(ProviderErrorContext::StorageSnapshot))?;
  std::str::from_utf8(transaction)
    .map_err(|_| super::storage_corrupt(ProviderErrorContext::StorageSnapshot))
}

/// Decodes one retention-scan entry into its transaction id and value,
/// mapping any per-entry corruption to `None` so the caller skips the
/// entry while the cursor still advances past it. This is the sweep's
/// one skip policy: a bad entry is examined once per rotation, never
/// forever, and it is never mistaken for a store fault (which would
/// abort the pass before the cursor advanced).
fn scan_entry<T>(
  entry: &crate::provider::StoreEntry, tag: &[u8],
  decode_value: impl FnOnce(&[u8]) -> crate::Result<T>,
) -> Option<(TransactionId, T)> {
  let transaction =
    match decode_tagged_transaction(entry.key().as_bytes(), tag).and_then(TransactionId::parse) {
      Ok(transaction) => transaction,
      Err(error) => {
        tracing::warn!(
          kind = ?error.kind(),
          "receipt retention skipped an undecodable entry key"
        );
        return None;
      }
    };
  match decode_value(entry.value().as_bytes()) {
    Ok(value) => Some((transaction, value)),
    Err(error) => {
      tracing::warn!(
        kind = ?error.kind(),
        "receipt retention skipped an undecodable entry value"
      );
      None
    }
  }
}

/// The retention deadline of one anchored receipt: `None` when the
/// anchor's timestamp plus the retention window leaves the representable
/// clock domain. Both the cleanup state machine and the eligibility scan
/// read this one verdict: an overflowing anchor is retained (not due),
/// never a storage fault; a fault verdict would wedge every sweep pass
/// at the same cursor position.
fn retention_deadline(anchored_at: SystemTime, retention: Duration) -> Option<SystemTime> {
  anchored_at.checked_add(retention)
}

/// The deterministic cleanup-transaction identity for one swept receipt:
/// derived from the target transaction under a dedicated domain, so a
/// retried sweep replays the same cleanup as an idempotent no-op while
/// no other transaction can collide with it.
fn retention_sweep_operation_id(target: &TransactionId) -> crate::Result<TransactionId> {
  TransactionId::from_value(super::deterministic_transaction_value(
    RETENTION_SWEEP_DOMAIN,
    &[target.as_str().as_bytes()],
  )?)
}

/// The deterministic cleanup-transaction identity for one retention
/// candidate: distinct from [`retention_sweep_operation_id`] because
/// driving a candidate anchors a receipt and the sweep forgets an
/// anchored one, so the two state-machine steps never collide on one
/// transaction id.
fn eligibility_sweep_operation_id(target: &TransactionId) -> crate::Result<TransactionId> {
  TransactionId::from_value(super::deterministic_transaction_value(
    ELIGIBILITY_SWEEP_DOMAIN,
    &[target.as_str().as_bytes()],
  )?)
}

/// The deterministic consumption-transaction identity for one retention
/// candidate marker, so a retried consumption replays as an idempotent
/// no-op.
fn orphaned_candidate_operation_id(target: &TransactionId) -> crate::Result<TransactionId> {
  TransactionId::from_value(super::deterministic_transaction_value(
    ORPHANED_CANDIDATE_DOMAIN,
    &[target.as_str().as_bytes()],
  )?)
}

/// Deterministically rebuilds the identity of a transaction that paired the
/// given caller operations with an `AddSelf` receipt head and edge set plus
/// the permanent active used-ID marker.
///
/// Recovery rebuilds the exact operation list the original commit used, so no
/// storage snapshot is required. Empty token sets and caller operations that
/// touch the reserved receipt-internal namespace are rejected.
pub(crate) fn recover_self_referenced_transaction(
  id: &TransactionId, base_revision: &StoreRevision, caller_operations: Vec<StoreOperation>,
  tokens: &[ReceiptReferenceToken],
) -> crate::Result<ReceiptIdentity> {
  if tokens.is_empty() {
    return Err(Error::invalid_input("receipt reference change tokens"));
  }
  if caller_operations
    .iter()
    .any(operation_uses_reserved_namespace)
  {
    return Err(Error::invalid_input("metadata storage reserved namespace"));
  }
  let namespace = internal_namespace()?;
  let additional = u64::try_from(tokens.len())
    .map_err(|_| Error::resource_exhausted("receipt reference count"))?;
  let mut operations = caller_operations;
  operations.extend(self_reference_op_shapes(
    &namespace, id, tokens, additional,
  )?);
  let prepared = prepare_internal_transaction(id.clone(), base_revision.clone(), operations)?;
  Ok(ReceiptIdentity::from_parts(
    id.clone(),
    prepared.operation_digest().clone(),
  ))
}

/// The head-put + edge-put operation shape every self-referenced
/// transaction materializes: one absent-expectation reference-count head
/// row carrying `additional`, then one absent-expectation edge row per
/// reference token. Both the recovery path
/// ([`recover_self_referenced_transaction`]) and the live commit path
/// ([`build_self_reference_operations`]) rebuild this exact shape, so it
/// has one owner and cannot drift between the two sites.
fn self_reference_op_shapes(
  namespace: &StoreNamespace, self_id: &TransactionId, tokens: &[ReceiptReferenceToken],
  additional: u64,
) -> crate::Result<Vec<StoreOperation>> {
  let mut operations = Vec::new();
  operations
    .try_reserve_exact(1 + tokens.len())
    .map_err(|_| Error::resource_exhausted("receipt reference change"))?;
  operations.push(StoreOperation::Put {
    namespace: namespace.clone(),
    key: reference_head_key(self_id)?,
    expected: StoreExpectation::Absent,
    value: encode_reference_count(additional),
  });
  for token in tokens {
    operations.push(StoreOperation::Put {
      namespace: namespace.clone(),
      key: reference_edge_key(self_id, token)?,
      expected: StoreExpectation::Absent,
      value: StoreValue::new(Arc::from([])),
    });
  }
  Ok(operations)
}

pub(super) fn prepare_internal_transaction(
  id: TransactionId, base_revision: StoreRevision, mut operations: Vec<StoreOperation>,
) -> crate::Result<PreparedTransaction> {
  operations
    .try_reserve_exact(1)
    .map_err(|_| Error::resource_exhausted("metadata storage transaction"))?;
  operations.push(StoreOperation::Put {
    namespace: internal_namespace()?,
    key: used_id_key(&id)?,
    expected: StoreExpectation::Absent,
    value: marker_value(ACTIVE_MARKER_VALUE),
  });
  Ok(PreparedTransaction {
    transaction: StoreTransaction::new(id, base_revision, operations)?,
    registers: Vec::new(),
  })
}

/// Maps one direct reference commit onto its classified outcome.
#[cfg(test)]
fn map_reference_outcome(outcome: CommitOutcome) -> crate::Result<ReceiptReferenceOutcome> {
  Ok(match outcome {
    CommitOutcome::Committed(receipt) => ReceiptReferenceOutcome::Applied(receipt),
    CommitOutcome::Aborted => ReceiptReferenceOutcome::Aborted,
    CommitOutcome::Conflict => ReceiptReferenceOutcome::Conflict,
    CommitOutcome::Unknown {
      transaction,
      operation_digest,
    } => ReceiptReferenceOutcome::Unknown(ReceiptIdentity {
      transaction,
      operation_digest,
    }),
  })
}

enum LiveMarker {
  Active(StoreValue),
  Forgotten,
}

/// Each change already groups one target's tokens. Validate the whole
/// batch before the first snapshot read, preserving input order and kind.
fn validate_receipt_changes(
  self_id: &TransactionId, changes: &[ReceiptReferenceChange],
) -> crate::Result<()> {
  let mut targets_seen = BTreeSet::new();
  let mut tokens_seen = BTreeSet::new();
  for change in changes {
    if change.tokens().is_empty() {
      return Err(Error::invalid_input("receipt reference change tokens"));
    }
    for token in change.tokens() {
      if !tokens_seen.insert(&token.0) {
        return Err(Error::invalid_input("receipt reference change token"));
      }
    }
    let target = match change {
      ReceiptReferenceChange::AddSelf(_) => self_id,
      #[cfg(test)]
      ReceiptReferenceChange::Add { target, .. } => target.transaction(),
      ReceiptReferenceChange::Remove { target, .. } => {
        if target.transaction() == self_id {
          return Err(Error::invalid_input("receipt reference change target"));
        }
        target.transaction()
      }
    };
    if !targets_seen.insert(target) {
      return Err(Error::invalid_input("receipt reference change target"));
    }
  }
  Ok(())
}

/// Builds one grouped change's final operations. Only reachable within
/// this module (the expansion seam below drives it), so the
/// [`FinalRemovalAction`] disposition stays module-private.
async fn build_receipt_change_operations(
  snapshot: &dyn StoreSnapshot, namespace: &StoreNamespace, self_id: &TransactionId,
  change: &ReceiptReferenceChange, removal: FinalRemovalAction,
) -> crate::Result<Vec<StoreOperation>> {
  let tokens = change.tokens();
  let additional = u64::try_from(tokens.len())
    .map_err(|_| Error::resource_exhausted("receipt reference count"))?;
  let target = match change {
    ReceiptReferenceChange::Remove { target, .. } => target,
    #[cfg(test)]
    ReceiptReferenceChange::Add { target, .. } if target.transaction() != self_id => target,
    _ => {
      return build_self_reference_operations(snapshot, namespace, self_id, tokens, additional)
        .await;
    }
  };
  let active_marker = match verify_live_marker(snapshot, namespace, target.transaction()).await? {
    LiveMarker::Active(marker) => marker,
    LiveMarker::Forgotten => return Err(Error::conflict("receipt reference target")),
  };

  // The multi-token change group keeps its read order (head,
  // anchor, every edge, then the audit): the read sequence is observable
  // to fault-injecting providers and pinned by tests, and it differs from
  // the single-edge order inside `load_reference_state`, so this site
  // cannot share that helper without a mode flag.
  let head_key = reference_head_key(target.transaction())?;
  let anchor_key = eligibility_anchor_key(target.transaction())?;
  let head = snapshot.get(namespace, &head_key).await?;
  let anchor = snapshot.get(namespace, &anchor_key).await?;
  let mut edges = Vec::new();
  edges
    .try_reserve_exact(tokens.len())
    .map_err(|_| Error::resource_exhausted("receipt reference change"))?;
  for token in tokens {
    edges.push(
      snapshot
        .get(namespace, &reference_edge_key(target.transaction(), token)?)
        .await?,
    );
  }
  let count = audit_reference_index(
    snapshot,
    namespace,
    target.transaction(),
    head.as_ref(),
    anchor.as_ref(),
  )
  .await?;

  let mut operations = Vec::new();
  #[cfg(test)]
  if matches!(change, ReceiptReferenceChange::Add { .. }) {
    let next = count
      .checked_add(additional)
      .ok_or_else(|| Error::resource_exhausted("receipt reference count"))?;
    operations
      .try_reserve_exact(1 + tokens.len() + usize::from(anchor.is_some()))
      .map_err(|_| Error::resource_exhausted("receipt reference change"))?;
    let head_expectation = match &head {
      Some(value) => StoreExpectation::Exact(value.digest().clone()),
      None => StoreExpectation::Absent,
    };
    operations.push(StoreOperation::Put {
      namespace: namespace.clone(),
      key: head_key,
      expected: head_expectation,
      value: encode_reference_count(next),
    });
    for (token, edge) in tokens.iter().zip(&edges) {
      if edge.is_some() {
        return Err(Error::conflict("receipt reference token"));
      }
      operations.push(StoreOperation::Put {
        namespace: namespace.clone(),
        key: reference_edge_key(target.transaction(), token)?,
        expected: StoreExpectation::Absent,
        value: StoreValue::new(Arc::from([])),
      });
    }
    if let Some(anchor) = anchor {
      decode_anchor_value(anchor.as_bytes())?;
      operations.push(StoreOperation::Delete {
        namespace: namespace.clone(),
        key: anchor_key,
        expected: anchor.digest().clone(),
      });
    }
    return Ok(operations);
  }

  if edges.iter().any(Option::is_none) {
    return Err(Error::conflict("receipt reference token"));
  }
  let head = head.ok_or_else(|| super::storage_corrupt(ProviderErrorContext::StorageSnapshot))?;
  let remaining = count
    .checked_sub(additional)
    .ok_or_else(|| super::storage_corrupt(ProviderErrorContext::StorageSnapshot))?;
  let final_removal = remaining == 0;
  operations
    .try_reserve_exact(
      tokens.len()
        + 1
        + usize::from(final_removal)
        + usize::from(final_removal && matches!(removal, FinalRemovalAction::ForgetInline)),
    )
    .map_err(|_| Error::resource_exhausted("receipt reference change"))?;
  for (token, edge) in tokens.iter().zip(&edges) {
    let Some(edge) = edge else {
      return Err(Error::conflict("receipt reference token"));
    };
    operations.push(StoreOperation::Delete {
      namespace: namespace.clone(),
      key: reference_edge_key(target.transaction(), token)?,
      expected: edge.digest().clone(),
    });
  }
  if final_removal {
    operations.push(StoreOperation::Delete {
      namespace: namespace.clone(),
      key: head_key,
      expected: head.digest().clone(),
    });
    match removal {
      FinalRemovalAction::ForgetInline => {
        // The receipt just lost its last reference inside a
        // deterministic completion, so the same transaction drives the
        // cleanup state machine's forget arm: the permanent used-ID
        // marker flips to forgotten (the transaction id stays
        // reserved forever) and the provider receipt row is dropped,
        // leaving no retention work for the background sweep. The
        // reference audit already proved no anchor exists (a
        // referenced receipt never carries one), so this forget arm
        // needs no anchor step.
        operations.push(StoreOperation::Put {
          namespace: namespace.clone(),
          key: used_id_key(target.transaction())?,
          expected: StoreExpectation::Exact(active_marker.digest().clone()),
          value: marker_value(FORGOTTEN_MARKER_VALUE),
        });
        operations.push(StoreOperation::ForgetReceipt {
          transaction: target.transaction().clone(),
          expected_operation_digest: target.operation_digest().clone(),
        });
      }
      FinalRemovalAction::RetentionCandidate => {
        // The interrupted-flow resolution cannot know the receipt's
        // fate from durable evidence, so nothing durable but the
        // receipt's own provider row names its operation digest any
        // more. The same transaction writes the retention candidate
        // that carries it (see [`RETENTION_CANDIDATE_TAG`]); the
        // eligibility sweep drives the receipt through the cleanup
        // state machine and consumes the marker again, so it never
        // accumulates. The marker is not an anchor: a receipt that
        // still carried a reference never reaches this branch.
        operations.push(StoreOperation::Put {
          namespace: namespace.clone(),
          key: retention_candidate_key(target.transaction())?,
          expected: StoreExpectation::Absent,
          value: candidate_value(target.operation_digest()),
        });
      }
    }
  } else {
    operations.push(StoreOperation::Put {
      namespace: namespace.clone(),
      key: head_key,
      expected: StoreExpectation::Exact(head.digest().clone()),
      value: encode_reference_count(remaining),
    });
  }
  Ok(operations)
}

/// Expands receipt-reference changes into their grouped final head,
/// edge, and anchor operations against one immutable snapshot and
/// appends them to `operations`: the single owner-local expansion seam
/// every prepare and cleanup site funnels through, so the grouping,
/// group order, and transaction budget cannot drift between sites.
/// Deterministic completion sites call this seam directly: a receipt
/// that loses its last reference here is forgotten in the same
/// transaction (see [`FinalRemovalAction::ForgetInline`]).
pub(super) async fn extend_with_receipt_change_operations(
  snapshot: &dyn StoreSnapshot, namespace: &StoreNamespace, self_id: &TransactionId,
  changes: Vec<ReceiptReferenceChange>, operations: &mut Vec<StoreOperation>,
) -> crate::Result<()> {
  expand_receipt_change_operations(
    snapshot,
    namespace,
    self_id,
    changes,
    FinalRemovalAction::ForgetInline,
    operations,
  )
  .await
}

/// The disposition-aware core of [`extend_with_receipt_change_operations`]:
/// only the interrupted-flow resolution passes a final-removal action
/// other than the deterministic inline forget.
async fn expand_receipt_change_operations(
  snapshot: &dyn StoreSnapshot, namespace: &StoreNamespace, self_id: &TransactionId,
  changes: Vec<ReceiptReferenceChange>, removal: FinalRemovalAction,
  operations: &mut Vec<StoreOperation>,
) -> crate::Result<()> {
  validate_receipt_changes(self_id, &changes)?;
  for change in &changes {
    let built =
      build_receipt_change_operations(snapshot, namespace, self_id, change, removal).await?;
    operations
      .try_reserve_exact(built.len())
      .map_err(|_| Error::resource_exhausted("metadata storage transaction"))?;
    operations.extend(built);
  }
  Ok(())
}

async fn build_self_reference_operations(
  snapshot: &dyn StoreSnapshot, namespace: &StoreNamespace, self_id: &TransactionId,
  tokens: &[ReceiptReferenceToken], additional: u64,
) -> crate::Result<Vec<StoreOperation>> {
  if snapshot
    .get(namespace, &used_id_key(self_id)?)
    .await?
    .is_some()
  {
    return Err(Error::conflict("receipt reference target"));
  }
  let head = snapshot
    .get(namespace, &reference_head_key(self_id)?)
    .await?;
  audit_reference_index(snapshot, namespace, self_id, head.as_ref(), None).await?;
  if head.is_some() {
    return Err(Error::conflict("receipt reference target"));
  }
  self_reference_op_shapes(namespace, self_id, tokens, additional)
}

/// Builds the pending-record delete for one resolved frozen journal,
/// paired (in the same shape as the pending cleanup pairs them) with
/// the removal of the record's reference token from the live target
/// receipt, so a receipt touched by a declared-uncommitted transaction
/// can anchor and be forgotten again. A forgotten target receipt carries
/// no reachable reference set, so the record delete alone applies. A
/// removal that takes the target's last reference leaves the retention
/// candidate (see
/// [`FinalRemovalAction::RetentionCandidate`]): the interrupted flow's
/// durable evidence is indeterminate, which is exactly the population
/// the eligibility sweep exists to collect.
pub(super) async fn build_pending_record_delete_operations(
  snapshot: &dyn StoreSnapshot, operation_id: &TransactionId, target: &ReceiptIdentity,
  token: &ReceiptReferenceToken, record_namespace: StoreNamespace, record_key: StoreKey,
  record_expected: Digest,
) -> crate::Result<Vec<StoreOperation>> {
  let mut operations = Vec::new();
  operations
    .try_reserve_exact(1)
    .map_err(|_| Error::resource_exhausted("pending cleanup transaction"))?;
  operations.push(StoreOperation::Delete {
    namespace: record_namespace,
    key: record_key,
    expected: record_expected,
  });
  let namespace = internal_namespace()?;
  if matches!(
    verify_live_marker(snapshot, &namespace, target.transaction()).await?,
    LiveMarker::Active(_)
  ) {
    expand_receipt_change_operations(
      snapshot,
      &namespace,
      operation_id,
      vec![ReceiptReferenceChange::Remove {
        target: target.clone(),
        tokens: vec![token.clone()],
      }],
      FinalRemovalAction::RetentionCandidate,
      &mut operations,
    )
    .await?;
  }
  Ok(operations)
}

/// One read of the receipt-reference bookkeeping for a target receipt:
/// the head and eligibility-anchor keys with their current values, plus
/// the audited live reference count. Every reference mutation and
/// cleanup path funnels through this read so the key layout, read
/// order, and index audit cannot drift between sites. The optional
/// single-token edge (add/remove paths) is read between the head and
/// anchor reads, exactly as the pre-dedup sites did: the read order is
/// observable to fault-injecting providers and pinned by tests. Only
/// the test-only direct reference paths consume the head and edge
/// values themselves, so those fields exist in test builds only.
struct ReceiptReferenceState {
  head_key: StoreKey,
  anchor_key: StoreKey,
  #[cfg(test)]
  edge_key: Option<StoreKey>,
  #[cfg(test)]
  head: Option<StoreValue>,
  /// The edge value when a token was given: `Some` when the edge exists,
  /// `None` when absent (or no token was requested).
  #[cfg(test)]
  edge: Option<StoreValue>,
  anchor: Option<StoreValue>,
  audited_count: u64,
}

#[cfg_attr(not(test), allow(unused_variables))]
async fn load_reference_state(
  snapshot: &dyn StoreSnapshot, namespace: &StoreNamespace, transaction: &TransactionId,
  edge_token: Option<&ReceiptReferenceToken>,
) -> crate::Result<ReceiptReferenceState> {
  let head_key = reference_head_key(transaction)?;
  // The head read stays in every build: the read order between the head,
  // edge, and anchor reads is observable to fault-injecting providers.
  let head = snapshot.get(namespace, &head_key).await?;
  #[cfg(test)]
  let edge_key = match edge_token {
    Some(token) => Some(reference_edge_key(transaction, token)?),
    None => None,
  };
  #[cfg(test)]
  let edge = match &edge_key {
    Some(key) => snapshot.get(namespace, key).await?,
    None => None,
  };
  let anchor_key = eligibility_anchor_key(transaction)?;
  let anchor = snapshot.get(namespace, &anchor_key).await?;
  let audited_count = audit_reference_index(
    snapshot,
    namespace,
    transaction,
    head.as_ref(),
    anchor.as_ref(),
  )
  .await?;
  Ok(ReceiptReferenceState {
    head_key,
    anchor_key,
    #[cfg(test)]
    edge_key,
    #[cfg(test)]
    head,
    #[cfg(test)]
    edge,
    anchor,
    audited_count,
  })
}

async fn verify_live_marker(
  snapshot: &dyn StoreSnapshot, namespace: &StoreNamespace, transaction: &TransactionId,
) -> crate::Result<LiveMarker> {
  let marker = snapshot.get(namespace, &used_id_key(transaction)?).await?;
  match marker {
    Some(value) if value.as_bytes() == ACTIVE_MARKER_VALUE => Ok(LiveMarker::Active(value)),
    Some(value) if value.as_bytes() == FORGOTTEN_MARKER_VALUE => Ok(LiveMarker::Forgotten),
    _ => Err(super::storage_corrupt(
      ProviderErrorContext::StorageSnapshot,
    )),
  }
}

async fn audit_reference_index(
  snapshot: &dyn StoreSnapshot, namespace: &StoreNamespace, transaction: &TransactionId,
  head: Option<&StoreValue>, anchor: Option<&StoreValue>,
) -> crate::Result<u64> {
  let prefix = reference_edge_prefix(transaction)?;
  let mut scan = snapshot.scan(namespace, &prefix).await?;
  let mut count = 0_u64;
  while let Some(entry) = scan.next().await? {
    let key = entry.key().as_bytes();
    if entry.namespace() != namespace
      || !key.starts_with(&prefix)
      || key.len()
        != prefix
          .len()
          .checked_add(REFERENCE_TOKEN_WIDTH)
          .ok_or_else(|| Error::resource_exhausted("receipt reference key"))?
      || !entry.value().as_bytes().is_empty()
    {
      return Err(super::storage_corrupt(
        ProviderErrorContext::StorageSnapshot,
      ));
    }
    count = increment_reference_count(count)?;
  }

  match head {
    None if count == 0 => {}
    Some(value) if decode_reference_count(value)? == count => {}
    _ => {
      return Err(super::storage_corrupt(
        ProviderErrorContext::StorageSnapshot,
      ));
    }
  }
  if count > 0 && anchor.is_some() {
    return Err(super::storage_corrupt(
      ProviderErrorContext::StorageSnapshot,
    ));
  }
  Ok(count)
}

pub(super) fn increment_reference_count(count: u64) -> crate::Result<u64> {
  count
    .checked_add(1)
    .ok_or_else(|| Error::resource_exhausted("receipt reference count"))
}

fn marker_value(bytes: &'static [u8]) -> StoreValue {
  StoreValue::new(Arc::from(bytes))
}

pub(super) fn operation_uses_reserved_namespace(operation: &StoreOperation) -> bool {
  match operation {
    StoreOperation::Check { namespace, .. }
    | StoreOperation::Put { namespace, .. }
    | StoreOperation::Delete { namespace, .. } => namespace.as_str() == INTERNAL_NAMESPACE,
    StoreOperation::ForgetReceipt { .. } => true,
  }
}

/// Whether one operation's namespace admits a non-core-verb writer: the
/// family catalog's declared admission decides, and an unknown namespace
/// denies (fail-closed: only catalog families carry rows).
fn operation_externally_admitted(operation: &StoreOperation) -> bool {
  match operation {
    StoreOperation::Check { namespace, .. }
    | StoreOperation::Put { namespace, .. }
    | StoreOperation::Delete { namespace, .. } => {
      super::families::external_write_admitted(namespace).unwrap_or(false)
    }
    StoreOperation::ForgetReceipt { .. } => false,
  }
}

pub(crate) fn internal_namespace() -> crate::Result<StoreNamespace> {
  super::families::namespace(INTERNAL_NAMESPACE)
}

pub(crate) fn used_id_key(transaction: &TransactionId) -> crate::Result<StoreKey> {
  tagged_transaction_key(USED_ID_TAG, transaction)
}

pub(crate) fn reference_head_key(transaction: &TransactionId) -> crate::Result<StoreKey> {
  tagged_transaction_key(REFERENCE_HEAD_TAG, transaction)
}

pub(super) fn eligibility_anchor_key(transaction: &TransactionId) -> crate::Result<StoreKey> {
  tagged_transaction_key(ELIGIBILITY_ANCHOR_TAG, transaction)
}

fn retention_candidate_key(transaction: &TransactionId) -> crate::Result<StoreKey> {
  tagged_transaction_key(RETENTION_CANDIDATE_TAG, transaction)
}

/// Encodes one retention-candidate value: exactly the operation digest
/// of the receipt that lost its last reference (see
/// [`RETENTION_CANDIDATE_TAG`] for the key layout).
fn candidate_value(operation_digest: &Digest) -> StoreValue {
  StoreValue::new(Arc::from(operation_digest.as_bytes().to_vec()))
}

/// Decodes one retention-candidate value; any other length is
/// corruption.
fn decode_candidate_value(value: &[u8]) -> crate::Result<Digest> {
  let digest_bytes: [u8; 32] = value
    .try_into()
    .map_err(|_| super::storage_corrupt(ProviderErrorContext::StorageSnapshot))?;
  Ok(Digest::from_bytes(digest_bytes))
}

fn tagged_transaction_key(tag: &[u8], transaction: &TransactionId) -> crate::Result<StoreKey> {
  let transaction = transaction.as_str().as_bytes();
  let capacity = tag
    .len()
    .checked_add(transaction.len())
    .ok_or_else(|| Error::resource_exhausted("receipt metadata key"))?;
  let mut key = Vec::new();
  key
    .try_reserve_exact(capacity)
    .map_err(|_| Error::resource_exhausted("receipt metadata key"))?;
  key.extend_from_slice(tag);
  key.extend_from_slice(transaction);
  Ok(StoreKey::new(Arc::from(key)))
}

fn reference_edge_prefix(transaction: &TransactionId) -> crate::Result<Vec<u8>> {
  let transaction = transaction.as_str().as_bytes();
  let transaction_length = u16::try_from(transaction.len())
    .map_err(|_| Error::resource_exhausted("receipt reference key"))?;
  let capacity = REFERENCE_EDGE_TAG
    .len()
    .checked_add(2)
    .and_then(|value| value.checked_add(transaction.len()))
    .ok_or_else(|| Error::resource_exhausted("receipt reference key"))?;
  let mut prefix = Vec::new();
  prefix
    .try_reserve_exact(capacity)
    .map_err(|_| Error::resource_exhausted("receipt reference key"))?;
  prefix.extend_from_slice(REFERENCE_EDGE_TAG);
  prefix.extend_from_slice(&transaction_length.to_be_bytes());
  prefix.extend_from_slice(transaction);
  Ok(prefix)
}

pub(crate) fn reference_edge_key(
  transaction: &TransactionId, token: &ReceiptReferenceToken,
) -> crate::Result<StoreKey> {
  let mut key = reference_edge_prefix(transaction)?;
  key
    .try_reserve_exact(token.0.as_bytes().len())
    .map_err(|_| Error::resource_exhausted("receipt reference key"))?;
  key.extend_from_slice(token.0.as_bytes());
  Ok(StoreKey::new(Arc::from(key)))
}

pub(crate) fn encode_reference_count(count: u64) -> StoreValue {
  StoreValue::new(Arc::from(count.to_be_bytes()))
}

fn decode_reference_count(value: &StoreValue) -> crate::Result<u64> {
  let bytes: [u8; 8] = value
    .as_bytes()
    .try_into()
    .map_err(|_| super::storage_corrupt(ProviderErrorContext::StorageSnapshot))?;
  let count = u64::from_be_bytes(bytes);
  if count == 0 {
    return Err(super::storage_corrupt(
      ProviderErrorContext::StorageSnapshot,
    ));
  }
  Ok(count)
}

/// Encodes one eligibility-anchor value: the anchoring wall time that
/// starts the retention clock alongside the operation digest the forget
/// must condition on, so a retention sweep can rebuild the exact receipt
/// identity from durable state alone.
pub(super) fn encode_anchor_value(anchored_at: SystemTime, operation_digest: &Digest) -> Vec<u8> {
  let mut encoded = Vec::with_capacity(WALL_TIME_WIDTH + 32);
  encoded.extend_from_slice(&encode_wall_time(anchored_at));
  encoded.extend_from_slice(operation_digest.as_bytes());
  encoded
}

/// Decodes one eligibility-anchor value; any other length is corruption.
pub(super) fn decode_anchor_value(value: &[u8]) -> crate::Result<(SystemTime, Digest)> {
  if value.len() != WALL_TIME_WIDTH + 32 {
    return Err(super::storage_corrupt(
      ProviderErrorContext::StorageSnapshot,
    ));
  }
  let anchored_at = decode_wall_time(&value[..WALL_TIME_WIDTH])?;
  let digest_bytes: [u8; 32] = value[WALL_TIME_WIDTH..]
    .try_into()
    .map_err(|_| super::storage_corrupt(ProviderErrorContext::StorageSnapshot))?;
  Ok((anchored_at, Digest::from_bytes(digest_bytes)))
}

pub(super) fn encode_wall_time(value: SystemTime) -> [u8; WALL_TIME_WIDTH] {
  let (sign, duration) = match value.duration_since(UNIX_EPOCH) {
    Ok(duration) => (0, duration),
    Err(error) => (1, error.duration()),
  };
  let mut encoded = [0; WALL_TIME_WIDTH];
  encoded[0] = sign;
  encoded[1..9].copy_from_slice(&duration.as_secs().to_be_bytes());
  encoded[9..13].copy_from_slice(&duration.subsec_nanos().to_be_bytes());
  encoded
}

pub(super) fn decode_wall_time(encoded: &[u8]) -> crate::Result<SystemTime> {
  if encoded.len() != WALL_TIME_WIDTH {
    return Err(super::storage_corrupt(
      ProviderErrorContext::StorageSnapshot,
    ));
  }
  let sign = encoded[0];
  let seconds = u64::from_be_bytes(
    encoded[1..9]
      .try_into()
      .map_err(|_| super::storage_corrupt(ProviderErrorContext::StorageSnapshot))?,
  );
  let nanos = u32::from_be_bytes(
    encoded[9..13]
      .try_into()
      .map_err(|_| super::storage_corrupt(ProviderErrorContext::StorageSnapshot))?,
  );
  if nanos >= NANOS_PER_SECOND || (sign == 1 && seconds == 0 && nanos == 0) {
    return Err(super::storage_corrupt(
      ProviderErrorContext::StorageSnapshot,
    ));
  }
  let duration = Duration::new(seconds, nanos);
  match sign {
    0 => UNIX_EPOCH
      .checked_add(duration)
      .ok_or_else(|| super::storage_corrupt(ProviderErrorContext::StorageSnapshot)),
    1 => UNIX_EPOCH
      .checked_sub(duration)
      .ok_or_else(|| super::storage_corrupt(ProviderErrorContext::StorageSnapshot)),
    _ => Err(super::storage_corrupt(
      ProviderErrorContext::StorageSnapshot,
    )),
  }
}

/// Test-only anchoring seam for runtime-level tests: the automated
/// retention tick test drives the real sweep against a receipt anchored
/// through the owning cleanup state machine, never a synthetic row.
#[cfg(test)]
pub(crate) mod retention_testing {
  use super::{MetadataStore, ReceiptCleanupOutcome, ReceiptIdentity};
  use crate::{CommitReceipt, Result, api::Entropy};

  /// Anchors one committed receipt through the owning cleanup state
  /// machine. Returns `false` when the receipt did not grow an anchor:
  /// after a retention pass forgot it, the forgotten marker wins and the
  /// state machine conflicts instead.
  pub(crate) async fn anchor_receipt(
    store: &MetadataStore, entropy: &dyn Entropy, receipt: &CommitReceipt,
  ) -> Result<bool> {
    let identity = ReceiptIdentity::from_receipt(receipt);
    let operation_id = crate::TransactionId::generate(entropy)?;
    let outcome = store.cleanup_receipt(&identity, operation_id).await?;
    Ok(matches!(outcome, ReceiptCleanupOutcome::Anchored(_)))
  }
}

#[cfg(test)]
mod receipt_retention_tests {
  use std::{
    sync::{Arc, atomic::Ordering},
    time::{Duration, UNIX_EPOCH},
  };

  use super::{
    ACTIVE_MARKER_VALUE, FORGOTTEN_MARKER_VALUE, MetadataStore, RETENTION_SWEEP_BOUND,
    ReceiptCleanupOutcome, ReceiptIdentity, ReceiptReferenceChange, ReceiptReferenceToken,
    build_pending_record_delete_operations, eligibility_anchor_key, internal_namespace,
    prepare_internal_transaction, reference_head_key, retention_candidate_key, used_id_key,
  };
  use crate::{
    Digest, StoreExpectation, StoreOperation, StoreValue,
    storage::{
      contract::{
        ReferenceFactory,
        helpers::{ManualClock, commit_target, committed, open_engine},
        required_capabilities,
      },
      test_util::{key as store_key, namespace, transaction_id, value},
    },
  };

  /// Anchor ids live in a disjoint transaction-id range from the commit
  /// ids, so every receipt's anchor operation stays distinct.
  const ANCHOR_OPERATION_OFFSET: u64 = 1_000_000;

  /// Commits and anchors one receipt under the sweep's own retention
  /// clock, exactly as production anchoring does (through the owning
  /// cleanup state machine, never a synthetic anchor row).
  async fn commit_and_anchor(store: &MetadataStore, index: u64) {
    let snapshot = store.snapshot().await.unwrap();
    let prepared = store
      .prepare_core_verb_transaction(
        transaction_id(index),
        snapshot.revision().clone(),
        vec![StoreOperation::Put {
          namespace: namespace("retention-sweep-bound"),
          key: store_key(&index.to_be_bytes()),
          expected: StoreExpectation::Absent,
          value: value(b"target"),
        }],
      )
      .unwrap();
    let receipt = committed(store.commit(prepared).await.unwrap());
    let identity = ReceiptIdentity::from_receipt(&receipt);
    assert!(matches!(
      store
        .cleanup_receipt(&identity, transaction_id(index + ANCHOR_OPERATION_OFFSET))
        .await
        .unwrap(),
      ReceiptCleanupOutcome::Anchored(_)
    ));
  }

  /// A population past the sweep bound still drains: the pass that
  /// stops at the bound forgets the targets it already collected and
  /// reports `remaining`, and repeated passes reach a full, idempotent
  /// drain (a bound guard that
  /// `return`s before the cleanup loop runs would do exactly that).
  #[tokio::test]
  async fn retention_sweep_drains_a_population_larger_than_the_bound() {
    let factory = Arc::new(ReferenceFactory::new(required_capabilities()));
    let clock = Arc::new(ManualClock::new(UNIX_EPOCH + Duration::from_secs(100)));
    let store = open_engine(&factory, Duration::from_secs(10), Arc::clone(&clock)).await;
    for index in 0..(RETENTION_SWEEP_BOUND as u64 + 1) {
      commit_and_anchor(&store, index).await;
    }
    // Every anchor's deadline has passed: all 4097 are due.
    clock.set(UNIX_EPOCH + Duration::from_secs(200));

    let report = store.apply_receipt_retention().await.unwrap();
    assert_eq!(report.forgotten(), RETENTION_SWEEP_BOUND as u64);
    assert!(report.remaining(), "the first pass stopped at the bound");

    let report = store.apply_receipt_retention().await.unwrap();
    assert_eq!(
      report.forgotten(),
      1,
      "the next pass reaches the leftover anchor"
    );
    assert!(!report.remaining(), "the anchored population is drained");

    let report = store.apply_receipt_retention().await.unwrap();
    assert_eq!(report.forgotten(), 0);
    assert!(!report.remaining(), "a drained population stays drained");
  }

  /// The anti-starvation property of the rotating scan: a retained
  /// (not-yet-due) prefix longer than the sweep bound must not pin
  /// every pass to the same prefix: the cursor resumes after the last
  /// examined key, so the due anchor behind the prefix is still reached
  /// (a bound counting only due targets would scan the whole retained
  /// prefix unbounded, and a prefix-first
  /// layout could never progress past it).
  #[tokio::test]
  async fn retention_sweep_rotates_past_a_retained_prefix_longer_than_the_bound() {
    let factory = Arc::new(ReferenceFactory::new(required_capabilities()));
    let clock = Arc::new(ManualClock::new(UNIX_EPOCH + Duration::from_secs(100)));
    let store = open_engine(&factory, Duration::from_secs(10), Arc::clone(&clock)).await;
    // The due anchor sorts last: anchor it first under the early clock,
    // then fill the whole bound-sized prefix with later-anchored
    // receipts whose deadlines are still ahead.
    commit_and_anchor(&store, RETENTION_SWEEP_BOUND as u64).await;
    clock.set(UNIX_EPOCH + Duration::from_secs(200));
    for index in 0..RETENTION_SWEEP_BOUND as u64 {
      commit_and_anchor(&store, index).await;
    }

    // The first pass examines exactly the retained prefix, stops at
    // the bound without scanning further, and forgets nothing.
    let report = store.apply_receipt_retention().await.unwrap();
    assert_eq!(report.forgotten(), 0);
    assert!(
      report.remaining(),
      "the scan stopped inside the retained prefix"
    );

    // The next pass resumes after the prefix and reaches the due
    // anchor behind it.
    let report = store.apply_receipt_retention().await.unwrap();
    assert_eq!(
      report.forgotten(),
      1,
      "the rotation must reach the due anchor"
    );
    assert!(!report.remaining(), "the scan ran past the last anchor");

    // Once the prefix itself becomes due, the wrapped cursor drains it
    // across bounded passes exactly like a fresh population: the pass
    // left behind is exactly one bound large, so the scan runs to its
    // natural end without stopping at the bound.
    clock.set(UNIX_EPOCH + Duration::from_secs(300));
    let report = store.apply_receipt_retention().await.unwrap();
    assert_eq!(report.forgotten(), RETENTION_SWEEP_BOUND as u64);
    assert!(
      !report.remaining(),
      "a bound-sized remainder drains fully in one pass"
    );
    let report = store.apply_receipt_retention().await.unwrap();
    assert_eq!(report.forgotten(), 0);
    assert!(!report.remaining(), "the population is fully drained");
  }

  #[tokio::test]
  async fn retention_sweep_skips_unusable_anchors_and_still_advances() {
    let factory = Arc::new(ReferenceFactory::new(required_capabilities()));
    let clock = Arc::new(ManualClock::new(UNIX_EPOCH + Duration::from_secs(100)));
    let store = open_engine(&factory, Duration::from_secs(10), Arc::clone(&clock)).await;
    let namespace = internal_namespace().unwrap();
    let skipped = [
      (transaction_id(1), vec![0xFF, 0x00]),
      // Adding the retention interval to this instant overflows the clock.
      #[cfg(unix)]
      (
        transaction_id(2),
        super::encode_anchor_value(
          UNIX_EPOCH + Duration::from_secs(i64::MAX as u64),
          &Digest::from_bytes([7; 32]),
        ),
      ),
    ];
    for (id, bytes) in &skipped {
      let snapshot = store.snapshot().await.unwrap();
      let prepared = prepare_internal_transaction(
        id.clone(),
        snapshot.revision().clone(),
        vec![StoreOperation::Put {
          namespace: namespace.clone(),
          key: eligibility_anchor_key(id).unwrap(),
          expected: StoreExpectation::Absent,
          value: StoreValue::new(Arc::from(bytes.as_slice())),
        }],
      )
      .unwrap();
      drop(snapshot);
      committed(store.commit(prepared).await.unwrap());
    }
    // The real receipt sorts after the entries the scan must skip.
    commit_and_anchor(&store, 3).await;
    clock.set(UNIX_EPOCH + Duration::from_secs(200));

    let report = store.apply_receipt_retention().await.unwrap();
    assert_eq!(
      report.forgotten(),
      1,
      "the good anchor behind the bad one is collected"
    );
    assert!(!report.remaining(), "the scan ran to its natural end");

    let snapshot = store.snapshot().await.unwrap();
    for (id, bytes) in &skipped {
      let stored = snapshot
        .get(&namespace, &eligibility_anchor_key(id).unwrap())
        .await
        .unwrap()
        .expect("skipped anchors stay intact");
      assert_eq!(stored.as_bytes(), bytes.as_slice());
    }
    drop(snapshot);

    // The scan reached its natural end, so the cursor reset; the second
    // pass below is the real progress evidence: it must complete instead
    // of failing at the same position.
    let report = store.apply_receipt_retention().await.unwrap();
    assert_eq!(report.forgotten(), 0);
    assert!(
      !report.remaining(),
      "a second pass makes progress instead of wedging"
    );
  }

  /// The deterministic completion seam forgets a receipt in the very
  /// transaction that removes its last reference: the used-ID marker
  /// flips to forgotten, the provider receipt row is dropped, and no
  /// anchor or retention candidate is left behind, so repeated
  /// eligibility passes stay commit-quiet (a final removal leaving a
  /// retention candidate would make the sweep commit the
  /// anchor and the marker consumption on the node's first tick).
  #[tokio::test]
  async fn final_removal_forgets_the_receipt_in_the_same_transaction() {
    let factory = Arc::new(ReferenceFactory::new(required_capabilities()));
    let clock = Arc::new(ManualClock::new(UNIX_EPOCH + Duration::from_secs(100)));
    let store = open_engine(&factory, Duration::from_secs(10), Arc::clone(&clock)).await;
    let (_, target) = commit_target(&store, 500).await;
    let internal = internal_namespace().unwrap();
    let candidate_key = retention_candidate_key(target.transaction()).unwrap();
    let anchor_key = eligibility_anchor_key(target.transaction()).unwrap();
    let marker_key = used_id_key(target.transaction()).unwrap();
    let tokens = [
      ReceiptReferenceToken::from_digest(Digest::from_bytes([41; 32])),
      ReceiptReferenceToken::from_digest(Digest::from_bytes([42; 32])),
    ];
    for (offset, token) in tokens.iter().enumerate() {
      assert!(matches!(
        store
          .add_receipt_reference(
            &target,
            token,
            transaction_id(501 + u64::try_from(offset).unwrap()),
          )
          .await
          .unwrap(),
        super::ReceiptReferenceOutcome::Applied(_)
      ));
    }

    let snapshot = store.snapshot().await.unwrap();
    let prepared = store
      .prepare_transaction_with_receipt_changes(
        snapshot.as_ref(),
        transaction_id(503),
        vec![],
        vec![ReceiptReferenceChange::Remove {
          target: target.clone(),
          tokens: vec![tokens[0].clone()],
        }],
      )
      .await
      .unwrap();
    drop(snapshot);
    committed(store.commit(prepared).await.unwrap());
    let snapshot = store.snapshot().await.unwrap();
    assert!(
      snapshot
        .get(&internal, &candidate_key)
        .await
        .unwrap()
        .is_none(),
      "an intermediate removal leaves the reference state machine unchanged"
    );
    assert_eq!(
      snapshot
        .get(&internal, &marker_key)
        .await
        .unwrap()
        .unwrap()
        .as_bytes(),
      ACTIVE_MARKER_VALUE,
      "the intermediate removal keeps the receipt live"
    );
    drop(snapshot);

    let snapshot = store.snapshot().await.unwrap();
    let prepared = store
      .prepare_transaction_with_receipt_changes(
        snapshot.as_ref(),
        transaction_id(504),
        vec![],
        vec![ReceiptReferenceChange::Remove {
          target: target.clone(),
          tokens: vec![tokens[1].clone()],
        }],
      )
      .await
      .unwrap();
    drop(snapshot);
    committed(store.commit(prepared).await.unwrap());
    let snapshot = store.snapshot().await.unwrap();
    assert_eq!(
      snapshot
        .get(&internal, &marker_key)
        .await
        .unwrap()
        .unwrap()
        .as_bytes(),
      FORGOTTEN_MARKER_VALUE,
      "the final removal flips the used-ID marker to forgotten"
    );
    assert!(
      snapshot
        .get(
          &internal,
          &reference_head_key(target.transaction()).unwrap()
        )
        .await
        .unwrap()
        .is_none(),
      "the final removal deletes the reference head"
    );
    assert!(
      snapshot
        .get(&internal, &candidate_key)
        .await
        .unwrap()
        .is_none(),
      "the deterministic completion leaves no retention candidate"
    );
    assert!(
      snapshot
        .get(&internal, &anchor_key)
        .await
        .unwrap()
        .is_none(),
      "the deterministic completion leaves no anchor either"
    );
    drop(snapshot);
    assert!(
      !factory
        .state
        .lock()
        .unwrap()
        .receipts
        .contains_key(target.transaction()),
      "the final removal drops the provider receipt row"
    );

    // The eligibility sweep stays commit-quiet over the completed flow:
    // no candidate, no anchor, nothing to forget.
    let commits_before = factory.commit_calls.load(Ordering::SeqCst);
    for _ in 0..3 {
      let report = store.apply_receipt_retention().await.unwrap();
      assert_eq!(report.forgotten(), 0);
      assert!(!report.remaining());
    }
    assert_eq!(
      factory.commit_calls.load(Ordering::SeqCst),
      commits_before,
      "repeated eligibility passes must not commit over a completed flow"
    );
    assert!(
      matches!(
        store
          .cleanup_receipt(&target, transaction_id(505))
          .await
          .unwrap(),
        ReceiptCleanupOutcome::Conflict
      ),
      "a forgotten receipt never re-enters the cleanup state machine"
    );
  }

  /// An interrupted flow's final reference removal leaves a candidate
  /// rather than guessing whether its target receipt can be forgotten.
  async fn interrupted_target(store: &MetadataStore) -> ReceiptIdentity {
    let (_, target) = commit_target(store, 600).await;
    let internal = internal_namespace().unwrap();
    let candidate_key = retention_candidate_key(target.transaction()).unwrap();
    let anchor_key = eligibility_anchor_key(target.transaction()).unwrap();
    // The pending journal record a crashed flow left behind, plus the
    // receipt-reference token that names it: exactly the durable shape
    // the frozen-journal abort resolution deletes together.
    let record_namespace = namespace("interrupted-pending");
    let record_key = store_key(b"pending-record");
    let token = ReceiptReferenceToken::for_record(&record_namespace, &record_key);
    assert!(matches!(
      store
        .add_receipt_reference(&target, &token, transaction_id(601))
        .await
        .unwrap(),
      super::ReceiptReferenceOutcome::Applied(_)
    ));
    let snapshot = store.snapshot().await.unwrap();
    let prepared = store
      .prepare_core_verb_transaction(
        transaction_id(602),
        snapshot.revision().clone(),
        vec![StoreOperation::Put {
          namespace: record_namespace.clone(),
          key: record_key.clone(),
          expected: StoreExpectation::Absent,
          value: value(b"pending record"),
        }],
      )
      .unwrap();
    drop(snapshot);
    committed(store.commit(prepared).await.unwrap());
    let record_digest = {
      let snapshot = store.snapshot().await.unwrap();
      snapshot
        .get(&record_namespace, &record_key)
        .await
        .unwrap()
        .unwrap()
        .digest()
        .clone()
    };

    let snapshot = store.snapshot().await.unwrap();
    let base_revision = snapshot.revision().clone();
    let operations = build_pending_record_delete_operations(
      snapshot.as_ref(),
      &transaction_id(603),
      &target,
      &token,
      record_namespace.clone(),
      record_key.clone(),
      record_digest,
    )
    .await
    .unwrap();
    drop(snapshot);
    let prepared =
      prepare_internal_transaction(transaction_id(603), base_revision, operations).unwrap();
    committed(store.commit(prepared).await.unwrap());
    let snapshot = store.snapshot().await.unwrap();
    assert!(
      snapshot
        .get(&record_namespace, &record_key)
        .await
        .unwrap()
        .is_none(),
      "the resolution deletes the pending record"
    );
    assert_eq!(
      snapshot
        .get(&internal, &candidate_key)
        .await
        .unwrap()
        .expect("the interrupted final removal writes the retention candidate")
        .as_bytes(),
      target.operation_digest().as_bytes(),
      "the candidate carries the receipt's operation digest"
    );
    assert!(
      snapshot
        .get(&internal, &anchor_key)
        .await
        .unwrap()
        .is_none(),
      "the candidate is not an anchor"
    );
    target
  }

  #[tokio::test]
  async fn retention_sweep_defers_writes_but_not_empty_scans_under_a_writer_permit() {
    let factory = Arc::new(ReferenceFactory::new(required_capabilities()));
    let clock = Arc::new(ManualClock::new(UNIX_EPOCH + Duration::from_secs(100)));
    let store = open_engine(&factory, Duration::from_secs(10), clock.clone()).await;
    let permit = store.write_permit().await.unwrap();
    let empty = std::pin::pin!(store.apply_receipt_retention());
    assert!(matches!(
      futures_util::poll!(empty),
      std::task::Poll::Ready(Ok(_))
    ));
    drop(permit);
    interrupted_target(&store).await;
    for (now, forgotten) in [(100, 0), (200, 1)] {
      clock.set(UNIX_EPOCH + Duration::from_secs(now));
      let permit = store.write_permit().await.unwrap();
      let before = store.snapshot().await.unwrap().revision().clone();
      let mut pass = std::pin::pin!(store.apply_receipt_retention());
      assert!(futures_util::poll!(&mut pass).is_pending());
      assert_eq!(store.snapshot().await.unwrap().revision(), &before);
      drop(permit);
      assert_eq!(pass.await.unwrap().forgotten(), forgotten);
    }
  }

  #[tokio::test(start_paused = true)]
  async fn retention_sweep_reports_uncertainty_at_each_commit_without_replaying() {
    use crate::{
      ErrorKind, ReconcileOutcome,
      identity::testing::{CommitFault, FaultingFactory, fresh_reference},
    };
    #[derive(Clone, Copy, Debug)]
    enum Stage {
      Anchor,
      Consume,
      Forget,
    }
    for stage in [Stage::Anchor, Stage::Consume, Stage::Forget] {
      for fault in [
        CommitFault::UnknownApplied,
        CommitFault::UnknownNotApplied,
        CommitFault::ErrorUnknownApplied,
      ] {
        let (reference, _) = fresh_reference();
        let factory = FaultingFactory::new(&reference, vec![]);
        let clock = Arc::new(ManualClock::new(UNIX_EPOCH + Duration::from_secs(100)));
        let store = MetadataStore::open_with_clock(
          &factory.as_factory(),
          Duration::from_secs(10),
          clock.clone(),
        )
        .await
        .unwrap();
        let target = interrupted_target(&store).await;
        let expected = match stage {
          Stage::Anchor => super::eligibility_sweep_operation_id(target.transaction()),
          Stage::Consume => {
            factory.push_commit_fault(CommitFault::Pass);
            super::orphaned_candidate_operation_id(target.transaction())
          }
          Stage::Forget => {
            store.apply_receipt_retention().await.unwrap();
            clock.set(UNIX_EPOCH + Duration::from_secs(200));
            super::retention_sweep_operation_id(target.transaction())
          }
        }
        .unwrap();
        let before = factory.committed_ops().len();
        factory.push_commit_fault(fault);
        let result = store.apply_receipt_retention().await;
        assert_eq!(
          result.unwrap_err().kind(),
          ErrorKind::CommitUnknown,
          "{stage:?}"
        );
        assert_eq!(
          factory.committed_ops().len() - before,
          if matches!(stage, Stage::Consume) {
            2
          } else {
            1
          }
        );
        assert_eq!(
          store.reconcile_target().unwrap().unwrap().transaction,
          expected
        );
        let applied = !matches!(fault, CommitFault::UnknownNotApplied);
        if !applied {
          // The failed write is still due. A second sweep must not wait
          // for the slot while holding the global writer permit.
          let start = tokio::time::Instant::now();
          let error = store.apply_receipt_retention().await.unwrap_err();
          assert_eq!(
            (error.kind(), start.elapsed()),
            (ErrorKind::NotReady, Duration::ZERO)
          );
        }
        let outcome = store.reconcile().await.unwrap();
        if applied {
          assert!(matches!(outcome, ReconcileOutcome::Committed(_)));
        } else {
          assert_eq!(outcome, ReconcileOutcome::Aborted);
        }
        // A confirmed anchor or deletion must not be applied a second time.
        let report = store.apply_receipt_retention().await.unwrap();
        assert_eq!(
          report.forgotten(),
          u64::from(matches!(stage, Stage::Forget) && !applied)
        );
        let snapshot = store.snapshot().await.unwrap();
        let internal = internal_namespace().unwrap();
        let candidate = retention_candidate_key(target.transaction()).unwrap();
        let anchor = eligibility_anchor_key(target.transaction()).unwrap();
        assert!(snapshot.get(&internal, &candidate).await.unwrap().is_none());
        assert_eq!(
          snapshot.get(&internal, &anchor).await.unwrap().is_some(),
          !matches!(stage, Stage::Forget)
        );
      }
    }
  }

  #[tokio::test]
  async fn retention_sweep_collects_the_receipt_an_interrupted_flow_left_behind() {
    let factory = Arc::new(ReferenceFactory::new(required_capabilities()));
    let clock = Arc::new(ManualClock::new(UNIX_EPOCH + Duration::from_secs(100)));
    let store = open_engine(&factory, Duration::from_secs(10), clock.clone()).await;
    let target = interrupted_target(&store).await;
    let internal = internal_namespace().unwrap();
    let candidate_key = retention_candidate_key(target.transaction()).unwrap();
    let anchor_key = eligibility_anchor_key(target.transaction()).unwrap();
    let report = store.apply_receipt_retention().await.unwrap();
    assert_eq!(report.forgotten(), 0);
    assert!(!report.remaining());
    let snapshot = store.snapshot().await.unwrap();
    assert!(
      snapshot
        .get(&internal, &candidate_key)
        .await
        .unwrap()
        .is_none(),
      "the anchoring pass consumes the candidate marker"
    );
    assert!(
      snapshot
        .get(&internal, &anchor_key)
        .await
        .unwrap()
        .is_some(),
      "the sweep anchors the receipt through the cleanup state machine"
    );
    drop(snapshot);

    clock.set(UNIX_EPOCH + Duration::from_secs(200));
    let report = store.apply_receipt_retention().await.unwrap();
    assert_eq!(
      report.forgotten(),
      1,
      "the anchored receipt reaches its deadline"
    );
    assert!(!report.remaining());
    let report = store.apply_receipt_retention().await.unwrap();
    assert_eq!(report.forgotten(), 0);
    assert!(!report.remaining());
  }

  /// A candidate the anchor scan already forgot is stale: the pass
  /// consumes it, so a marker whose consumption was lost never accumulates.
  #[tokio::test]
  async fn retention_sweep_consumes_a_candidate_whose_receipt_is_already_forgotten() {
    let factory = Arc::new(ReferenceFactory::new(required_capabilities()));
    let clock = Arc::new(ManualClock::new(UNIX_EPOCH + Duration::from_secs(100)));
    let store = open_engine(&factory, Duration::from_secs(10), Arc::clone(&clock)).await;
    let (_, target) = commit_target(&store, 600).await;
    assert!(matches!(
      store
        .cleanup_receipt(&target, transaction_id(601))
        .await
        .unwrap(),
      ReceiptCleanupOutcome::Anchored(_)
    ));
    clock.set(UNIX_EPOCH + Duration::from_secs(200));
    let report = store.apply_receipt_retention().await.unwrap();
    assert_eq!(report.forgotten(), 1);

    // The residue a pass leaves when it anchored the receipt but its
    // marker-consumption transaction did not commit.
    let internal = internal_namespace().unwrap();
    let candidate_key = retention_candidate_key(target.transaction()).unwrap();
    factory.state.lock().unwrap().entries.insert(
      (internal.clone(), candidate_key.clone()),
      StoreValue::new(Arc::from(target.operation_digest().as_bytes().to_vec())),
    );

    let report = store.apply_receipt_retention().await.unwrap();
    assert_eq!(report.forgotten(), 0);
    assert!(!report.remaining());
    let snapshot = store.snapshot().await.unwrap();
    assert!(
      snapshot
        .get(&internal, &candidate_key)
        .await
        .unwrap()
        .is_none(),
      "a stale candidate is consumed, not retried forever"
    );
    drop(snapshot);
    let report = store.apply_receipt_retention().await.unwrap();
    assert_eq!(report.forgotten(), 0);
    assert!(!report.remaining());
  }

  /// The anchoring invariant holds on the candidate path too: a receipt
  /// that still carries a reference never grows an anchor, so the sweep
  /// keeps the marker and retries.
  #[tokio::test]
  async fn retention_sweep_never_anchors_a_candidate_that_still_carries_a_reference() {
    let factory = Arc::new(ReferenceFactory::new(required_capabilities()));
    let clock = Arc::new(ManualClock::new(UNIX_EPOCH + Duration::from_secs(100)));
    let store = open_engine(&factory, Duration::from_secs(10), Arc::clone(&clock)).await;
    let (_, target) = commit_target(&store, 700).await;
    let token = ReceiptReferenceToken::from_digest(Digest::from_bytes([43; 32]));
    assert!(matches!(
      store
        .add_receipt_reference(&target, &token, transaction_id(701))
        .await
        .unwrap(),
      super::ReceiptReferenceOutcome::Applied(_)
    ));
    let internal = internal_namespace().unwrap();
    let candidate_key = retention_candidate_key(target.transaction()).unwrap();
    let anchor_key = eligibility_anchor_key(target.transaction()).unwrap();
    factory.state.lock().unwrap().entries.insert(
      (internal.clone(), candidate_key.clone()),
      StoreValue::new(Arc::from(target.operation_digest().as_bytes().to_vec())),
    );

    let report = store.apply_receipt_retention().await.unwrap();
    assert_eq!(report.forgotten(), 0);
    assert!(!report.remaining());
    let snapshot = store.snapshot().await.unwrap();
    assert!(
      snapshot
        .get(&internal, &anchor_key)
        .await
        .unwrap()
        .is_none(),
      "a referenced receipt never grows an anchor"
    );
    assert!(
      snapshot
        .get(&internal, &candidate_key)
        .await
        .unwrap()
        .is_some(),
      "the referenced candidate keeps its marker for a later pass"
    );
  }
}
