//! Atomic merge record commits over journaled metadata storage.
//!
//! The handshake validates credential and identity proofs before calling
//! this layer. This layer never sees credentials, proofs, exporters,
//! transcripts, or private material. One journaled transaction commits the
//! immutable subject `IdentityBinding`, the subject-scoped `CredentialUse`,
//! and the issuer-signed `MergeGrant`: replaying the identical triple is
//! idempotent, re-admission of the same (generation, subject) pair returns
//! the existing grant, and one generation may admit any number of distinct
//! subjects within its lifetime. Conflicting reuse (another key for the
//! same subject, or another subject for the same merge ID) fails closed.
//!
//! Merge is a binding-set union: a subject binding that already exists with
//! the exact same key is left in place (re-merging an already-merged pair is
//! idempotent), while a conflicting key fails closed without mutation.
//!
//! For both issuance and adoption only the pending journal needs the
//! provider receipt. After recovery, retries verify the durable rows and
//! signatures directly, even if checkpoint collection retires a binding.

use std::sync::Arc;

use minicbor::{Decode, Encode};

use super::{
  credential::GenerationId,
  id::{Id, IdFamily, IdGenerator, Sealed},
  lifecycle::{
    CommitWithReconcile, LocalIdentityContext, cleanup_pending_exact, commit_with_reconcile,
    discover_local_identity, discovery_corrupt,
  },
  records::{
    CREDENTIAL_USE_NAMESPACE, CredentialUse, IDENTITY_BINDING_NAMESPACE, IdentityBinding,
    JournalPurpose, MERGE_GRANT_NAMESPACE, MergeGrant, credential_use_key, identity_binding_key,
    local_identity_key, merge_grant_key,
  },
  signature::{MERGE_GRANT_DOMAIN, signature_message},
  trust::store::require_not_left,
};
use crate::{
  Error, LabelSet, NodeId, PublicKey, Result, StoreExpectation, StoreKey, StoreOperation,
  StoreValue, TaskOutput, TransactionId,
  api::Entropy,
  provider::{KeyProvider, StoreSnapshot},
  storage::{
    RowEnvelope, WriterPermit,
    pending::{PendingTransaction, decode_pending_entry, discover_pending, pending_namespace},
  },
  task::output::{decode, decode_field, encode},
};

pub struct MergeFamily;
impl Sealed for MergeFamily {}
impl IdFamily for MergeFamily {
  const GENERATOR: IdGenerator = IdGenerator::new("MergeId", "merge", "merge id");
}
pub(crate) type MergeId = Id<MergeFamily>;

crate::task::declare_core_tasks! {
  MERGE, TASK_MERGE_TAG, "radiata.woooo.tech/tasks/join", Network, false, Network, None;
}

/// The peers that completed [`crate::NodeHandle::merge`], not a snapshot
/// of the converged cluster.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MergeView {
  node: NodeId,
  peer: NodeId,
}

impl MergeView {
  /// The local node that adopted the issuer's binding.
  pub fn node(&self) -> &NodeId {
    &self.node
  }

  /// The authenticated merge peer whose binding was adopted.
  pub fn peer(&self) -> &NodeId {
    &self.peer
  }

  pub(crate) const fn new(node: NodeId, peer: NodeId) -> Self {
    Self { node, peer }
  }
}

/// The merge result: the local node and the merged peer.
pub(crate) fn encode_join(view: &MergeView) -> Result<TaskOutput> {
  encode(&MergeViewWire {
    node: view.node().as_str().to_owned(),
    peer: view.peer().as_str().to_owned(),
  })
}

pub(crate) fn decode_join(bytes: &[u8]) -> Result<MergeView> {
  let wire: MergeViewWire = decode(bytes)?;
  Ok(MergeView::new(
    decode_field(NodeId::parse(&wire.node))?,
    decode_field(NodeId::parse(&wire.peer))?,
  ))
}

#[derive(Decode, Encode)]
#[cbor(array)]
struct MergeViewWire {
  #[n(0)]
  node: String,
  #[n(1)]
  peer: String,
}

/// Opens one stored row's payload, classifying envelope failures as
/// discovery corruption exactly like the record decoders they precede:
/// a corrupt row is storage corruption whatever element fails to decode.
fn open_row(bytes: &[u8]) -> Result<Vec<u8>> {
  RowEnvelope::open(bytes).map_err(|_| discovery_corrupt())
}

/// A proof-free merge record proposal supplied by the handshake.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct MergeProposal {
  subject: NodeId,
  subject_key: PublicKey,
  generation: GenerationId,
  merge: MergeId,
}

impl MergeProposal {
  pub(crate) const fn new(
    subject: NodeId, subject_key: PublicKey, generation: GenerationId, merge: MergeId,
  ) -> Self {
    Self {
      subject,
      subject_key,
      generation,
      merge,
    }
  }

  /// The node being merged in; the fuzz target's conflict derivations
  /// rebuild proposals from these exact fields.
  #[cfg(any(test, fuzzing))]
  pub(crate) const fn subject(&self) -> &NodeId {
    &self.subject
  }

  /// The admitted subject's public key.
  #[cfg(any(test, fuzzing))]
  pub(crate) const fn subject_key(&self) -> &PublicKey {
    &self.subject_key
  }

  /// The credential generation this proposal binds (subject-scoped).
  pub(crate) const fn generation(&self) -> &GenerationId {
    &self.generation
  }

  /// The merge attempt identifier.
  #[cfg(any(test, fuzzing))]
  pub(crate) const fn merge(&self) -> &MergeId {
    &self.merge
  }
}

/// The durable outcome of a merge attempt.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum MergeState {
  /// The exact complete binding/use/grant triple exists.
  Consumed(CredentialUse, Box<MergeGrant>),
  /// The attempt left no record of its own: this generation's credential
  /// use and this merge id's grant are authoritatively absent. The
  /// subject binding may be absent, or present as the exact prior union
  /// baseline a re-merge starts from and reuses; any other binding state
  /// fails closed before this verdict.
  Aborted,
}

/// Commits one merge triple atomically or classifies the exact existing
/// outcome.
///
/// Fresh grants rely on the local signing provider's contract. The
/// receiving node verifies the grant before adoption; the issuer verifies
/// stored grants when classifying a replay.
/// Replaying the identical complete triple is idempotent; re-admission of
/// the same (generation, subject) pair with a fresh merge id returns the
/// existing grant (`re_admission`); conflicting reuse (another key for the
/// same subject, or another subject for the same merge ID) fails closed
/// without mutation. A subject binding that already exists with
/// the exact same key (the pair merged before) is reused: the transaction
/// then commits only the credential use and the grant (union semantics).
pub(crate) async fn commit_merge(
  context: &LocalIdentityContext, keys: &Arc<dyn KeyProvider>, entropy: &dyn Entropy,
  proposal: &MergeProposal,
) -> Result<MergeGrant> {
  let store = context.store();
  // The whole journaled section (recovery prologue, commit, cleanup) holds
  // one writer permit: concurrent same-generation merges share one
  // purpose-scoped pending slot, and an interleaved prologue that observes
  // another flow's live residue would misclassify it as a crash journal.
  // The section's helpers receive this permit.
  let permit = store.write_permit().await?;
  let purpose = merge_purpose(&proposal.generation);
  recover_pending_merge(&permit, context, entropy, &purpose).await?;

  // A leave may have landed during the handshake. Recheck both sides
  // under the writer permit before even an idempotent re-admission.
  let identity = context.identity();
  let snapshot = store.snapshot().await?;
  require_not_left(snapshot.as_ref(), identity.node()).await?;
  require_not_left(snapshot.as_ref(), &proposal.subject).await?;
  let local = discover_local_identity(snapshot.as_ref())
    .await?
    .ok_or_else(discovery_corrupt)?;
  if local.1 != *identity {
    return Err(discovery_corrupt());
  }

  let (issuer_namespace, issuer_key) = identity_binding_key(identity.node())?;
  let issuer_binding_value = snapshot
    .get(&issuer_namespace, &issuer_key)
    .await?
    .ok_or_else(|| Error::not_trusted("merge issuer"))?;
  let issuer_binding = IdentityBinding::decode(&open_row(issuer_binding_value.as_bytes())?)
    .map_err(|_| discovery_corrupt())?;
  if issuer_binding.node() != identity.node()
    || issuer_binding.public_key() != identity.public_key()
  {
    return Err(discovery_corrupt());
  }

  // Only an unoccupied proposed ID permits re-admission. Read both
  // indexes from the same snapshot, even for an already admitted subject.
  let (binding_namespace, binding_key) = identity_binding_key(&proposal.subject)?;
  let (use_namespace, use_key) =
    credential_use_key(identity.node(), &proposal.generation, &proposal.subject)?;
  let (grant_namespace, grant_key) = merge_grant_key(&proposal.merge)?;
  let existing_binding = snapshot.get(&binding_namespace, &binding_key).await?;
  let credential_use = snapshot.get(&use_namespace, &use_key).await?;
  let grant = snapshot.get(&grant_namespace, &grant_key).await?;
  if grant.is_some() {
    return match classify_merge(context, proposal, credential_use, grant, existing_binding)? {
      MergeState::Consumed(_, existing) => Ok(*existing),
      MergeState::Aborted => Err(discovery_corrupt()),
    };
  }
  if let Some(value) = credential_use {
    return re_admission(
      context,
      proposal,
      snapshot.as_ref(),
      value,
      existing_binding,
    )
    .await;
  }
  let binding_present = match &existing_binding {
    Some(value) => {
      let record =
        IdentityBinding::decode(&open_row(value.as_bytes())?).map_err(|_| discovery_corrupt())?;
      if record.node() != &proposal.subject || record.public_key() != &proposal.subject_key {
        return Err(Error::conflict("merge binding"));
      }
      true
    }
    None => false,
  };

  let body = MergeGrant::encode_signed_body(
    &proposal.merge,
    &proposal.subject,
    &proposal.subject_key,
    identity.node(),
    &proposal.generation,
  )?;
  let signature = keys
    .sign(
      identity.handle(),
      &signature_message(MERGE_GRANT_DOMAIN, &body),
    )
    .await?;
  let grant = MergeGrant::new(
    proposal.merge.clone(),
    proposal.subject.clone(),
    proposal.subject_key.clone(),
    identity.node().clone(),
    proposal.generation.clone(),
    signature,
  );
  let credential_use = CredentialUse::new(
    identity.node().clone(),
    proposal.generation.clone(),
    proposal.merge.clone(),
    proposal.subject.clone(),
    proposal.subject_key.clone(),
  );
  let binding = IdentityBinding::new(proposal.subject.clone(), proposal.subject_key.clone());

  let (local_namespace, local_key) = local_identity_key()?;
  let mut caller_operations = vec![
    StoreOperation::Check {
      namespace: local_namespace,
      key: local_key,
      expected: StoreExpectation::Exact(local.0.digest().clone()),
    },
    StoreOperation::Check {
      namespace: issuer_namespace,
      key: issuer_key,
      expected: StoreExpectation::Exact(issuer_binding_value.digest().clone()),
    },
  ];
  if !binding_present {
    caller_operations.push(StoreOperation::Put {
      namespace: binding_namespace.clone(),
      key: binding_key.clone(),
      expected: StoreExpectation::Absent,
      value: RowEnvelope::seal(
        &binding_namespace,
        &binding_key,
        snapshot.revision(),
        &LabelSet::new(),
        Arc::from(binding.encode()?),
      )?,
    });
  }
  caller_operations.push(StoreOperation::Put {
    namespace: use_namespace.clone(),
    key: use_key.clone(),
    expected: StoreExpectation::Absent,
    value: RowEnvelope::seal(
      &use_namespace,
      &use_key,
      snapshot.revision(),
      &LabelSet::new(),
      Arc::from(credential_use.encode()?),
    )?,
  });
  caller_operations.push(StoreOperation::Put {
    namespace: grant_namespace.clone(),
    key: grant_key.clone(),
    expected: StoreExpectation::Absent,
    value: RowEnvelope::seal(
      &grant_namespace,
      &grant_key,
      snapshot.revision(),
      &LabelSet::new(),
      Arc::from(grant.encode()?),
    )?,
  });
  let transaction = TransactionId::generate(entropy)?;
  let prepared = store
    .prepare_journaled_transaction(
      snapshot.as_ref(),
      transaction,
      &purpose,
      caller_operations,
      vec![],
    )
    .await?;
  drop(snapshot);
  let prepared = if binding_present {
    prepared
  } else {
    prepared.indexed(binding_namespace)
  };

  match commit_with_reconcile(&permit, store, prepared).await? {
    CommitWithReconcile::Committed => {
      cleanup_pending_exact(&permit, store, entropy, &purpose, "merge pending cleanup").await?;
      Ok(grant)
    }
    CommitWithReconcile::Aborted => match merge_state(context, proposal).await? {
      MergeState::Consumed(_, existing) => {
        cleanup_pending_exact(&permit, store, entropy, &purpose, "merge pending cleanup").await?;
        Ok(*existing)
      }
      _ => Err(Error::conflict("merge commit")),
    },
  }
}

/// Adopts a verified issuer-signed merge grant on the merging node.
///
/// The merger receives the grant over the authenticated session; this
/// function is the only persistence boundary for it. Before any storage
/// write the grant is strictly validated: the subject must be exactly the
/// local identity (a node never adopts a grant for another subject), a
/// self-issued grant is rejected, and the issuer signature must verify
/// against the authenticated peer's public key. One journaled transaction
/// then commits the issuer's `IdentityBinding` and the `MergeGrant`,
/// mirroring [`commit_merge`]'s atomicity.
///
/// Union semantics: an issuer binding that already exists with the exact
/// same key is reused; a conflicting key fails closed without mutation.
/// Replaying the identical adoption is idempotent (completion after an
/// unknown commit outcome). A recovered pending journal reconciles to the
/// exact committed state before classification. Returns whether the
/// adoption superseded a local copy of a previous removal.
pub(crate) async fn adopt_merge(
  context: &LocalIdentityContext, entropy: &dyn Entropy, grant: &MergeGrant,
  issuer_key: &PublicKey, prior_removal: Option<(crate::Digest, super::leave::LeaveRecord)>,
) -> Result<bool> {
  let store = context.store();
  // Same-purpose serialization: see the note on `commit_merge`.
  let permit = store.write_permit().await?;
  let purpose = merge_adoption_purpose(grant.merge());
  let recovered = recover_pending_merge(&permit, context, entropy, &purpose).await?;
  let identity = context.identity();
  let snapshot = store.snapshot().await?;
  let removal = super::leave::prior_removal(snapshot.as_ref(), identity).await?;
  if removal.is_some() && (removal != prior_removal || recovered) {
    return Err(Error::not_trusted("member removed during join"));
  }
  require_not_left(snapshot.as_ref(), grant.issuer()).await?;
  if recovered {
    return match merge_adoption_state(context, grant, issuer_key).await? {
      MergeAdoptionState::Adopted => Ok(false),
      MergeAdoptionState::Absent => Err(discovery_corrupt()),
    };
  }

  if grant.subject() != identity.node()
    || grant.subject_key() != identity.public_key()
    || grant.issuer() == identity.node()
  {
    return Err(Error::authentication_failed("adoption grant subject"));
  }
  grant.verify_with(issuer_key, context.crypto())?;

  let local = discover_local_identity(snapshot.as_ref())
    .await?
    .ok_or_else(discovery_corrupt)?;
  if local.1 != *identity {
    return Err(discovery_corrupt());
  }

  let binding = IdentityBinding::new(grant.issuer().clone(), issuer_key.clone());
  let (local_namespace, local_key) = local_identity_key()?;
  let (binding_namespace, binding_key) = identity_binding_key(grant.issuer())?;
  let (grant_namespace, grant_key) = merge_grant_key(grant.merge())?;

  let binding_present = match snapshot.get(&binding_namespace, &binding_key).await? {
    Some(value) => {
      let record =
        IdentityBinding::decode(&open_row(value.as_bytes())?).map_err(|_| discovery_corrupt())?;
      if record.node() != grant.issuer() || record.public_key() != issuer_key {
        return Err(Error::conflict("adoption binding"));
      }
      true
    }
    None => false,
  };
  let grant_present = match snapshot.get(&grant_namespace, &grant_key).await? {
    Some(value) => {
      let record =
        MergeGrant::decode(&open_row(value.as_bytes())?).map_err(|_| discovery_corrupt())?;
      if &record != grant {
        return Err(Error::conflict("adoption grant"));
      }
      true
    }
    None => false,
  };
  if grant_present && removal.is_some() {
    return Err(Error::not_trusted("rejoin requires a new grant"));
  }
  if binding_present && grant_present {
    return Ok(false);
  }

  let mut caller_operations = vec![StoreOperation::Check {
    namespace: local_namespace,
    key: local_key,
    expected: StoreExpectation::Exact(local.0.digest().clone()),
  }];
  // This node was offline when the cluster collected its departure. A
  // newly authorized merge supersedes exactly the old local copy in the
  // same transaction as the grant, never a concurrent departure.
  let readmitted = removal.is_some();
  if let Some((expected, record)) = removal {
    let namespace = crate::storage::families::namespace(super::leave::LEAVE_NAMESPACE)?;
    let encoded = record.encode()?;
    let key = super::leave::superseded_key(&encoded);
    caller_operations.push(StoreOperation::Put {
      value: RowEnvelope::seal(
        &namespace,
        &key,
        snapshot.revision(),
        &LabelSet::new(),
        Arc::from(encoded),
      )?,
      namespace: namespace.clone(),
      key,
      expected: StoreExpectation::Absent,
    });
    caller_operations.push(StoreOperation::Delete {
      namespace,
      key: super::leave::leave_record_key(identity.node()),
      expected,
    });
  }
  if !binding_present {
    caller_operations.push(StoreOperation::Put {
      namespace: binding_namespace.clone(),
      key: binding_key.clone(),
      expected: StoreExpectation::Absent,
      value: RowEnvelope::seal(
        &binding_namespace,
        &binding_key,
        snapshot.revision(),
        &LabelSet::new(),
        Arc::from(binding.encode()?),
      )?,
    });
  }
  if !grant_present {
    caller_operations.push(StoreOperation::Put {
      namespace: grant_namespace.clone(),
      key: grant_key.clone(),
      expected: StoreExpectation::Absent,
      value: RowEnvelope::seal(
        &grant_namespace,
        &grant_key,
        snapshot.revision(),
        &LabelSet::new(),
        Arc::from(grant.encode()?),
      )?,
    });
  }
  let transaction = TransactionId::generate(entropy)?;
  let prepared = store
    .prepare_journaled_transaction(
      snapshot.as_ref(),
      transaction,
      &purpose,
      caller_operations,
      vec![],
    )
    .await?;
  drop(snapshot);
  let prepared = if binding_present {
    prepared
  } else {
    prepared.indexed(binding_namespace)
  };
  let prepared = if readmitted {
    prepared.indexed(crate::storage::families::namespace(
      super::leave::LEAVE_NAMESPACE,
    )?)
  } else {
    prepared
  };

  if commit_with_reconcile(&permit, store, prepared).await? == CommitWithReconcile::Aborted
    && (readmitted
      || merge_adoption_state(context, grant, issuer_key).await? == MergeAdoptionState::Absent)
  {
    return Err(Error::conflict("adoption commit"));
  }
  cleanup_pending_exact(
    &permit,
    store,
    entropy,
    &purpose,
    "merge adoption pending cleanup",
  )
  .await?;
  Ok(readmitted)
}

/// The durable outcome of an adoption attempt: the grant is either present
/// with its exact issuer binding, or absent. The issuer binding may
/// pre-exist as a legal baseline (an earlier adoption from the same
/// issuer), so it is validated when present and may be absent.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum MergeAdoptionState {
  Adopted,
  Absent,
}

async fn merge_adoption_state(
  context: &LocalIdentityContext, grant: &MergeGrant, issuer_key: &PublicKey,
) -> Result<MergeAdoptionState> {
  let snapshot = context.store().snapshot().await?;
  let (binding_namespace, binding_key) = identity_binding_key(grant.issuer())?;
  let (grant_namespace, grant_key) = merge_grant_key(grant.merge())?;
  let binding = snapshot.get(&binding_namespace, &binding_key).await?;
  let stored_grant = snapshot.get(&grant_namespace, &grant_key).await?;

  let binding = binding
    .map(|value| {
      let record =
        IdentityBinding::decode(&open_row(value.as_bytes())?).map_err(|_| discovery_corrupt())?;
      if record.node() != grant.issuer() || record.public_key() != issuer_key {
        return Err(Error::conflict("adoption record"));
      }
      Ok(record)
    })
    .transpose()?;
  let stored_grant = stored_grant
    .map(|value| {
      let record =
        MergeGrant::decode(&open_row(value.as_bytes())?).map_err(|_| discovery_corrupt())?;
      if &record != grant {
        return Err(Error::conflict("adoption grant"));
      }
      record
        .verify_with(issuer_key, context.crypto())
        .map_err(|_| Error::conflict("adoption grant"))?;
      Ok(record)
    })
    .transpose()?;

  match (binding, stored_grant) {
    (Some(_), Some(_)) => Ok(MergeAdoptionState::Adopted),
    // The grant is absent: with or without the exact prior issuer binding
    // baseline, this attempt did not apply. The grant closure above
    // validates a stored grant's fields and signature, so a grant without
    // its issuer binding is the only partial state left to reject.
    (_, None) => Ok(MergeAdoptionState::Absent),
    (None, Some(_)) => Err(discovery_corrupt()),
  }
}

fn merge_adoption_purpose(merge: &MergeId) -> String {
  JournalPurpose::MergeAdoption(merge.clone()).text()
}

/// A restart need never see the same generation or adoption id again. Verify
/// the whole batch before cleanup: a frozen slot prevents all writes, and
/// resolving it must never expose another unchecked merge.
pub(super) async fn recover_pending_merges(
  context: &LocalIdentityContext, entropy: &dyn Entropy,
) -> Result<()> {
  let store = context.store();
  let permit = store.write_permit().await?;
  let snapshot = store.snapshot().await?;
  let mut purposes = Vec::new();
  let namespace = pending_namespace()?;
  let mut scan = snapshot
    .scan(&namespace, JournalPurpose::MERGE_PREFIX.as_bytes())
    .await?;
  while let Some(entry) = scan.next().await? {
    let pending = decode_pending_entry(&entry)?;
    if purposes
      .last()
      .is_some_and(|last: &String| last.as_str() >= pending.purpose())
    {
      return Err(discovery_corrupt());
    }
    store
      .reconcile_journal_at_open(entry.value(), &pending)
      .await?;
    verify_pending_merge(context, snapshot.as_ref(), &pending).await?;
    purposes.push(pending.purpose().to_owned());
  }
  drop(scan);
  drop(snapshot);
  if !store.is_blocked()? {
    for purpose in purposes {
      cleanup_pending_exact(&permit, store, entropy, &purpose, "merge pending cleanup").await?;
    }
  }
  Ok(())
}

async fn recover_pending_merge(
  permit: &WriterPermit<'_>, context: &LocalIdentityContext, entropy: &dyn Entropy, purpose: &str,
) -> Result<bool> {
  let store = context.store();
  if !store.resolve_pending_journal(purpose).await? {
    store.reconcile_if_frozen().await?;
    return Ok(false);
  }
  // A generation-wide journal may belong to a different subject than the retry.
  let snapshot = store.snapshot().await?;
  let (_, pending) = discover_pending(snapshot.as_ref(), purpose)
    .await?
    .ok_or_else(discovery_corrupt)?;
  verify_pending_merge(context, snapshot.as_ref(), &pending).await?;
  drop(snapshot);
  cleanup_pending_exact(permit, store, entropy, purpose, "merge pending cleanup").await?;
  Ok(true)
}

fn planned_put<'a>(
  operations: &'a [StoreOperation], family: &str,
) -> Result<Option<(&'a StoreKey, &'a StoreValue)>> {
  let mut puts = operations.iter().filter_map(|op| match op {
    StoreOperation::Put {
      namespace,
      key,
      value,
      ..
    } if namespace.as_str() == family => Some((key, value)),
    _ => None,
  });
  let put = puts.next();
  if puts.next().is_some() {
    return Err(discovery_corrupt());
  }
  Ok(put)
}

/// Only the plan's use and grant are immutable: checkpoint collection may
/// already have retired the binding.
async fn verify_pending_merge(
  context: &LocalIdentityContext, snapshot: &dyn StoreSnapshot, pending: &PendingTransaction,
) -> Result<()> {
  let purpose = pending.purpose();
  let operations = pending.planned_operations();
  // Both plans start with the exact local singleton guard. Only a local
  // leave replaces that singleton, wiping the old use and grant families.
  let (local_namespace, local_key) = local_identity_key()?;
  let Some(StoreOperation::Check {
    namespace,
    key,
    expected: StoreExpectation::Exact(digest),
  }) = operations.first()
  else {
    return Err(discovery_corrupt());
  };
  let (stored, identity) = discover_local_identity(snapshot)
    .await?
    .ok_or_else(discovery_corrupt)?;
  if namespace != &local_namespace || key != &local_key || &identity != context.identity() {
    return Err(discovery_corrupt());
  }
  let same_identity = stored.digest() == digest;
  let usage = planned_put(operations, CREDENTIAL_USE_NAMESPACE)?;
  let Some((key, value)) = planned_put(operations, MERGE_GRANT_NAMESPACE)? else {
    // Adoption can reuse an existing grant and put only the issuer binding.
    // The planned binding still authenticates the grant after binding GC.
    let merge = JournalPurpose::adoption_id(purpose).ok_or_else(discovery_corrupt)?;
    let (key, value) =
      planned_put(operations, IDENTITY_BINDING_NAMESPACE)?.ok_or_else(discovery_corrupt)?;
    let binding =
      IdentityBinding::decode(&open_row(value.as_bytes())?).map_err(|_| discovery_corrupt())?;
    if usage.is_some() || key != &identity_binding_key(binding.node())?.1 {
      return Err(discovery_corrupt());
    }
    if same_identity {
      verify_reused_grant(context, snapshot, &merge, &binding).await?;
    }
    return Ok(());
  };

  let grant = MergeGrant::decode(&open_row(value.as_bytes())?).map_err(|_| discovery_corrupt())?;
  let (namespace, grant_key) = merge_grant_key(grant.merge())?;
  let (expected_purpose, local) = if usage.is_some() {
    (merge_purpose(grant.generation()), grant.issuer())
  } else {
    (merge_adoption_purpose(grant.merge()), grant.subject())
  };
  if purpose != expected_purpose || key != &grant_key || same_identity != (identity.node() == local)
  {
    return Err(discovery_corrupt());
  }
  if !same_identity {
    return Ok(());
  }
  if snapshot.get(&namespace, key).await?.as_ref() != Some(value) {
    return Err(discovery_corrupt());
  }
  if let Some((key, value)) = usage {
    let (namespace, use_key) =
      credential_use_key(grant.issuer(), grant.generation(), grant.subject())?;
    if key != &use_key || snapshot.get(&namespace, key).await?.as_ref() != Some(value) {
      return Err(discovery_corrupt());
    }
  } else if grant.subject_key() != identity.public_key() {
    return Err(discovery_corrupt());
  }
  Ok(())
}

async fn verify_reused_grant(
  context: &LocalIdentityContext, snapshot: &dyn StoreSnapshot, merge: &MergeId,
  binding: &IdentityBinding,
) -> Result<()> {
  let (namespace, key) = merge_grant_key(merge)?;
  let value = snapshot
    .get(&namespace, &key)
    .await?
    .ok_or_else(discovery_corrupt)?;
  let grant = MergeGrant::decode(&open_row(value.as_bytes())?).map_err(|_| discovery_corrupt())?;
  if grant.merge() != merge
    || grant.issuer() != binding.node()
    || grant.subject() != context.identity().node()
    || grant.subject_key() != context.identity().public_key()
  {
    return Err(discovery_corrupt());
  }
  // A missing peer verifier on restart is a configuration error, not
  // evidence that the stored grant is corrupt.
  context
    .crypto()
    .signature_scheme(binding.public_key().algorithm())?;
  grant
    .verify_with(binding.public_key(), context.crypto())
    .map_err(|_| discovery_corrupt())
}

/// Re-admission classification: the (generation, subject) pair is already
/// committed under a different merge id: a restarted member re-joining
/// with a still-valid credential gets its existing grant back
/// idempotently. Every field and the issuer signature must verify and the
/// stored binding must still match the presented subject key; any mismatch
/// or missing record fails closed.
async fn re_admission(
  context: &LocalIdentityContext, proposal: &MergeProposal, snapshot: &dyn StoreSnapshot,
  use_value: StoreValue, binding: Option<StoreValue>,
) -> Result<MergeGrant> {
  let identity = context.identity();
  let record =
    CredentialUse::decode(&open_row(use_value.as_bytes())?).map_err(|_| discovery_corrupt())?;
  if record.issuer() != identity.node()
    || record.generation() != &proposal.generation
    || record.subject() != &proposal.subject
    || record.subject_key() != &proposal.subject_key
  {
    return Err(Error::conflict("merge record"));
  }
  if record.merge() == &proposal.merge {
    // The use points at the grant we just proved absent.
    return Err(discovery_corrupt());
  }
  let (grant_namespace, grant_key) = merge_grant_key(record.merge())?;
  let grant_value = snapshot
    .get(&grant_namespace, &grant_key)
    .await?
    .ok_or_else(discovery_corrupt)?;
  let grant =
    MergeGrant::decode(&open_row(grant_value.as_bytes())?).map_err(|_| discovery_corrupt())?;
  if grant.merge() != record.merge()
    || grant.subject() != &proposal.subject
    || grant.subject_key() != &proposal.subject_key
    || grant.issuer() != identity.node()
    || grant.generation() != &proposal.generation
  {
    return Err(discovery_corrupt());
  }
  grant
    .verify_with(identity.public_key(), context.crypto())
    .map_err(|_| discovery_corrupt())?;
  // The generation is already spent for this subject. Its immutable use
  // and grant survive checkpoint GC; they do not recreate membership.
  let binding_value = binding.ok_or_else(|| Error::not_trusted("rejoin requires a new grant"))?;
  let binding = IdentityBinding::decode(&open_row(binding_value.as_bytes())?)
    .map_err(|_| discovery_corrupt())?;
  if binding.node() != &proposal.subject || binding.public_key() != &proposal.subject_key {
    return Err(Error::conflict("merge binding"));
  }
  Ok(grant)
}

/// Classifies the durable outcome of a merge attempt.
///
/// The credential use and grant are either both present with exact
/// matching fields and a valid issuer signature, or both absent. The
/// subject binding may pre-exist as the exact union baseline (re-merge),
/// so it is preserved and validated when present. A partial use/grant pair
/// or a mismatched binding fails closed.
pub(crate) async fn merge_state(
  context: &LocalIdentityContext, proposal: &MergeProposal,
) -> Result<MergeState> {
  let identity = context.identity();
  let snapshot = context.store().snapshot().await?;
  let (use_namespace, use_key) =
    credential_use_key(identity.node(), &proposal.generation, &proposal.subject)?;
  let (grant_namespace, grant_key) = merge_grant_key(&proposal.merge)?;
  let (binding_namespace, binding_key) = identity_binding_key(&proposal.subject)?;
  let credential_use = snapshot.get(&use_namespace, &use_key).await?;
  let grant = snapshot.get(&grant_namespace, &grant_key).await?;
  let binding = snapshot.get(&binding_namespace, &binding_key).await?;
  classify_merge(context, proposal, credential_use, grant, binding)
}

fn classify_merge(
  context: &LocalIdentityContext, proposal: &MergeProposal, credential_use: Option<StoreValue>,
  grant: Option<StoreValue>, binding: Option<StoreValue>,
) -> Result<MergeState> {
  let identity = context.identity();
  let credential_use = credential_use
    .map(|value| {
      let record =
        CredentialUse::decode(&open_row(value.as_bytes())?).map_err(|_| discovery_corrupt())?;
      if record.issuer() != identity.node()
        || record.generation() != &proposal.generation
        || record.merge() != &proposal.merge
        || record.subject() != &proposal.subject
        || record.subject_key() != &proposal.subject_key
      {
        return Err(Error::conflict("merge record"));
      }
      Ok(record)
    })
    .transpose()?;
  let grant = grant
    .map(|value| {
      let record =
        MergeGrant::decode(&open_row(value.as_bytes())?).map_err(|_| discovery_corrupt())?;
      if record.merge() != &proposal.merge
        || record.subject() != &proposal.subject
        || record.subject_key() != &proposal.subject_key
        || record.issuer() != identity.node()
        || record.generation() != &proposal.generation
      {
        return Err(Error::conflict("merge grant"));
      }
      record
        .verify_with(identity.public_key(), context.crypto())
        .map_err(|_| discovery_corrupt())?;
      Ok(record)
    })
    .transpose()?;
  let binding = binding
    .map(|value| {
      let record =
        IdentityBinding::decode(&open_row(value.as_bytes())?).map_err(|_| discovery_corrupt())?;
      if record.node() != &proposal.subject || record.public_key() != &proposal.subject_key {
        return Err(Error::conflict("merge record"));
      }
      Ok(record)
    })
    .transpose()?;

  match (credential_use, grant, binding) {
    (Some(credential_use), Some(grant), Some(_)) => {
      Ok(MergeState::Consumed(credential_use, Box::new(grant)))
    }
    // The attempt's own records are absent. A binding present here is the
    // exact prior union baseline (validated by the closure above): a
    // re-merge that aborted before committing its use/grant pair is a
    // legal un-applied state, not corruption.
    (None, None, _) => Ok(MergeState::Aborted),
    _ => Err(discovery_corrupt()),
  }
}

fn merge_purpose(generation: &GenerationId) -> String {
  JournalPurpose::Merge(generation.clone()).text()
}

#[cfg(test)]
mod tests {
  use std::sync::Arc;

  use tokio::sync::Notify;

  use super::{
    MergeAdoptionState, MergeId, MergeProposal, MergeState, adopt_merge, commit_merge,
    merge_adoption_state, merge_state,
  };
  use crate::{
    ErrorKind, PublicKey,
    identity::{
      credential::GenerationId,
      lifecycle::{LocalIdentityContext, initialize_membership},
      records::{
        CredentialUse, MergeGrant, credential_use_key, identity_binding_key, merge_grant_key,
      },
      signature::MERGE_GRANT_DOMAIN,
      testing::{
        CommitFault, CommitFault::Pass, FaultingFactory, ScriptedKeys, ScriptedSigningKey,
        SequenceEntropy, assert_never_deleted, commit_calls, entry, fresh_reference, node,
        open_context as open_unbound, pending_keys, receipt_ids, remove_entry, scripted_public_key,
        scripted_signing,
      },
    },
    provider::KeyProvider,
    storage::{
      contract::ReferenceFactory,
      receipt::{
        FORGOTTEN_MARKER_VALUE, ReceiptReferenceToken, internal_namespace, reference_edge_key,
        reference_head_key, used_id_key,
      },
    },
  };

  #[test]
  fn merge_preserves_the_original_task_tag() {
    assert_eq!(
      crate::TaskKind::MERGE.as_str(),
      "radiata.woooo.tech/tasks/join"
    );
  }

  async fn open_context(
    factory: &Arc<dyn crate::provider::StorageFactory>, keys: &Arc<ScriptedKeys>,
    entropy: &Arc<SequenceEntropy>,
  ) -> crate::Result<LocalIdentityContext> {
    let context = open_unbound(factory, keys, entropy).await?;
    initialize_membership(&context, entropy.as_ref()).await?;
    Ok(context)
  }

  fn provider_of(keys: &Arc<ScriptedKeys>) -> Arc<dyn KeyProvider> {
    keys.as_provider()
  }

  struct Fixture {
    reference: Arc<ReferenceFactory>,
    keys: Arc<ScriptedKeys>,
    entropy: Arc<SequenceEntropy>,
    context: LocalIdentityContext,
  }

  /// A started node: identity opened and the born-with-cluster self
  /// binding ensured.
  async fn bound() -> Fixture {
    bound_with_faults().await.0
  }

  async fn bound_with_faults() -> (Fixture, Arc<FaultingFactory>) {
    let (reference, _) = fresh_reference();
    let faults = FaultingFactory::new(&reference, vec![]);
    let factory = faults.as_factory();
    let keys = ScriptedKeys::full();
    let entropy = Arc::new(SequenceEntropy::default());
    let context = open_context(&factory, &keys, &entropy).await.unwrap();
    (
      Fixture {
        reference,
        keys,
        entropy,
        context,
      },
      faults,
    )
  }

  fn proposal(seed: u64, entropy: &SequenceEntropy) -> MergeProposal {
    let subject = node(u128::from(seed) + 1_000);
    let subject_key = scripted_public_key(seed);
    MergeProposal::new(
      subject,
      subject_key,
      GenerationId::generate(entropy).unwrap(),
      MergeId::generate(entropy).unwrap(),
    )
  }

  #[tokio::test]
  async fn identity_records_merge_commits_binding_use_and_grant_atomically() {
    let fixture = bound().await;
    let proposal = proposal(7, &fixture.entropy);
    let commits_before = commit_calls(&fixture.reference);

    let grant = commit_merge(
      &fixture.context,
      &provider_of(&fixture.keys),
      fixture.entropy.as_ref(),
      &proposal,
    )
    .await
    .unwrap();
    grant
      .verify(fixture.context.identity().public_key())
      .unwrap();
    assert_eq!(commit_calls(&fixture.reference), commits_before + 2);

    let (use_namespace, use_key) = credential_use_key(
      fixture.context.identity().node(),
      proposal_generation(&proposal),
      proposal.subject(),
    )
    .unwrap();
    let usage = CredentialUse::decode(
      &crate::storage::RowEnvelope::open(
        entry(&fixture.reference, &use_namespace, &use_key)
          .unwrap()
          .as_bytes(),
      )
      .unwrap(),
    )
    .unwrap();
    assert_eq!(usage.subject(), proposal_subject(&proposal));
    let (grant_namespace, grant_key) = merge_grant_key(proposal_merge(&proposal)).unwrap();
    let stored = MergeGrant::decode(
      &crate::storage::RowEnvelope::open(
        entry(&fixture.reference, &grant_namespace, &grant_key)
          .unwrap()
          .as_bytes(),
      )
      .unwrap(),
    )
    .unwrap();
    assert_eq!(stored, grant);

    // Records never contain the issuer's opaque provider handle.
    let handle = fixture.context.identity().handle().expose_provider_handle();
    let (binding_namespace, binding_key) =
      identity_binding_key(proposal_subject(&proposal)).unwrap();
    for (namespace, key) in [
      (binding_namespace, binding_key),
      (use_namespace, use_key),
      (grant_namespace, grant_key),
    ] {
      let value = entry(&fixture.reference, &namespace, &key).unwrap();
      assert!(
        !value
          .as_bytes()
          .windows(handle.len())
          .any(|window| window == handle),
        "provider handle leaked into a merge record"
      );
    }

    match merge_state(&fixture.context, &proposal).await.unwrap() {
      MergeState::Consumed(usage, existing) => {
        assert_eq!(usage.subject(), proposal_subject(&proposal));
        assert_eq!(*existing, grant);
      }
      MergeState::Aborted => panic!("committed merge must be consumed"),
    }
    assert!(pending_keys(&fixture.reference).is_empty());

    // Exact replay is idempotent without new provider calls or commits.
    let commits_before = commit_calls(&fixture.reference);
    let calls_before = fixture.keys.all_calls().len();
    let replay = commit_merge(
      &fixture.context,
      &provider_of(&fixture.keys),
      fixture.entropy.as_ref(),
      &proposal,
    )
    .await
    .unwrap();
    assert_eq!(replay, grant);
    assert_eq!(commit_calls(&fixture.reference), commits_before);
    assert_eq!(fixture.keys.all_calls().len(), calls_before);
    assert_never_deleted(&fixture.keys);
  }

  /// Re-merging an already-merged subject with a fresh credential
  /// generation reuses the exact existing binding (union semantics) and
  /// commits only the use and grant records.
  #[tokio::test]
  async fn identity_records_remerge_reuses_the_existing_binding() {
    let (fixture, faulting) = bound_with_faults().await;
    let first = proposal(51, &fixture.entropy);
    commit_merge(
      &fixture.context,
      &provider_of(&fixture.keys),
      fixture.entropy.as_ref(),
      &first,
    )
    .await
    .unwrap();

    let mut second = proposal(52, &fixture.entropy);
    set_subject(&mut second, proposal_subject(&first).clone());
    set_subject_key(&mut second, proposal_subject_key(&first).clone());
    let grant = commit_merge(
      &fixture.context,
      &provider_of(&fixture.keys),
      fixture.entropy.as_ref(),
      &second,
    )
    .await
    .unwrap();
    grant
      .verify(fixture.context.identity().public_key())
      .unwrap();
    match merge_state(&fixture.context, &second).await.unwrap() {
      MergeState::Consumed(_, existing) => assert_eq!(*existing, grant),
      MergeState::Aborted => panic!("re-merge must be consumed"),
    }
    assert!(pending_keys(&fixture.reference).is_empty());
    let cleanup = faulting.committed_ops().pop().unwrap();
    let receipt = cleanup.iter().find_map(|op| match op {
      crate::StoreOperation::ForgetReceipt { transaction, .. } => Some(transaction),
      _ => None,
    });
    assert_forgotten(&fixture.reference, receipt.unwrap());
    assert_never_deleted(&fixture.keys);
  }

  /// An aborted re-merge legitimately starts from the exact binding the
  /// first merge installed: the classifier must preserve and validate
  /// that union baseline, and the baseline itself must survive the abort
  /// untouched (audit B10).
  #[tokio::test]
  async fn identity_records_remerge_abort_preserves_the_union_baseline() {
    let (reference, _factory) = fresh_reference();
    // Identity creation (3) and the self-binding (1) pass; the first merge
    // journal and its pending cleanup commit at positions five and six;
    // the re-merge journal at position seven is rejected before applying.
    let faulting = FaultingFactory::new(
      &reference,
      vec![Pass; 6]
        .into_iter()
        .chain([CommitFault::PureAborted])
        .collect(),
    );
    let keys = ScriptedKeys::full();
    let entropy = Arc::new(SequenceEntropy::default());
    let context = open_context(&faulting.as_factory(), &keys, &entropy)
      .await
      .unwrap();
    let first = proposal(61, &entropy);
    let grant = commit_merge(&context, &provider_of(&keys), entropy.as_ref(), &first)
      .await
      .unwrap();

    let mut second = proposal(62, &entropy);
    set_subject(&mut second, proposal_subject(&first).clone());
    set_subject_key(&mut second, proposal_subject_key(&first).clone());
    let (binding_namespace, binding_key) = identity_binding_key(proposal_subject(&first)).unwrap();
    let baseline = entry(&reference, &binding_namespace, &binding_key)
      .expect("the first merge installs the subject binding")
      .as_bytes()
      .to_vec();

    let error = commit_merge(&context, &provider_of(&keys), entropy.as_ref(), &second)
      .await
      .unwrap_err();
    assert_eq!(
      error.kind(),
      ErrorKind::Conflict,
      "an aborted re-merge is a retryable conflict, not storage corruption"
    );

    // The abort is classified against the preserved baseline: the first
    // merge is still consumed, and the second attempt is a legal
    // un-applied state.
    match merge_state(&context, &first).await.unwrap() {
      MergeState::Consumed(_, existing) => assert_eq!(*existing, grant),
      MergeState::Aborted => panic!("the first merge must stay consumed"),
    }
    assert!(matches!(
      merge_state(&context, &second).await.unwrap(),
      MergeState::Aborted
    ));
    assert_eq!(
      entry(&reference, &binding_namespace, &binding_key)
        .expect("the union baseline survives the abort")
        .as_bytes(),
      baseline.as_slice()
    );

    // The retry reuses the exact baseline and commits only its own use
    // and grant records.
    let retried = commit_merge(&context, &provider_of(&keys), entropy.as_ref(), &second)
      .await
      .unwrap();
    retried.verify(context.identity().public_key()).unwrap();
    assert_eq!(
      entry(&reference, &binding_namespace, &binding_key)
        .expect("the retry keeps the baseline")
        .as_bytes(),
      baseline.as_slice()
    );
    assert_never_deleted(&keys);
  }

  /// An aborted adoption of a later grant from an already-adopted issuer
  /// starts from that issuer binding: the baseline is legal and must be
  /// preserved, while a grant without its issuer binding still fails
  /// closed as corruption (audit B10).
  #[tokio::test]
  async fn identity_records_adoption_abort_preserves_the_issuer_binding_baseline() {
    let (reference, _factory) = fresh_reference();
    // Identity creation (3) and the self-binding (1) pass; the first
    // adoption journal and its pending cleanup commit at positions five
    // and six; the second adoption journal at position seven is rejected
    // before applying.
    let faulting = FaultingFactory::new(
      &reference,
      vec![Pass; 6]
        .into_iter()
        .chain([CommitFault::PureAborted])
        .collect(),
    );
    let keys = ScriptedKeys::full();
    let entropy = Arc::new(SequenceEntropy::default());
    let context = open_context(&faulting.as_factory(), &keys, &entropy)
      .await
      .unwrap();

    let issuer_signing = scripted_signing(177);
    let issuer = node(177_000);
    let issuer_key = scripted_public_key(177);
    let first = signed_grant(
      &issuer_signing,
      issuer.clone(),
      context.identity(),
      &entropy,
    );
    adopt_merge(&context, entropy.as_ref(), &first, &issuer_key, None)
      .await
      .unwrap();
    let (binding_namespace, binding_key) = identity_binding_key(&issuer).unwrap();
    let baseline = entry(&reference, &binding_namespace, &binding_key)
      .expect("the first adoption installs the issuer binding")
      .as_bytes()
      .to_vec();

    let second = signed_grant(
      &issuer_signing,
      issuer.clone(),
      context.identity(),
      &entropy,
    );
    let error = adopt_merge(&context, entropy.as_ref(), &second, &issuer_key, None)
      .await
      .unwrap_err();
    assert_eq!(
      error.kind(),
      ErrorKind::Conflict,
      "an aborted adoption is a retryable conflict, not storage corruption"
    );
    assert_eq!(
      merge_adoption_state(&context, &first, &issuer_key)
        .await
        .unwrap(),
      MergeAdoptionState::Adopted
    );
    assert_eq!(
      merge_adoption_state(&context, &second, &issuer_key)
        .await
        .unwrap(),
      MergeAdoptionState::Absent
    );
    assert_eq!(
      entry(&reference, &binding_namespace, &binding_key)
        .expect("the issuer binding survives the abort")
        .as_bytes(),
      baseline.as_slice()
    );

    // The retry reuses the exact baseline and commits only the grant.
    adopt_merge(&context, entropy.as_ref(), &second, &issuer_key, None)
      .await
      .unwrap();
    assert_eq!(
      entry(&reference, &binding_namespace, &binding_key)
        .expect("the retry keeps the baseline")
        .as_bytes(),
      baseline.as_slice()
    );

    // A grant present without its issuer binding is still corruption, not
    // an un-applied baseline.
    remove_entry(&reference, &binding_namespace, &binding_key);
    assert_eq!(
      merge_adoption_state(&context, &second, &issuer_key)
        .await
        .unwrap_err()
        .kind(),
      ErrorKind::StorageCorrupt
    );
    assert_never_deleted(&keys);
  }

  #[tokio::test]
  async fn identity_records_merge_conflicts_preserve_original_records() {
    let fixture = bound().await;
    let first = proposal(11, &fixture.entropy);
    let grant = commit_merge(
      &fixture.context,
      &provider_of(&fixture.keys),
      fixture.entropy.as_ref(),
      &first,
    )
    .await
    .unwrap();

    // Same subject with another public key.
    let mut conflicting = proposal(12, &fixture.entropy);
    set_subject(&mut conflicting, proposal_subject(&first).clone());
    // Same merge ID with another subject.
    let mut reused_merge = proposal(14, &fixture.entropy);
    set_merge(&mut reused_merge, proposal_merge(&first).clone());

    for attempt in [conflicting, reused_merge] {
      let commits_before = commit_calls(&fixture.reference);
      let error = commit_merge(
        &fixture.context,
        &provider_of(&fixture.keys),
        fixture.entropy.as_ref(),
        &attempt,
      )
      .await
      .unwrap_err();
      assert_eq!(error.kind(), ErrorKind::Conflict, "attempt: {attempt:?}");
      assert_eq!(commit_calls(&fixture.reference), commits_before);
      match merge_state(&fixture.context, &first).await.unwrap() {
        MergeState::Consumed(_, existing) => assert_eq!(*existing, grant),
        MergeState::Aborted => panic!("original merge must survive"),
      }
    }

    // Same generation with another subject admits independently:
    // the use record is subject-scoped, so replay refusal applies to the
    // (generation, subject) pair, not the generation.
    let mut other_subject = proposal(13, &fixture.entropy);
    set_generation(&mut other_subject, proposal_generation(&first).clone());
    let second_grant = commit_merge(
      &fixture.context,
      &provider_of(&fixture.keys),
      fixture.entropy.as_ref(),
      &other_subject,
    )
    .await
    .unwrap();
    second_grant
      .verify(fixture.context.identity().public_key())
      .unwrap();

    // Re-admission: the same (generation, subject) pair with a fresh
    // merge id returns the committed grant idempotently (a restarted
    // member re-joining with a still-valid credential).
    let mut rejoin = proposal(15, &fixture.entropy);
    set_subject(&mut rejoin, proposal_subject(&first).clone());
    set_subject_key(&mut rejoin, proposal_subject_key(&first).clone());
    set_generation(&mut rejoin, proposal_generation(&first).clone());
    let commits_before = commit_calls(&fixture.reference);
    let rejoined = commit_merge(
      &fixture.context,
      &provider_of(&fixture.keys),
      fixture.entropy.as_ref(),
      &rejoin,
    )
    .await
    .unwrap();
    assert_eq!(rejoined, grant);
    assert_eq!(commit_calls(&fixture.reference), commits_before);

    set_merge(&mut rejoin, second_grant.merge().clone());
    let error = commit_merge(
      &fixture.context,
      &provider_of(&fixture.keys),
      fixture.entropy.as_ref(),
      &rejoin,
    )
    .await
    .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Conflict);
    assert_eq!(commit_calls(&fixture.reference), commits_before);

    match merge_state(&fixture.context, &first).await.unwrap() {
      MergeState::Consumed(_, existing) => assert_eq!(*existing, grant),
      MergeState::Aborted => panic!("the original merge must survive the second subject"),
    }
    assert_never_deleted(&fixture.keys);
  }

  #[tokio::test]
  async fn identity_records_merge_rechecks_leave_before_readmission_or_grant_adoption() {
    use crate::identity::leave::{persist_leave_record, sign_leave_record, sign_removal_record};

    for local_left in [false, true] {
      let fixture = bound().await;
      let context = &fixture.context;
      let keys = provider_of(&fixture.keys);
      let entropy = fixture.entropy.as_ref();
      let attempt = proposal(77, entropy);
      commit_merge(context, &keys, entropy, &attempt)
        .await
        .unwrap();
      let grant = signed_grant(
        &scripted_signing(77),
        attempt.subject.clone(),
        context.identity(),
        entropy,
      );
      let record = if local_left {
        sign_leave_record(context, &keys).await.unwrap()
      } else {
        sign_removal_record(context, &keys, &attempt.subject)
          .await
          .unwrap()
      };
      persist_leave_record(context.store(), entropy, &record)
        .await
        .unwrap();

      let before = commit_calls(&fixture.reference);
      assert_eq!(
        commit_merge(context, &keys, entropy, &attempt)
          .await
          .unwrap_err()
          .kind(),
        ErrorKind::NotTrusted
      );
      assert_eq!(
        adopt_merge(context, entropy, &grant, &attempt.subject_key, None)
          .await
          .unwrap_err()
          .kind(),
        ErrorKind::NotTrusted
      );
      assert_eq!(commit_calls(&fixture.reference), before);
    }
  }

  #[tokio::test]
  async fn identity_records_merge_readmission_propagates_grant_lookup_failure() {
    let (reference, _) = fresh_reference();
    let faulting = FaultingFactory::new(&reference, vec![]);
    let keys = ScriptedKeys::full();
    let entropy = Arc::new(SequenceEntropy::default());
    let context = open_context(&faulting.as_factory(), &keys, &entropy)
      .await
      .unwrap();
    let mut attempt = proposal(16, &entropy);
    let grant = commit_merge(&context, &provider_of(&keys), entropy.as_ref(), &attempt)
      .await
      .unwrap();
    attempt.merge = MergeId::generate(entropy.as_ref()).unwrap();
    faulting.fail_next_get(merge_grant_key(&attempt.merge).unwrap());
    let before = commit_calls(&reference);
    let error = commit_merge(&context, &provider_of(&keys), entropy.as_ref(), &attempt)
      .await
      .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::NotReady);
    assert_eq!(
      commit_merge(&context, &provider_of(&keys), entropy.as_ref(), &attempt)
        .await
        .unwrap(),
      grant
    );
    assert_eq!(commit_calls(&reference), before);
  }

  #[tokio::test]
  async fn identity_records_merge_unknown_never_changes_subject() {
    for applied in [true, false] {
      let (reference, _factory) = fresh_reference();
      let keys = ScriptedKeys::full();
      let entropy = Arc::new(SequenceEntropy::default());
      let faulting = FaultingFactory::new(
        &reference,
        vec![
          CommitFault::Pass,
          CommitFault::Pass,
          CommitFault::Pass,
          CommitFault::Pass,
          if applied {
            CommitFault::UnknownApplied
          } else {
            CommitFault::UnknownNotApplied
          },
        ],
      );
      let context = open_context(&faulting.as_factory(), &keys, &entropy)
        .await
        .unwrap();
      let first = proposal(17, &entropy);

      let result = commit_merge(&context, &provider_of(&keys), entropy.as_ref(), &first).await;
      if applied {
        let grant = result.unwrap();
        grant.verify(context.identity().public_key()).unwrap();
        assert!(pending_keys(&reference).is_empty());
        // The same generation admits a second subject independently;
        // the committed first merge survives.
        let mut second = proposal(18, &entropy);
        set_generation(&mut second, proposal_generation(&first).clone());
        commit_merge(&context, &provider_of(&keys), entropy.as_ref(), &second)
          .await
          .unwrap();
        match merge_state(&context, &first).await.unwrap() {
          MergeState::Consumed(_, existing) => assert_eq!(*existing, grant),
          MergeState::Aborted => panic!("applied merge must be consumed"),
        }
      } else {
        assert_eq!(result.unwrap_err().kind(), ErrorKind::Conflict);
        assert!(matches!(
          merge_state(&context, &first).await.unwrap(),
          MergeState::Aborted
        ));
        let grant = commit_merge(&context, &provider_of(&keys), entropy.as_ref(), &first)
          .await
          .unwrap();
        grant.verify(context.identity().public_key()).unwrap();
      }
      assert_never_deleted(&keys);
    }
  }

  async fn reopen_pending_merge() -> (Fixture, MergeProposal) {
    let (
      Fixture {
        reference,
        keys,
        entropy,
        context,
      },
      faulting,
    ) = bound_with_faults().await;
    faulting.push_commit_fault(CommitFault::HangApplied);
    let committed = Arc::new(Notify::new());
    {
      let committed = Arc::clone(&committed);
      faulting.push_hook(Box::new(move || committed.notify_one()));
    }
    let first = proposal(19, &entropy);

    let task = tokio::spawn({
      let provider = provider_of(&keys);
      let entropy = Arc::clone(&entropy);
      let proposal = first.clone();
      async move { commit_merge(&context, &provider, entropy.as_ref(), &proposal).await }
    });
    committed.notified().await;
    for _ in 0..64 {
      if !pending_keys(&reference).is_empty() {
        break;
      }
      tokio::task::yield_now().await;
    }
    assert_eq!(pending_keys(&reference).len(), 1);
    task.abort();
    let _ = task.await;

    let context = open_context(&faulting.as_factory(), &keys, &entropy)
      .await
      .unwrap();
    assert!(pending_keys(&reference).is_empty());
    (
      Fixture {
        reference,
        keys,
        entropy,
        context,
      },
      first,
    )
  }

  // Fail cleanup, not the journaled transaction, to exercise same-process
  // retries and changes that land before startup can reclaim the journal.
  async fn pending_merge() -> (Fixture, MergeProposal) {
    let (fixture, faulting) = bound_with_faults().await;
    faulting.push_commit_fault(Pass);
    faulting.push_commit_fault(CommitFault::PureConflict);
    let first = proposal(19, &fixture.entropy);
    let error = commit_merge(
      &fixture.context,
      &provider_of(&fixture.keys),
      fixture.entropy.as_ref(),
      &first,
    )
    .await
    .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Conflict);
    assert_eq!(pending_keys(&fixture.reference).len(), 1);
    (fixture, first)
  }

  // Identify the actual provider receipt by its edge to the only pending row.
  fn pending_receipt(reference: &Arc<ReferenceFactory>, owners: u64) -> crate::TransactionId {
    let keys = pending_keys(reference);
    assert_eq!(keys.len(), 1);
    let token = ReceiptReferenceToken::for_record(
      &super::pending_namespace().unwrap(),
      &crate::StoreKey::new(Arc::from(keys[0].as_slice())),
    );
    let namespace = internal_namespace().unwrap();
    let mut receipts = receipt_ids(reference).into_iter().filter(|id| {
      let edge = reference_edge_key(id, &token).unwrap();
      entry(reference, &namespace, &edge).is_some()
    });
    let id = receipts.next().unwrap();
    assert!(receipts.next().is_none());
    let head = entry(reference, &namespace, &reference_head_key(&id).unwrap()).unwrap();
    assert_eq!(
      head,
      crate::storage::receipt::encode_reference_count(owners)
    );
    id
  }

  fn assert_forgotten(reference: &Arc<ReferenceFactory>, id: &crate::TransactionId) {
    let namespace = internal_namespace().unwrap();
    assert!(!receipt_ids(reference).contains(id));
    assert!(entry(reference, &namespace, &reference_head_key(id).unwrap()).is_none());
    assert_eq!(
      entry(reference, &namespace, &used_id_key(id).unwrap())
        .unwrap()
        .as_bytes(),
      FORGOTTEN_MARKER_VALUE
    );
  }

  async fn reopen(
    reference: &Arc<ReferenceFactory>, keys: &Arc<ScriptedKeys>, entropy: &Arc<SequenceEntropy>,
  ) -> crate::Result<LocalIdentityContext> {
    let factory: Arc<dyn crate::provider::StorageFactory> = reference.clone();
    open_context(&factory, keys, entropy).await
  }

  #[tokio::test]
  async fn identity_records_merge_reopens_legacy_pending_without_guessing_owners() {
    use crate::storage::receipt::{ReceiptReferenceChange, encode_reference_count};

    let (fixture, faulting) = bound_with_faults().await;
    let first = proposal(19, &fixture.entropy);
    let entropy = fixture.entropy.as_ref();
    // Capture the real guards and signed rows without committing the new plan.
    faulting.push_commit_fault(CommitFault::PureConflict);
    let error = commit_merge(
      &fixture.context,
      &provider_of(&fixture.keys),
      entropy,
      &first,
    )
    .await
    .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Conflict);
    let mut operations = faulting.committed_ops().pop().unwrap();
    let mut expected = std::collections::BTreeSet::from([
      super::IDENTITY_BINDING_NAMESPACE,
      super::CREDENTIAL_USE_NAMESPACE,
      super::MERGE_GRANT_NAMESPACE,
    ]);
    let mut tokens = Vec::new();
    operations.retain(|op| match op {
      crate::StoreOperation::Check { .. } => true,
      crate::StoreOperation::Put { namespace, key, .. } if expected.remove(namespace.as_str()) => {
        tokens.push(ReceiptReferenceToken::for_record(namespace, key));
        true
      }
      _ => false,
    });
    assert!(expected.is_empty());
    let store = fixture.context.store();
    let prepared = store
      .prepare_journaled_transaction(
        store.snapshot().await.unwrap().as_ref(),
        crate::TransactionId::generate(entropy).unwrap(),
        &super::merge_purpose(first.generation()),
        operations,
        vec![ReceiptReferenceChange::AddSelf(tokens)],
      )
      .await
      .unwrap();
    assert!(matches!(
      store.commit(prepared).await.unwrap(),
      crate::CommitOutcome::Committed(_)
    ));
    let id = pending_receipt(&fixture.reference, 4);
    drop(fixture.context);
    let reopened = reopen(&fixture.reference, &fixture.keys, &fixture.entropy)
      .await
      .unwrap();
    assert!(pending_keys(&fixture.reference).is_empty());
    assert!(matches!(
      merge_state(&reopened, &first).await.unwrap(),
      MergeState::Consumed(..)
    ));
    assert!(receipt_ids(&fixture.reference).contains(&id));
    assert_eq!(
      entry(
        &fixture.reference,
        &internal_namespace().unwrap(),
        &reference_head_key(&id).unwrap()
      ),
      Some(encode_reference_count(3))
    );
  }

  #[tokio::test]
  async fn identity_records_merge_new_generation_after_restart_does_not_strand_a_committed_merge() {
    let (fixture, first) = reopen_pending_merge().await;
    let MergeState::Consumed(_, original) = merge_state(&fixture.context, &first).await.unwrap()
    else {
      panic!("first merge actually committed");
    };
    original
      .verify(fixture.context.identity().public_key())
      .unwrap();
    let second = proposal(20, &fixture.entropy);
    assert_ne!(first.generation, second.generation);
    let other = commit_merge(
      &fixture.context,
      &provider_of(&fixture.keys),
      fixture.entropy.as_ref(),
      &second,
    )
    .await
    .unwrap();
    other
      .verify(fixture.context.identity().public_key())
      .unwrap();
    assert_eq!(other.subject(), second.subject());
    let before = commit_calls(&fixture.reference);
    drop(fixture.context);
    let context = reopen(&fixture.reference, &fixture.keys, &fixture.entropy)
      .await
      .unwrap();
    assert!(!context.store().is_blocked().unwrap());
    assert_eq!(
      pending_keys(&fixture.reference).len(),
      0,
      "a confirmed merge journal survived two opens and a fresh generation"
    );
    assert_eq!(commit_calls(&fixture.reference), before);
  }

  #[tokio::test]
  async fn identity_records_merge_pending_journal_recovers_after_reopen() {
    let (
      Fixture {
        reference,
        keys,
        entropy,
        context,
      },
      first,
    ) = reopen_pending_merge().await;
    let MergeState::Consumed(_, original) = merge_state(&context, &first).await.unwrap() else {
      panic!("first merge committed before interruption");
    };
    let mut second = proposal(20, &entropy);
    second.generation = first.generation.clone();
    let other = commit_merge(&context, &provider_of(&keys), entropy.as_ref(), &second)
      .await
      .unwrap();
    assert_eq!(other.subject(), second.subject());
    other.verify(context.identity().public_key()).unwrap();
    assert!(pending_keys(&reference).is_empty());
    let before = commit_calls(&reference);
    let grant = commit_merge(&context, &provider_of(&keys), entropy.as_ref(), &first)
      .await
      .unwrap();
    assert_eq!(grant, *original);
    assert_eq!(commit_calls(&reference), before);
    grant.verify(context.identity().public_key()).unwrap();
    assert!(pending_keys(&reference).is_empty());
    match merge_state(&context, &first).await.unwrap() {
      MergeState::Consumed(_, existing) => assert_eq!(*existing, grant),
      MergeState::Aborted => panic!("recovered merge must be consumed"),
    }
    assert_never_deleted(&keys);
  }

  async fn collect_binding(fixture: &Fixture, subject: &crate::NodeId) {
    use crate::identity::{
      cleanup::issue_checkpoint,
      leave::{persist_leave_record, sign_removal_record},
      sweep::collect_checkpoint_watermark,
    };

    let context = &fixture.context;
    let keys = provider_of(&fixture.keys);
    let entropy = fixture.entropy.as_ref();
    let tombstone = sign_removal_record(context, &keys, subject).await.unwrap();
    persist_leave_record(context.store(), entropy, &tombstone)
      .await
      .unwrap();
    let watermark = issue_checkpoint(context, entropy).await.unwrap();
    assert_eq!(
      collect_checkpoint_watermark(context.store(), entropy, watermark)
        .await
        .unwrap(),
      1
    );
    let (namespace, key) = identity_binding_key(subject).unwrap();
    assert!(entry(&fixture.reference, &namespace, &key).is_none());
    assert_eq!(pending_keys(&fixture.reference).len(), 1);
  }

  #[tokio::test]
  async fn identity_records_merge_reopen_after_gc_does_not_restore_binding() {
    let (fixture, first) = pending_merge().await;
    collect_binding(&fixture, first.subject()).await;
    let id = pending_receipt(&fixture.reference, 1);
    drop(fixture.context);
    let reopened = reopen(&fixture.reference, &fixture.keys, &fixture.entropy)
      .await
      .unwrap();
    assert!(pending_keys(&fixture.reference).is_empty());
    assert_forgotten(&fixture.reference, &id);
    let (namespace, key) = identity_binding_key(first.subject()).unwrap();
    assert!(entry(&fixture.reference, &namespace, &key).is_none());
    let mut next = proposal(20, &fixture.entropy);
    next.subject = first.subject;
    next.subject_key = first.subject_key;
    commit_merge(
      &reopened,
      &provider_of(&fixture.keys),
      fixture.entropy.as_ref(),
      &next,
    )
    .await
    .unwrap();
    assert!(entry(&fixture.reference, &namespace, &key).is_some());
    assert_forgotten(&fixture.reference, &id);
  }

  #[tokio::test]
  async fn identity_records_merge_pending_journal_allows_retired_prior_binding() {
    let (fixture, first) = pending_merge().await;
    collect_binding(&fixture, first.subject()).await;
    let context = &fixture.context;
    let keys = provider_of(&fixture.keys);
    let entropy = fixture.entropy.as_ref();
    let mut second = proposal(20, entropy);
    second.generation = first.generation.clone();
    let grant = commit_merge(context, &keys, entropy, &second)
      .await
      .unwrap();
    assert_eq!(grant.subject(), second.subject());
    assert!(pending_keys(&fixture.reference).is_empty());
    let before = commit_calls(&fixture.reference);
    let error = commit_merge(context, &keys, entropy, &first)
      .await
      .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::StorageCorrupt);
    assert_eq!(commit_calls(&fixture.reference), before);
  }

  #[tokio::test]
  async fn identity_records_merge_pending_journal_rejects_incomplete_prior_subject() {
    for missing_grant in [true, false] {
      let (fixture, first) = pending_merge().await;
      let context = &fixture.context;
      let (namespace, key) = if missing_grant {
        merge_grant_key(first.merge()).unwrap()
      } else {
        credential_use_key(
          context.identity().node(),
          first.generation(),
          first.subject(),
        )
        .unwrap()
      };
      remove_entry(&fixture.reference, &namespace, &key);
      let mut second = proposal(20, &fixture.entropy);
      second.generation = first.generation.clone();
      let before = commit_calls(&fixture.reference);
      let error = commit_merge(
        context,
        &provider_of(&fixture.keys),
        fixture.entropy.as_ref(),
        &second,
      )
      .await
      .unwrap_err();
      assert_eq!(error.kind(), ErrorKind::StorageCorrupt);
      assert_eq!(commit_calls(&fixture.reference), before);
      assert_eq!(pending_keys(&fixture.reference).len(), 1);
      drop(fixture.context);
      assert_eq!(
        reopen(&fixture.reference, &fixture.keys, &fixture.entropy)
          .await
          .unwrap_err()
          .kind(),
        ErrorKind::StorageCorrupt
      );
      assert_eq!(commit_calls(&fixture.reference), before);
      assert_eq!(pending_keys(&fixture.reference).len(), 1);
    }
  }

  #[tokio::test]
  async fn identity_records_merge_reopen_unknown_receipt_keeps_pending_evidence() {
    let (fixture, first) = pending_merge().await;
    let store = fixture.context.store();
    assert_eq!(
      store.apply_receipt_retention().await.unwrap().forgotten(),
      0
    );
    let id = pending_receipt(&fixture.reference, 1);
    let factory = FaultingFactory::new(&fixture.reference, vec![]);
    drop(fixture.context);
    factory.push_reconcile_fault(crate::ReconcileOutcome::Unknown);
    let before = commit_calls(&fixture.reference);
    let frozen = open_context(&factory.as_factory(), &fixture.keys, &fixture.entropy)
      .await
      .unwrap();
    assert!(frozen.store().is_blocked().unwrap());
    // Once the receipt is visible, only a restart may clear the journal.
    let operation = crate::TransactionId::generate(fixture.entropy.as_ref()).unwrap();
    let error = frozen
      .store()
      .resolve_frozen_journal_uncommitted(operation)
      .await
      .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::StorageCorrupt);
    assert!(frozen.store().is_blocked().unwrap());
    assert_eq!(commit_calls(&fixture.reference), before);
    assert_eq!(pending_receipt(&fixture.reference, 1), id);
    drop(frozen);
    let healed = open_context(&factory.as_factory(), &fixture.keys, &fixture.entropy)
      .await
      .unwrap();
    assert!(!healed.store().is_blocked().unwrap());
    assert!(pending_keys(&fixture.reference).is_empty());
    assert_forgotten(&fixture.reference, &id);
    assert!(matches!(
      merge_state(&healed, &first).await.unwrap(),
      MergeState::Consumed(..)
    ));
    let report = healed.store().apply_receipt_retention().await.unwrap();
    assert_eq!(report.forgotten(), 0);
  }

  #[tokio::test]
  async fn identity_records_merge_declared_unknown_receipt_expires_after_retention() {
    use std::time::{Duration, UNIX_EPOCH};

    use crate::storage::contract::helpers::{ManualClock, open_engine};

    let (fixture, first) = pending_merge().await;
    let id = pending_receipt(&fixture.reference, 1);
    drop(fixture.context);
    // Both the reopen and the operator's fresh evidence check see Unknown,
    // even though the provider still holds the receipt.
    let factory = FaultingFactory::new(&fixture.reference, vec![]);
    factory.push_reconcile_fault(crate::ReconcileOutcome::Unknown);
    let frozen = open_context(&factory.as_factory(), &fixture.keys, &fixture.entropy)
      .await
      .unwrap();
    factory.push_reconcile_fault(crate::ReconcileOutcome::Unknown);
    let operation = crate::TransactionId::generate(fixture.entropy.as_ref()).unwrap();
    frozen
      .store()
      .resolve_frozen_journal_uncommitted(operation)
      .await
      .unwrap();
    assert!(pending_keys(&fixture.reference).is_empty());
    drop(frozen);

    let retention = Duration::from_secs(10);
    let clock = Arc::new(ManualClock::new(UNIX_EPOCH));
    let store = open_engine(&fixture.reference, retention, Arc::clone(&clock)).await;
    assert_eq!(
      store.apply_receipt_retention().await.unwrap().forgotten(),
      0
    );
    assert!(receipt_ids(&fixture.reference).contains(&id));
    clock.set(UNIX_EPOCH + retention);
    assert_eq!(
      store.apply_receipt_retention().await.unwrap().forgotten(),
      1
    );
    assert_forgotten(&fixture.reference, &id);
    drop(store);
    let reopened = reopen(&fixture.reference, &fixture.keys, &fixture.entropy)
      .await
      .unwrap();
    assert!(matches!(
      merge_state(&reopened, &first).await.unwrap(),
      MergeState::Consumed(..)
    ));
  }

  #[tokio::test]
  async fn identity_records_merge_reopen_frozen_still_checks_other_journals() {
    use crate::ReconcileOutcome::{Aborted, DigestConflict, Unknown};

    let (fixture, faulting) = bound_with_faults().await;
    let first = proposal(19, &fixture.entropy);
    for attempt in [&first, &proposal(20, &fixture.entropy)] {
      faulting.push_commit_fault(Pass);
      faulting.push_commit_fault(CommitFault::PureConflict);
      let error = commit_merge(
        &fixture.context,
        &provider_of(&fixture.keys),
        fixture.entropy.as_ref(),
        attempt,
      )
      .await
      .unwrap_err();
      assert_eq!(error.kind(), ErrorKind::Conflict);
    }
    drop(fixture.context);
    let before = commit_calls(&fixture.reference);
    let factory = FaultingFactory::new(&fixture.reference, vec![]);
    factory.push_reconcile_fault(Aborted);
    factory.fail_next_get(merge_grant_key(first.merge()).unwrap());
    let error = open_context(&factory.as_factory(), &fixture.keys, &fixture.entropy)
      .await
      .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::NotReady);
    for second in [Unknown, DigestConflict] {
      factory.push_reconcile_fault(Aborted);
      factory.push_reconcile_fault(second);
      let error = open_context(&factory.as_factory(), &fixture.keys, &fixture.entropy)
        .await
        .unwrap_err();
      assert_eq!(error.kind(), ErrorKind::StorageCorrupt);
    }
    factory.push_reconcile_fault(Aborted);
    let frozen = open_context(&factory.as_factory(), &fixture.keys, &fixture.entropy)
      .await
      .unwrap();
    assert!(frozen.store().is_blocked().unwrap());
    assert_eq!(commit_calls(&fixture.reference), before);
    assert_eq!(pending_keys(&fixture.reference).len(), 2);
  }

  #[tokio::test]
  async fn identity_records_merge_reopen_after_leave_does_not_restore_old_records() {
    use crate::identity::leave::{journal_leave, run_leave};

    for (interrupted, recover_first) in [(false, true), (false, false), (true, false)] {
      let (mut fixture, first) = pending_merge().await;
      let id = pending_receipt(&fixture.reference, 1);
      if recover_first {
        drop(fixture.context);
        fixture.context = reopen(&fixture.reference, &fixture.keys, &fixture.entropy)
          .await
          .unwrap();
        assert!(pending_keys(&fixture.reference).is_empty());
        assert_forgotten(&fixture.reference, &id);
      }
      let context = &fixture.context;
      let former = context.identity().node().clone();
      let keys = provider_of(&fixture.keys);
      let entropy = fixture.entropy.as_ref();
      let leave = journal_leave(context, &keys, entropy).await.unwrap();
      if !interrupted {
        run_leave(
          context.store(),
          &keys,
          entropy,
          &leave.stored,
          &leave.intent,
        )
        .await
        .unwrap();
      }
      if !recover_first {
        assert_eq!(pending_receipt(&fixture.reference, 1), id);
      }
      drop(fixture.context);
      if !interrupted && !recover_first {
        let factory = FaultingFactory::new(&fixture.reference, vec![]);
        factory.push_reconcile_fault(crate::ReconcileOutcome::Unknown);
        let frozen = open_context(&factory.as_factory(), &fixture.keys, &fixture.entropy)
          .await
          .unwrap();
        assert!(frozen.store().is_blocked().unwrap());
        let (namespace, key) = identity_binding_key(frozen.identity().node()).unwrap();
        assert!(entry(&fixture.reference, &namespace, &key).is_some());
        assert_eq!(pending_keys(&fixture.reference).len(), 1);
      }
      let reopened = reopen(&fixture.reference, &fixture.keys, &fixture.entropy)
        .await
        .unwrap();
      assert_ne!(reopened.identity().node(), &former);
      assert!(pending_keys(&fixture.reference).is_empty());
      assert_forgotten(&fixture.reference, &id);
      for (namespace, key) in [
        identity_binding_key(first.subject()).unwrap(),
        credential_use_key(&former, first.generation(), first.subject()).unwrap(),
        merge_grant_key(first.merge()).unwrap(),
      ] {
        assert!(entry(&fixture.reference, &namespace, &key).is_none());
      }
    }
  }

  #[tokio::test]
  async fn identity_records_merge_equivocated_outcomes_clean_pending_and_return_existing() {
    for fault in [CommitFault::Aborted, CommitFault::Conflict] {
      let (reference, _factory) = fresh_reference();
      let faulting = FaultingFactory::new(
        &reference,
        vec![
          CommitFault::Pass,
          CommitFault::Pass,
          CommitFault::Pass,
          CommitFault::Pass,
          fault,
        ],
      );
      let keys = ScriptedKeys::full();
      let entropy = Arc::new(SequenceEntropy::default());
      let context = open_context(&faulting.as_factory(), &keys, &entropy)
        .await
        .unwrap();
      let first = proposal(37, &entropy);

      let grant = commit_merge(&context, &provider_of(&keys), entropy.as_ref(), &first)
        .await
        .unwrap();
      grant.verify(context.identity().public_key()).unwrap();
      assert!(pending_keys(&reference).is_empty());
      match merge_state(&context, &first).await.unwrap() {
        MergeState::Consumed(_, existing) => assert_eq!(*existing, grant),
        MergeState::Aborted => panic!("equivocated merge must be consumed"),
      }

      let commits_before = commit_calls(&reference);
      let replay = commit_merge(&context, &provider_of(&keys), entropy.as_ref(), &first)
        .await
        .unwrap();
      assert_eq!(replay, grant);
      assert_eq!(commit_calls(&reference), commits_before);
      assert_never_deleted(&keys);
    }
  }

  #[tokio::test]
  async fn identity_records_merge_rejects_untrusted_issuer() {
    // A node without the born-with-cluster self binding cannot issue
    // grants at all.
    let (_reference, factory) = fresh_reference();
    let keys = ScriptedKeys::full();
    let entropy = Arc::new(SequenceEntropy::default());
    let standalone = open_unbound(&factory, &keys, &entropy).await.unwrap();
    let attempt = proposal(29, &entropy);
    assert_eq!(
      commit_merge(&standalone, &provider_of(&keys), entropy.as_ref(), &attempt)
        .await
        .unwrap_err()
        .kind(),
      ErrorKind::NotTrusted,
    );
    assert_never_deleted(&keys);
  }

  #[tokio::test]
  async fn identity_records_merge_partial_state_fails_closed() {
    let fixture = bound().await;
    let first = proposal(31, &fixture.entropy);
    commit_merge(
      &fixture.context,
      &provider_of(&fixture.keys),
      fixture.entropy.as_ref(),
      &first,
    )
    .await
    .unwrap();

    let (grant_namespace, grant_key) = merge_grant_key(proposal_merge(&first)).unwrap();
    remove_entry(&fixture.reference, &grant_namespace, &grant_key);
    assert_eq!(
      merge_state(&fixture.context, &first)
        .await
        .unwrap_err()
        .kind(),
      ErrorKind::StorageCorrupt,
    );
    assert_never_deleted(&fixture.keys);
  }

  // ---- atomic merge/reconciliation evidence ----

  /// Faulting every pre-commit boundary of the merge commit (genuine
  /// abort, genuine conflict, or crash before apply) leaves binding, use,
  /// and grant all absent and releases the still-valid credential
  /// generation for exactly one later attempt.
  #[tokio::test]
  async fn identity_records_merge_precommit_rejections_leave_all_absent_and_release_generation() {
    for fault in [
      CommitFault::PureAborted,
      CommitFault::PureConflict,
      CommitFault::UnknownNotApplied,
    ] {
      let (reference, _factory) = fresh_reference();
      // Positions: identity(3) + self binding(1) pass; the merge triple
      // commit at position five fails before applying.
      let faulting = FaultingFactory::new(
        &reference,
        vec![Pass; 4].into_iter().chain([fault]).collect(),
      );
      let keys = ScriptedKeys::full();
      let entropy = Arc::new(SequenceEntropy::default());
      let context = open_context(&faulting.as_factory(), &keys, &entropy)
        .await
        .unwrap();
      let first = proposal(41, &entropy);

      let error = commit_merge(&context, &provider_of(&keys), entropy.as_ref(), &first)
        .await
        .unwrap_err();
      assert_eq!(error.kind(), ErrorKind::Conflict, "fault: {fault:?}");
      assert!(
        matches!(
          merge_state(&context, &first).await.unwrap(),
          MergeState::Aborted
        ),
        "fault: {fault:?} must leave every record absent"
      );
      assert!(pending_keys(&reference).is_empty(), "fault: {fault:?}");
      assert_never_deleted(&keys);

      // One later attempt with the same generation (a fresh merge id)
      // commits exactly one subject.
      let mut later = proposal(43, &entropy);
      set_generation(&mut later, proposal_generation(&first).clone());
      let grant = commit_merge(&context, &provider_of(&keys), entropy.as_ref(), &later)
        .await
        .unwrap();
      grant.verify(context.identity().public_key()).unwrap();
      assert!(
        matches!(
          merge_state(&context, &later).await.unwrap(),
          MergeState::Consumed(..)
        ),
        "fault: {fault:?} later attempt must consume the generation"
      );

      // A second subject for the same generation admits: one
      // generation may commit any number of distinct subjects; the
      // use record is subject-scoped, so only same-subject replays
      // classify against it.
      let mut another = proposal(47, &entropy);
      set_generation(&mut another, proposal_generation(&first).clone());
      commit_merge(&context, &provider_of(&keys), entropy.as_ref(), &another)
        .await
        .unwrap();
      assert_never_deleted(&keys);
    }
  }

  /// A crash after apply at every pre-merge commit boundary never yields
  /// a partial triple, and reopen resolves to exactly the applied merge
  /// (one merge per subject-scoped credential use).
  #[tokio::test]
  async fn identity_records_merge_unknown_applied_schedule_reconciles_after_reopen() {
    for position in 1..=5_u32 {
      let (reference, _factory) = fresh_reference();
      let mut script = vec![Pass; (position - 1) as usize];
      script.push(CommitFault::UnknownApplied);
      let faulting = FaultingFactory::new(&reference, script);
      let keys = ScriptedKeys::full();
      let entropy = Arc::new(SequenceEntropy::default());
      let context = open_context(&faulting.as_factory(), &keys, &entropy)
        .await
        .unwrap();
      let first = proposal(53, &entropy);
      let _ = commit_merge(&context, &provider_of(&keys), entropy.as_ref(), &first).await;

      // Authoritative reopen on the same provider reconciles the journal
      // to the exact outcome; a partial triple fails closed.
      drop(context);
      let reopened = open_context(&faulting.as_factory(), &keys, &entropy)
        .await
        .unwrap();
      match merge_state(&reopened, &first).await {
        Ok(MergeState::Consumed(_, grant)) => {
          grant.verify(reopened.identity().public_key()).unwrap();
        }
        Ok(MergeState::Aborted) => {
          // The merge never applied; the generation stays reusable.
          let grant = commit_merge(&reopened, &provider_of(&keys), entropy.as_ref(), &first)
            .await
            .unwrap();
          grant.verify(reopened.identity().public_key()).unwrap();
        }
        Err(error) => panic!("position {position}: partial merge after reopen: {error:?}"),
      }
      assert!(pending_keys(&reference).is_empty(), "position {position}");
      assert_never_deleted(&keys);
    }
  }

  // ---- Adoption (the merging node's persistence boundary) ----

  #[tokio::test]
  async fn identity_records_merge_adoption_reopen_verifies_new_and_reused_grants_after_gc() {
    for reuse in [false, true] {
      let (fixture, faulting) = bound_with_faults().await;
      let issuer = node(77_000);
      let grant = signed_grant(
        &scripted_signing(77),
        issuer.clone(),
        fixture.context.identity(),
        &fixture.entropy,
      );
      let issuer_key = scripted_public_key(77);
      let adopt = || {
        adopt_merge(
          &fixture.context,
          fixture.entropy.as_ref(),
          &grant,
          &issuer_key,
          None,
        )
      };
      let (namespace, key) = identity_binding_key(&issuer).unwrap();
      if reuse {
        adopt().await.unwrap();
        remove_entry(&fixture.reference, &namespace, &key);
      }
      faulting.push_commit_fault(CommitFault::UnknownApplied);
      faulting.push_commit_fault(CommitFault::PureConflict);
      assert_eq!(adopt().await.unwrap_err().kind(), ErrorKind::Conflict);
      collect_binding(&fixture, &issuer).await;
      let receipt = pending_receipt(&fixture.reference, 1);
      let (grants, id) = merge_grant_key(grant.merge()).unwrap();
      let stored = entry(&fixture.reference, &grants, &id).unwrap();
      remove_entry(&fixture.reference, &grants, &id);
      let before = commit_calls(&fixture.reference);
      drop(fixture.context);
      assert_eq!(
        reopen(&fixture.reference, &fixture.keys, &fixture.entropy)
          .await
          .unwrap_err()
          .kind(),
        ErrorKind::StorageCorrupt
      );
      assert_eq!(commit_calls(&fixture.reference), before);
      assert_eq!(pending_keys(&fixture.reference).len(), 1);
      crate::identity::testing::inject_entry(
        &fixture.reference,
        (grants.clone(), id.clone()),
        stored.as_bytes().to_vec(),
      );
      reopen(&fixture.reference, &fixture.keys, &fixture.entropy)
        .await
        .unwrap();
      assert!(pending_keys(&fixture.reference).is_empty());
      assert_forgotten(&fixture.reference, &receipt);
      assert!(entry(&fixture.reference, &namespace, &key).is_none());
      assert_eq!(entry(&fixture.reference, &grants, &id), Some(stored));
    }
  }

  /// Adoption commits the issuer binding and the grant atomically,
  /// replays idempotently, and rejects foreign subjects, self-issuance,
  /// and key substitution.
  #[tokio::test]
  async fn identity_records_merge_adoption_commits_and_replays() {
    let fixture = bound().await;
    let issuer_signing = scripted_signing(77);
    let issuer = node(77_000);
    let issuer_key = scripted_public_key(77);
    let grant = signed_grant(
      &issuer_signing,
      issuer.clone(),
      fixture.context.identity(),
      &fixture.entropy,
    );

    adopt_merge(
      &fixture.context,
      fixture.entropy.as_ref(),
      &grant,
      &issuer_key,
      None,
    )
    .await
    .unwrap();
    let (binding_namespace, binding_key) = identity_binding_key(&issuer).unwrap();
    assert!(entry(&fixture.reference, &binding_namespace, &binding_key).is_some());
    assert!(pending_keys(&fixture.reference).is_empty());

    // Exact replay is a no-op without new commits.
    let commits_before = commit_calls(&fixture.reference);
    adopt_merge(
      &fixture.context,
      fixture.entropy.as_ref(),
      &grant,
      &issuer_key,
      None,
    )
    .await
    .unwrap();
    assert_eq!(commit_calls(&fixture.reference), commits_before);

    // A grant for another subject is never adopted locally.
    let foreign_identity = crate::identity::records::LocalIdentity::new(
      node(78_000),
      scripted_public_key(78),
      crate::KeyOperationId::parse("keyop-500000000000000000000").unwrap(),
      crate::KeyHandle::from_provider_bytes(Arc::from(&b"foreign-handle"[..])).unwrap(),
    );
    let foreign = signed_grant(
      &issuer_signing,
      issuer.clone(),
      &foreign_identity,
      &fixture.entropy,
    );
    assert_eq!(
      adopt_merge(
        &fixture.context,
        fixture.entropy.as_ref(),
        &foreign,
        &issuer_key,
        None,
      )
      .await
      .unwrap_err()
      .kind(),
      ErrorKind::AuthenticationFailed,
    );

    // The issuer rebinding to a different key fails closed.
    let other_key = scripted_public_key(79);
    let rebound = signed_grant(
      &issuer_signing,
      issuer,
      fixture.context.identity(),
      &fixture.entropy,
    );
    assert_eq!(
      adopt_merge(
        &fixture.context,
        fixture.entropy.as_ref(),
        &rebound,
        &other_key,
        None,
      )
      .await
      .unwrap_err()
      .kind(),
      ErrorKind::AuthenticationFailed,
    );
    assert_never_deleted(&fixture.keys);
  }

  /// A grant signed by the issuer over (subject = local identity).
  fn signed_grant(
    issuer_signing: &ScriptedSigningKey, issuer: crate::NodeId,
    identity: &crate::identity::records::LocalIdentity, entropy: &SequenceEntropy,
  ) -> MergeGrant {
    let merge = MergeId::generate(entropy).unwrap();
    let generation = GenerationId::generate(entropy).unwrap();
    let body = MergeGrant::encode_signed_body(
      &merge,
      identity.node(),
      identity.public_key(),
      &issuer,
      &generation,
    )
    .unwrap();
    let signature = issuer_signing.sign(&crate::identity::signature::signature_message(
      MERGE_GRANT_DOMAIN,
      &body,
    ));
    MergeGrant::new(
      merge,
      identity.node().clone(),
      identity.public_key().clone(),
      issuer,
      generation,
      signature,
    )
  }

  fn proposal_subject(proposal: &MergeProposal) -> &crate::NodeId {
    &proposal.subject
  }

  fn proposal_subject_key(proposal: &MergeProposal) -> &PublicKey {
    &proposal.subject_key
  }

  fn proposal_generation(proposal: &MergeProposal) -> &GenerationId {
    &proposal.generation
  }

  fn proposal_merge(proposal: &MergeProposal) -> &MergeId {
    &proposal.merge
  }

  fn set_subject(proposal: &mut MergeProposal, subject: crate::NodeId) {
    proposal.subject = subject;
  }

  fn set_subject_key(proposal: &mut MergeProposal, subject_key: PublicKey) {
    proposal.subject_key = subject_key;
  }

  fn set_generation(proposal: &mut MergeProposal, generation: GenerationId) {
    proposal.generation = generation;
  }

  fn set_merge(proposal: &mut MergeProposal, merge: MergeId) {
    proposal.merge = merge;
  }
}
