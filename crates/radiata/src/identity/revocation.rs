//! Convergent permanent revocation.
//!
//! Revocation is a convergent, permanent, issuer-signed removal tombstone
//! over one exact node-to-key binding: any member may expel a compromised
//! binding cluster-wide, the record rides the sync plane, is never covered
//! by checkpoints, and is cleared only by an explicit local
//! `purge_revocation_record` (the one deliberate exception: a local leave
//! rotation wipes the revocation family together with the old identity). Once
//! the revocation is known committed, the node
//! closes the revoked identity's sessions, rejects its new sessions and
//! online operations, refuses a new merge for it, and never adopts a new
//! binding for it from snapshots. Everything the identity signed before
//! the revoke (resources, descriptors, trust history, and bindings
//! already adopted anywhere) stays eligible for ordinary anti-entropy.
//!
//! The permanence asymmetry is deliberate: revocation subjects have live,
//! hostile keys, and bindings resurface by design (sync, stragglers,
//! storage backup restore), so the revocation record must live as long as
//! the binding it constrains.

use std::{collections::BTreeMap, sync::Arc};

use minicbor::{Decode, Encode, bytes::ByteVec};

use super::{
  canonical::canonical_record,
  records::{FLAT_RECORD_LIMITS, TerminalWinner},
};
/// The durable namespace of revocation records.
pub(crate) const REVOCATION_NAMESPACE: &str = "radiata.woooo.tech/metadata/v1/revocation";

crate::task::declare_core_tasks! {
  REVOKE, TASK_REVOKE_TAG, "radiata.woooo.tech/tasks/revoke", Local, false, Once, RevokeKey;
  PURGE_REVOCATION, TASK_PURGE_REVOCATION_TAG, "radiata.woooo.tech/tasks/purge-revocation", Local, false, Once, Peer;
}

/// The outcome of one authorization revoke: the exact subject
/// and whether this call performed the revocation transition (an
/// idempotent repeated revoke reports `true` for `was_already_revoked`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RevokeOutcome {
  subject: NodeId,
  was_already_revoked: bool,
}

impl RevokeOutcome {
  pub fn subject(&self) -> &NodeId {
    &self.subject
  }

  pub fn was_already_revoked(&self) -> bool {
    self.was_already_revoked
  }

  pub(crate) const fn new(subject: NodeId, was_already_revoked: bool) -> Self {
    Self {
      subject,
      was_already_revoked,
    }
  }
}

/// The revoke result: the subject and whether this call performed the
/// revocation transition.
pub(crate) fn encode_revoke(outcome: &RevokeOutcome) -> Result<TaskOutput> {
  encode(&RevokeOutcomeWire {
    subject: outcome.subject().as_str().to_owned(),
    was_already_revoked: outcome.was_already_revoked(),
  })
}

pub(crate) fn decode_revoke(bytes: &[u8]) -> Result<RevokeOutcome> {
  let wire: RevokeOutcomeWire = decode(bytes)?;
  Ok(RevokeOutcome::new(
    decode_field(NodeId::parse(&wire.subject))?,
    wire.was_already_revoked,
  ))
}

#[derive(Decode, Encode)]
#[cbor(array)]
struct RevokeOutcomeWire {
  #[n(0)]
  subject: String,
  #[n(1)]
  was_already_revoked: bool,
}

/// A locally revoked identity lost connection and admission authority.
/// Emitted once per revocation transition, after the durable
/// commit; an idempotent repeated revoke emits nothing.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NodeRevoked {
  subject: NodeId,
}

impl NodeRevoked {
  pub fn subject(&self) -> &NodeId {
    &self.subject
  }

  pub(crate) const fn new(subject: NodeId) -> Self {
    Self { subject }
  }
}

impl crate::operation::private::Sealed for NodeRevoked {}

impl crate::operation::Event for NodeRevoked {}

pub(crate) const FAMILIES: &[crate::storage::families::MetadataFamily] =
  &[crate::storage::families::MetadataFamily::new(
    crate::storage::families::MetadataDomain::Identity,
    REVOCATION_NAMESPACE,
    crate::storage::families::default_policy(
      crate::storage::families::FamilyContest::CanonicalWinner,
      crate::storage::families::FamilyCleanup::LeaveWipe,
    )
    .with_pin(crate::storage::families::FamilyPin::PermanentSubject),
  )];
use crate::{
  CommitOutcome, CommitReceipt, CryptoRegistry, Error, LabelSet, NodeId, ProviderErrorContext,
  ProviderErrorKind, PublicKey, Result, Signature, StoreExpectation, StoreKey, StoreNamespace,
  StoreOperation, TaskOutput, TransactionId,
  api::Entropy,
  identity::{records, signature::verify_strict, trust::store::trusted_bindings},
  provider::{KeyProvider, StoreSnapshot},
  storage::{MetadataStore, RowEnvelope},
  task::output::{decode, decode_field, encode},
};

/// The durable schema of the issuer-signed revocation record.
pub(crate) const REVOCATION_RECORD_SCHEMA: &str = "radiata.woooo.tech/schemas/v1/revocation-record";
/// The signature domain of the issuer-signed revocation record.
pub(crate) const REVOCATION_RECORD_DOMAIN: &str = "radiata.woooo.tech/crypto/v1/revocation-record";

canonical_record! {
  wire RevocationRecordWire for RevocationRecord vis [pub(crate)] {
    schema REVOCATION_RECORD_SCHEMA,
    version u16 1,
    limits FLAT_RECORD_LIMITS,
    decode [strict remap "revocation record", canonical "revocation record canonical form", header_err "revocation record schema"]
    fields {
      #[n(2)] subject = subject: String => node()
      #[n(3)] subject_key = subject_key: ByteVec => public_key("revocation record key")
      #[n(4)] issuer = issuer: String => node()
      #[n(5)] signature = signature: ByteVec => sig("revocation record signature")
    }
    signed_body wire RevocationRecordBodyWire fn encode_signed_body {
      #[n(2)] subject: &NodeId as subject: String => node()
      #[n(3)] subject_key: &PublicKey as subject_key: ByteVec => public_key()
      #[n(4)] issuer: &NodeId as issuer: String => node()
    }
  }
}

/// One issuer-signed convergent revocation tombstone.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct RevocationRecord {
  subject: NodeId,
  subject_key: PublicKey,
  issuer: NodeId,
  signature: Signature,
}

impl RevocationRecord {
  pub(crate) const fn new(
    subject: NodeId, subject_key: PublicKey, issuer: NodeId, signature: Signature,
  ) -> Self {
    Self {
      subject,
      subject_key,
      issuer,
      signature,
    }
  }

  pub(crate) const fn subject(&self) -> &NodeId {
    &self.subject
  }

  pub(crate) const fn subject_key(&self) -> &PublicKey {
    &self.subject_key
  }

  pub(crate) const fn issuer(&self) -> &NodeId {
    &self.issuer
  }

  /// Verifies the issuer signature against `issuer_key` (the issuer's
  /// permanently retained binding).
  pub(crate) fn verify_with(&self, issuer_key: &PublicKey, crypto: &CryptoRegistry) -> Result<()> {
    verify_strict(
      REVOCATION_RECORD_DOMAIN,
      &Self::encode_signed_body(&self.subject, &self.subject_key, &self.issuer)?,
      issuer_key,
      &self.signature,
      "revocation record signature",
      crypto,
    )
  }
}

/// The retained-binding admission view the shared issuer/subject check
/// (`records::verify_retained_bindings`) runs over for
/// this family.
impl records::IssuerSignedTombstone for RevocationRecord {
  fn issuer_node(&self) -> &NodeId {
    self.issuer()
  }

  fn subject_node(&self) -> &NodeId {
    self.subject()
  }

  fn pinned_subject_key(&self) -> &PublicKey {
    self.subject_key()
  }

  fn verify_issuer_signature(&self, issuer_key: &PublicKey, crypto: &CryptoRegistry) -> Result<()> {
    self.verify_with(issuer_key, crypto)
  }
}

/// Signs one revocation tombstone for `subject` under the local identity.
/// The subject must hold a locally trusted binding equal to
/// `expected_key`: an unknown subject fails `NotFound` and a different
/// trusted key fails `Conflict`, so a stale or substituted revocation
/// never signs.
pub(crate) async fn sign_revocation_record(
  context: &super::lifecycle::LocalIdentityContext, keys: &Arc<dyn KeyProvider>, subject: &NodeId,
  expected_key: &PublicKey,
) -> Result<RevocationRecord> {
  let bindings = trusted_bindings(context.store()).await?;
  match bindings.get(subject) {
    Some(bound) if bound == expected_key => {}
    Some(_) => return Err(Error::conflict("revocation key")),
    None => return Err(Error::not_found("revocation subject")),
  }
  let identity = context.identity();
  let signature = records::sign_tombstone(context, keys, REVOCATION_RECORD_DOMAIN, |identity| {
    RevocationRecord::encode_signed_body(subject, expected_key, identity.node())
  })
  .await?;
  Ok(RevocationRecord::new(
    subject.clone(),
    expected_key.clone(),
    identity.node().clone(),
    signature,
  ))
}

fn namespace() -> Result<StoreNamespace> {
  crate::storage::families::namespace(REVOCATION_NAMESPACE)
}

/// The store key of one revocation tombstone: the subject's node text.
/// The sweep engine's permanent-pin probe shares the family's own key
/// discipline.
pub(crate) fn revocation_key(subject: &NodeId) -> StoreKey {
  StoreKey::new(Arc::from(subject.as_str().as_bytes().to_vec()))
}

/// The revocation family's deterministic merge decision: two verified
/// records compete for the single subject slot only over the same pinned
/// binding (a stored record for a different subject key never competes,
/// it fails closed), and the canonical winner is the lexicographic
/// minimum of the canonical encodings, so every holder of either record
/// converges on the same winner after reconnect. The issuer difference is
/// legitimate evidence by construction: both records passed strict
/// issuer-signature verification against retained bindings before they
/// reached the merge.
fn revocation_merge(stored: &[u8], fresh: &[u8]) -> Result<TerminalWinner> {
  let stored_record = RevocationRecord::decode(stored)?;
  let fresh_record = RevocationRecord::decode(fresh)?;
  if stored_record.subject_key() != fresh_record.subject_key() {
    return Err(Error::conflict("revocation record"));
  }
  Ok(if fresh < stored {
    TerminalWinner::Fresh
  } else {
    TerminalWinner::Stored
  })
}

/// The durable transition one verified revocation record performs over the
/// local family slot. Evidence replacement over an already-revoked binding
/// is not an authorization change: the boundary landed with the first
/// record, so observers are notified (and the member view is re-read) only
/// for [`Self::Revoked`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum RevocationTransition {
  /// The binding was not revoked on this node: this record established the
  /// authorization boundary.
  Revoked,
  /// The binding was already revoked; this record replaced the stored
  /// evidence as the canonical winner.
  Replaced,
  /// The stored evidence already won (exact replay or legitimate loser):
  /// nothing changed.
  Unchanged,
}

impl RevocationTransition {
  /// Whether this transition changed the binding's authorization state.
  /// Session retirement stays independent of it (a revoked identity must
  /// never keep a live session); notifications and the public
  /// already-revoked verdict read it.
  pub(crate) const fn changed_authorization(self) -> bool {
    matches!(self, Self::Revoked)
  }
}

/// The outcome of one conditional revocation commit.
#[derive(Debug)]
pub(crate) enum RevokeStoreOutcome {
  /// The record committed now; the caller closes sessions and emits the
  /// event when the transition is a new authorization boundary. The
  /// receipt proves the durable commit.
  Committed(RevocationTransition, #[allow(dead_code)] CommitReceipt),
  /// The exact binding was already revoked and the stored evidence won;
  /// the operation is idempotent and reports no new transition.
  AlreadyRevoked,
}

impl RevokeStoreOutcome {
  /// The durable transition this outcome performed.
  pub(crate) const fn transition(&self) -> RevocationTransition {
    match self {
      Self::Committed(transition, _) => *transition,
      Self::AlreadyRevoked => RevocationTransition::Unchanged,
    }
  }
}

/// The local revocation authorization boundary: conditionally revokes one
/// exact subject/key binding with the given issuer-signed tombstone.
///
/// The record's subject key must equal the locally trusted binding: an
/// unknown subject fails `NotFound` and a different trusted key fails
/// `Conflict`, so a stale or substituted revocation never lands. A stored
/// revocation for a different subject key still fails `Conflict`; the
/// exact same one is idempotent, and a divergent stored record over the
/// same binding merges deterministically (the canonical winner replaces
/// the loser, a losing stored record reports `AlreadyRevoked`). The
/// commit is one conditional transaction that pins both the revocation
/// key's prior state and the trusted binding record's exact digest, so a
/// concurrent binding change between the snapshot and the commit fails
/// closed, and the revoke never lands against a stale key (the
/// custody-lane precedent in `deletion.rs`).
///
/// A peer's tombstone arrives over sync and enters through
/// [`persist_revocation_record`] instead: that path merges evidence
/// without pinning the locally trusted binding.
pub(crate) async fn revoke_trusted_binding(
  store: &MetadataStore, entropy: &dyn Entropy, record: &RevocationRecord,
) -> Result<RevokeStoreOutcome> {
  let _permit = store.write_permit().await?;
  let (binding_namespace, binding_key) = records::identity_binding_key(record.subject())?;
  let namespace = namespace()?;
  let store_key = revocation_key(record.subject());
  let snapshot = store.snapshot().await?;
  let binding_value = snapshot
    .get(&binding_namespace, &binding_key)
    .await?
    .ok_or_else(|| Error::not_found("revocation subject"))?;
  let binding_digest = binding_value.digest().clone();
  let binding = records::IdentityBinding::decode(
    &RowEnvelope::open(binding_value.as_bytes())
      .map_err(|_| Error::invalid_input("identity binding"))?,
  )
  .map_err(|_| Error::invalid_input("identity binding"))?;
  if binding.public_key() != record.subject_key() {
    return Err(Error::conflict("revocation key"));
  }
  let encoded = record.encode()?;
  // `Replaced` means the stored slot already pins this exact binding under
  // a revocation: an absent slot is the only new authorization boundary.
  let (expected, transition) = match snapshot.get(&namespace, &store_key).await? {
    Some(existing) => {
      let stored_payload = RowEnvelope::open(existing.as_bytes())?;
      let existing_record = RevocationRecord::decode(&stored_payload)?;
      if existing_record == *record {
        return Ok(RevokeStoreOutcome::AlreadyRevoked);
      }
      // A divergent stored record over the same binding is legitimate
      // partitioned evidence: it merges deterministically, so a re-revoke
      // against a foreign record converges
      // (a losing stored record is already-revoked; a winning fresh
      // record replaces it under its exact digest). A stored record for
      // a different binding still fails closed inside the decision.
      match revocation_merge(&stored_payload, &encoded)? {
        TerminalWinner::Stored => return Ok(RevokeStoreOutcome::AlreadyRevoked),
        TerminalWinner::Fresh => (
          StoreExpectation::Exact(existing.digest().clone()),
          RevocationTransition::Replaced,
        ),
      }
    }
    None => (StoreExpectation::Absent, RevocationTransition::Revoked),
  };
  let transaction = store.prepare_core_verb_transaction(
    TransactionId::generate(entropy)?,
    snapshot.revision().clone(),
    vec![
      // The revoke lands only against the exact trusted binding observed
      // above: a raced binding change conflicts.
      StoreOperation::Check {
        namespace: binding_namespace,
        key: binding_key,
        expected: StoreExpectation::Exact(binding_digest),
      },
      StoreOperation::Put {
        namespace: namespace.clone(),
        key: store_key.clone(),
        expected,
        value: RowEnvelope::seal(
          &namespace,
          &store_key,
          snapshot.revision(),
          &LabelSet::new(),
          Arc::from(encoded),
        )?,
      },
    ],
  )?;
  match store.commit(transaction).await? {
    CommitOutcome::Committed(receipt) => {
      // The persisted revocation is new tombstone evidence: the write
      // epoch arms the cadence for a next-tick push.
      store.note_local_write_tag(REVOCATION_NAMESPACE);
      Ok(RevokeStoreOutcome::Committed(transition, receipt))
    }
    // A raced exact revocation committed first: idempotent. Any other
    // interleaving fails closed and the caller retries the operation.
    CommitOutcome::Conflict | CommitOutcome::Aborted => {
      match revoked_subject_key(store, record.subject()).await? {
        Some(key) if key == *record.subject_key() => Ok(RevokeStoreOutcome::AlreadyRevoked),
        _ => Err(Error::conflict("revocation commit")),
      }
    }
    CommitOutcome::Unknown { .. } => Err(Error::provider(
      ProviderErrorKind::CommitUnknown,
      ProviderErrorContext::StorageCommit,
    )),
  }
}

/// Persists one issuer-signed revocation tombstone received over sync:
/// verified against the retained issuer binding
/// and the subject binding, idempotent for the exact record, and merged
/// deterministically with a divergent verified record for the same
/// binding (the canonical winner replaces the loser, so partitioned
/// revocations converge); a record for a different binding fails closed.
/// The returned transition distinguishes a first revocation from an
/// evidence-only replacement and an unchanged replay. The local operator
/// path is [`revoke_trusted_binding`], which pins the locally trusted
/// binding instead of merging evidence.
pub(crate) async fn persist_revocation_record(
  store: &MetadataStore, entropy: &dyn Entropy, record: &RevocationRecord,
) -> Result<RevocationTransition> {
  let permit = store.write_permit().await?;
  records::verify_retained_bindings(
    store,
    record,
    "revocation issuer",
    "revocation subject binding",
  )
  .await?;
  // The slot's prior evidence is read under this section's writer permit,
  // so the first-revocation verdict cannot race a concurrent record.
  let already_revoked =
    revoked_subject_key(store, record.subject()).await?.as_ref() == Some(record.subject_key());
  let install = records::persist_terminal_record(
    &permit,
    store,
    entropy,
    (namespace()?, revocation_key(record.subject())),
    Arc::from(record.encode()?),
    "revocation record",
    Some(revocation_merge),
  )
  .await?;
  Ok(match install {
    records::TerminalInstall::Unchanged => RevocationTransition::Unchanged,
    records::TerminalInstall::Installed if already_revoked => RevocationTransition::Replaced,
    records::TerminalInstall::Installed => RevocationTransition::Revoked,
  })
}

/// The revoked tombstone of `subject`, when this node holds one for that
/// exact subject key. Snapshot reads only; the result never fabricates a
/// revocation.
pub(crate) async fn revoked_subject_key(
  store: &MetadataStore, subject: &NodeId,
) -> Result<Option<PublicKey>> {
  let namespace = namespace()?;
  let key = revocation_key(subject);
  let snapshot = store.snapshot().await?;
  let Some(value) = snapshot.get(&namespace, &key).await? else {
    return Ok(None);
  };
  Ok(Some(revoked_key_at(subject, value.as_bytes())?))
}

fn revoked_key_at(subject: &NodeId, bytes: &[u8]) -> Result<PublicKey> {
  let record = RevocationRecord::decode(&RowEnvelope::open(bytes)?)?;
  if record.subject() != subject {
    return Err(Error::invalid_input("revocation subject"));
  }
  Ok(record.subject_key().clone())
}

/// Whether `subject` is locally revoked under exactly `key` (the session
/// and admission enforcement checks).
pub(crate) async fn is_revoked(
  store: &MetadataStore, subject: &NodeId, key: &PublicKey,
) -> Result<bool> {
  Ok(revoked_subject_key(store, subject).await?.as_ref() == Some(key))
}

/// Filter a dialer's copy, never the retained trust evidence. Stream the
/// revocation family once instead of looking up each member individually.
pub(crate) async fn exclude_revoked_bindings(
  snapshot: &dyn StoreSnapshot, bindings: &mut BTreeMap<NodeId, PublicKey>,
) -> Result<()> {
  let namespace = namespace()?;
  let mut rows = snapshot.scan(&namespace, &[]).await?;
  while let Some(row) = rows.next().await? {
    let Some(subject) = std::str::from_utf8(row.key().as_bytes())
      .ok()
      .and_then(|text| NodeId::parse(text).ok())
    else {
      // A non-node key cannot be the revocation slot of any binding.
      continue;
    };
    let Some(bound) = bindings.get(&subject) else {
      continue;
    };
    match revoked_key_at(&subject, row.value().as_bytes()) {
      Ok(key) if &key != bound => continue,
      Ok(_) => {}
      Err(error) => {
        tracing::warn!(peer = %subject, kind = ?error.kind(), "skipping peer with unreadable revocation")
      }
    }
    bindings.remove(&subject);
  }
  Ok(())
}

/// Explicitly clears the local revocation record for `subject`:
/// the purge is local-only and idempotent: an absent record is a no-op.
/// It is the operator's deliberate escape from a fat-fingered revoke; a
/// purge is transient by nature (peers still hold the permanent tombstone
/// and sync re-delivers it).
pub(crate) async fn purge_revocation_record(
  store: &MetadataStore, entropy: &dyn Entropy, subject: &NodeId,
) -> Result<()> {
  let _permit = store.write_permit().await?;
  // Inside the writer exclusion the read, the explicit-clear decision,
  // and the exact-digest delete are one linear section: no retry needed.
  let namespace = namespace()?;
  let store_key = revocation_key(subject);
  let snapshot = store.snapshot().await?;
  let Some(existing) = snapshot.get(&namespace, &store_key).await? else {
    return Ok(());
  };
  let transaction = store.prepare_core_verb_transaction(
    TransactionId::generate(entropy)?,
    snapshot.revision().clone(),
    vec![StoreOperation::Delete {
      namespace,
      key: store_key,
      expected: existing.digest().clone(),
    }],
  )?;
  drop(snapshot);
  let verdict = store
    .commit(transaction)
    .await
    .and_then(|outcome| crate::provider::commit_verdict(outcome, "revocation purge"));
  // An indeterminate delete may already be visible. Arm a rescan without
  // claiming success: a later purge of an absent row will not mark it dirty.
  if verdict.is_ok()
    || verdict
      .as_ref()
      .is_err_and(|error| error.kind() == crate::ErrorKind::CommitUnknown)
  {
    store.note_local_write_tag(REVOCATION_NAMESPACE);
  }
  verdict.map(|_| ())
}

#[cfg(test)]
mod tests {
  use std::{sync::Arc, time::Duration};

  use super::{
    REVOCATION_RECORD_DOMAIN, RevocationRecord, RevocationTransition, RevokeStoreOutcome,
    is_revoked, persist_revocation_record, revoke_trusted_binding, revoked_subject_key,
  };
  use crate::{
    ErrorKind, NodeId, PublicKey, StoreExpectation,
    api::SystemEntropy,
    identity::{
      records::{self, IdentityBinding},
      signature::signature_message,
      testing::{ScriptedSigningKey, scripted_public_key_from_seed},
    },
    provider::StorageFactory,
    storage::MetadataStore,
  };

  fn subject() -> NodeId {
    NodeId::parse("node-000000000000000000051").unwrap()
  }

  fn key(seed: u8) -> PublicKey {
    scripted_public_key_from_seed([seed; 32])
  }

  /// The fixed test issuer, distinct from the subject.
  fn issuer() -> NodeId {
    NodeId::parse("node-000000000000000000091").unwrap()
  }

  fn issuer_signing() -> ScriptedSigningKey {
    ScriptedSigningKey::from_seed([0x2A; 32])
  }

  /// Builds the issuer-signed tombstone the store-level revoke commits.
  fn signed_record(subject: &NodeId, subject_key: &PublicKey) -> RevocationRecord {
    let body = RevocationRecord::encode_signed_body(subject, subject_key, &issuer()).unwrap();
    let signature = issuer_signing().sign(&signature_message(REVOCATION_RECORD_DOMAIN, &body));
    RevocationRecord::new(subject.clone(), subject_key.clone(), issuer(), signature)
  }

  async fn open_store() -> MetadataStore {
    let factory: Arc<dyn StorageFactory> =
      Arc::new(crate::storage::contract::ReferenceFactory::new(
        crate::storage::contract::required_capabilities(),
      ));
    MetadataStore::open(&factory, Duration::from_secs(10))
      .await
      .unwrap()
  }

  /// Seeds the trusted binding the revocation conditions on.
  async fn trust(store: &MetadataStore, node: &NodeId, key: &PublicKey) {
    let (namespace, store_key) = records::identity_binding_key(node).unwrap();
    let snapshot = store.snapshot().await.unwrap();
    let transaction = store
      .prepare_core_verb_transaction(
        crate::TransactionId::generate(&SystemEntropy).unwrap(),
        snapshot.revision().clone(),
        vec![crate::StoreOperation::Put {
          namespace: namespace.clone(),
          key: store_key.clone(),
          expected: StoreExpectation::Absent,
          value: crate::storage::RowEnvelope::seal(
            &namespace,
            &store_key,
            snapshot.revision(),
            &crate::LabelSet::new(),
            Arc::from(
              IdentityBinding::new(node.clone(), key.clone())
                .encode()
                .unwrap(),
            ),
          )
          .unwrap(),
        }],
      )
      .unwrap();
    assert!(matches!(
      store.commit(transaction).await.unwrap(),
      crate::CommitOutcome::Committed(_)
    ));
  }

  #[tokio::test]
  async fn purge_revocation_record_distinguishes_unknown_from_rejection() {
    use crate::{
      ReconcileOutcome,
      identity::testing::{CommitFault, FaultingFactory, RETENTION, fresh_reference},
    };

    for fault in [
      CommitFault::PureConflict,
      CommitFault::PureAborted,
      CommitFault::UnknownApplied,
      CommitFault::UnknownNotApplied,
    ] {
      let (reference, factory) = fresh_reference();
      let store = MetadataStore::open(&factory, RETENTION).await.unwrap();
      let record = signed_record(&subject(), &key(7));
      trust(&store, record.subject(), record.subject_key()).await;
      revoke_trusted_binding(&store, &SystemEntropy, &record)
        .await
        .unwrap();
      drop(store);

      let faults = FaultingFactory::new(&reference, vec![fault]);
      let store = MetadataStore::open(&faults.as_factory(), RETENTION)
        .await
        .unwrap();
      let epoch = store.register_epoch();
      let error = super::purge_revocation_record(&store, &SystemEntropy, record.subject())
        .await
        .unwrap_err();
      assert_eq!(faults.committed_ops().len(), 1);
      let applied = fault == CommitFault::UnknownApplied;
      if matches!(fault, CommitFault::PureConflict | CommitFault::PureAborted) {
        assert_eq!(error.kind(), ErrorKind::Conflict);
        assert_eq!(store.register_epoch(), epoch);
      } else {
        assert_eq!(error.kind(), ErrorKind::CommitUnknown);
        let outcome = store.reconcile().await.unwrap();
        let changes = store.dirty_namespaces_since(epoch);
        assert!(changes.namespaces.contains(&super::namespace().unwrap()));
        assert!(!changes.untracked);
        if applied {
          assert!(matches!(outcome, ReconcileOutcome::Committed(_)));
        } else {
          assert_eq!(outcome, ReconcileOutcome::Aborted);
        }
      }
      assert_eq!(
        is_revoked(&store, record.subject(), record.subject_key())
          .await
          .unwrap(),
        !applied
      );
      super::purge_revocation_record(&store, &SystemEntropy, record.subject())
        .await
        .unwrap();
      assert_eq!(faults.committed_ops().len(), if applied { 1 } else { 2 });
      assert_eq!(
        revoked_subject_key(&store, record.subject()).await.unwrap(),
        None
      );
    }
  }

  /// The exact binding commits once; a repeated revoke is idempotent, an
  /// unknown subject is not found, and a substituted key fails closed.
  #[tokio::test]
  async fn revoke_commits_the_exact_binding_once() {
    let store = open_store().await;
    trust(&store, &subject(), &key(7)).await;

    let record = signed_record(&subject(), &key(7));
    let first = revoke_trusted_binding(&store, &SystemEntropy, &record)
      .await
      .unwrap();
    assert!(matches!(
      first,
      RevokeStoreOutcome::Committed(RevocationTransition::Revoked, _)
    ));
    assert!(first.transition().changed_authorization());
    assert_eq!(
      revoked_subject_key(&store, &subject()).await.unwrap(),
      Some(key(7))
    );
    assert!(is_revoked(&store, &subject(), &key(7)).await.unwrap());
    assert!(!is_revoked(&store, &subject(), &key(8)).await.unwrap());
    let snapshot = store.snapshot().await.unwrap();
    for (candidate, eligible) in [(key(7), false), (key(8), true)] {
      let mut bindings = std::collections::BTreeMap::from([(subject(), candidate)]);
      super::exclude_revoked_bindings(snapshot.as_ref(), &mut bindings)
        .await
        .unwrap();
      assert_eq!(bindings.contains_key(&subject()), eligible);
    }
    // The committed record is the family's whole content: the shared
    // namespace scan decodes it back, and (permanent records being exempt
    // from every GC pass) it is the only entry the scan finds.
    let known = records::scan_decoded_records(
      snapshot.as_ref(),
      super::namespace().unwrap(),
      64,
      records::skip_none,
      RevocationRecord::decode,
    )
    .await
    .unwrap();
    assert_eq!(known.len(), 1);
    assert_eq!(known[0].subject(), &subject());

    // Idempotent: the same exact revocation reports no new transition.
    let replay = revoke_trusted_binding(&store, &SystemEntropy, &record)
      .await
      .unwrap();
    assert!(matches!(replay, RevokeStoreOutcome::AlreadyRevoked));
    assert_eq!(replay.transition(), RevocationTransition::Unchanged);
    assert!(!replay.transition().changed_authorization());
    // A revocation recorded under one key never silently rekeys.
    assert_eq!(
      revoke_trusted_binding(&store, &SystemEntropy, &signed_record(&subject(), &key(8)))
        .await
        .unwrap_err()
        .kind(),
      ErrorKind::Conflict
    );

    // An unknown subject and a substituted trusted key both fail closed.
    let unknown = NodeId::parse("node-000000000000000000052").unwrap();
    assert_eq!(
      revoke_trusted_binding(&store, &SystemEntropy, &signed_record(&unknown, &key(7)))
        .await
        .unwrap_err()
        .kind(),
      ErrorKind::NotFound
    );
    let substituted = NodeId::parse("node-000000000000000000053").unwrap();
    trust(&store, &substituted, &key(9)).await;
    assert_eq!(
      revoke_trusted_binding(
        &store,
        &SystemEntropy,
        &signed_record(&substituted, &key(10))
      )
      .await
      .unwrap_err()
      .kind(),
      ErrorKind::Conflict
    );
    assert!(!is_revoked(&store, &substituted, &key(9)).await.unwrap());
  }

  /// One deterministic foreign issuer on each side of the fixed test
  /// issuer's encoding, so both merge branches are exercised by
  /// construction: `...001` encodes before `...091`, `...092` after it.
  fn foreign_issuer(text: &str, seed: u8) -> (NodeId, ScriptedSigningKey, PublicKey) {
    let signing = ScriptedSigningKey::from_seed([seed; 32]);
    let public = signing.public_key();
    (NodeId::parse(text).unwrap(), signing, public)
  }

  fn foreign_signed_record(
    issuer: &NodeId, signing: &ScriptedSigningKey, subject_key: &PublicKey,
  ) -> RevocationRecord {
    let body = RevocationRecord::encode_signed_body(&subject(), subject_key, issuer).unwrap();
    let signature = signing.sign(&signature_message(REVOCATION_RECORD_DOMAIN, &body));
    RevocationRecord::new(subject(), subject_key.clone(), issuer.clone(), signature)
  }

  async fn stored_bytes(store: &MetadataStore) -> Vec<u8> {
    let namespace = super::namespace().unwrap();
    let key = super::revocation_key(&subject());
    let stored = store
      .snapshot()
      .await
      .unwrap()
      .get(&namespace, &key)
      .await
      .unwrap()
      .expect("the stored revocation record")
      .as_bytes()
      .to_vec();
    // The stored row is the envelope; the assertions compare payloads.
    crate::storage::RowEnvelope::open(&stored).unwrap()
  }

  /// Two verified revocations of the same binding from different issuers
  /// (the partitioned-revoke scenario) converge on one canonical winner
  /// regardless of delivery order: the lexicographic-minimum encoding
  /// replaces the loser through the merge, a local re-revoke against a
  /// winning foreign record reports the idempotent already-revoked
  /// outcome, and the binding stays revoked under the pinned key either
  /// way.
  #[tokio::test]
  async fn revocations_from_partitioned_issuers_converge_on_the_canonical_winner() {
    let (low_node, low_signing, low_key) = foreign_issuer("node-000000000000000000001", 0x21);
    let (high_node, high_signing, high_key) = foreign_issuer("node-000000000000000000092", 0x2B);
    let local = signed_record(&subject(), &key(7));
    let foreign_low = foreign_signed_record(&low_node, &low_signing, &key(7));
    let foreign_high = foreign_signed_record(&high_node, &high_signing, &key(7));
    // The fixture's premise: the two foreign issuers bracket the local
    // record's encoding, so both merge branches are pinned.
    assert!(foreign_low.encode().unwrap() < local.encode().unwrap());
    assert!(local.encode().unwrap() < foreign_high.encode().unwrap());

    // A winning foreign record (stored first) survives the local
    // re-revoke: the revoke is idempotent, never a conflict.
    let store = open_store().await;
    trust(&store, &subject(), &key(7)).await;
    trust(&store, &low_node, &low_key).await;
    assert_eq!(
      persist_revocation_record(&store, &SystemEntropy, &foreign_low)
        .await
        .unwrap(),
      RevocationTransition::Revoked,
      "the first persisted revocation establishes the boundary"
    );
    let losing_local = revoke_trusted_binding(&store, &SystemEntropy, &local)
      .await
      .unwrap();
    assert!(matches!(losing_local, RevokeStoreOutcome::AlreadyRevoked));
    assert_eq!(losing_local.transition(), RevocationTransition::Unchanged);
    assert_eq!(stored_bytes(&store).await, foreign_low.encode().unwrap());
    assert!(is_revoked(&store, &subject(), &key(7)).await.unwrap());

    // The opposite delivery order converges to the same winner, and the
    // arriving loser is an unchanged replay that notifies nothing.
    let store = open_store().await;
    trust(&store, &subject(), &key(7)).await;
    trust(&store, &low_node, &low_key).await;
    let local_first = revoke_trusted_binding(&store, &SystemEntropy, &local)
      .await
      .unwrap();
    assert_eq!(
      local_first.transition(),
      RevocationTransition::Revoked,
      "the local record establishes the boundary"
    );
    assert!(local_first.transition().changed_authorization());
    assert_eq!(
      persist_revocation_record(&store, &SystemEntropy, &foreign_low)
        .await
        .unwrap(),
      RevocationTransition::Replaced,
      "a winning late arrival replaces the evidence of an already-revoked binding"
    );
    assert_eq!(stored_bytes(&store).await, foreign_low.encode().unwrap());

    // A losing foreign record is replaced by the local winner when it
    // is stored first. The binding was already revoked, so the local
    // revoke is evidence replacement (already-revoked publicly), not a
    // second authorization transition.
    let store = open_store().await;
    trust(&store, &subject(), &key(7)).await;
    trust(&store, &high_node, &high_key).await;
    assert_eq!(
      persist_revocation_record(&store, &SystemEntropy, &foreign_high)
        .await
        .unwrap(),
      RevocationTransition::Revoked
    );
    let replacement = revoke_trusted_binding(&store, &SystemEntropy, &local)
      .await
      .unwrap();
    assert!(matches!(
      replacement,
      RevokeStoreOutcome::Committed(RevocationTransition::Replaced, _)
    ));
    assert!(!replacement.transition().changed_authorization());
    assert_eq!(stored_bytes(&store).await, local.encode().unwrap());

    // ...and the arriving loser never replaces it, nor re-notifies.
    let store = open_store().await;
    trust(&store, &subject(), &key(7)).await;
    trust(&store, &high_node, &high_key).await;
    assert_eq!(
      revoke_trusted_binding(&store, &SystemEntropy, &local)
        .await
        .unwrap()
        .transition(),
      RevocationTransition::Revoked
    );
    assert_eq!(
      persist_revocation_record(&store, &SystemEntropy, &foreign_high)
        .await
        .unwrap(),
      RevocationTransition::Unchanged
    );
    assert_eq!(stored_bytes(&store).await, local.encode().unwrap());

    // A canonical replacement over an already-revoked binding is
    // distinguished on the sync path too.
    let store = open_store().await;
    trust(&store, &subject(), &key(7)).await;
    trust(&store, &low_node, &low_key).await;
    trust(&store, &high_node, &high_key).await;
    assert_eq!(
      persist_revocation_record(&store, &SystemEntropy, &foreign_high)
        .await
        .unwrap(),
      RevocationTransition::Revoked
    );
    assert_eq!(
      persist_revocation_record(&store, &SystemEntropy, &foreign_low)
        .await
        .unwrap(),
      RevocationTransition::Replaced
    );
    assert_eq!(stored_bytes(&store).await, foreign_low.encode().unwrap());
  }

  /// The merge never launders a different binding: a stored record
  /// pinning another subject key still fails closed.
  #[tokio::test]
  async fn revocations_over_different_bindings_still_fail_closed() {
    let store = open_store().await;
    // Only the issuer is trusted; the subject carries no local binding,
    // so both records pass the subject-binding gate and the divergence
    // is decided inside the merge itself.
    trust(&store, &issuer(), &issuer_signing().public_key()).await;
    persist_revocation_record(&store, &SystemEntropy, &signed_record(&subject(), &key(7)))
      .await
      .unwrap();
    assert_eq!(
      persist_revocation_record(&store, &SystemEntropy, &signed_record(&subject(), &key(8)))
        .await
        .unwrap_err()
        .kind(),
      ErrorKind::Conflict
    );
    assert_eq!(
      revoked_subject_key(&store, &subject()).await.unwrap(),
      Some(key(7))
    );
  }

  /// A stored revocation survives a reopen exactly (old-or-new storage
  /// semantics for the single conditional transaction).
  #[cfg(all(unix, feature = "redb"))]
  #[tokio::test]
  async fn revoked_binding_survives_reopen_on_redb() {
    let directory = tempfile::tempdir().unwrap();
    let factory: Arc<dyn StorageFactory> = Arc::new(crate::storage::redb::RedbStoreFactory::new(
      directory.path().join("store.redb"),
    ));
    let store = MetadataStore::open(&factory, Duration::from_secs(10))
      .await
      .unwrap();
    trust(&store, &subject(), &key(7)).await;
    assert!(matches!(
      revoke_trusted_binding(&store, &SystemEntropy, &signed_record(&subject(), &key(7)))
        .await
        .unwrap(),
      RevokeStoreOutcome::Committed(RevocationTransition::Revoked, _)
    ));
    drop(store);

    let reopened =
      crate::storage::test_util::crash_reopen::open_store_with_lock_retry(&factory).await;
    assert_eq!(
      revoked_subject_key(&reopened, &subject()).await.unwrap(),
      Some(key(7))
    );
  }
}

/// Subprocess durability matrix for revocations.
///
/// Mirrors the resource crash lane: the parent seeds the trusted binding,
/// the child revokes it under deterministic entropy while aborting inside
/// the redb commit path, and the parent proves the store reopens to
/// exactly the old (trusted, not revoked) or the new (trusted and revoked
/// under the exact key) state, never a partial revocation or a damaged
/// binding, and that the child's transaction reconciles consistently.
#[cfg(all(test, unix, feature = "redb"))]
mod crash {
  use std::sync::Arc;

  use tempfile::TempDir;

  use super::{RevocationRecord, RevokeStoreOutcome, revoke_trusted_binding, revoked_subject_key};
  use crate::{
    CommitReceipt, NodeId, PublicKey, ReconcileOutcome, Signature, StoreExpectation,
    api::SystemEntropy,
    identity::{
      records::{self, IdentityBinding},
      testing::scripted_public_key_from_seed,
    },
    provider::StorageFactory,
    storage::{MetadataStore, redb, test_util},
    transport::testing::SeedEntropy,
  };

  /// The fixed test issuer: byte-identical records across dry runs and
  /// child processes keep the crash-matrix receipt comparison exact.
  fn issuer() -> NodeId {
    NodeId::parse("node-000000000000000000091").unwrap()
  }

  fn signed_record(subject: &NodeId, subject_key: &PublicKey) -> RevocationRecord {
    // The crash matrix needs byte-identical records across parent and
    // child processes; ML-DSA signing is hedged, so this path (which
    // never verifies signatures) uses a fixed opaque signature field.
    let signature =
      Signature::from_bytes(crate::SignatureAlgorithmId::ml_dsa_65(), vec![0x5A; 3_309]).unwrap();
    RevocationRecord::new(subject.clone(), subject_key.clone(), issuer(), signature)
  }

  const CRASH_DIR_ENV: &str = "RADIATA_REVOKE_CRASH_DIR";
  const CRASH_POINT_ENV: &str = "RADIATA_REVOKE_CRASH_POINT";
  const CHILD_ENTROPY_SEED: u8 = 11;

  fn subject() -> NodeId {
    NodeId::parse("node-000000000000000000051").unwrap()
  }

  fn key() -> PublicKey {
    scripted_public_key_from_seed([7; 32])
  }

  fn factory(directory: &std::path::Path) -> Arc<dyn StorageFactory> {
    Arc::new(redb::RedbStoreFactory::new(directory.join("store.redb")))
  }

  async fn open_store(factory: &Arc<dyn StorageFactory>) -> MetadataStore {
    // The crash child dies holding the store lock: tolerate the lock-
    // release window on loaded runners.
    crate::storage::test_util::crash_reopen::open_store_with_lock_retry(factory).await
  }

  /// Seeds the trusted binding the child revokes.
  async fn seed(factory: &Arc<dyn StorageFactory>) {
    let store = open_store(factory).await;
    let (namespace, store_key) = records::identity_binding_key(&subject()).unwrap();
    let snapshot = store.snapshot().await.unwrap();
    let transaction = store
      .prepare_core_verb_transaction(
        crate::TransactionId::generate(&SystemEntropy).unwrap(),
        snapshot.revision().clone(),
        vec![crate::StoreOperation::Put {
          namespace: namespace.clone(),
          key: store_key.clone(),
          expected: StoreExpectation::Absent,
          value: crate::storage::RowEnvelope::seal(
            &namespace,
            &store_key,
            snapshot.revision(),
            &crate::LabelSet::new(),
            Arc::from(IdentityBinding::new(subject(), key()).encode().unwrap()),
          )
          .unwrap(),
        }],
      )
      .unwrap();
    assert!(matches!(
      store.commit(transaction).await.unwrap(),
      crate::CommitOutcome::Committed(_)
    ));
  }

  /// Reproduces the child's exact pending-transaction identity from a
  /// crash-free dry run over the same seeded state and entropy.
  async fn child_identity() -> CommitReceipt {
    let dir = TempDir::new().unwrap();
    let factory = factory(dir.path());
    seed(&factory).await;
    let store = open_store(&factory).await;
    match revoke_trusted_binding(
      &store,
      &SeedEntropy(CHILD_ENTROPY_SEED),
      &signed_record(&subject(), &key()),
    )
    .await
    .unwrap()
    {
      RevokeStoreOutcome::Committed(_, receipt) => receipt,
      RevokeStoreOutcome::AlreadyRevoked => panic!("dry-run revoke must commit"),
    }
  }

  fn run_child(dir: &TempDir, point: u8) {
    test_util::run_crash_child(
      "identity::revocation::crash::revoke_crash_child_entry",
      CRASH_DIR_ENV,
      CRASH_POINT_ENV,
      dir.path(),
      point,
      "revocation",
      &[],
    );
  }

  #[ignore = "revocation crash-matrix child process entry point"]
  #[tokio::test]
  async fn revoke_crash_child_entry() {
    let directory = std::env::var_os(CRASH_DIR_ENV).expect("crash directory");
    let point: u8 = std::env::var(CRASH_POINT_ENV)
      .expect("crash point")
      .parse()
      .expect("numeric crash point");
    redb::select_crash_point(point);
    let factory = factory(std::path::Path::new(&directory));
    // The parent seeded and released the store; retry the cross-process
    // release window before the scripted crash point (the same reopen
    // policy the matrix's parent side uses).
    let store = crate::storage::test_util::crash_reopen::open_store_with_lock_retry(&factory).await;
    match revoke_trusted_binding(
      &store,
      &SeedEntropy(CHILD_ENTROPY_SEED),
      &signed_record(&subject(), &key()),
    )
    .await
    .unwrap()
    {
      RevokeStoreOutcome::Committed(..) | RevokeStoreOutcome::AlreadyRevoked => {}
    }
  }

  /// Every crash boundary reopens to exactly the old or the new state:
  /// the trusted binding is always intact, and the revocation is either
  /// absent or the exact committed key, never partial or substituted.
  #[tokio::test]
  async fn revoke_crash_boundaries_recover_exact_old_or_new_state() {
    let identity = child_identity().await;
    let mut aborted_points = Vec::new();
    let mut committed_points = Vec::new();
    for point in 1..=redb::LAST_POINT {
      let dir = TempDir::new().unwrap();
      let factory = factory(dir.path());
      seed(&factory).await;
      run_child(&dir, point);

      let reopened = open_store(&factory).await;
      let observed = revoked_subject_key(&reopened, &subject()).await.unwrap();
      let observed_old = observed.is_none();
      let observed_new = observed == Some(key());
      assert!(
        observed_old ^ observed_new,
        "redb/{point} must reopen to old-or-new, got {observed:?}"
      );
      // The trusted binding is never damaged by the revocation boundary.
      let (namespace, store_key) = records::identity_binding_key(&subject()).unwrap();
      let snapshot = reopened.snapshot().await.unwrap();
      let binding = snapshot
        .get(&namespace, &store_key)
        .await
        .unwrap()
        .expect("the trusted binding survives every crash point");
      let binding =
        IdentityBinding::decode(&crate::storage::RowEnvelope::open(binding.as_bytes()).unwrap())
          .unwrap();
      assert_eq!(binding.public_key(), &key());
      drop(snapshot);
      drop(reopened);

      let provider = factory.open(test_util::crash_requirements()).await.unwrap();
      match provider
        .reconcile(identity.transaction(), identity.operation_digest())
        .await
        .unwrap()
      {
        ReconcileOutcome::Aborted => {
          assert!(
            observed_old,
            "redb/{point} reconciled aborted but shows the revocation"
          );
          aborted_points.push(point);
        }
        ReconcileOutcome::Committed(_) => {
          assert!(
            observed_new,
            "redb/{point} reconciled committed but shows no revocation"
          );
          committed_points.push(point);
        }
        other => panic!("redb/{point} must reconcile decisively, got {other:?}"),
      }
    }

    assert_eq!(aborted_points.first().copied(), Some(1));
    assert_eq!(committed_points.last().copied(), Some(redb::LAST_POINT));
    if let (Some(last_aborted), Some(first_committed)) =
      (aborted_points.last(), committed_points.first())
    {
      assert!(
        last_aborted < first_committed,
        "crash boundary must be monotonic"
      );
    }
  }
}
