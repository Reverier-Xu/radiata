use std::sync::Arc;

use minicbor::{Decode, Encode, bytes::ByteVec};

use super::{
  canonical::canonical_record,
  credential::GenerationId,
  lifecycle::LocalIdentityContext,
  merge::MergeId,
  signature::{MERGE_GRANT_DOMAIN, signature_message, verify_strict},
};
use crate::{
  BoxFuture, CryptoRegistry, Error, KeyHandle, KeyOperationId, NodeId, PublicKey, Result,
  Signature, StoreExpectation, StoreKey, StoreNamespace, StoreOperation, StoreRevision, StoreValue,
  TransactionId,
  api::Entropy,
  hex,
  protocol::{CborLimits, MAX_BODY_BYTES, signature::body_digest},
  provider::KeyProvider,
  storage::{
    MetadataStore, RowEnvelope, families,
    pending::{MAX_PURPOSE_LEN, validate_purpose},
    receipt::{ReceiptIdentity, ReceiptReferenceToken, recover_self_referenced_transaction},
  },
};

const RECORD_VERSION: u64 = 1;
/// The typed journal purpose of a durable intent or pending transaction.
///
/// Purposes become persistent storage values, so every producer builds them
/// through this single encoding; a typo here is caught once, at the enum
/// definition.
/// The durable purpose text of the fixed variants, single-sourced so
/// producers, wire code, and tests all reference one literal.
pub(crate) const LOCAL_IDENTITY_PURPOSE_TEXT: &str = "local-identity";

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum JournalPurpose {
  /// One credential merge attempt, keyed by issuer generation.
  Merge(GenerationId),
  /// One merge adoption attempt, keyed by merge id.
  MergeAdoption(MergeId),
  /// One key deletion intent, keyed by a digest of the provider handle.
  KeyDeletion(KeyHandle),
}

impl JournalPurpose {
  /// The durable purpose text. The non-hex `v2-` marker keeps digest
  /// keys disjoint from all legacy keys, including prefix scans.
  pub(crate) fn text(&self) -> String {
    match self {
      Self::Merge(generation) => format!("merge-{}", generation.as_str()),
      Self::MergeAdoption(merge) => format!("merge-adoption-{}", merge.as_str()),
      Self::KeyDeletion(handle) => {
        let digest = body_digest(handle.expose_provider_handle());
        format!("key-delete-v2-{}", hex::encode(digest.as_bytes()))
      }
    }
  }
}

/// Recovery only: longer handles could never have produced a valid
/// legacy intent or journal. Bound the input before hex encoding it.
pub(crate) fn legacy_deletion_purpose(handle: &KeyHandle) -> Option<String> {
  const PREFIX: &str = "key-delete-";
  let bytes = handle.expose_provider_handle();
  (bytes.len() <= (MAX_PURPOSE_LEN - PREFIX.len()) / 2)
    .then(|| format!("{PREFIX}{}", hex::encode(bytes)))
}

pub(crate) const LOCAL_IDENTITY_SCHEMA: &str = "radiata.woooo.tech/schemas/v1/local-identity";
pub(crate) const KEY_CREATION_INTENT_SCHEMA: &str =
  "radiata.woooo.tech/schemas/v1/key-creation-intent";
pub(crate) const IDENTITY_BINDING_SCHEMA: &str = "radiata.woooo.tech/schemas/v1/identity-binding";
pub(crate) const CREDENTIAL_USE_SCHEMA: &str = "radiata.woooo.tech/schemas/v1/credential-use";
pub(crate) const MERGE_GRANT_SCHEMA: &str = "radiata.woooo.tech/schemas/v1/merge-grant";
pub(crate) const KEY_DELETION_INTENT_SCHEMA: &str =
  "radiata.woooo.tech/schemas/v1/key-deletion-intent";
pub(crate) const KEY_DELETED_SCHEMA: &str = "radiata.woooo.tech/schemas/v1/key-deleted";

/// Local identity singleton record.
pub(crate) const LOCAL_IDENTITY_NAMESPACE: &str = "radiata.woooo.tech/metadata/v1/local-identity";
/// One immutable node-to-key identity binding per node.
pub(crate) const IDENTITY_BINDING_NAMESPACE: &str =
  "radiata.woooo.tech/metadata/v1/identity-binding";
/// Single-use credential use evidence per issuer generation.
pub(crate) const CREDENTIAL_USE_NAMESPACE: &str = "radiata.woooo.tech/metadata/v1/credential-use";
/// Committed merge grant per credential.
pub(crate) const MERGE_GRANT_NAMESPACE: &str = "radiata.woooo.tech/metadata/v1/merge-grant";
/// Pending key creation intent per operation.
pub(crate) const KEY_CREATION_INTENT_NAMESPACE: &str =
  "radiata.woooo.tech/metadata/v1/key-creation-intent";
/// Pending key deletion intent per provider handle.
pub(crate) const KEY_DELETION_INTENT_NAMESPACE: &str =
  "radiata.woooo.tech/metadata/v1/key-deletion-intent";
/// Committed key deletion outcome per provider handle.
pub(crate) const KEY_DELETED_NAMESPACE: &str = "radiata.woooo.tech/metadata/v1/key-deleted";

pub(crate) const FAMILIES: &[families::MetadataFamily] = &[
  families::MetadataFamily::new(
    families::MetadataDomain::Identity,
    LOCAL_IDENTITY_NAMESPACE,
    families::default_policy(
      families::FamilyContest::GuardedSingleRecord,
      families::FamilyCleanup::StoreHygiene,
    ),
  ),
  families::MetadataFamily::new(
    families::MetadataDomain::Identity,
    IDENTITY_BINDING_NAMESPACE,
    families::default_policy(
      families::FamilyContest::GuardedSingleRecord,
      families::FamilyCleanup::LeaveWipe,
    ),
  ),
  families::MetadataFamily::new(
    families::MetadataDomain::Identity,
    CREDENTIAL_USE_NAMESPACE,
    families::default_policy(
      families::FamilyContest::GuardedSingleRecord,
      families::FamilyCleanup::LeaveWipe,
    ),
  ),
  families::MetadataFamily::new(
    families::MetadataDomain::Identity,
    MERGE_GRANT_NAMESPACE,
    families::default_policy(
      families::FamilyContest::GuardedSingleRecord,
      families::FamilyCleanup::LeaveWipe,
    ),
  ),
  families::MetadataFamily::new(
    families::MetadataDomain::KeyIntent,
    KEY_CREATION_INTENT_NAMESPACE,
    families::default_policy(
      families::FamilyContest::GuardedSingleRecord,
      families::FamilyCleanup::ProviderDeletionFlow,
    ),
  ),
  families::MetadataFamily::new(
    families::MetadataDomain::KeyIntent,
    KEY_DELETION_INTENT_NAMESPACE,
    families::default_policy(
      families::FamilyContest::GuardedSingleRecord,
      families::FamilyCleanup::ProviderDeletionFlow,
    ),
  ),
  families::MetadataFamily::new(
    families::MetadataDomain::KeyIntent,
    KEY_DELETED_NAMESPACE,
    families::default_policy(
      families::FamilyContest::GuardedSingleRecord,
      families::FamilyCleanup::ProviderDeletionFlow,
    ),
  ),
];

const SINGLETON_KEY: &str = "self";
// A key and signature can each occupy 16 KiB before their algorithm
// tags and the other fields. Bound the aggregate by the control-body
// budget, not the individual field limit.
const RECORD_LIMITS: CborLimits = CborLimits::new(1, 16, MAX_BODY_BYTES);
pub(crate) const FLAT_RECORD_LIMITS: CborLimits = CborLimits::new(1, 8, MAX_BODY_BYTES);

fn store_key(bytes: &[u8]) -> StoreKey {
  StoreKey::new(Arc::from(bytes))
}

pub(crate) fn local_identity_key() -> Result<(StoreNamespace, StoreKey)> {
  Ok((
    families::namespace(LOCAL_IDENTITY_NAMESPACE)?,
    store_key(SINGLETON_KEY.as_bytes()),
  ))
}

pub(crate) fn key_creation_intent_namespace() -> Result<StoreNamespace> {
  families::namespace(KEY_CREATION_INTENT_NAMESPACE)
}

pub(crate) fn identity_binding_namespace() -> Result<StoreNamespace> {
  families::namespace(IDENTITY_BINDING_NAMESPACE)
}

pub(crate) fn key_creation_intent_key(
  operation: &KeyOperationId,
) -> Result<(StoreNamespace, StoreKey)> {
  Ok((
    families::namespace(KEY_CREATION_INTENT_NAMESPACE)?,
    store_key(operation.as_str().as_bytes()),
  ))
}

pub(crate) fn identity_binding_key(node: &NodeId) -> Result<(StoreNamespace, StoreKey)> {
  Ok((
    families::namespace(IDENTITY_BINDING_NAMESPACE)?,
    store_key(node.as_str().as_bytes()),
  ))
}

pub(crate) fn credential_use_key(
  issuer: &NodeId, generation: &GenerationId, subject: &NodeId,
) -> Result<(StoreNamespace, StoreKey)> {
  // The NUL separator is outside every identifier alphabet, so the
  // issuer/generation/subject split is unambiguous regardless of each
  // family's text width. The subject scopes the record: one credential
  // generation may admit many subjects, but each (generation, subject)
  // pair commits at most one merge (replay is idempotent, conflicting
  // reuse fails).
  let mut key = Vec::with_capacity(
    issuer.as_str().len() + generation.as_str().len() + subject.as_str().len() + 2,
  );
  key.extend_from_slice(issuer.as_str().as_bytes());
  key.push(0);
  key.extend_from_slice(generation.as_str().as_bytes());
  key.push(0);
  key.extend_from_slice(subject.as_str().as_bytes());
  Ok((
    families::namespace(CREDENTIAL_USE_NAMESPACE)?,
    store_key(&key),
  ))
}

pub(crate) fn merge_grant_key(admission: &MergeId) -> Result<(StoreNamespace, StoreKey)> {
  Ok((
    families::namespace(MERGE_GRANT_NAMESPACE)?,
    store_key(admission.as_str().as_bytes()),
  ))
}

#[cfg(test)]
pub(crate) fn key_deletion_intent_namespace() -> Result<StoreNamespace> {
  families::namespace(KEY_DELETION_INTENT_NAMESPACE)
}

#[cfg(test)]
pub(crate) fn key_deleted_namespace() -> Result<StoreNamespace> {
  families::namespace(KEY_DELETED_NAMESPACE)
}

pub(crate) fn key_deletion_intent_key(handle: &KeyHandle) -> Result<(StoreNamespace, StoreKey)> {
  Ok((
    families::namespace(KEY_DELETION_INTENT_NAMESPACE)?,
    store_key(handle.expose_provider_handle()),
  ))
}

pub(crate) fn key_deleted_key(handle: &KeyHandle) -> Result<(StoreNamespace, StoreKey)> {
  Ok((
    families::namespace(KEY_DELETED_NAMESPACE)?,
    store_key(handle.expose_provider_handle()),
  ))
}

/// The two keys whose presence marks a key handle as spent: one carries
/// the deletion intent, the other the deletion tombstone.
pub(crate) fn key_handle_guard_keys(handle: &KeyHandle) -> Result<[(StoreNamespace, StoreKey); 2]> {
  Ok([key_deletion_intent_key(handle)?, key_deleted_key(handle)?])
}

/// The handle-freshness snapshot check shared by the leave swap and the
/// identity finalize: a handle carrying a deletion intent or tombstone
/// must never be referenced by a new record again. Pair with
/// [`key_handle_fresh_checks`], the transactional twin covering the
/// window between this snapshot and the commit.
pub(crate) async fn assert_key_handle_fresh(
  snapshot: &dyn crate::provider::StoreSnapshot, handle: &KeyHandle,
) -> Result<()> {
  for (namespace, key) in key_handle_guard_keys(handle)? {
    if snapshot.get(&namespace, &key).await?.is_some() {
      return Err(Error::conflict("key handle reuse"));
    }
  }
  Ok(())
}

/// The transactional twin of [`assert_key_handle_fresh`]: the two Absent
/// checks a journaled commit installs for the handle's guard keys.
pub(crate) fn key_handle_fresh_checks(handle: &KeyHandle) -> Result<[StoreOperation; 2]> {
  let keys = key_handle_guard_keys(handle)?;
  Ok(keys.map(|(namespace, key)| StoreOperation::Check {
    namespace,
    key,
    expected: StoreExpectation::Absent,
  }))
}

/// The shared idempotent install for one terminal tombstone record whose
/// family holds exactly one legitimate record per subject
/// (`LeaveRecord`): a snapshot-identical record is a no-op, any
/// divergence conflicts, and a fresh record installs through one
/// conditional Absent put. The caller holds the store's writer permit and
/// has already verified the record against the retained bindings; `label`
/// names the family in the conflict error.
pub(crate) async fn persist_terminal_record(
  store: &MetadataStore, entropy: &dyn Entropy, namespace: StoreNamespace, key: StoreKey,
  encoded: Arc<[u8]>, label: &'static str,
) -> Result<TerminalInstall> {
  // The family's declared contest must be the guarded single-record
  // install: a family whose slot merges divergent evidence never installs
  // through this path.
  require_contest(
    &namespace,
    crate::storage::families::FamilyContest::GuardedSingleRecord,
  )?;
  let snapshot = store.snapshot().await?;
  let expected = match snapshot.get(&namespace, &key).await? {
    Some(existing) => {
      if RowEnvelope::open(existing.as_bytes())?.as_slice() == encoded.as_ref() {
        return Ok(TerminalInstall::Unchanged);
      }
      return Err(Error::conflict(label));
    }
    None => StoreExpectation::Absent,
  };
  let revision = snapshot.revision().clone();
  drop(snapshot);
  install_terminal_record(
    store, entropy, &namespace, key, encoded, expected, revision, label,
  )
  .await?;
  Ok(TerminalInstall::Installed)
}

/// The deterministic canonical-winner verdict of one terminal tombstone
/// family's merge decision: which of two verified records over the same
/// subject wins the family's single store slot. The family's decider owns
/// the binding policy: records pinning different subject keys never
/// compete, they fail closed through their own error.
pub(crate) enum TerminalWinner {
  /// The stored record is the canonical winner: the fresh record is
  /// dropped, and the peer that still holds it converges to the stored
  /// one through the same decision.
  Stored,
  /// The fresh record is the canonical winner: the stored record is
  /// replaced through a conditional exact-digest put.
  Fresh,
}

/// The durable verdict of one terminal-record install: whether the call
/// changed the family's slot. Notification callers (member and
/// authorization events) act only on [`Self::Installed`]; an exact replay
/// or a legitimate losing record is a no-op success whose notification
/// would fabricate a change.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum TerminalInstall {
  /// The record installed fresh or replaced the stored evidence as the
  /// canonical winner.
  Installed,
  /// The stored evidence already won (exact replay or legitimate loser).
  Unchanged,
}

/// The convergent install shared by the terminal tombstone families that
/// admit divergent-but-valid evidence for one subject (`CleanupRecord`,
/// `RevocationRecord`): a snapshot-identical record is a no-op, a fresh
/// record installs through one conditional Absent put, and a divergent
/// record competes through `decides` (the family's binding check plus
/// canonical total order), so two partitioned members that legitimately
/// revoked or cleaned the same binding converge on the same winner after
/// reconnect. The replacement is one conditional put pinning the stored
/// record's exact digest; the caller holds the store's writer permit and
/// has already verified the fresh record against the retained bindings;
/// `label` names the family in the conflict error. The verdict tells the
/// caller whether this call changed the family's slot.
pub(crate) async fn persist_convergent_terminal_record(
  store: &MetadataStore, entropy: &dyn Entropy, namespace: StoreNamespace, key: StoreKey,
  encoded: Arc<[u8]>, label: &'static str, decides: fn(&[u8], &[u8]) -> Result<TerminalWinner>,
) -> Result<TerminalInstall> {
  // The family's declared contest must be the canonical-winner merge: the
  // decider implements the family's declared competition, and only a
  // family whose catalog row declares the canonical-winner contest may
  // converge divergent evidence into its slot.
  require_contest(
    &namespace,
    crate::storage::families::FamilyContest::CanonicalWinner,
  )?;
  let snapshot = store.snapshot().await?;
  let expected = match snapshot.get(&namespace, &key).await? {
    Some(existing) => {
      let stored_payload = RowEnvelope::open(existing.as_bytes())?;
      if stored_payload.as_slice() == encoded.as_ref() {
        return Ok(TerminalInstall::Unchanged);
      }
      match decides(&stored_payload, encoded.as_ref())? {
        TerminalWinner::Stored => return Ok(TerminalInstall::Unchanged),
        TerminalWinner::Fresh => StoreExpectation::Exact(existing.digest().clone()),
      }
    }
    None => StoreExpectation::Absent,
  };
  let revision = snapshot.revision().clone();
  drop(snapshot);
  install_terminal_record(
    store, entropy, &namespace, key, encoded, expected, revision, label,
  )
  .await?;
  Ok(TerminalInstall::Installed)
}

/// Enforces one family's declared contest: the install helpers replace
/// implicit behavior with the catalog's declarations, so a helper only
/// runs against a family whose catalog row declares the contest it
/// implements.
fn require_contest(
  namespace: &StoreNamespace, expected: crate::storage::families::FamilyContest,
) -> Result<()> {
  let policy = crate::storage::families::family_policy(namespace)?;
  if policy.contest() != expected {
    return Err(Error::invalid_input("metadata family contest"));
  }
  Ok(())
}

/// The commit tail both terminal-record install paths share: one
/// conditional `Put` under `expected`, prepared against the snapshot's
/// CAS revision (the snapshot is released before the commit), committed
/// through the fail-closed verdict, with the register-write epoch armed
/// so the tombstones lane observes the change.
#[allow(clippy::too_many_arguments)]
async fn install_terminal_record(
  store: &MetadataStore, entropy: &dyn Entropy, namespace: &StoreNamespace, key: StoreKey,
  encoded: Arc<[u8]>, expected: StoreExpectation, revision: StoreRevision, label: &'static str,
) -> Result<()> {
  let transaction = store.prepare_core_verb_transaction(
    TransactionId::generate(entropy)?,
    revision.clone(),
    vec![StoreOperation::Put {
      namespace: namespace.clone(),
      key: key.clone(),
      expected,
      // The persisted body is the row envelope: the record bytes ride as
      // the payload element, versioned by the preparing CAS revision.
      value: RowEnvelope::seal(namespace, &key, &revision, &crate::LabelSet::new(), encoded)?,
    }],
  )?;
  // A discarded commit outcome would silently drop the tombstone: a
  // Conflict or Aborted commit definitively did not land, and an Unknown
  // leaves durability indeterminate; the caller must never report a
  // terminal record as persisted without a committed outcome.
  crate::provider::commit_verdict(store.commit(transaction).await?, label)?;
  // The register-write epoch is the reconciliation plane's local-write
  // trigger: a persisted terminal record (leave, cleanup, revocation)
  // enters the tombstones lane on the next rescan, so the write must
  // arm it exactly like every other store write.
  store.note_local_write_in(namespace);
  Ok(())
}

/// The scan skip predicate for families whose namespace carries no extra
/// singleton keys.
pub(crate) fn skip_none(_: &StoreKey) -> bool {
  false
}

/// The shared bounded known-records scan for the terminal tombstone
/// families: one ordered namespace scan decoded through `decode`, capped
/// at `cap` records, skipping keys `skip` excludes (the leave intent
/// singleton shares its family's namespace). Function pointers keep the
/// returned future's Send proof simple; the decoders are associated
/// functions already returning crate results.
pub(crate) fn scan_decoded_records<'a, T>(
  snapshot: &'a dyn crate::provider::StoreSnapshot, namespace: StoreNamespace, cap: usize,
  skip: fn(&StoreKey) -> bool, decode: fn(&[u8]) -> Result<T>,
) -> BoxFuture<'a, Result<Vec<T>>>
where
  T: Send + 'a, {
  Box::pin(async move {
    let mut scan = snapshot.scan(&namespace, &[]).await?;
    let mut records = Vec::new();
    while let Some(entry) = scan.next().await? {
      if skip(entry.key()) {
        continue;
      }
      // The stored row is the envelope; the record codec decodes its
      // payload element.
      let record = decode(&RowEnvelope::open(entry.value().as_bytes())?)?;
      records.push(record);
      if records.len() >= cap {
        break;
      }
    }
    Ok(records)
  })
}

/// The shared signed-tombstone driver behind the leave, cleanup, and
/// revocation signers: encodes the canonical body through `body` against
/// the local identity, signs it under `domain`, and returns the
/// signature. Provider signing faults surface as the provider's own
/// error; correctness of the emitted signature is the provider's contract
/// (end-to-end tests catch a broken one), never re-verified here.
pub(crate) async fn sign_tombstone(
  context: &LocalIdentityContext, keys: &Arc<dyn KeyProvider>, domain: &str,
  body: impl FnOnce(&LocalIdentity) -> Result<Vec<u8>>,
) -> Result<Signature> {
  let identity = context.identity();
  let body = body(identity)?;
  keys
    .sign(identity.handle(), &signature_message(domain, &body))
    .await
}

/// The shared shape of one issuer-signed terminal tombstone (the cleanup
/// and revocation records): the retained-binding admission check below
/// runs over this one view, so the two families' issuer and subject
/// rules cannot drift apart.
pub(crate) trait IssuerSignedTombstone {
  /// The tombstone's issuer node.
  fn issuer_node(&self) -> &NodeId;
  /// The tombstone's subject node.
  fn subject_node(&self) -> &NodeId;
  /// The exact subject key the tombstone pins.
  fn pinned_subject_key(&self) -> &PublicKey;
  /// Verifies the issuer signature against `issuer_key`.
  fn verify_issuer_signature(&self, issuer_key: &PublicKey, crypto: &CryptoRegistry) -> Result<()>;
}

/// The retained-binding admission check behind the cleanup and
/// revocation persists: the issuer must hold a locally retained binding
/// whose key verifies the record's signature, and a retained subject
/// binding, when present, must equal the record's pinned subject key
/// (a divergent retained binding is conflicting evidence and fails
/// closed; an absent subject binding stays fail-open for the adoption
/// case each family documents). The two error contexts keep the typed
/// refusals distinguishable per family.
pub(crate) async fn verify_retained_bindings<T: IssuerSignedTombstone>(
  store: &MetadataStore, record: &T, issuer_context: &'static str, subject_context: &'static str,
) -> Result<()> {
  let bindings = crate::identity::trust::store::trusted_bindings(store).await?;
  let issuer_key = bindings
    .get(record.issuer_node())
    .cloned()
    .ok_or_else(|| Error::not_trusted(issuer_context))?;
  record.verify_issuer_signature(&issuer_key, store.crypto())?;
  if let Some(bound) = bindings.get(record.subject_node())
    && bound != record.pinned_subject_key()
  {
    return Err(Error::not_trusted(subject_context));
  }
  Ok(())
}

/// Whether one exact key is present in a metadata namespace (snapshot
/// read only).
pub(crate) async fn key_present(
  store: &MetadataStore, namespace: &StoreNamespace, key: &StoreKey,
) -> Result<bool> {
  let snapshot = store.snapshot().await?;
  Ok(snapshot.get(namespace, key).await?.is_some())
}

/// The subjects of one terminal tombstone family's known records, in the
/// ordered set the exclusion sweeps consume: one ordered namespace scan
/// decoded through `decode`, each record projected to its subject.
pub(crate) async fn known_subjects<T: Send>(
  snapshot: &dyn crate::provider::StoreSnapshot, namespace: StoreNamespace,
  skip: fn(&StoreKey) -> bool, decode: fn(&[u8]) -> Result<T>, subject: fn(&T) -> &NodeId,
) -> Result<std::collections::BTreeSet<NodeId>> {
  let records = scan_decoded_records(snapshot, namespace, usize::MAX, skip, decode).await?;
  Ok(
    records
      .iter()
      .map(|record| subject(record).clone())
      .collect(),
  )
}

canonical_record! {
  wire LocalIdentityWire for LocalIdentity vis [pub(crate)] {
    schema LOCAL_IDENTITY_SCHEMA,
    version u64 RECORD_VERSION,
    limits RECORD_LIMITS,
    decode [canonical "identity record canonical form", schema_err "identity record schema", version_err "identity record version"]
    fields {
      #[n(2)] node = node_id: String => node()
      #[n(3)] public_key = public_key: ByteVec => public_key("identity public key")
      #[n(4)] operation = key_operation_id: String => text(KeyOperationId)
      #[n(5)] handle = key_handle: ByteVec => handle()
    }
  }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct LocalIdentity {
  node: NodeId,
  public_key: PublicKey,
  operation: KeyOperationId,
  handle: KeyHandle,
}

impl LocalIdentity {
  pub(crate) const fn new(
    node: NodeId, public_key: PublicKey, operation: KeyOperationId, handle: KeyHandle,
  ) -> Self {
    Self {
      node,
      public_key,
      operation,
      handle,
    }
  }

  pub(crate) fn node(&self) -> &NodeId {
    &self.node
  }

  pub(crate) fn public_key(&self) -> &PublicKey {
    &self.public_key
  }

  /// The operation id of the bootstrap intent that created this record;
  /// the leave flow must drive the former key's provider delete under
  /// this exact operation.
  pub(crate) fn operation(&self) -> &KeyOperationId {
    &self.operation
  }

  pub(crate) fn handle(&self) -> &KeyHandle {
    &self.handle
  }
}

canonical_record! {
  wire KeyCreationIntentWire for KeyCreationIntent vis [pub(crate)] {
    schema KEY_CREATION_INTENT_SCHEMA,
    version u64 RECORD_VERSION,
    limits RECORD_LIMITS,
    decode [canonical "identity record canonical form", schema_err "identity record schema", version_err "identity record version"]
    construct new,
    fields {
      #[n(2)] operation = operation: String => text(KeyOperationId)
      #[n(3)] intended_node = intended_node: String => node()
      #[n(4)] purpose = purpose: String => str()
      #[n(5)] transaction = transaction: String => text(TransactionId)
      #[n(6)] base_revision = base_revision: ByteVec => revision()
    }
  }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct KeyCreationIntent {
  operation: KeyOperationId,
  intended_node: NodeId,
  purpose: String,
  transaction: TransactionId,
  base_revision: StoreRevision,
}

impl KeyCreationIntent {
  pub(crate) fn new(
    operation: KeyOperationId, intended_node: NodeId, purpose: String, transaction: TransactionId,
    base_revision: StoreRevision,
  ) -> Result<Self> {
    validate_purpose(&purpose, "key creation intent purpose")?;
    Ok(Self {
      operation,
      intended_node,
      purpose,
      transaction,
      base_revision,
    })
  }

  pub(crate) fn operation(&self) -> &KeyOperationId {
    &self.operation
  }

  pub(crate) fn intended_node(&self) -> &NodeId {
    &self.intended_node
  }

  pub(crate) fn purpose(&self) -> &str {
    &self.purpose
  }

  pub(crate) const fn transaction(&self) -> &TransactionId {
    &self.transaction
  }

  /// The store revision the intent was prepared against (test-verified;
  /// recovery reads the field directly).
  #[cfg(test)]
  pub(crate) const fn base_revision(&self) -> &StoreRevision {
    &self.base_revision
  }

  /// Reconstructs the exact storage receipt identity committed with this
  /// intent from the stored intent value.
  ///
  /// The original commit paired the intent `Put` with an `AddSelf` receipt
  /// reference carrying the intent record token, so recovery needs only the
  /// stored value and the transaction coordinates recorded in the intent.
  pub(crate) fn recovery_identity(&self, stored_value: &StoreValue) -> Result<ReceiptIdentity> {
    let (namespace, key) = key_creation_intent_key(&self.operation)?;
    let token = ReceiptReferenceToken::for_record(&namespace, &key);
    recover_self_referenced_transaction(
      &self.transaction,
      &self.base_revision,
      vec![StoreOperation::Put {
        namespace,
        key,
        expected: StoreExpectation::Absent,
        value: stored_value.clone(),
      }],
      &[token],
    )
  }
}

canonical_record! {
  wire KeyDeletionIntentWire for KeyDeletionIntent vis [pub(crate)] {
    schema KEY_DELETION_INTENT_SCHEMA,
    version u64 RECORD_VERSION,
    limits RECORD_LIMITS,
    decode [canonical "identity record canonical form", schema_err "identity record schema", version_err "identity record version"]
    construct new,
    fields {
      #[n(2)] operation = operation: String => text(KeyOperationId)
      #[n(3)] handle = handle: ByteVec => handle()
      #[n(4)] purpose = purpose: String => str()
      #[n(5)] transaction = transaction: String => text(TransactionId)
      #[n(6)] base_revision = base_revision: ByteVec => revision()
    }
  }
}

#[derive(Clone, Eq, PartialEq)]
pub(crate) struct KeyDeletionIntent {
  operation: KeyOperationId,
  handle: KeyHandle,
  purpose: String,
  transaction: TransactionId,
  base_revision: StoreRevision,
}

impl KeyDeletionIntent {
  pub(crate) fn new(
    operation: KeyOperationId, handle: KeyHandle, purpose: String, transaction: TransactionId,
    base_revision: StoreRevision,
  ) -> Result<Self> {
    validate_purpose(&purpose, "key deletion intent purpose")?;
    Ok(Self {
      operation,
      handle,
      purpose,
      transaction,
      base_revision,
    })
  }

  pub(crate) fn operation(&self) -> &KeyOperationId {
    &self.operation
  }

  pub(crate) fn handle(&self) -> &KeyHandle {
    &self.handle
  }

  pub(crate) fn purpose(&self) -> &str {
    &self.purpose
  }

  pub(crate) const fn transaction(&self) -> &TransactionId {
    &self.transaction
  }

  /// Builds the caller operations of this intent's install transaction:
  /// the local-identity transactional guard (pinning the exact record the
  /// installing snapshot proved) ahead of the intent put, only when that
  /// snapshot held a local identity. The install commit and the
  /// receipt-identity recovery below share this construction, so the
  /// recovered operation digest always equals the committed receipt's.
  pub(crate) fn install_caller_operations(
    &self, local_identity: Option<&StoreValue>, value: &StoreValue,
  ) -> Result<Vec<StoreOperation>> {
    let (namespace, key) = key_deletion_intent_key(&self.handle)?;
    let mut operations = Vec::new();
    if let Some(stored_identity) = local_identity {
      let (local_namespace, local_key) = local_identity_key()?;
      operations.push(StoreOperation::Check {
        namespace: local_namespace,
        key: local_key,
        expected: StoreExpectation::Exact(stored_identity.digest().clone()),
      });
    }
    operations.push(StoreOperation::Put {
      namespace,
      key,
      expected: StoreExpectation::Absent,
      value: value.clone(),
    });
    Ok(operations)
  }

  /// Reconstructs the exact storage receipt identity committed with this
  /// intent, mirroring the creation-intent recovery path: the original
  /// commit paired the intent put (behind the same local-identity guard
  /// [`Self::install_caller_operations`] builds) with an `AddSelf`
  /// receipt reference carrying the intent record token. Recovery
  /// re-supplies the guard source, so a local identity whose record
  /// changed since the install (a leave swap across a crashed deletion)
  /// reconstructs a different digest and the finalize's receipt-forget
  /// condition refuses with a conflict, keeping the intent receipt's
  /// retention correctly conditioned.
  pub(crate) fn recovery_identity(
    &self, local_identity: Option<&StoreValue>, stored_value: &StoreValue,
  ) -> Result<ReceiptIdentity> {
    let (namespace, key) = key_deletion_intent_key(&self.handle)?;
    let token = ReceiptReferenceToken::for_record(&namespace, &key);
    let caller_operations = self.install_caller_operations(local_identity, stored_value)?;
    recover_self_referenced_transaction(
      &self.transaction,
      &self.base_revision,
      caller_operations,
      &[token],
    )
  }
}

impl std::fmt::Debug for KeyDeletionIntent {
  fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    // Legacy purposes embed the provider handle in hex.
    formatter
      .debug_struct("KeyDeletionIntent")
      .field("operation", &self.operation)
      .field("transaction", &self.transaction)
      .finish_non_exhaustive()
  }
}

canonical_record! {
  wire KeyDeletedWire for KeyDeleted vis [pub(crate)] {
    schema KEY_DELETED_SCHEMA,
    version u64 RECORD_VERSION,
    limits RECORD_LIMITS,
    decode [canonical "identity record canonical form", schema_err "identity record schema", version_err "identity record version"]
    fields {
      #[n(2)] operation = operation: String => text(KeyOperationId)
      #[n(3)] handle = handle: ByteVec => handle()
    }
  }
}

#[derive(Clone, Eq, PartialEq)]
pub(crate) struct KeyDeleted {
  operation: KeyOperationId,
  handle: KeyHandle,
}

impl KeyDeleted {
  pub(crate) const fn new(operation: KeyOperationId, handle: KeyHandle) -> Self {
    Self { operation, handle }
  }

  pub(crate) fn handle(&self) -> &KeyHandle {
    &self.handle
  }
}

impl std::fmt::Debug for KeyDeleted {
  fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    formatter
      .debug_struct("KeyDeleted")
      .field("operation", &self.operation)
      .finish_non_exhaustive()
  }
}

canonical_record! {
  wire IdentityBindingWire for IdentityBinding vis [pub(crate)] {
    schema IDENTITY_BINDING_SCHEMA,
    version u64 RECORD_VERSION,
    limits RECORD_LIMITS,
    decode [canonical "identity record canonical form", schema_err "identity record schema", version_err "identity record version"]
    fields {
      #[n(2)] node = node_id: String => node()
      #[n(3)] public_key = public_key: ByteVec => public_key("identity public key")
    }
  }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct IdentityBinding {
  node: NodeId,
  public_key: PublicKey,
}

impl IdentityBinding {
  pub(crate) const fn new(node: NodeId, public_key: PublicKey) -> Self {
    Self { node, public_key }
  }

  pub(crate) fn node(&self) -> &NodeId {
    &self.node
  }

  pub(crate) fn public_key(&self) -> &PublicKey {
    &self.public_key
  }
}

canonical_record! {
  wire CredentialUseWire for CredentialUse vis [pub(crate)] {
    schema CREDENTIAL_USE_SCHEMA,
    version u64 RECORD_VERSION,
    limits RECORD_LIMITS,
    decode [canonical "identity record canonical form", schema_err "identity record schema", version_err "identity record version"]
    fields {
      #[n(2)] issuer = issuer_id: String => node()
      #[n(3)] generation = generation_id: String => text(GenerationId)
      #[n(4)] merge = merge_id: String => text(MergeId)
      #[n(5)] subject = subject_id: String => node()
      #[n(6)] subject_key = subject_key: ByteVec => public_key("identity public key")
    }
  }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct CredentialUse {
  issuer: NodeId,
  generation: GenerationId,
  merge: MergeId,
  subject: NodeId,
  subject_key: PublicKey,
}

impl CredentialUse {
  pub(crate) const fn new(
    issuer: NodeId, generation: GenerationId, merge: MergeId, subject: NodeId,
    subject_key: PublicKey,
  ) -> Self {
    Self {
      issuer,
      generation,
      merge,
      subject,
      subject_key,
    }
  }

  pub(crate) fn issuer(&self) -> &NodeId {
    &self.issuer
  }

  pub(crate) fn generation(&self) -> &GenerationId {
    &self.generation
  }

  pub(crate) fn merge(&self) -> &MergeId {
    &self.merge
  }

  pub(crate) fn subject(&self) -> &NodeId {
    &self.subject
  }

  pub(crate) fn subject_key(&self) -> &PublicKey {
    &self.subject_key
  }
}

canonical_record! {
  wire MergeGrantWire for MergeGrant vis [pub(crate)] {
    schema MERGE_GRANT_SCHEMA,
    version u64 RECORD_VERSION,
    limits RECORD_LIMITS,
    decode [canonical "identity record canonical form", schema_err "identity record schema", version_err "identity record version"]
    fields {
      #[n(2)] merge = merge_id: String => text(MergeId)
      #[n(3)] subject = subject_id: String => node()
      #[n(4)] subject_key = subject_key: ByteVec => public_key("identity public key")
      #[n(5)] issuer = issuer_id: String => node()
      #[n(6)] generation = generation_id: String => text(GenerationId)
      #[n(7)] signature = signature: ByteVec => sig("identity signature")
    }
    signed_body wire MergeGrantBodyWire fn encode_signed_body {
      #[n(2)] merge: &MergeId as merge_id: String => text(MergeId)
      #[n(3)] subject: &NodeId as subject_id: String => node()
      #[n(4)] subject_key: &PublicKey as subject_key: ByteVec => public_key()
      #[n(5)] issuer: &NodeId as issuer_id: String => node()
      #[n(6)] generation: &GenerationId as generation_id: String => text(GenerationId)
    }
  }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct MergeGrant {
  merge: MergeId,
  subject: NodeId,
  subject_key: PublicKey,
  issuer: NodeId,
  generation: GenerationId,
  signature: Signature,
}

impl MergeGrant {
  pub(crate) const fn new(
    merge: MergeId, subject: NodeId, subject_key: PublicKey, issuer: NodeId,
    generation: GenerationId, signature: Signature,
  ) -> Self {
    Self {
      merge,
      subject,
      subject_key,
      issuer,
      generation,
      signature,
    }
  }

  pub(crate) fn merge(&self) -> &MergeId {
    &self.merge
  }

  pub(crate) fn subject(&self) -> &NodeId {
    &self.subject
  }

  pub(crate) fn subject_key(&self) -> &PublicKey {
    &self.subject_key
  }

  pub(crate) fn issuer(&self) -> &NodeId {
    &self.issuer
  }

  pub(crate) fn generation(&self) -> &GenerationId {
    &self.generation
  }

  /// Encodes the canonical signed body of this grant.
  pub(crate) fn signed_body(&self) -> Result<Vec<u8>> {
    Self::encode_signed_body(
      &self.merge,
      &self.subject,
      &self.subject_key,
      &self.issuer,
      &self.generation,
    )
  }

  #[cfg(any(test, fuzzing))]
  pub(crate) fn verify(&self, issuer_key: &PublicKey) -> Result<()> {
    self.verify_with(issuer_key, &CryptoRegistry::builtin())
  }

  pub(crate) fn verify_with(&self, issuer_key: &PublicKey, crypto: &CryptoRegistry) -> Result<()> {
    verify_strict(
      MERGE_GRANT_DOMAIN,
      &self.signed_body()?,
      issuer_key,
      &self.signature,
      "merge grant signature",
      crypto,
    )
  }
}

#[cfg(test)]
mod tests {
  use std::{collections::VecDeque, sync::Mutex};

  use super::*;
  use crate::{
    ErrorKind, QualifiedTag, TransactionId,
    identity::testing::{ScriptedSigningKey, scripted_public_key_from_seed},
    protocol::encode_canonical,
  };

  const SUBJECT_NODE: &str = "node-100000000000000000000";
  const ISSUER_NODE: &str = "node-200000000000000000000";
  const OPERATION: &str = "keyop-500000000000000000000";
  const TRANSACTION: &str = "txn-600000000000000000000";
  const BASE_REVISION: &[u8] = &[0x07];
  const PURPOSE: &str = "node-identity";
  const SIGNING_SEED: [u8; 32] = [0x42; 32];
  const SUBJECT_KEY: [u8; 32] = [0xA1; 32];
  const HANDLE_BYTES: &[u8] = b"opaque-handle-01";
  const GENERATION: &str = "gen-300000000000000000000";
  const ADMISSION: &str = "merge-400000000000000000000";

  fn node(value: &str) -> NodeId {
    NodeId::parse(value).unwrap()
  }

  fn operation() -> KeyOperationId {
    KeyOperationId::parse(OPERATION).unwrap()
  }

  fn transaction() -> TransactionId {
    TransactionId::parse(TRANSACTION).unwrap()
  }

  fn base_revision() -> StoreRevision {
    StoreRevision::new(Arc::from(BASE_REVISION)).unwrap()
  }

  fn handle() -> KeyHandle {
    KeyHandle::from_provider_bytes(Arc::from(HANDLE_BYTES)).unwrap()
  }

  fn generation() -> GenerationId {
    GenerationId::parse(GENERATION).unwrap()
  }

  fn merge() -> MergeId {
    MergeId::parse(ADMISSION).unwrap()
  }

  fn issuer_signing_key() -> ScriptedSigningKey {
    ScriptedSigningKey::from_seed(SIGNING_SEED)
  }

  fn issuer_key() -> PublicKey {
    scripted_public_key_from_seed(SIGNING_SEED)
  }

  fn subject_key() -> PublicKey {
    scripted_public_key_from_seed(SUBJECT_KEY)
  }

  fn local_identity() -> LocalIdentity {
    LocalIdentity::new(node(SUBJECT_NODE), subject_key(), operation(), handle())
  }

  fn key_creation_intent() -> KeyCreationIntent {
    KeyCreationIntent::new(
      operation(),
      node(SUBJECT_NODE),
      PURPOSE.to_owned(),
      transaction(),
      base_revision(),
    )
    .unwrap()
  }

  fn identity_binding() -> IdentityBinding {
    IdentityBinding::new(node(SUBJECT_NODE), subject_key())
  }

  fn credential_use() -> CredentialUse {
    CredentialUse::new(
      node(ISSUER_NODE),
      generation(),
      merge(),
      node(SUBJECT_NODE),
      subject_key(),
    )
  }

  fn merge_grant() -> MergeGrant {
    let body_bytes = MergeGrant::encode_signed_body(
      &merge(),
      &node(SUBJECT_NODE),
      &subject_key(),
      &node(ISSUER_NODE),
      &generation(),
    )
    .unwrap();
    let signature = issuer_signing_key().sign(&super::super::signature::signature_message(
      MERGE_GRANT_DOMAIN,
      &body_bytes,
    ));
    MergeGrant::new(
      merge(),
      node(SUBJECT_NODE),
      subject_key(),
      node(ISSUER_NODE),
      generation(),
      signature,
    )
  }

  #[test]
  fn identity_records_round_trip_canonically() {
    let identity = local_identity();
    assert_eq!(
      LocalIdentity::decode(&identity.encode().unwrap()).unwrap(),
      identity
    );
    let intent = key_creation_intent();
    assert_eq!(
      KeyCreationIntent::decode(&intent.encode().unwrap()).unwrap(),
      intent
    );
    let binding = identity_binding();
    assert_eq!(
      IdentityBinding::decode(&binding.encode().unwrap()).unwrap(),
      binding
    );
    let credential = credential_use();
    assert_eq!(
      CredentialUse::decode(&credential.encode().unwrap()).unwrap(),
      credential
    );
    let grant = merge_grant();
    assert_eq!(MergeGrant::decode(&grant.encode().unwrap()).unwrap(), grant);
  }

  #[test]
  fn identity_records_fit_maximum_key_and_signature_fields_together() {
    let algorithm = crate::SignatureAlgorithmId::parse("example.org/crypto/wide").unwrap();
    let public = PublicKey::from_bytes(algorithm.clone(), vec![1; 16_384]).unwrap();
    let signature = Signature::from_bytes(algorithm, vec![2; 16_384]).unwrap();
    let identity = LocalIdentity::new(node(SUBJECT_NODE), public.clone(), operation(), handle());
    let binding = IdentityBinding::new(node(SUBJECT_NODE), public.clone());
    let grant = MergeGrant::new(
      merge(),
      node(SUBJECT_NODE),
      public,
      node(ISSUER_NODE),
      generation(),
      signature,
    );
    assert_eq!(
      LocalIdentity::decode(&identity.encode().unwrap()).unwrap(),
      identity
    );
    assert_eq!(
      IdentityBinding::decode(&binding.encode().unwrap()).unwrap(),
      binding
    );
    assert_eq!(MergeGrant::decode(&grant.encode().unwrap()).unwrap(), grant);
  }

  fn wrong_schema(schema: &str) -> String {
    // The version segment pins the schema generation: downgrading `v1`
    // to `v0` at the same width yields a foreign schema tag of identical
    // byte length.
    schema.replacen("/v1/", "/v0/", 1)
  }

  #[test]
  fn identity_records_reject_wrong_schema_tags() {
    let mut identity = local_identity().encode().unwrap();
    replace_text(
      &mut identity,
      LOCAL_IDENTITY_SCHEMA,
      &wrong_schema(LOCAL_IDENTITY_SCHEMA),
    );
    assert!(LocalIdentity::decode(&identity).is_err());

    let mut intent = key_creation_intent().encode().unwrap();
    replace_text(
      &mut intent,
      KEY_CREATION_INTENT_SCHEMA,
      &wrong_schema(KEY_CREATION_INTENT_SCHEMA),
    );
    assert!(KeyCreationIntent::decode(&intent).is_err());

    let mut binding = identity_binding().encode().unwrap();
    replace_text(
      &mut binding,
      IDENTITY_BINDING_SCHEMA,
      &wrong_schema(IDENTITY_BINDING_SCHEMA),
    );
    assert!(IdentityBinding::decode(&binding).is_err());

    let mut credential = credential_use().encode().unwrap();
    replace_text(
      &mut credential,
      CREDENTIAL_USE_SCHEMA,
      &wrong_schema(CREDENTIAL_USE_SCHEMA),
    );
    assert!(CredentialUse::decode(&credential).is_err());

    let mut grant = merge_grant().encode().unwrap();
    replace_text(
      &mut grant,
      MERGE_GRANT_SCHEMA,
      &wrong_schema(MERGE_GRANT_SCHEMA),
    );
    assert!(MergeGrant::decode(&grant).is_err());
  }

  #[test]
  fn identity_records_reject_wrong_record_version() {
    for bytes in [
      local_identity().encode().unwrap(),
      key_creation_intent().encode().unwrap(),
      identity_binding().encode().unwrap(),
      credential_use().encode().unwrap(),
      merge_grant().encode().unwrap(),
    ] {
      let mut mutated = bytes.clone();
      let version = version_position(&bytes);
      mutated[version] = 0x02;
      assert!(decode_any(&mutated));
    }
  }

  fn decode_any(bytes: &[u8]) -> bool {
    LocalIdentity::decode(bytes).is_err()
      && KeyCreationIntent::decode(bytes).is_err()
      && IdentityBinding::decode(bytes).is_err()
      && CredentialUse::decode(bytes).is_err()
      && MergeGrant::decode(bytes).is_err()
  }

  fn replace_text(bytes: &mut [u8], from: &str, to: &str) {
    assert_eq!(from.len(), to.len());
    let needle = from.as_bytes();
    let start = bytes
      .windows(needle.len())
      .position(|window| window == needle)
      .unwrap();
    bytes[start..start + needle.len()].copy_from_slice(to.as_bytes());
  }

  fn version_position(bytes: &[u8]) -> usize {
    // [array header][text header 0x78 len][schema bytes][version]
    assert_eq!(bytes[1], 0x78);
    1 + 2 + bytes[2] as usize
  }

  #[test]
  fn identity_records_reject_trailing_bytes() {
    for bytes in [
      local_identity().encode().unwrap(),
      key_creation_intent().encode().unwrap(),
      identity_binding().encode().unwrap(),
      credential_use().encode().unwrap(),
      merge_grant().encode().unwrap(),
    ] {
      let mut trailed = bytes;
      trailed.push(0x00);
      assert!(decode_any(&trailed));
    }
  }

  #[test]
  fn identity_records_reject_noncanonical_arguments() {
    for bytes in [
      local_identity().encode().unwrap(),
      key_creation_intent().encode().unwrap(),
      identity_binding().encode().unwrap(),
      credential_use().encode().unwrap(),
      merge_grant().encode().unwrap(),
    ] {
      let version = version_position(&bytes);
      let mut widened = bytes[..version].to_vec();
      widened.extend_from_slice(&[0x18, bytes[version]]);
      widened.extend_from_slice(&bytes[version + 1..]);
      assert!(decode_any(&widened));
    }
  }

  #[test]
  fn identity_records_reject_wrong_field_counts() {
    for bytes in [
      local_identity().encode().unwrap(),
      key_creation_intent().encode().unwrap(),
      identity_binding().encode().unwrap(),
      credential_use().encode().unwrap(),
      merge_grant().encode().unwrap(),
    ] {
      let mut extra = bytes.clone();
      extra[0] += 1;
      extra.push(0x00);
      assert!(decode_any(&extra));

      let mut missing = bytes;
      missing[0] -= 1;
      missing.pop();
      assert!(decode_any(&missing));
    }
  }

  #[test]
  fn identity_records_reject_field_value_mutations() {
    let malformed_node = {
      let mut bytes = identity_binding().encode().unwrap();
      replace_text(&mut bytes, SUBJECT_NODE, "node-!00000000000000000000");
      bytes
    };
    assert!(IdentityBinding::decode(&malformed_node).is_err());

    let short_public_key = encode_canonical(
      &IdentityBindingWire {
        schema: IDENTITY_BINDING_SCHEMA.to_owned(),
        record_version: RECORD_VERSION,
        node_id: SUBJECT_NODE.to_owned(),
        public_key: ByteVec::from(vec![0xA1; 31]),
      },
      RECORD_LIMITS,
    )
    .unwrap();
    assert!(IdentityBinding::decode(&short_public_key).is_err());

    let empty_handle = encode_canonical(
      &LocalIdentityWire {
        schema: LOCAL_IDENTITY_SCHEMA.to_owned(),
        record_version: RECORD_VERSION,
        node_id: SUBJECT_NODE.to_owned(),
        public_key: ByteVec::from(crate::identity::value::encode_tagged_bytes(
          subject_key().algorithm(),
          subject_key().as_bytes(),
        )),
        key_operation_id: OPERATION.to_owned(),
        key_handle: ByteVec::from(Vec::new()),
      },
      RECORD_LIMITS,
    )
    .unwrap();
    assert!(LocalIdentity::decode(&empty_handle).is_err());

    let malformed_algorithm = encode_canonical(
      &IdentityBindingWire {
        schema: IDENTITY_BINDING_SCHEMA.to_owned(),
        record_version: RECORD_VERSION,
        node_id: SUBJECT_NODE.to_owned(),
        public_key: ByteVec::from(vec![b'x', 0, 1]),
      },
      RECORD_LIMITS,
    )
    .unwrap();
    assert!(IdentityBinding::decode(&malformed_algorithm).is_err());

    let short_generation = encode_canonical(
      &CredentialUseWire {
        schema: CREDENTIAL_USE_SCHEMA.to_owned(),
        record_version: RECORD_VERSION,
        issuer_id: ISSUER_NODE.to_owned(),
        generation_id: "gen-short".to_owned(),
        merge_id: ADMISSION.to_owned(),
        subject_id: SUBJECT_NODE.to_owned(),
        subject_key: ByteVec::from(crate::identity::value::encode_tagged_bytes(
          subject_key().algorithm(),
          subject_key().as_bytes(),
        )),
      },
      RECORD_LIMITS,
    )
    .unwrap();
    assert!(CredentialUse::decode(&short_generation).is_err());
  }

  #[test]
  fn identity_records_merge_signature_covers_every_body_field() {
    let grant = merge_grant();
    grant.verify(&issuer_key()).unwrap();

    let signature = &grant.signature;
    let other_merge = MergeId::parse("merge-500000000000000000000").unwrap();
    let other_generation = GenerationId::parse("gen-500000000000000000000").unwrap();
    let other_node = node("node-900000000000000000000");
    let other_key = scripted_public_key_from_seed([0xB2; 32]);

    for mutated in [
      MergeGrant::new(
        other_merge,
        node(SUBJECT_NODE),
        subject_key(),
        node(ISSUER_NODE),
        generation(),
        signature.clone(),
      ),
      MergeGrant::new(
        merge(),
        other_node.clone(),
        subject_key(),
        node(ISSUER_NODE),
        generation(),
        signature.clone(),
      ),
      MergeGrant::new(
        merge(),
        node(SUBJECT_NODE),
        other_key,
        node(ISSUER_NODE),
        generation(),
        signature.clone(),
      ),
      MergeGrant::new(
        merge(),
        node(SUBJECT_NODE),
        subject_key(),
        other_node,
        generation(),
        signature.clone(),
      ),
      MergeGrant::new(
        merge(),
        node(SUBJECT_NODE),
        subject_key(),
        node(ISSUER_NODE),
        other_generation,
        signature.clone(),
      ),
    ] {
      let error = mutated.verify(&issuer_key()).unwrap_err();
      assert_eq!(error.kind(), ErrorKind::AuthenticationFailed);
    }

    let wrong_issuer_key = scripted_public_key_from_seed([0x24; 32]);
    assert_eq!(
      grant.verify(&wrong_issuer_key).unwrap_err().kind(),
      ErrorKind::AuthenticationFailed
    );
  }

  #[test]
  fn key_deletion_purpose_is_bounded_and_binds_the_entire_handle() {
    let purpose = |bytes: &[u8]| {
      let handle = KeyHandle::from_provider_bytes(Arc::from(bytes)).unwrap();
      JournalPurpose::KeyDeletion(handle).text()
    };
    assert_eq!(
      purpose(b"abc"),
      "key-delete-v2-ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    for len in [16, 58, 59, 64, 4096] {
      let mut bytes = vec![0xAB; len];
      let text = purpose(&bytes);
      assert!(!text.contains(&hex::encode(&bytes)));
      validate_purpose(&text, "key deletion intent purpose").unwrap();
      assert_eq!(text, purpose(&bytes));
      bytes[len - 1] ^= 1;
      assert_ne!(text, purpose(&bytes));
    }
  }

  #[test]
  fn identity_records_debug_redacts_handles_and_signatures_and_shows_ids() {
    let identity_debug = format!("{:?}", local_identity());
    assert!(!identity_debug.contains("opaque-handle-01"));
    let handle_hex: String = HANDLE_BYTES
      .iter()
      .map(|byte| format!("{byte:02x}"))
      .collect();
    assert!(!identity_debug.contains(&handle_hex));

    let deletion = KeyDeletionIntent::new(
      operation(),
      handle(),
      JournalPurpose::KeyDeletion(handle()).text(),
      transaction(),
      base_revision(),
    )
    .unwrap();
    let deletion_debug = format!("{deletion:?}");
    assert!(!deletion_debug.contains("opaque-handle-01"));
    assert!(!deletion_debug.contains(&handle_hex));

    let grant = merge_grant();
    let grant_debug = format!("{grant:?}");
    let signature_hex: String = grant
      .signature
      .as_bytes()
      .iter()
      .map(|byte| format!("{byte:02x}"))
      .collect();
    assert!(!grant_debug.contains(&signature_hex));
    assert!(grant_debug.contains("Signature(..)"));
    assert!(grant_debug.contains(GENERATION));
    assert!(grant_debug.contains(ADMISSION));

    let generation_debug = format!("{:?}", generation());
    let merge_debug = format!("{:?}", merge());
    assert_eq!(generation_debug, format!("GenerationId(\"{GENERATION}\")"));
    assert_eq!(merge_debug, format!("MergeId(\"{ADMISSION}\")"));
    let use_debug = format!("{:?}", credential_use());
    assert!(use_debug.contains(&generation_debug));
    assert!(use_debug.contains(&merge_debug));
  }

  #[test]
  fn identity_records_storage_keys_use_metadata_namespaces() {
    let builders: Vec<(StoreNamespace, StoreKey)> = vec![
      local_identity_key().unwrap(),
      key_creation_intent_key(&operation()).unwrap(),
      identity_binding_key(&node(SUBJECT_NODE)).unwrap(),
      credential_use_key(&node(ISSUER_NODE), &generation(), &node(SUBJECT_NODE)).unwrap(),
      merge_grant_key(&merge()).unwrap(),
    ];

    let mut namespaces = Vec::new();
    for (namespace, _) in &builders {
      let parsed = QualifiedTag::parse(namespace.as_str()).unwrap();
      assert_eq!(parsed.category(), "metadata");
      namespaces.push(namespace.as_str().to_owned());
    }
    namespaces.sort();
    namespaces.dedup();
    assert_eq!(namespaces.len(), builders.len());
  }

  #[test]
  fn identity_records_storage_key_bytes_are_exact() {
    let (identity_namespace, identity_key) = local_identity_key().unwrap();
    assert_eq!(identity_namespace.as_str(), LOCAL_IDENTITY_NAMESPACE);
    assert_eq!(identity_key.as_bytes(), b"self");

    let (intent_namespace, intent_key) = key_creation_intent_key(&operation()).unwrap();
    assert_eq!(intent_namespace.as_str(), KEY_CREATION_INTENT_NAMESPACE);
    assert_eq!(intent_key.as_bytes(), OPERATION.as_bytes());

    let (binding_namespace, binding_key) = identity_binding_key(&node(SUBJECT_NODE)).unwrap();
    assert_eq!(binding_namespace.as_str(), IDENTITY_BINDING_NAMESPACE);
    assert_eq!(binding_key.as_bytes(), SUBJECT_NODE.as_bytes());

    let (use_namespace, use_key) =
      credential_use_key(&node(ISSUER_NODE), &generation(), &node(SUBJECT_NODE)).unwrap();
    assert_eq!(use_namespace.as_str(), CREDENTIAL_USE_NAMESPACE);
    let mut expected_use_key = ISSUER_NODE.as_bytes().to_vec();
    expected_use_key.push(0);
    expected_use_key.extend_from_slice(GENERATION.as_bytes());
    expected_use_key.push(0);
    expected_use_key.extend_from_slice(SUBJECT_NODE.as_bytes());
    assert_eq!(use_key.as_bytes(), expected_use_key.as_slice());

    let (grant_namespace, grant_key) = merge_grant_key(&merge()).unwrap();
    assert_eq!(grant_namespace.as_str(), MERGE_GRANT_NAMESPACE);
    assert_eq!(grant_key.as_bytes(), ADMISSION.as_bytes());
  }

  #[test]
  fn identity_records_key_creation_intent_purpose_is_bounded_printable_ascii() {
    let valid = || {
      KeyCreationIntent::new(
        operation(),
        node(SUBJECT_NODE),
        PURPOSE.to_owned(),
        transaction(),
        base_revision(),
      )
    };
    assert!(valid().is_ok());
    let with_purpose = |purpose: String| {
      KeyCreationIntent::new(
        operation(),
        node(SUBJECT_NODE),
        purpose,
        transaction(),
        base_revision(),
      )
    };
    assert!(with_purpose(String::new()).is_err());
    assert!(with_purpose("x".repeat(129)).is_err());
    assert!(with_purpose("bad\tpurpose".to_owned()).is_err());
    assert!(with_purpose("bad\u{7f}purpose".to_owned()).is_err());
    assert!(with_purpose("node identity".to_owned()).is_ok());

    let long_purpose = with_purpose("p".repeat(128)).unwrap();
    assert_eq!(
      KeyCreationIntent::decode(&long_purpose.encode().unwrap()).unwrap(),
      long_purpose
    );
  }

  #[test]
  fn identity_records_key_creation_intent_recovers_exact_storage_identity() {
    use crate::{
      StoreTransaction,
      storage::receipt::{
        ACTIVE_MARKER_VALUE, encode_reference_count, internal_namespace, reference_edge_key,
        reference_head_key, used_id_key,
      },
    };

    let intent = key_creation_intent();
    let stored_value = StoreValue::new(Arc::from(intent.encode().unwrap()));
    let recovered = intent.recovery_identity(&stored_value).unwrap();

    // Directly prepare the paired storage transaction: the caller intent Put,
    // the AddSelf receipt head and edge, and the permanent used-ID marker.
    let (namespace, key) = key_creation_intent_key(intent.operation()).unwrap();
    let token = ReceiptReferenceToken::for_record(&namespace, &key);
    let internal = internal_namespace().unwrap();
    let direct = StoreTransaction::new(
      intent.transaction().clone(),
      intent.base_revision().clone(),
      vec![
        StoreOperation::Put {
          namespace,
          key,
          expected: StoreExpectation::Absent,
          value: stored_value.clone(),
        },
        StoreOperation::Put {
          namespace: internal.clone(),
          key: reference_head_key(intent.transaction()).unwrap(),
          expected: StoreExpectation::Absent,
          value: encode_reference_count(1),
        },
        StoreOperation::Put {
          namespace: internal.clone(),
          key: reference_edge_key(intent.transaction(), &token).unwrap(),
          expected: StoreExpectation::Absent,
          value: StoreValue::new(Arc::from([])),
        },
        StoreOperation::Put {
          namespace: internal,
          key: used_id_key(intent.transaction()).unwrap(),
          expected: StoreExpectation::Absent,
          value: StoreValue::new(Arc::from(ACTIVE_MARKER_VALUE)),
        },
      ],
    )
    .unwrap();
    assert_eq!(recovered.transaction(), direct.id());
    assert_eq!(recovered.operation_digest(), direct.operation_digest());

    // Mutating any single intent field changes the recovered identity.
    for mutated in [
      KeyCreationIntent::new(
        KeyOperationId::parse("keyop-600000000000000000000").unwrap(),
        node(SUBJECT_NODE),
        PURPOSE.to_owned(),
        transaction(),
        base_revision(),
      )
      .unwrap(),
      KeyCreationIntent::new(
        operation(),
        node(ISSUER_NODE),
        PURPOSE.to_owned(),
        transaction(),
        base_revision(),
      )
      .unwrap(),
      KeyCreationIntent::new(
        operation(),
        node(SUBJECT_NODE),
        "cluster-identity".to_owned(),
        transaction(),
        base_revision(),
      )
      .unwrap(),
      KeyCreationIntent::new(
        operation(),
        node(SUBJECT_NODE),
        PURPOSE.to_owned(),
        TransactionId::parse("txn-700000000000000000000").unwrap(),
        base_revision(),
      )
      .unwrap(),
      KeyCreationIntent::new(
        operation(),
        node(SUBJECT_NODE),
        PURPOSE.to_owned(),
        transaction(),
        StoreRevision::new(Arc::from([0x08])).unwrap(),
      )
      .unwrap(),
    ] {
      let mutated_value = StoreValue::new(Arc::from(mutated.encode().unwrap()));
      assert_ne!(
        mutated.recovery_identity(&mutated_value).unwrap(),
        recovered
      );
    }

    // Mutating the stored value itself also changes the recovered identity.
    let mut corrupted = intent.encode().unwrap();
    let last = corrupted.len() - 1;
    corrupted[last] ^= 0x01;
    let corrupted = StoreValue::new(Arc::from(corrupted));
    assert_ne!(intent.recovery_identity(&corrupted).unwrap(), recovered);
  }

  #[derive(Debug)]
  struct ScriptedEntropy {
    chunks: Mutex<VecDeque<Vec<u8>>>,
  }

  impl ScriptedEntropy {
    fn new(chunks: Vec<Vec<u8>>) -> Self {
      Self {
        chunks: Mutex::new(chunks.into()),
      }
    }
  }

  impl Entropy for ScriptedEntropy {
    fn fill(&self, output: &mut [u8]) -> Result<()> {
      let chunk = self
        .chunks
        .lock()
        .map_err(|_| Error::internal("scripted entropy lock"))?
        .pop_front()
        .ok_or_else(|| Error::internal("scripted entropy exhausted"))?;
      if chunk.len() != output.len() {
        return Err(Error::internal("scripted entropy length"));
      }
      output.copy_from_slice(&chunk);
      Ok(())
    }
  }

  #[derive(Debug)]
  struct FailingEntropy;

  impl Entropy for FailingEntropy {
    fn fill(&self, _output: &mut [u8]) -> Result<()> {
      Err(Error::internal("injected entropy failure"))
    }
  }

  fn suffix_space() -> u128 {
    let mut space = 1_u128;
    for _ in 0..21 {
      space *= 36;
    }
    space
  }

  /// The 14-byte entropy draw the generator consumes: the value's low
  /// 112 bits, big-endian.
  fn entropy_word(value: u128) -> Vec<u8> {
    value.to_be_bytes()[2..].to_vec()
  }

  #[test]
  fn identity_records_generated_ids_use_canonical_unbiased_suffixes() {
    let zero = ScriptedEntropy::new(vec![entropy_word(0)]);
    let id = NodeId::generate(&zero).unwrap();
    assert_eq!(id.as_str(), "node-000000000000000000000");
    assert_eq!(NodeId::parse(id.as_str()).unwrap(), id);

    let max = ScriptedEntropy::new(vec![entropy_word(suffix_space() - 1)]);
    let id = NodeId::generate(&max).unwrap();
    assert_eq!(id.as_str(), "node-zzzzzzzzzzzzzzzzzzzzz");
    assert_eq!(NodeId::parse(id.as_str()).unwrap(), id);

    let one = ScriptedEntropy::new(vec![entropy_word(1)]);
    let id = TransactionId::generate(&one).unwrap();
    assert_eq!(id.as_str(), "txn-000000000000000000001");

    let digit_run = ScriptedEntropy::new(vec![entropy_word(36 + 25)]);
    let id = KeyOperationId::generate(&digit_run).unwrap();
    assert_eq!(id.as_str(), "keyop-00000000000000000001p");
    assert_eq!(KeyOperationId::parse(id.as_str()).unwrap(), id);
  }

  #[test]
  fn identity_records_generator_rejects_out_of_range_candidates() {
    let entropy = ScriptedEntropy::new(vec![entropy_word(suffix_space()), entropy_word(5)]);
    let id = NodeId::generate(&entropy).unwrap();
    assert_eq!(id.as_str(), "node-000000000000000000005");

    let entropy = ScriptedEntropy::new(vec![
      entropy_word(u128::MAX),
      entropy_word(suffix_space()),
      entropy_word(36 + 25),
    ]);
    let id = NodeId::generate(&entropy).unwrap();
    assert_eq!(id.as_str(), "node-00000000000000000001p");
  }

  #[test]
  fn identity_records_entropy_failure_precedes_any_id_output() {
    let error = NodeId::generate(&FailingEntropy).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Internal);
    assert_eq!(error.context(), "injected entropy failure");

    assert!(NodeId::generate(&FailingEntropy).is_err());
    assert!(TransactionId::generate(&FailingEntropy).is_err());
    assert!(KeyOperationId::generate(&FailingEntropy).is_err());
    assert!(GenerationId::generate(&FailingEntropy).is_err());
    assert!(MergeId::generate(&FailingEntropy).is_err());
  }

  /// The convergent terminal-record install is deterministic regardless
  /// of delivery order: a fresh record installs once, the exact record is
  /// idempotent, the decider's winner replaces the loser through the
  /// exact-digest conditional put, and the decider's own fail-closed
  /// binding error surfaces as Conflict without mutation.
  #[tokio::test]
  async fn convergent_terminal_record_replaces_the_decided_winner_deterministically() {
    use crate::{
      api::SystemEntropy,
      provider::StorageFactory,
      storage::{
        MetadataStore,
        contract::{ReferenceFactory, required_capabilities},
      },
    };

    // A test decider standing in for a family's merge policy: records
    // share a binding when their first byte agrees, and the canonical
    // winner is the lexicographic minimum.
    fn decides(stored: &[u8], fresh: &[u8]) -> Result<TerminalWinner> {
      if stored.first() != fresh.first() {
        return Err(Error::conflict("test terminal binding"));
      }
      Ok(if fresh < stored {
        TerminalWinner::Fresh
      } else {
        TerminalWinner::Stored
      })
    }

    let factory: Arc<dyn StorageFactory> = Arc::new(ReferenceFactory::new(required_capabilities()));
    let store = MetadataStore::open(&factory, std::time::Duration::from_secs(10))
      .await
      .unwrap();
    // Any family namespace: the install is family-agnostic.
    let namespace = families::namespace(crate::identity::revocation::REVOCATION_NAMESPACE).unwrap();
    let key = store_key(b"subject");

    let install = |encoded: Vec<u8>| {
      persist_convergent_terminal_record(
        &store,
        &SystemEntropy,
        namespace.clone(),
        key.clone(),
        Arc::from(encoded),
        "test terminal record",
        decides,
      )
    };
    let stored = || async {
      store
        .snapshot()
        .await
        .unwrap()
        .get(&namespace, &key)
        .await
        .unwrap()
        // The stored row is the envelope; the assertions compare payloads.
        .map(|value| RowEnvelope::open(value.as_bytes()).unwrap())
    };

    // A fresh record installs exactly once; the exact record is a no-op.
    assert_eq!(
      install(vec![0x01, 0x02, 0x03]).await.unwrap(),
      TerminalInstall::Installed
    );
    assert_eq!(
      install(vec![0x01, 0x02, 0x03]).await.unwrap(),
      TerminalInstall::Unchanged
    );
    assert_eq!(stored().await.as_deref(), Some(&[0x01, 0x02, 0x03][..]));

    // A losing fresh record (same binding, greater encoding) is dropped.
    assert_eq!(
      install(vec![0x01, 0x09]).await.unwrap(),
      TerminalInstall::Unchanged
    );
    assert_eq!(stored().await.as_deref(), Some(&[0x01, 0x02, 0x03][..]));

    // A winning fresh record (same binding, smaller encoding) replaces
    // the stored one and reports the install.
    assert_eq!(
      install(vec![0x01, 0x00]).await.unwrap(),
      TerminalInstall::Installed
    );
    assert_eq!(stored().await.as_deref(), Some(&[0x01, 0x00][..]));

    // The decider's fail-closed binding refusal surfaces as Conflict and
    // never mutates the stored record.
    let error = install(vec![0x07, 0x00]).await.unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Conflict);
    assert_eq!(stored().await.as_deref(), Some(&[0x01, 0x00][..]));
  }
}
