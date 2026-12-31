//! Local-identity open and creation lifecycle over journaled metadata
//! storage.
//!
//! Opening the local identity follows a journaled key lifecycle and a
//! key-provider operation protocol with exact, bounded recovery:
//!
//! 1. open the metadata store classified by the `local-identity` pending
//!    journal; a recovered journal must reconcile to `Committed` and is then
//!    cleaned up with at most one retry under a fresh transaction ID;
//! 2. sample the provider's capabilities before any key operation;
//! 3. discover the exact local-identity singleton and at most one key-creation
//!    intent, failing closed on multiples, malformed values, or a local record
//!    coexisting with an intent;
//! 4. require support for the persisted identity or intent algorithm, or the
//!    configured algorithm for a new operation or a legacy intent without one
//!    (restore the original configuration to recover such intents), and load an
//!    existing identity only when the provider returns the persisted public
//!    key;
//! 5. otherwise commit a `KeyCreationIntent` (journaling its own receipt
//!    coordinates) before asking the provider to create the key, so a crash or
//!    unknown outcome always resumes through `reconcile_create` with the same
//!    operation; and
//! 6. finalize through one journaled transaction that deletes the intent, puts
//!    the exact `LocalIdentity` singleton, and moves the receipt references,
//!    reconciling unknown outcomes exactly and accepting only the exact final
//!    state after a proven abort.
//!
//! No path retries unboundedly and no path ever calls `KeyProvider::delete`.

use std::{sync::Arc, time::Duration};

use super::{
  records,
  records::{
    IdentityBinding, KeyCreationIntent, LocalIdentity, identity_binding_key,
    key_creation_intent_key, key_creation_intent_namespace, local_identity_key,
  },
};
use crate::{
  CommitOutcome, CreatedKey, CryptoRegistry, Error, KeyCreateState, KeyHandle, KeyOperationId,
  LabelSet, NodeId, ProviderErrorContext, ProviderErrorKind, PublicKey, ReconcileOutcome, Result,
  SignatureAlgorithmId, StoreExpectation, StoreOperation, StoreValue, TransactionId,
  api::Entropy,
  identity::records::LOCAL_IDENTITY_PURPOSE_TEXT as LOCAL_IDENTITY_PURPOSE,
  keys,
  provider::{KeyProvider, StorageFactory, StoreSnapshot},
  storage::{
    self, MetadataStore, RowEnvelope, WriterPermit,
    pending::PendingCleanupOutcome,
    receipt::{PreparedTransaction, ReceiptReferenceChange, ReceiptReferenceToken},
  },
};

/// An opened local identity paired with its metadata store.
///
/// The identity record was either loaded after the provider returned the
/// exact persisted public key or created and finalized through the journaled
/// intent protocol.
#[derive(Debug)]
pub(crate) struct LocalIdentityContext {
  /// The metadata store, shared so an outliving reader (the resource feed
  /// watch) can hold the same store handle the runtime commits through.
  store: Arc<MetadataStore>,
  identity: LocalIdentity,
  /// The custody provider this identity was opened against: the caller
  /// injection, or the default store-backed provider assembled over the
  /// store's own storage handle. Every signature and key operation on
  /// this identity flows through it.
  keys: Arc<dyn KeyProvider>,
  /// The node's algorithm registry used to verify signed records.
  crypto: CryptoRegistry,
}

impl LocalIdentityContext {
  pub(crate) fn store(&self) -> &MetadataStore {
    self.store.as_ref()
  }

  /// The shared store handle for a reader that outlives one call (the
  /// resource feed watch): the same store, one exclusive provider lock.
  pub(crate) fn store_handle(&self) -> Arc<MetadataStore> {
    Arc::clone(&self.store)
  }

  pub(crate) const fn identity(&self) -> &LocalIdentity {
    &self.identity
  }

  pub(crate) const fn keys(&self) -> &Arc<dyn KeyProvider> {
    &self.keys
  }

  pub(crate) const fn crypto(&self) -> &CryptoRegistry {
    &self.crypto
  }

  /// Replaces the in-memory identity after a startup leave resume swapped
  /// the durable singleton: the context never observes a mixed identity.
  pub(crate) fn replace_identity(&mut self, identity: LocalIdentity) {
    self.identity = identity;
  }

  /// Blocks admission-sensitive operations while the metadata store is
  /// frozen on an indeterminate outcome: the node refuses to sign, merge,
  /// or admit until an authoritative reopen reconciles the exact
  /// transaction or proves absence. Established authenticated sessions
  /// are unaffected. The single precondition check for every identity
  /// admission path, session establishment included.
  pub(crate) fn require_unblocked(&self) -> Result<()> {
    if self.store.is_blocked()? {
      return Err(Error::not_ready("metadata storage reconciliation"));
    }
    Ok(())
  }
}

/// Establish the current singleton before recovering old join journals.
/// A leave can wipe every binding. If an old receipt is unresolved the
/// operator still needs a startable (but frozen) replacement node.
pub(crate) async fn initialize_membership(
  context: &LocalIdentityContext, entropy: &dyn Entropy,
) -> Result<()> {
  ensure_self_binding(context, entropy).await?;
  super::merge::recover_pending_merges(context, entropy).await
}

/// Ensures the born-with-cluster self binding exists:
/// every started node holds its own immutable `IdentityBinding`, so a fresh
/// node is a singleton cluster of one and merge needs no genesis ceremony.
///
/// Idempotent get-or-create through one conditional transaction: an existing
/// binding for the local node must match the identity exactly, anything else
/// is storage corruption. A conflict or unknown outcome resolves by
/// authoritative re-read, accepting only the exact same binding.
pub(crate) async fn ensure_self_binding(
  context: &LocalIdentityContext, entropy: &dyn Entropy,
) -> Result<()> {
  let store = context.store();
  let _permit = store.write_permit().await?;
  let identity = context.identity();
  let (namespace, key) = identity_binding_key(identity.node())?;
  let expected = IdentityBinding::new(identity.node().clone(), identity.public_key().clone());
  let snapshot = store.snapshot().await?;
  if let Some(existing) = snapshot.get(&namespace, &key).await? {
    return expect_exact_self_binding(&RowEnvelope::open(existing.as_bytes())?, identity);
  }
  let transaction = store.prepare_core_verb_transaction(
    TransactionId::generate(entropy)?,
    snapshot.revision().clone(),
    vec![StoreOperation::Put {
      namespace: namespace.clone(),
      key: key.clone(),
      expected: StoreExpectation::Absent,
      value: RowEnvelope::seal(
        &namespace,
        &key,
        snapshot.revision(),
        &LabelSet::new(),
        Arc::from(expected.encode()?),
      )?,
    }],
  )?;
  drop(snapshot);
  match store.commit(transaction).await? {
    CommitOutcome::Committed(_) => Ok(()),
    CommitOutcome::Aborted | CommitOutcome::Conflict | CommitOutcome::Unknown { .. } => {
      // An unknown outcome leaves the commit slot frozen: resolve it
      // against the provider evidence before classifying, so the slot
      // cannot stay blocked behind this flow.
      store.reconcile_if_frozen().await?;
      // A concurrent or equivocated outcome resolves only to the exact
      // same self binding; anything else fails closed.
      let snapshot = store.snapshot().await?;
      let existing = snapshot
        .get(&namespace, &key)
        .await?
        .ok_or_else(|| Error::conflict("self binding"))?;
      expect_exact_self_binding(&RowEnvelope::open(existing.as_bytes())?, identity)
    }
  }
}

fn expect_exact_self_binding(bytes: &[u8], identity: &LocalIdentity) -> Result<()> {
  let binding = IdentityBinding::decode(bytes).map_err(|_| discovery_corrupt())?;
  if binding.node() != identity.node() || binding.public_key() != identity.public_key() {
    return Err(discovery_corrupt());
  }
  Ok(())
}

#[cfg(any(test, fuzzing))]
pub(crate) async fn open_local_identity(
  factory: &Arc<dyn StorageFactory>, keys: Option<&Arc<dyn KeyProvider>>, entropy: &dyn Entropy,
  receipt_retention: Duration,
) -> Result<LocalIdentityContext> {
  open_local_identity_with_crypto(
    factory,
    keys,
    entropy,
    receipt_retention,
    CryptoRegistry::builtin(),
    SignatureAlgorithmId::ml_dsa_65(),
  )
  .await
}

/// Opens or creates the local node identity with exact crash recovery.
///
/// `keys` is the caller's custody injection; `None` assembles the default
/// [`MetadataKeyStore`](crate::keys::metadata::MetadataKeyStore) over the
/// opened store's own storage handle, so identity and its key share one durable
/// root. The provider must support the identity's algorithm, reconciliation
/// and deletion before any key operation runs. `entropy`
/// supplies every generated node, operation, and transaction ID.
/// `receipt_retention` is forwarded to the metadata store's
/// receipt-retention policy.
pub(crate) async fn open_local_identity_with_crypto(
  factory: &Arc<dyn StorageFactory>, keys: Option<&Arc<dyn KeyProvider>>, entropy: &dyn Entropy,
  receipt_retention: Duration, crypto: CryptoRegistry, signature_algorithm: SignatureAlgorithmId,
) -> Result<LocalIdentityContext> {
  let (mut store, recovered) =
    MetadataStore::open_pending_recovered(factory, receipt_retention, LOCAL_IDENTITY_PURPOSE)
      .await?;
  store.set_crypto(crypto);
  let store = Arc::new(store);
  if recovered.is_some() {
    reconcile_recovered_journal(&store).await?;
    let permit = store.write_permit().await?;
    cleanup_pending_exact(
      &permit,
      &store,
      entropy,
      LOCAL_IDENTITY_PURPOSE,
      "local identity pending cleanup",
    )
    .await?;
    drop(permit);
  }
  let keys: Arc<dyn KeyProvider> = match keys {
    Some(keys) => keys.clone(),
    None => Arc::new(keys::metadata::MetadataKeyStore::new(store.provider())),
  };
  let capabilities = keys.capabilities();
  let snapshot = store.snapshot().await?;
  let local = discover_local_identity(snapshot.as_ref()).await?;
  let intent = discover_key_creation_intent(snapshot.as_ref()).await?;
  // An operation's algorithm is fixed before the first provider call. Only
  // legacy intents lack that evidence; never infer it from a returned key.
  let algorithm = match (&local, &intent) {
    (Some((_, identity)), _) => identity.public_key().algorithm().clone(),
    (None, Some((_, intent))) => intent.algorithm().cloned().unwrap_or(signature_algorithm),
    (None, None) => signature_algorithm,
  };
  store.crypto().signature_scheme(&algorithm)?;
  require_key_capabilities(&capabilities, &algorithm)?;
  let context = match (local, intent) {
    (Some(_), Some(_)) => Err(discovery_corrupt()),
    (Some((_, identity)), None) => load_existing_identity(store, &keys, identity).await,
    (None, None) => create_identity(store, &keys, entropy, snapshot, algorithm).await,
    (None, Some((stored, intent))) => {
      resume_identity_creation(store, &keys, entropy, stored, intent, algorithm).await
    }
  }?;
  // A pending leave-intent resumes and completes before the node serves:
  // the returned context always reflects the post-leave identity, never a
  // mixed one.
  let mut context = context;
  if let Some(replacement) = super::leave::resume_if_pending(&context, &keys, entropy).await? {
    context.replace_identity(replacement);
  }
  Ok(context)
}

/// Reconciles a pending journal recovered at open.
///
/// The journaled pending record proves the target transaction committed
/// atomically, so only `Committed` is acceptable.
pub(crate) async fn reconcile_recovered_journal(store: &MetadataStore) -> Result<()> {
  match store.reconcile().await? {
    ReconcileOutcome::Committed(_) => Ok(()),
    ReconcileOutcome::Aborted | ReconcileOutcome::DigestConflict => Err(reconcile_corrupt()),
    ReconcileOutcome::Unknown => Err(reconcile_unknown()),
  }
}

/// Deletes a pending journal record exactly once, tolerating one proven
/// abort with a fresh transaction ID. Runs inside the caller's writer
/// section, whose permit it receives.
pub(crate) async fn cleanup_pending_exact(
  _permit: &WriterPermit<'_>, store: &MetadataStore, entropy: &dyn Entropy, purpose: &str,
  context: &'static str,
) -> Result<()> {
  let mut attempts = 0_u8;
  loop {
    attempts += 1;
    let operation = TransactionId::generate(entropy)?;
    match store.cleanup_pending(purpose, operation).await? {
      PendingCleanupOutcome::Applied(_) | PendingCleanupOutcome::Absent => return Ok(()),
      PendingCleanupOutcome::Conflict => {
        return Err(Error::conflict(context));
      }
      PendingCleanupOutcome::Aborted => {
        if attempts >= 2 {
          return Err(Error::conflict(context));
        }
      }
      PendingCleanupOutcome::Unknown(_) => match store.reconcile().await? {
        ReconcileOutcome::Committed(_) => return Ok(()),
        ReconcileOutcome::Aborted => {
          if attempts >= 2 {
            return Err(Error::conflict(context));
          }
        }
        ReconcileOutcome::DigestConflict => return Err(reconcile_corrupt()),
        ReconcileOutcome::Unknown => return Err(reconcile_unknown()),
      },
    }
  }
}

fn require_key_capabilities(
  capabilities: &crate::KeyCapabilities, algorithm: &SignatureAlgorithmId,
) -> Result<()> {
  if !capabilities.has_signature_algorithm(algorithm)
    || !capabilities.has_reconciliation()
    || !capabilities.has_deletion()
  {
    return Err(Error::provider(
      ProviderErrorKind::UnsupportedCapability,
      ProviderErrorContext::KeyCreate,
    ));
  }
  Ok(())
}

/// Discovers zero or one local-identity singleton from a snapshot.
///
/// Any prefix-extended key, duplicate entry, or malformed value fails closed
/// as storage corruption.
pub(crate) async fn discover_local_identity(
  snapshot: &dyn StoreSnapshot,
) -> Result<Option<(StoreValue, LocalIdentity)>> {
  let (namespace, key) = local_identity_key()?;
  let mut scan = snapshot.scan(&namespace, key.as_bytes()).await?;
  let mut found = None;
  while let Some(entry) = scan.next().await? {
    if entry.namespace() != &namespace || entry.key() != &key {
      return Err(discovery_corrupt());
    }
    if found.is_some() {
      return Err(discovery_corrupt());
    }
    let record = LocalIdentity::decode(
      &RowEnvelope::open(entry.value().as_bytes()).map_err(|_| discovery_corrupt())?,
    )
    .map_err(|_| discovery_corrupt())?;
    found = Some((entry.value().clone(), record));
  }
  Ok(found)
}

/// Discovers zero or one key-creation intent from a snapshot.
///
/// The intent key must match the decoded operation exactly and the intent
/// must carry the local-identity purpose; any other shape fails closed as
/// storage corruption.
async fn discover_key_creation_intent(
  snapshot: &dyn StoreSnapshot,
) -> Result<Option<(StoreValue, KeyCreationIntent)>> {
  let namespace = key_creation_intent_namespace()?;
  let mut scan = snapshot.scan(&namespace, &[]).await?;
  let mut found = None;
  while let Some(entry) = scan.next().await? {
    if entry.namespace() != &namespace {
      return Err(discovery_corrupt());
    }
    if found.is_some() {
      return Err(discovery_corrupt());
    }
    let record = KeyCreationIntent::decode(
      &RowEnvelope::open(entry.value().as_bytes()).map_err(|_| discovery_corrupt())?,
    )
    .map_err(|_| discovery_corrupt())?;
    let (_, expected_key) = key_creation_intent_key(record.operation())?;
    if entry.key() != &expected_key || record.purpose() != LOCAL_IDENTITY_PURPOSE {
      return Err(discovery_corrupt());
    }
    found = Some((entry.value().clone(), record));
  }
  Ok(found)
}

/// Loads a persisted identity only when the provider returns the exact
/// persisted public key for the persisted handle.
async fn load_existing_identity(
  store: Arc<MetadataStore>, keys: &Arc<dyn KeyProvider>, identity: LocalIdentity,
) -> Result<LocalIdentityContext> {
  verify_provider_key(keys, identity.handle(), identity.public_key()).await?;
  let crypto = store.crypto().clone();
  Ok(LocalIdentityContext {
    store,
    identity,
    keys: keys.clone(),
    crypto,
  })
}

/// Creates a fresh identity: generate coordinates, commit the key-creation
/// intent with its own receipt reference, reconcile an unknown intent commit
/// exactly once, then ask the provider to create the key.
async fn create_identity(
  store: Arc<MetadataStore>, keys: &Arc<dyn KeyProvider>, entropy: &dyn Entropy,
  snapshot: Box<dyn StoreSnapshot>, signature_algorithm: SignatureAlgorithmId,
) -> Result<LocalIdentityContext> {
  let node = NodeId::generate(entropy)?;
  let operation = KeyOperationId::generate(entropy)?;
  let transaction = TransactionId::generate(entropy)?;
  let intent = KeyCreationIntent::new(
    operation,
    node,
    LOCAL_IDENTITY_PURPOSE.to_owned(),
    transaction,
    snapshot.revision().clone(),
    signature_algorithm.clone(),
  )?;
  let (namespace, key) = key_creation_intent_key(intent.operation())?;
  let value = RowEnvelope::seal(
    &namespace,
    &key,
    snapshot.revision(),
    &LabelSet::new(),
    Arc::from(intent.encode()?),
  )?;
  let token = ReceiptReferenceToken::for_record(&namespace, &key);
  let prepared = store
    .prepare_transaction_with_receipt_changes(
      snapshot.as_ref(),
      intent.transaction().clone(),
      vec![StoreOperation::Put {
        namespace,
        key,
        expected: StoreExpectation::Absent,
        value: value.clone(),
      }],
      vec![ReceiptReferenceChange::AddSelf(vec![token])],
    )
    .await?;
  drop(snapshot);
  let committed = {
    let permit = store.write_permit().await?;
    commit_with_reconcile(&permit, &store, prepared).await?
  };
  match committed {
    CommitWithReconcile::Committed => {}
    CommitWithReconcile::Aborted => return Err(Error::conflict("local identity intent commit")),
  }
  let created = create_key_exact(keys, intent.operation(), &signature_algorithm).await?;
  finalize_identity(store, keys.clone(), entropy, intent, value, created).await
}

/// Resumes creation from a persisted intent: reconcile the provider
/// operation first, creating only when the provider proves the key absent.
async fn resume_identity_creation(
  store: Arc<MetadataStore>, keys: &Arc<dyn KeyProvider>, entropy: &dyn Entropy,
  stored: StoreValue, intent: KeyCreationIntent, signature_algorithm: SignatureAlgorithmId,
) -> Result<LocalIdentityContext> {
  let created = resume_key_creation(keys, intent.operation(), &signature_algorithm).await?;
  finalize_identity(store, keys.clone(), entropy, intent, stored, created).await
}

/// Recovery and leave may mint only after proving the operation absent.
pub(super) async fn resume_key_creation(
  keys: &Arc<dyn KeyProvider>, operation: &KeyOperationId, algorithm: &SignatureAlgorithmId,
) -> Result<CreatedKey> {
  match keys.reconcile_create(operation).await? {
    KeyCreateState::Present(created) => accept_created_key(keys, algorithm, created).await,
    KeyCreateState::Absent => create_key_exact(keys, operation, algorithm).await,
    KeyCreateState::Unknown => Err(Error::provider(
      ProviderErrorKind::CommitUnknown,
      ProviderErrorContext::KeyReconcile,
    )),
  }
}

async fn create_key_exact(
  keys: &Arc<dyn KeyProvider>, operation: &KeyOperationId, algorithm: &SignatureAlgorithmId,
) -> Result<CreatedKey> {
  match keys.create(operation, algorithm.clone()).await? {
    KeyCreateState::Present(created) => accept_created_key(keys, algorithm, created).await,
    KeyCreateState::Absent => Err(Error::not_ready("local identity key create")),
    KeyCreateState::Unknown => Err(Error::provider(
      ProviderErrorKind::CommitUnknown,
      ProviderErrorContext::KeyCreate,
    )),
  }
}

/// A provider may consistently report a key for the wrong algorithm.
/// Check both the requested scheme and the binding before installation.
async fn accept_created_key(
  keys: &Arc<dyn KeyProvider>, algorithm: &SignatureAlgorithmId, created: CreatedKey,
) -> Result<CreatedKey> {
  if created.public_key().algorithm() != algorithm {
    return Err(Error::provider(
      ProviderErrorKind::Internal,
      ProviderErrorContext::KeyPublicKey,
    ));
  }
  verify_provider_key(keys, created.handle(), created.public_key()).await?;
  Ok(created)
}

async fn verify_provider_key(
  keys: &Arc<dyn KeyProvider>, handle: &KeyHandle, expected: &PublicKey,
) -> Result<()> {
  let provided = keys.public_key(handle).await?;
  if &provided != expected {
    return Err(Error::provider(
      ProviderErrorKind::Internal,
      ProviderErrorContext::KeyPublicKey,
    ));
  }
  Ok(())
}

/// Atomically replaces the intent with the exact local-identity singleton.
///
/// The journaled transaction deletes the intent by exact digest, puts the
/// identity record under the absent singleton, removes the intent token from
/// the intent transaction's receipt, and references the identity and pending
/// records from its own receipt. Unknown outcomes reconcile exactly once; a
/// proven abort is accepted only when a fresh snapshot shows the exact final
/// state.
async fn finalize_identity(
  store: Arc<MetadataStore>, keys: Arc<dyn KeyProvider>, entropy: &dyn Entropy,
  intent: KeyCreationIntent, stored_intent: StoreValue, created: CreatedKey,
) -> Result<LocalIdentityContext> {
  let identity = LocalIdentity::new(
    intent.intended_node().clone(),
    created.public_key().clone(),
    intent.operation().clone(),
    created.handle().clone(),
  );
  let target = intent.recovery_identity(&stored_intent)?;
  // The whole finalize section (snapshot, journaled commit, proven-abort
  // classification, and the pending cleanup) runs under one permit.
  let permit = store.write_permit().await?;
  let snapshot = store.snapshot().await?;
  // A handle with a deletion intent or tombstone must never be referenced by
  // a new record again; the same guard keys are re-checked transactionally
  // below.
  records::assert_key_handle_fresh(snapshot.as_ref(), created.handle()).await?;
  let [deletion_check, deleted_check] = records::key_handle_fresh_checks(created.handle())?;
  let (local_namespace, local_key) = local_identity_key()?;
  let (intent_namespace, intent_key) = key_creation_intent_key(intent.operation())?;
  // Transactional guard: the journaled commit must also prove no deletion
  // intent or tombstone appeared for this handle after the snapshot.
  let reuse_guards = [deletion_check, deleted_check];
  let local_token = ReceiptReferenceToken::for_record(&local_namespace, &local_key);
  let intent_token = ReceiptReferenceToken::for_record(&intent_namespace, &intent_key);
  let crypto = store.crypto().clone();
  let identity_value = RowEnvelope::seal(
    &local_namespace,
    &local_key,
    snapshot.revision(),
    &LabelSet::new(),
    Arc::from(identity.encode()?),
  )?;
  let prepared = store
    .prepare_journaled_transaction(
      snapshot.as_ref(),
      TransactionId::generate(entropy)?,
      LOCAL_IDENTITY_PURPOSE,
      vec![
        StoreOperation::Delete {
          namespace: intent_namespace,
          key: intent_key,
          expected: stored_intent.digest().clone(),
        },
        StoreOperation::Put {
          namespace: local_namespace,
          key: local_key,
          expected: StoreExpectation::Absent,
          value: identity_value,
        },
      ]
      .into_iter()
      .chain(reuse_guards)
      .collect(),
      vec![
        ReceiptReferenceChange::Remove {
          target,
          tokens: vec![intent_token],
        },
        ReceiptReferenceChange::AddSelf(vec![local_token]),
      ],
    )
    .await?;
  drop(snapshot);
  match commit_with_reconcile(&permit, &store, prepared).await? {
    CommitWithReconcile::Committed => {}
    CommitWithReconcile::Aborted => accept_exact_final_state(&store, &identity).await?,
  }
  cleanup_pending_exact(
    &permit,
    &store,
    entropy,
    LOCAL_IDENTITY_PURPOSE,
    "local identity pending cleanup",
  )
  .await?;
  drop(permit);
  Ok(LocalIdentityContext {
    store,
    identity,
    keys,
    crypto,
  })
}

/// Accepts a proven-abort finalize only when a fresh snapshot shows the
/// exact expected identity and no remaining intent.
async fn accept_exact_final_state(store: &MetadataStore, expected: &LocalIdentity) -> Result<()> {
  let snapshot = store.snapshot().await?;
  let local = discover_local_identity(snapshot.as_ref()).await?;
  let intent = discover_key_creation_intent(snapshot.as_ref()).await?;
  match (local, intent) {
    (Some((_, identity)), None) if &identity == expected => Ok(()),
    _ => Err(Error::conflict("local identity finalize")),
  }
}

pub(crate) fn discovery_corrupt() -> Error {
  storage::storage_corrupt(ProviderErrorContext::StorageSnapshot)
}

/// The reconciled outcome of one prepared commit.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum CommitWithReconcile {
  /// The transaction is committed, directly or after reconciliation.
  Committed,
  /// The transaction is definitely not applied.
  Aborted,
}

/// Commits one prepared transaction and reconciles an indeterminate
/// outcome once, without replaying the write. Both forms of uncertainty
/// freeze the slot on the submitted identity. Keep the writer permit until
/// the provider has classified it and the caller can apply its follow-up.
pub(crate) async fn commit_with_reconcile(
  _permit: &WriterPermit<'_>, store: &MetadataStore, prepared: PreparedTransaction,
) -> Result<CommitWithReconcile> {
  match store.commit(prepared).await {
    Ok(CommitOutcome::Committed(_)) => return Ok(CommitWithReconcile::Committed),
    Ok(CommitOutcome::Aborted | CommitOutcome::Conflict) => {
      return Ok(CommitWithReconcile::Aborted);
    }
    Ok(CommitOutcome::Unknown { .. }) => {}
    Err(error) if error.kind() == crate::ErrorKind::CommitUnknown => {}
    Err(error) => return Err(error),
  }
  match store.reconcile().await? {
    ReconcileOutcome::Committed(_) => Ok(CommitWithReconcile::Committed),
    ReconcileOutcome::Aborted => Ok(CommitWithReconcile::Aborted),
    ReconcileOutcome::DigestConflict => Err(reconcile_corrupt()),
    ReconcileOutcome::Unknown => Err(reconcile_unknown()),
  }
}

pub(crate) fn reconcile_corrupt() -> Error {
  storage::storage_corrupt(ProviderErrorContext::StorageReconcile)
}

pub(crate) fn reconcile_unknown() -> Error {
  Error::provider(
    ProviderErrorKind::CommitUnknown,
    ProviderErrorContext::StorageReconcile,
  )
}

#[cfg(test)]
mod tests {
  use std::{
    collections::VecDeque,
    future,
    sync::{Arc, Mutex, atomic::Ordering},
    time::Duration,
  };

  use super::*;
  use crate::{
    BoxFuture, Digest, ErrorKind, KeyCapabilities, KeyHandle, QualifiedTag, StoreCapabilities,
    StoreKey, StoreNamespace, StoreRequirements, StoreRevision, StoreTransaction,
    provider::{KeyProvider, Storage},
    storage::contract::{ReferenceFactory, required_capabilities},
  };

  const RETENTION: Duration = Duration::from_secs(3_600);
  use crate::{
    identity::testing::{
      CreateScript, KeyCall, ScriptedKeys, SequenceEntropy, scripted_public_key,
    },
    storage::pending::PENDING_NAMESPACE,
  };

  #[derive(Clone, Copy, Debug, Eq, PartialEq)]
  enum CommitFault {
    Pass,
    Aborted,
    UnknownApplied,
    UnknownNotApplied,
    HangApplied,
  }

  #[derive(Debug)]
  struct FaultingFactory {
    reference: Arc<ReferenceFactory>,
    script: Arc<Mutex<VecDeque<CommitFault>>>,
  }

  impl FaultingFactory {
    fn new(reference: &Arc<ReferenceFactory>, script: Vec<CommitFault>) -> Self {
      Self {
        reference: Arc::clone(reference),
        script: Arc::new(Mutex::new(script.into())),
      }
    }
  }

  #[derive(Debug)]
  struct FaultingStorage {
    reference: Box<dyn Storage>,
    script: Arc<Mutex<VecDeque<CommitFault>>>,
  }

  impl StorageFactory for FaultingFactory {
    fn open<'a>(
      &'a self, requirements: StoreRequirements,
    ) -> BoxFuture<'a, Result<Box<dyn Storage>>> {
      Box::pin(async move {
        let reference = self.reference.open(requirements).await?;
        Ok(Box::new(FaultingStorage {
          reference,
          script: Arc::clone(&self.script),
        }) as Box<dyn Storage>)
      })
    }
  }

  impl Storage for FaultingStorage {
    fn capabilities(&self) -> StoreCapabilities {
      self.reference.capabilities()
    }

    fn snapshot<'a>(&'a self) -> BoxFuture<'a, Result<Box<dyn StoreSnapshot>>> {
      self.reference.snapshot()
    }

    fn commit<'a>(&'a self, transaction: StoreTransaction) -> BoxFuture<'a, Result<CommitOutcome>> {
      let fault = self
        .script
        .lock()
        .unwrap()
        .pop_front()
        .unwrap_or(CommitFault::Pass);
      Box::pin(async move {
        let id = transaction.id().clone();
        let digest = transaction.operation_digest().clone();
        match fault {
          CommitFault::Pass => self.reference.commit(transaction).await,
          CommitFault::Aborted => Ok(CommitOutcome::Aborted),
          CommitFault::UnknownNotApplied => Ok(CommitOutcome::Unknown {
            transaction: id,
            operation_digest: digest,
          }),
          CommitFault::UnknownApplied => {
            assert!(matches!(
              self.reference.commit(transaction).await?,
              CommitOutcome::Committed(_)
            ));
            Ok(CommitOutcome::Unknown {
              transaction: id,
              operation_digest: digest,
            })
          }
          CommitFault::HangApplied => {
            assert!(matches!(
              self.reference.commit(transaction).await?,
              CommitOutcome::Committed(_)
            ));
            future::pending().await
          }
        }
      })
    }

    fn reconcile<'a>(
      &'a self, transaction: &'a TransactionId, digest: &'a Digest,
    ) -> BoxFuture<'a, Result<ReconcileOutcome>> {
      self.reference.reconcile(transaction, digest)
    }

    fn flush<'a>(&'a self) -> BoxFuture<'a, Result<()>> {
      self.reference.flush()
    }
  }

  fn node(value: u128) -> NodeId {
    NodeId::parse(&format!("node-{value:021}")).unwrap()
  }

  fn operation(value: u128) -> KeyOperationId {
    KeyOperationId::parse(&format!("keyop-{value:021}")).unwrap()
  }

  fn transaction(value: u128) -> TransactionId {
    TransactionId::parse(&format!("txn-{value:021}")).unwrap()
  }

  fn namespace(tag: &str) -> StoreNamespace {
    StoreNamespace::new(QualifiedTag::parse(tag).unwrap())
  }

  fn fresh_reference() -> (Arc<ReferenceFactory>, Arc<dyn StorageFactory>) {
    let reference = Arc::new(ReferenceFactory::new(required_capabilities()));
    let factory: Arc<dyn StorageFactory> = reference.clone();
    (reference, factory)
  }

  async fn open_with(
    factory: Arc<dyn StorageFactory>, keys: Arc<ScriptedKeys>, entropy: Arc<SequenceEntropy>,
  ) -> Result<LocalIdentityContext> {
    let keys: Arc<dyn KeyProvider> = keys;
    open_local_identity(&factory, Some(&keys), entropy.as_ref(), RETENTION).await
  }

  fn first_create() -> KeyCall {
    KeyCall::Create(operation(2), SignatureAlgorithmId::ml_dsa_65())
  }

  async fn reopen_with_changed_default(
    factory: &Arc<dyn StorageFactory>, keys: &Arc<ScriptedKeys>, entropy: &SequenceEntropy,
  ) -> Result<LocalIdentityContext> {
    let (scheme, _) = crate::crypto::test_schemes();
    let crypto = CryptoRegistry::builtin();
    crypto.register_signature_scheme(scheme.clone())?;
    open_local_identity_with_crypto(
      factory,
      Some(&keys.as_provider()),
      entropy,
      RETENTION,
      crypto,
      scheme.id().clone(),
    )
    .await
  }

  fn stored_local(reference: &Arc<ReferenceFactory>) -> Option<LocalIdentity> {
    let (namespace, key) = local_identity_key().unwrap();
    reference
      .state
      .lock()
      .unwrap()
      .entries
      .get(&(namespace, key))
      .map(|value| {
        LocalIdentity::decode(&crate::storage::RowEnvelope::open(value.as_bytes()).unwrap())
          .unwrap()
      })
  }

  /// Whether the default custody's seed row exists for one handle in the
  /// shared reference state.
  fn stored_seed_row(reference: &Arc<ReferenceFactory>, handle: &crate::KeyHandle) -> bool {
    let namespace =
      crate::storage::families::namespace(crate::keys::metadata::KEY_SEED_NAMESPACE).unwrap();
    let key = crate::StoreKey::new(handle.expose_provider_handle().into());
    reference
      .state
      .lock()
      .unwrap()
      .entries
      .contains_key(&(namespace, key))
  }

  fn stored_intents(reference: &Arc<ReferenceFactory>) -> Vec<KeyCreationIntent> {
    let namespace = key_creation_intent_namespace().unwrap();
    reference
      .state
      .lock()
      .unwrap()
      .entries
      .iter()
      .filter(|((entry_namespace, _), _)| entry_namespace == &namespace)
      .map(|(_, value)| {
        KeyCreationIntent::decode(&crate::storage::RowEnvelope::open(value.as_bytes()).unwrap())
          .unwrap()
      })
      .collect()
  }

  fn pending_present(reference: &Arc<ReferenceFactory>) -> bool {
    let namespace = namespace(PENDING_NAMESPACE);
    reference
      .state
      .lock()
      .unwrap()
      .entries
      .keys()
      .any(|(entry_namespace, _)| entry_namespace == &namespace)
  }

  fn receipt_ids(reference: &Arc<ReferenceFactory>) -> Vec<TransactionId> {
    let mut ids: Vec<TransactionId> = reference
      .state
      .lock()
      .unwrap()
      .receipts
      .keys()
      .cloned()
      .collect();
    ids.sort();
    ids
  }

  fn commit_calls(reference: &Arc<ReferenceFactory>) -> usize {
    reference.commit_calls.load(Ordering::SeqCst)
  }

  fn assert_never_signed_or_deleted(keys: &ScriptedKeys) {
    for call in keys.all_calls() {
      assert!(
        !matches!(
          call,
          KeyCall::Sign(_) | KeyCall::Delete | KeyCall::ReconcileDelete
        ),
        "unexpected provider call: {call:?}"
      );
    }
  }

  fn assert_final_state(reference: &Arc<ReferenceFactory>, expected: &LocalIdentity) {
    assert_eq!(stored_local(reference).as_ref(), Some(expected));
    assert!(stored_intents(reference).is_empty());
    assert!(!pending_present(reference));
  }

  #[tokio::test]
  async fn default_custody_lives_in_the_store_and_reopens_the_same_identity() {
    let (reference, factory) = fresh_reference();
    let entropy = Arc::new(SequenceEntropy::default());

    // No provider injected: custody is assembled over the store's own
    // storage, so the seed row and the identity record share one root.
    let context = open_local_identity(&factory, None, entropy.as_ref(), RETENTION)
      .await
      .unwrap();
    let identity = context.identity().clone();
    assert_eq!(stored_local(&reference).as_ref(), Some(&identity));
    assert!(stored_seed_row(&reference, identity.handle()));
    drop(context);

    // A reopen over the same storage resolves the same identity through
    // the default custody, and the context's provider can still sign.
    let reopened = open_local_identity(&factory, None, entropy.as_ref(), RETENTION)
      .await
      .unwrap();
    assert_eq!(reopened.identity(), &identity);
    let signature = reopened
      .keys()
      .sign(identity.handle(), b"default custody")
      .await
      .unwrap();
    assert_ne!(signature.as_bytes(), &[0u8; 64][..]);
  }

  #[tokio::test]
  async fn identity_records_lifecycle_fresh_open_runs_exact_provider_and_commit_order() {
    let (reference, factory) = fresh_reference();
    let keys = ScriptedKeys::full();
    let entropy = Arc::new(SequenceEntropy::default());

    let context = open_with(factory, keys.clone(), entropy).await.unwrap();
    let identity = context.identity().clone();
    let created = keys.lookup_operation(&operation(2)).unwrap();

    assert_eq!(identity.node(), &node(1));
    assert_eq!(identity.operation(), &operation(2));
    assert_eq!(identity.handle(), created.handle());
    assert_eq!(identity.public_key(), created.public_key());
    assert_eq!(
      keys.take_calls(),
      vec![
        first_create(),
        KeyCall::PublicKey(created.handle().expose_provider_handle().to_vec()),
      ]
    );
    assert_final_state(&reference, &identity);
    assert_eq!(commit_calls(&reference), 3);
    // The finalize commit forgets the intent receipt inline: its provider
    // row is gone, only the finalize and cleanup receipts remain, and
    // the intent transaction's used-ID marker stays reserved as the
    // permanent forgotten marker.
    assert_eq!(
      receipt_ids(&reference),
      vec![transaction(4), transaction(5)]
    );
    let (internal_namespace, intent_marker_key) = (
      crate::storage::receipt::internal_namespace().unwrap(),
      crate::storage::receipt::used_id_key(&transaction(3)).unwrap(),
    );
    assert_eq!(
      reference
        .state
        .lock()
        .unwrap()
        .entries
        .get(&(internal_namespace, intent_marker_key))
        .unwrap()
        .as_bytes(),
      crate::storage::receipt::FORGOTTEN_MARKER_VALUE
    );
    assert_never_signed_or_deleted(&keys);
  }

  #[tokio::test]
  async fn identity_records_lifecycle_restart_loads_persisted_identity_without_create() {
    let (reference, factory) = fresh_reference();
    let keys = ScriptedKeys::full();
    let entropy = Arc::new(SequenceEntropy::default());

    let first = open_with(factory.clone(), keys.clone(), entropy.clone())
      .await
      .unwrap();
    let identity = first.identity().clone();
    let handle = identity.handle().expose_provider_handle().to_vec();
    let commits = commit_calls(&reference);
    keys.take_calls();
    drop(first);

    let context = open_with(factory, keys.clone(), entropy).await.unwrap();
    assert_eq!(context.identity(), &identity);
    assert_eq!(keys.take_calls(), vec![KeyCall::PublicKey(handle)]);
    assert_eq!(commit_calls(&reference), commits);
    assert_final_state(&reference, &identity);
    assert_never_signed_or_deleted(&keys);
  }

  #[tokio::test]
  async fn identity_records_lifecycle_missing_capabilities_refused_before_key_mutation() {
    for capabilities in [
      KeyCapabilities::new()
        .with_signature_algorithm(SignatureAlgorithmId::ml_dsa_65(), false)
        .reconciliation(true)
        .deletion(true),
      KeyCapabilities::new()
        .signature_algorithm(SignatureAlgorithmId::ml_dsa_65())
        .reconciliation(false)
        .deletion(true),
      KeyCapabilities::new()
        .signature_algorithm(SignatureAlgorithmId::ml_dsa_65())
        .reconciliation(true)
        .deletion(false),
      KeyCapabilities::new(),
    ] {
      let (reference, factory) = fresh_reference();
      let keys = Arc::new(ScriptedKeys::with_capabilities(capabilities));
      let entropy = Arc::new(SequenceEntropy::default());

      let error = open_with(factory.clone(), keys.clone(), entropy.clone())
        .await
        .unwrap_err();
      assert_eq!(error.kind(), ErrorKind::UnsupportedCapability);
      assert_eq!(keys.take_calls(), vec![]);
      assert_eq!(commit_calls(&reference), 0);
      assert!(stored_local(&reference).is_none());
      assert!(stored_intents(&reference).is_empty());

      let capable = ScriptedKeys::full();
      let context = open_with(factory, capable.clone(), entropy).await.unwrap();
      assert_final_state(&reference, context.identity());
      assert_eq!(commit_calls(&reference), 3);
      assert_never_signed_or_deleted(&capable);
    }
  }

  #[tokio::test]
  async fn wrong_algorithm_is_rejected_on_both_create_and_recovery() {
    let (reference, factory) = fresh_reference();
    let (scheme, _) = crate::crypto::test_schemes();
    let requested = scheme.id().clone();
    let crypto = CryptoRegistry::builtin();
    crypto.register_signature_scheme(scheme).unwrap();
    // This provider advertises the requested algorithm but consistently
    // returns its built-in ML-DSA key, including for public_key(handle).
    let keys = Arc::new(ScriptedKeys::with_capabilities(
      KeyCapabilities::new()
        .signature_algorithm(requested.clone())
        .signature_algorithm(SignatureAlgorithmId::ml_dsa_65())
        .reconciliation(true)
        .deletion(true),
    ));
    let entropy = SequenceEntropy::default();
    for (expected, default) in [
      (
        KeyCall::Create(operation(2), requested.clone()),
        requested.clone(),
      ),
      (KeyCall::ReconcileCreate(operation(2)), requested),
      (
        KeyCall::ReconcileCreate(operation(2)),
        SignatureAlgorithmId::ml_dsa_65(),
      ),
    ] {
      let error = open_local_identity_with_crypto(
        &factory,
        Some(&keys.as_provider()),
        &entropy,
        RETENTION,
        crypto.clone(),
        default,
      )
      .await
      .unwrap_err();
      assert_eq!(error.kind(), ErrorKind::Internal);
      assert_eq!(keys.take_calls().first(), Some(&expected));
      assert!(stored_local(&reference).is_none());
      assert_eq!(stored_intents(&reference).len(), 1);
    }

    // Neither a missing verifier nor a provider supporting only the new
    // default may proceed as far as reconciliation of this operation.
    let default_only = ScriptedKeys::full();
    for (crypto, provider, expected) in [
      (CryptoRegistry::builtin(), &keys, ErrorKind::Unsupported),
      (crypto, &default_only, ErrorKind::UnsupportedCapability),
    ] {
      let error = open_local_identity_with_crypto(
        &factory,
        Some(&provider.as_provider()),
        &entropy,
        RETENTION,
        crypto,
        SignatureAlgorithmId::ml_dsa_65(),
      )
      .await
      .unwrap_err();
      assert_eq!(error.kind(), expected);
      assert!(provider.take_calls().is_empty());
      assert_eq!(commit_calls(&reference), 1);
    }
  }

  #[tokio::test]
  async fn identity_records_lifecycle_create_unknown_restart_reconciles_same_operation() {
    let (reference, factory) = fresh_reference();
    let keys = ScriptedKeys::full();
    keys.push_create_script(CreateScript::ApplyReportUnknown);

    let entropy = Arc::new(SequenceEntropy::default());

    let error = open_with(factory.clone(), keys.clone(), entropy.clone())
      .await
      .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::CommitUnknown);
    assert_eq!(error.context(), "key create");
    let first_calls = keys.take_calls();
    assert_eq!(first_calls, vec![first_create()]);

    let intents = stored_intents(&reference);
    assert_eq!(intents.len(), 1);
    assert_eq!(intents[0].operation(), &operation(2));
    assert_eq!(intents[0].intended_node(), &node(1));
    assert_eq!(
      intents[0].algorithm(),
      Some(&SignatureAlgorithmId::ml_dsa_65())
    );
    assert!(stored_local(&reference).is_none());
    assert!(!pending_present(&reference));
    assert_eq!(commit_calls(&reference), 1);
    assert_eq!(receipt_ids(&reference), vec![transaction(3)]);

    let context = reopen_with_changed_default(&factory, &keys, &entropy)
      .await
      .unwrap();
    let identity = context.identity().clone();
    let created = keys.lookup_operation(&operation(2)).unwrap();
    assert_eq!(identity.node(), &node(1));
    assert_eq!(identity.operation(), &operation(2));
    assert_eq!(identity.handle(), created.handle());
    assert_eq!(
      keys.take_calls(),
      vec![
        KeyCall::ReconcileCreate(operation(2)),
        KeyCall::PublicKey(created.handle().expose_provider_handle().to_vec()),
      ]
    );
    let creates = first_calls
      .iter()
      .chain(keys.all_calls().iter())
      .filter(|call| matches!(call, KeyCall::Create(..)))
      .count();
    assert_eq!(creates, 1);
    assert_final_state(&reference, &identity);
    assert_eq!(commit_calls(&reference), 3);
    assert_eq!(
      receipt_ids(&reference),
      vec![transaction(4), transaction(5)]
    );
    assert_never_signed_or_deleted(&keys);
  }

  #[tokio::test]
  async fn legacy_creation_intent_uses_configured_algorithm_and_original_receipt() {
    // Commit the old seven-field layout independently of the current encoder.
    let (reference, factory) = fresh_reference();
    let store = MetadataStore::open(&factory, RETENTION).await.unwrap();
    let snapshot = store.snapshot().await.unwrap();
    let (namespace, key) = key_creation_intent_key(&operation(2)).unwrap();
    let bytes = crate::protocol::encode_canonical(
      &(
        records::KEY_CREATION_INTENT_SCHEMA,
        1_u64,
        operation(2).as_str(),
        node(1).as_str(),
        LOCAL_IDENTITY_PURPOSE,
        transaction(3).as_str(),
        minicbor::bytes::ByteVec::from(snapshot.revision().as_bytes().to_vec()),
      ),
      records::INTENT_LIMITS,
    )
    .unwrap();
    let legacy = KeyCreationIntent::decode(&bytes).unwrap();
    assert!(legacy.algorithm().is_none());
    assert_eq!(legacy.encode().unwrap(), bytes);
    let value = RowEnvelope::seal(
      &namespace,
      &key,
      snapshot.revision(),
      &LabelSet::new(),
      Arc::from(bytes),
    )
    .unwrap();
    let token = ReceiptReferenceToken::for_record(&namespace, &key);
    let prepared = store
      .prepare_transaction_with_receipt_changes(
        snapshot.as_ref(),
        transaction(3),
        vec![StoreOperation::Put {
          namespace,
          key,
          expected: StoreExpectation::Absent,
          value,
        }],
        vec![ReceiptReferenceChange::AddSelf(vec![token])],
      )
      .await
      .unwrap();
    drop(snapshot);
    assert!(matches!(
      store.commit(prepared).await.unwrap(),
      CommitOutcome::Committed(_)
    ));
    drop(store);

    let (scheme, _) = crate::crypto::test_schemes();
    let keys = Arc::new(ScriptedKeys::with_capabilities(
      KeyCapabilities::new()
        .signature_algorithm(SignatureAlgorithmId::ml_dsa_65())
        .signature_algorithm(scheme.id().clone())
        .reconciliation(true)
        .deletion(true),
    ));
    let entropy = Arc::new(SequenceEntropy::starting_at(3));
    // Absent: use the configured algorithm. An ambiguous create leaves the
    // legacy intent (including its receipt identity) untouched.
    keys.push_create_script(CreateScript::ApplyReportUnknown);
    let error = open_with(factory.clone(), keys.clone(), entropy.clone())
      .await
      .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::CommitUnknown);
    assert_eq!(
      keys.take_calls(),
      vec![KeyCall::ReconcileCreate(operation(2)), first_create()]
    );
    // Present is not evidence of what was requested. Restore the original
    // configuration rather than trusting the algorithm returned by custody.
    let error = reopen_with_changed_default(&factory, &keys, &entropy)
      .await
      .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Internal);
    assert_eq!(
      keys.take_calls(),
      vec![KeyCall::ReconcileCreate(operation(2))]
    );
    assert_eq!(stored_intents(&reference), vec![legacy]);
    assert_eq!(commit_calls(&reference), 1);
    let context = open_with(factory, keys, entropy).await.unwrap();
    assert_eq!(context.identity().operation(), &operation(2));
    assert_final_state(&reference, context.identity());
    assert_eq!(
      receipt_ids(&reference),
      vec![transaction(4), transaction(5)]
    );
  }

  #[tokio::test]
  async fn identity_records_lifecycle_finalize_interrupted_after_apply_recovers_via_journal() {
    let (reference, factory) = fresh_reference();
    let keys = ScriptedKeys::full();
    let entropy = Arc::new(SequenceEntropy::default());
    let fault = Arc::new(FaultingFactory::new(
      &reference,
      vec![CommitFault::Pass, CommitFault::HangApplied],
    ));
    let fault_factory: Arc<dyn StorageFactory> = fault;

    let task = tokio::spawn({
      let fault_factory = fault_factory.clone();
      let keys = keys.clone();
      let entropy = entropy.clone();
      async move { open_with(fault_factory, keys, entropy).await }
    });
    // The hang lands after the finalize commit applied: the durable
    // local-identity record is the observable proof of that apply (the
    // finalize also forgets the intent receipt inline, so the receipt
    // table alone does not distinguish the two committed steps).
    for _ in 0..10_000 {
      if stored_local(&reference).is_some() {
        break;
      }
      tokio::task::yield_now().await;
    }
    assert!(stored_local(&reference).is_some());
    assert_eq!(
      reference.state.lock().unwrap().receipts.len(),
      1,
      "only the finalize receipt remains: its commit forgot the intent receipt inline"
    );
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    drop(fault_factory);

    let created = keys.lookup_operation(&operation(2)).unwrap();
    assert_eq!(
      keys.take_calls(),
      vec![
        first_create(),
        KeyCall::PublicKey(created.handle().expose_provider_handle().to_vec()),
      ]
    );
    let interrupted = stored_local(&reference).unwrap();
    assert_eq!(interrupted.node(), &node(1));
    assert!(stored_intents(&reference).is_empty());
    assert!(pending_present(&reference));

    let context = open_with(factory, keys.clone(), entropy).await.unwrap();
    assert_eq!(context.identity(), &interrupted);
    assert_eq!(
      keys.take_calls(),
      vec![KeyCall::PublicKey(
        created.handle().expose_provider_handle().to_vec()
      )]
    );
    assert_final_state(&reference, &interrupted);
    assert_eq!(commit_calls(&reference), 3);
    assert_eq!(
      receipt_ids(&reference),
      vec![transaction(4), transaction(5)]
    );
    assert_never_signed_or_deleted(&keys);
  }

  #[tokio::test]
  async fn identity_records_lifecycle_finalize_unknown_not_applied_resumes_intent() {
    let (reference, factory) = fresh_reference();
    let keys = ScriptedKeys::full();
    let entropy = Arc::new(SequenceEntropy::default());
    let fault = Arc::new(FaultingFactory::new(
      &reference,
      vec![CommitFault::Pass, CommitFault::UnknownNotApplied],
    ));
    let fault_factory: Arc<dyn StorageFactory> = fault;

    let error = open_with(fault_factory, keys.clone(), entropy.clone())
      .await
      .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Conflict);
    assert_eq!(error.context(), "local identity finalize");
    let created = keys.lookup_operation(&operation(2)).unwrap();
    assert_eq!(
      keys.take_calls(),
      vec![
        first_create(),
        KeyCall::PublicKey(created.handle().expose_provider_handle().to_vec()),
      ]
    );
    assert_eq!(stored_intents(&reference).len(), 1);
    assert!(stored_local(&reference).is_none());
    assert!(!pending_present(&reference));
    assert_eq!(receipt_ids(&reference), vec![transaction(3)]);

    let context = open_with(factory, keys.clone(), entropy).await.unwrap();
    let identity = context.identity().clone();
    assert_eq!(identity.node(), &node(1));
    assert_eq!(identity.operation(), &operation(2));
    assert_eq!(identity.handle(), created.handle());
    assert_eq!(
      keys.take_calls(),
      vec![
        KeyCall::ReconcileCreate(operation(2)),
        KeyCall::PublicKey(created.handle().expose_provider_handle().to_vec()),
      ]
    );
    assert_final_state(&reference, &identity);
    assert_eq!(commit_calls(&reference), 3);
    assert_eq!(
      receipt_ids(&reference),
      vec![transaction(5), transaction(6)]
    );
    assert_never_signed_or_deleted(&keys);
  }

  #[tokio::test]
  async fn identity_records_lifecycle_finalize_unknown_applied_reconciles_in_run() {
    let (reference, factory) = fresh_reference();
    let keys = ScriptedKeys::full();
    let entropy = Arc::new(SequenceEntropy::default());
    let fault = Arc::new(FaultingFactory::new(
      &reference,
      vec![
        CommitFault::Pass,
        CommitFault::UnknownApplied,
        CommitFault::Pass,
      ],
    ));
    let fault_factory: Arc<dyn StorageFactory> = fault;

    let context = open_with(fault_factory, keys.clone(), entropy.clone())
      .await
      .unwrap();
    let identity = context.identity().clone();
    assert_eq!(identity.node(), &node(1));
    let created = keys.lookup_operation(&operation(2)).unwrap();
    assert_eq!(
      keys.take_calls(),
      vec![
        first_create(),
        KeyCall::PublicKey(created.handle().expose_provider_handle().to_vec()),
      ]
    );
    assert_final_state(&reference, &identity);
    assert_eq!(commit_calls(&reference), 3);
    assert_eq!(
      receipt_ids(&reference),
      vec![transaction(4), transaction(5)]
    );
    drop(context);

    let reloaded = open_with(factory, keys.clone(), entropy).await.unwrap();
    assert_eq!(reloaded.identity(), &identity);
    assert_eq!(
      keys.take_calls(),
      vec![KeyCall::PublicKey(
        created.handle().expose_provider_handle().to_vec()
      )]
    );
    assert_never_signed_or_deleted(&keys);
  }

  #[tokio::test]
  async fn identity_records_lifecycle_cleanup_aborted_retries_once_with_fresh_id() {
    let (reference, _factory) = fresh_reference();
    let keys = ScriptedKeys::full();
    let entropy = Arc::new(SequenceEntropy::default());
    let fault = Arc::new(FaultingFactory::new(
      &reference,
      vec![
        CommitFault::Pass,
        CommitFault::Pass,
        CommitFault::Aborted,
        CommitFault::Pass,
      ],
    ));
    let fault_factory: Arc<dyn StorageFactory> = fault.clone();

    let context = open_with(fault_factory, keys.clone(), entropy)
      .await
      .unwrap();
    assert_final_state(&reference, context.identity());
    assert_eq!(commit_calls(&reference), 3);
    assert!(fault.script.lock().unwrap().is_empty());
    assert_eq!(
      receipt_ids(&reference),
      vec![transaction(4), transaction(6)]
    );
    assert_never_signed_or_deleted(&keys);
  }

  #[tokio::test]
  async fn identity_records_lifecycle_cleanup_unknown_reconciles_exactly_once() {
    for (script, expected) in [
      (
        vec![
          CommitFault::Pass,
          CommitFault::Pass,
          CommitFault::UnknownApplied,
        ],
        vec![transaction(4), transaction(5)],
      ),
      (
        vec![
          CommitFault::Pass,
          CommitFault::Pass,
          CommitFault::UnknownNotApplied,
          CommitFault::Pass,
        ],
        vec![transaction(4), transaction(6)],
      ),
    ] {
      let (reference, _factory) = fresh_reference();
      let keys = ScriptedKeys::full();
      let entropy = Arc::new(SequenceEntropy::default());
      let fault = Arc::new(FaultingFactory::new(&reference, script));
      let fault_factory: Arc<dyn StorageFactory> = fault;

      let context = open_with(fault_factory, keys.clone(), entropy)
        .await
        .unwrap();
      assert_final_state(&reference, context.identity());
      assert_eq!(receipt_ids(&reference), expected);
      assert_never_signed_or_deleted(&keys);
    }
  }

  #[tokio::test]
  async fn identity_records_lifecycle_reconcile_create_unknown_leaves_intent_untouched() {
    let (reference, factory) = fresh_reference();
    let keys = ScriptedKeys::full();
    let entropy = Arc::new(SequenceEntropy::default());
    let fault = Arc::new(FaultingFactory::new(
      &reference,
      vec![CommitFault::HangApplied],
    ));
    let fault_factory: Arc<dyn StorageFactory> = fault;

    let task = tokio::spawn({
      let fault_factory = fault_factory.clone();
      let keys = keys.clone();
      let entropy = entropy.clone();
      async move { open_with(fault_factory, keys, entropy).await }
    });
    for _ in 0..10_000 {
      if !reference.state.lock().unwrap().receipts.is_empty() {
        break;
      }
      tokio::task::yield_now().await;
    }
    assert_eq!(reference.state.lock().unwrap().receipts.len(), 1);
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    drop(fault_factory);
    assert_eq!(keys.take_calls(), vec![]);
    assert_eq!(stored_intents(&reference).len(), 1);
    assert_eq!(commit_calls(&reference), 1);

    keys.set_reconcile_unknowns(1);
    let error = reopen_with_changed_default(&factory, &keys, &entropy)
      .await
      .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::CommitUnknown);
    assert_eq!(error.context(), "key reconcile");
    assert_eq!(
      keys.take_calls(),
      vec![KeyCall::ReconcileCreate(operation(2))]
    );
    assert_eq!(stored_intents(&reference).len(), 1);
    assert!(stored_local(&reference).is_none());
    assert_eq!(commit_calls(&reference), 1);

    let context = reopen_with_changed_default(&factory, &keys, &entropy)
      .await
      .unwrap();
    let identity = context.identity().clone();
    let created = keys.lookup_operation(&operation(2)).unwrap();
    assert_eq!(identity.node(), &node(1));
    assert_eq!(identity.operation(), &operation(2));
    assert_eq!(identity.handle(), created.handle());
    assert_eq!(
      keys.take_calls(),
      vec![
        KeyCall::ReconcileCreate(operation(2)),
        first_create(),
        KeyCall::PublicKey(created.handle().expose_provider_handle().to_vec()),
      ]
    );
    assert_final_state(&reference, &identity);
    assert_eq!(commit_calls(&reference), 3);
    assert_never_signed_or_deleted(&keys);
  }

  #[tokio::test]
  async fn identity_records_lifecycle_intent_commit_unknown_reconciles_exactly_once() {
    let (reference, _factory) = fresh_reference();
    let keys = ScriptedKeys::full();
    let entropy = Arc::new(SequenceEntropy::default());
    let fault = Arc::new(FaultingFactory::new(
      &reference,
      vec![
        CommitFault::UnknownApplied,
        CommitFault::Pass,
        CommitFault::Pass,
      ],
    ));
    let fault_factory: Arc<dyn StorageFactory> = fault;

    let context = open_with(fault_factory, keys.clone(), entropy.clone())
      .await
      .unwrap();
    let identity = context.identity().clone();
    assert_eq!(identity.node(), &node(1));
    assert_eq!(
      keys.take_calls(),
      vec![
        first_create(),
        KeyCall::PublicKey(
          keys
            .lookup_operation(&operation(2))
            .unwrap()
            .handle()
            .expose_provider_handle()
            .to_vec()
        ),
      ]
    );
    assert_final_state(&reference, &identity);
    assert_eq!(
      receipt_ids(&reference),
      vec![transaction(4), transaction(5)]
    );

    let (reference, factory) = fresh_reference();
    let keys = ScriptedKeys::full();
    let entropy = Arc::new(SequenceEntropy::default());
    let fault = Arc::new(FaultingFactory::new(
      &reference,
      vec![CommitFault::UnknownNotApplied],
    ));
    let fault_factory: Arc<dyn StorageFactory> = fault.clone();

    let error = open_with(fault_factory, keys.clone(), entropy.clone())
      .await
      .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Conflict);
    assert_eq!(error.context(), "local identity intent commit");
    assert_eq!(keys.take_calls(), vec![]);
    assert!(stored_local(&reference).is_none());
    assert!(stored_intents(&reference).is_empty());
    assert!(receipt_ids(&reference).is_empty());
    assert_eq!(commit_calls(&reference), 0);
    assert!(fault.script.lock().unwrap().is_empty());

    let context = open_with(factory, keys.clone(), entropy).await.unwrap();
    let identity = context.identity().clone();
    assert_eq!(identity.node(), &node(4));
    assert_eq!(identity.operation(), &operation(5));
    assert_final_state(&reference, &identity);
    assert_never_signed_or_deleted(&keys);
  }

  async fn assert_discovery_corrupt(index: usize, setup: impl Fn(&Arc<ReferenceFactory>)) {
    let (reference, factory) = fresh_reference();
    setup(&reference);
    let keys = ScriptedKeys::full();
    let error = open_with(factory, keys.clone(), Arc::new(SequenceEntropy::default()))
      .await
      .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::StorageCorrupt, "case {index}");
    assert_eq!(error.context(), "storage snapshot", "case {index}");
    assert_eq!(keys.take_calls(), vec![], "case {index}");
    assert_eq!(commit_calls(&reference), 0, "case {index}");
  }

  fn inject_entry(
    reference: &Arc<ReferenceFactory>, entry: (StoreNamespace, StoreKey), bytes: Vec<u8>,
  ) {
    reference
      .state
      .lock()
      .unwrap()
      .entries
      .insert(entry, StoreValue::new(Arc::from(bytes)));
  }

  fn valid_local_bytes() -> Vec<u8> {
    let public_key = scripted_public_key(7);
    let handle =
      KeyHandle::from_provider_bytes(Arc::from(b"scripted-handle-x".as_slice())).unwrap();
    let (namespace, key) = local_identity_key().unwrap();
    // The discovery readers open the row envelope; a valid injected row
    // is the sealed envelope over the record bytes.
    crate::storage::RowEnvelope::seal(
      &namespace,
      &key,
      &StoreRevision::new(Arc::from([1_u8])).unwrap(),
      &crate::LabelSet::new(),
      Arc::from(
        LocalIdentity::new(node(1), public_key, operation(2), handle)
          .encode()
          .unwrap(),
      ),
    )
    .unwrap()
    .as_bytes()
    .to_vec()
  }

  fn valid_intent_bytes(op: KeyOperationId, purpose: &str) -> Vec<u8> {
    let (namespace, key) = key_creation_intent_key(&op).unwrap();
    crate::storage::RowEnvelope::seal(
      &namespace,
      &key,
      &StoreRevision::new(Arc::from([1_u8])).unwrap(),
      &crate::LabelSet::new(),
      Arc::from(
        KeyCreationIntent::new(
          op,
          node(1),
          purpose.to_owned(),
          transaction(3),
          StoreRevision::new(Arc::from([1])).unwrap(),
          SignatureAlgorithmId::ml_dsa_65(),
        )
        .unwrap()
        .encode()
        .unwrap(),
      ),
    )
    .unwrap()
    .as_bytes()
    .to_vec()
  }

  #[tokio::test]
  async fn identity_records_lifecycle_malformed_and_multiple_records_fail_closed() {
    assert_discovery_corrupt(0, |reference| {
      inject_entry(
        reference,
        local_identity_key().unwrap(),
        b"not a local identity".to_vec(),
      );
    })
    .await;

    assert_discovery_corrupt(1, |reference| {
      let (namespace, _) = local_identity_key().unwrap();
      inject_entry(
        reference,
        (
          namespace,
          StoreKey::new(Arc::from(b"self-extended".as_slice())),
        ),
        valid_local_bytes(),
      );
    })
    .await;

    assert_discovery_corrupt(2, |reference| {
      inject_entry(
        reference,
        key_creation_intent_key(&operation(2)).unwrap(),
        b"not a key creation intent".to_vec(),
      );
    })
    .await;

    assert_discovery_corrupt(3, |reference| {
      inject_entry(
        reference,
        key_creation_intent_key(&operation(2)).unwrap(),
        valid_intent_bytes(operation(2), LOCAL_IDENTITY_PURPOSE),
      );
      inject_entry(
        reference,
        key_creation_intent_key(&operation(5)).unwrap(),
        valid_intent_bytes(operation(5), LOCAL_IDENTITY_PURPOSE),
      );
    })
    .await;

    assert_discovery_corrupt(4, |reference| {
      inject_entry(
        reference,
        local_identity_key().unwrap(),
        valid_local_bytes(),
      );
      inject_entry(
        reference,
        key_creation_intent_key(&operation(2)).unwrap(),
        valid_intent_bytes(operation(2), LOCAL_IDENTITY_PURPOSE),
      );
    })
    .await;

    assert_discovery_corrupt(5, |reference| {
      inject_entry(
        reference,
        key_creation_intent_key(&operation(5)).unwrap(),
        valid_intent_bytes(operation(2), LOCAL_IDENTITY_PURPOSE),
      );
    })
    .await;

    assert_discovery_corrupt(6, |reference| {
      inject_entry(
        reference,
        key_creation_intent_key(&operation(2)).unwrap(),
        valid_intent_bytes(operation(2), "other-purpose"),
      );
    })
    .await;
  }
}
