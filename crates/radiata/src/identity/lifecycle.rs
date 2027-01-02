//! Local identity creation persists a key intent before calling custody,
//! then atomically replaces that intent with the singleton. An uncertain
//! storage commit stops the open. On restart only the durable records decide
//! whether to start fresh, reconcile the same key operation, or verify the
//! persisted identity against custody.

use std::sync::Arc;

use super::{
  records,
  records::{
    IdentityBinding, KeyCreationIntent, LocalIdentity, identity_binding_key,
    key_creation_intent_key, key_creation_intent_namespace, local_identity_key,
  },
};
use crate::{
  CreatedKey, CryptoRegistry, Error, KeyCreateState, KeyHandle, KeyOperationId, LabelSet, NodeId,
  ProviderErrorContext, ProviderErrorKind, PublicKey, Result, SignatureAlgorithmId,
  StoreExpectation, StoreOperation, StoreValue, TransactionId,
  api::Entropy,
  keys,
  provider::{KeyProvider, StorageFactory, StoreSnapshot, commit_verdict},
  storage::{self, MetadataStore, RowEnvelope},
};

/// An opened local identity paired with its metadata store.
///
/// The identity record was either loaded after the provider returned the
/// exact persisted public key or created and finalized from a durable intent.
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
  /// or admit until a reopen loads the durable state. An uncertain removal
  /// also retires the affected sessions, without confirming the removal.
  pub(crate) fn require_unblocked(&self) -> Result<()> {
    if self.store.is_blocked()? {
      return Err(Error::not_ready("metadata storage requires reopen"));
    }
    Ok(())
  }
}

/// Ensures the born-with-cluster self binding exists:
/// every started node holds its own immutable `IdentityBinding`, so a fresh
/// node is a singleton cluster of one and merge needs no genesis ceremony.
///
/// Idempotent get-or-create through one conditional transaction: an existing
/// binding for the local node must match the identity exactly, anything else
/// is storage corruption. An unknown commit requires reopening.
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
      value: RowEnvelope::seal(
        &namespace,
        &key,
        snapshot.revision(),
        &LabelSet::new(),
        Arc::from(expected.encode()?),
      )?,
      namespace,
      key,
      expected: StoreExpectation::Absent,
    }],
  )?;
  drop(snapshot);
  commit_verdict(store.commit(transaction).await?, "self binding")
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
) -> Result<LocalIdentityContext> {
  open_local_identity_with_crypto(
    factory,
    keys,
    entropy,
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
pub(crate) async fn open_local_identity_with_crypto(
  factory: &Arc<dyn StorageFactory>, keys: Option<&Arc<dyn KeyProvider>>, entropy: &dyn Entropy,
  crypto: CryptoRegistry, signature_algorithm: SignatureAlgorithmId,
) -> Result<LocalIdentityContext> {
  let mut store = MetadataStore::open(factory).await?;
  store.set_crypto(crypto);
  let store = Arc::new(store);
  let keys: Arc<dyn KeyProvider> = match keys {
    Some(keys) => keys.clone(),
    None => Arc::new(keys::metadata::MetadataKeyStore::new(store.provider())),
  };
  let capabilities = keys.capabilities();
  let snapshot = store.snapshot().await?;
  let local = discover_local_identity(snapshot.as_ref()).await?;
  let intent = discover_key_creation_intent(snapshot.as_ref()).await?;
  // A persisted key or intent pins the algorithm even if the default changes.
  let algorithm = match (&local, &intent) {
    (Some((_, identity)), _) => identity.public_key().algorithm(),
    (None, Some((_, intent))) => intent.algorithm(),
    (None, None) => &signature_algorithm,
  };
  store.crypto().signature_scheme(algorithm)?;
  require_key_capabilities(&capabilities, algorithm)?;
  let context = match (local, intent) {
    (Some(_), Some(_)) => Err(discovery_corrupt()),
    (Some((_, identity)), None) => load_existing_identity(store, &keys, identity).await,
    (None, None) => create_identity(store, &keys, entropy, snapshot, signature_algorithm).await,
    (None, Some((stored, intent))) => {
      let created = resume_key_creation(&keys, intent.operation(), intent.algorithm()).await?;
      finalize_identity(store, keys.clone(), entropy, intent, stored, created).await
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
/// The intent key must match the decoded operation exactly; any other
/// shape fails closed as storage corruption.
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
    if entry.key() != &expected_key {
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

/// Ask custody to create a key only after the intent is durably committed.
async fn create_identity(
  store: Arc<MetadataStore>, keys: &Arc<dyn KeyProvider>, entropy: &dyn Entropy,
  snapshot: Box<dyn StoreSnapshot>, signature_algorithm: SignatureAlgorithmId,
) -> Result<LocalIdentityContext> {
  let node = NodeId::generate(entropy)?;
  let operation = KeyOperationId::generate(entropy)?;
  let intent = KeyCreationIntent::new(operation, node, signature_algorithm);
  let (namespace, key) = key_creation_intent_key(intent.operation())?;
  let value = RowEnvelope::seal(
    &namespace,
    &key,
    snapshot.revision(),
    &LabelSet::new(),
    Arc::from(intent.encode()?),
  )?;
  let prepared = store.prepare_core_verb_transaction(
    TransactionId::generate(entropy)?,
    snapshot.revision().clone(),
    vec![StoreOperation::Put {
      namespace,
      key,
      expected: StoreExpectation::Absent,
      value: value.clone(),
    }],
  )?;
  drop(snapshot);
  {
    let _permit = store.write_permit().await?;
    commit_verdict(
      store.commit(prepared).await?,
      "local identity intent commit",
    )?;
  }
  let created = create_key_exact(keys, intent.operation(), intent.algorithm()).await?;
  finalize_identity(store, keys.clone(), entropy, intent, value, created).await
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
  let permit = store.write_permit().await?;
  let snapshot = store.snapshot().await?;
  // A handle with a deletion intent or tombstone must never be referenced by
  // a new record again; the same guard keys are re-checked transactionally
  // below.
  records::assert_key_handle_fresh(snapshot.as_ref(), created.handle()).await?;
  let [deletion_check, deleted_check] = records::key_handle_fresh_checks(created.handle())?;
  let (local_namespace, local_key) = local_identity_key()?;
  let (intent_namespace, intent_key) = key_creation_intent_key(intent.operation())?;
  let crypto = store.crypto().clone();
  let identity_value = RowEnvelope::seal(
    &local_namespace,
    &local_key,
    snapshot.revision(),
    &LabelSet::new(),
    Arc::from(identity.encode()?),
  )?;
  let prepared = store.prepare_core_verb_transaction(
    TransactionId::generate(entropy)?,
    snapshot.revision().clone(),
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
      deletion_check,
      deleted_check,
    ],
  )?;
  drop(snapshot);
  commit_verdict(store.commit(prepared).await?, "local identity finalize")?;
  drop(permit);
  Ok(LocalIdentityContext {
    store,
    identity,
    keys,
    crypto,
  })
}

pub(crate) fn discovery_corrupt() -> Error {
  storage::storage_corrupt(ProviderErrorContext::StorageSnapshot)
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::{
    ErrorKind, KeyCapabilities, StoreKey, StoreRevision,
    identity::testing::{
      CommitFault, CreateScript, FaultingFactory, KeyCall, ScriptedKeys, SequenceEntropy,
      commit_calls, fresh_reference, inject_entry, node, scripted_public_key,
    },
    storage::contract::ReferenceFactory,
  };

  fn operation(value: u128) -> KeyOperationId {
    KeyOperationId::parse(&format!("keyop-{value:021}")).unwrap()
  }

  async fn open_with(
    factory: Arc<dyn StorageFactory>, keys: Arc<ScriptedKeys>, entropy: Arc<SequenceEntropy>,
  ) -> Result<LocalIdentityContext> {
    let keys: Arc<dyn KeyProvider> = keys;
    open_local_identity(&factory, Some(&keys), entropy.as_ref()).await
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
  }

  #[tokio::test]
  async fn default_custody_lives_in_the_store_and_reopens_the_same_identity() {
    let (reference, factory) = fresh_reference();
    let entropy = Arc::new(SequenceEntropy::default());

    // No provider injected: custody is assembled over the store's own
    // storage, so the seed row and the identity record share one root.
    let context = open_local_identity(&factory, None, entropy.as_ref())
      .await
      .unwrap();
    let identity = context.identity().clone();
    assert_eq!(stored_local(&reference).as_ref(), Some(&identity));
    assert!(stored_seed_row(&reference, identity.handle()));
    drop(context);

    // A reopen over the same storage resolves the same identity through
    // the default custody, and the context's provider can still sign.
    let reopened = open_local_identity(&factory, None, entropy.as_ref())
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
    let (reference, _) = fresh_reference();
    let factory = FaultingFactory::new(&reference, vec![]);
    let keys = ScriptedKeys::full();
    let entropy = Arc::new(SequenceEntropy::default());

    let context = open_with(factory.as_factory(), keys.clone(), entropy)
      .await
      .unwrap();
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
    assert_eq!(commit_calls(&reference), 2);
    assert_eq!(reference.state.lock().unwrap().entries.len(), 1);
    let commits = factory.committed_ops();
    let [
      StoreOperation::Put {
        namespace,
        key,
        expected: StoreExpectation::Absent,
        value,
      },
    ] = commits[0].as_slice()
    else {
      panic!("expected only the intent put");
    };
    assert_eq!(
      (namespace.clone(), key.clone()),
      key_creation_intent_key(identity.operation()).unwrap()
    );
    let (local_namespace, local_key) = local_identity_key().unwrap();
    let [deletion_check, deleted_check] =
      records::key_handle_fresh_checks(identity.handle()).unwrap();
    assert_eq!(
      commits[1],
      vec![
        StoreOperation::Delete {
          namespace: namespace.clone(),
          key: key.clone(),
          expected: value.digest().clone()
        },
        StoreOperation::Put {
          namespace: local_namespace.clone(),
          key: local_key.clone(),
          expected: StoreExpectation::Absent,
          value: crate::identity::testing::entry(&reference, &local_namespace, &local_key).unwrap()
        },
        deletion_check,
        deleted_check,
      ]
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
      assert_eq!(commit_calls(&reference), 2);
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
    assert_eq!(intents[0].algorithm(), &SignatureAlgorithmId::ml_dsa_65());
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
    assert_eq!(commit_calls(&reference), 2);
    assert_never_signed_or_deleted(&keys);
  }

  #[tokio::test]
  async fn identity_records_lifecycle_finalize_interrupted_after_apply_loads_singleton_on_reopen() {
    let (reference, factory) = fresh_reference();
    let keys = ScriptedKeys::full();
    let entropy = Arc::new(SequenceEntropy::default());
    let fault_factory = FaultingFactory::new(
      &reference,
      vec![CommitFault::Pass, CommitFault::HangApplied],
    )
    .as_factory();

    let task = tokio::spawn({
      let fault_factory = fault_factory.clone();
      let keys = keys.clone();
      let entropy = entropy.clone();
      async move { open_with(fault_factory, keys, entropy).await }
    });
    // Wait for the singleton, not merely the start of the finalize call.
    for _ in 0..10_000 {
      if stored_local(&reference).is_some() {
        break;
      }
      tokio::task::yield_now().await;
    }
    assert!(stored_local(&reference).is_some());
    assert!(stored_intents(&reference).is_empty());
    assert_eq!(commit_calls(&reference), 2);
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
    assert_eq!(interrupted.handle(), created.handle());

    let context = open_with(factory, keys.clone(), entropy).await.unwrap();
    assert_eq!(context.identity(), &interrupted);
    assert_eq!(
      keys.take_calls(),
      vec![KeyCall::PublicKey(
        created.handle().expose_provider_handle().to_vec()
      )]
    );
    assert_final_state(&reference, &interrupted);
    assert_eq!(commit_calls(&reference), 2);
    assert_never_signed_or_deleted(&keys);
  }

  #[tokio::test]
  async fn identity_records_lifecycle_finalize_not_applied_resumes_intent() {
    for (outcome, expected) in [
      (CommitFault::PureAborted, ErrorKind::Conflict),
      (CommitFault::PureConflict, ErrorKind::Conflict),
      (CommitFault::UnknownNotApplied, ErrorKind::CommitUnknown),
    ] {
      let (reference, factory) = fresh_reference();
      let keys = ScriptedKeys::full();
      let entropy = Arc::new(SequenceEntropy::default());
      let fault = FaultingFactory::new(&reference, vec![CommitFault::Pass, outcome]);
      let error = open_with(fault.as_factory(), keys.clone(), entropy.clone())
        .await
        .unwrap_err();
      assert_eq!(error.kind(), expected);
      if expected == ErrorKind::CommitUnknown {
        assert_eq!(error.context(), "storage commit");
      }
      assert_eq!(fault.committed_ops().len(), 2);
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
      assert_eq!(commit_calls(&reference), 1);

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
      assert_eq!(commit_calls(&reference), 2);
      assert_never_signed_or_deleted(&keys);
    }
  }

  #[tokio::test]
  async fn self_binding_rejection_does_not_reread_or_retry() {
    let (reference, _) = fresh_reference();
    let fault = FaultingFactory::new(&reference, vec![]);
    let entropy = Arc::new(SequenceEntropy::default());
    let context = open_with(fault.as_factory(), ScriptedKeys::full(), entropy.clone())
      .await
      .unwrap();
    let before = commit_calls(&reference);
    for rejection in [CommitFault::PureAborted, CommitFault::PureConflict] {
      fault.push_commit_fault(rejection);
      fault.fail_get_after_next_commit(identity_binding_key(context.identity().node()).unwrap());
      let error = ensure_self_binding(&context, entropy.as_ref())
        .await
        .unwrap_err();
      assert_eq!(error.kind(), ErrorKind::Conflict);
      assert_eq!(commit_calls(&reference), before);
      let next = ensure_self_binding(&context, entropy.as_ref())
        .await
        .unwrap_err();
      assert_eq!(next.kind(), ErrorKind::NotReady);
    }
    ensure_self_binding(&context, entropy.as_ref())
      .await
      .unwrap();
    assert_eq!(commit_calls(&reference), before + 1);
  }

  #[tokio::test]
  async fn identity_records_lifecycle_finalize_unknown_applied_requires_reopen() {
    let (reference, factory) = fresh_reference();
    let keys = ScriptedKeys::full();
    let entropy = Arc::new(SequenceEntropy::default());
    let fault = FaultingFactory::new(
      &reference,
      vec![CommitFault::Pass, CommitFault::UnknownApplied],
    );
    let error = open_with(fault.as_factory(), keys.clone(), entropy.clone())
      .await
      .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::CommitUnknown);
    assert_eq!(error.context(), "storage commit");
    assert_eq!(fault.committed_ops().len(), 2);
    let identity = stored_local(&reference).unwrap();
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
    assert_eq!(commit_calls(&reference), 2);

    let reloaded = open_with(factory, keys.clone(), entropy).await.unwrap();
    assert_eq!(commit_calls(&reference), 2);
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
  async fn identity_records_lifecycle_reconcile_create_unknown_leaves_intent_untouched() {
    let (reference, factory) = fresh_reference();
    let keys = ScriptedKeys::full();
    let entropy = Arc::new(SequenceEntropy::default());
    let fault_factory =
      FaultingFactory::new(&reference, vec![CommitFault::HangApplied]).as_factory();

    let task = tokio::spawn({
      let fault_factory = fault_factory.clone();
      let keys = keys.clone();
      let entropy = entropy.clone();
      async move { open_with(fault_factory, keys, entropy).await }
    });
    for _ in 0..10_000 {
      if !stored_intents(&reference).is_empty() {
        break;
      }
      tokio::task::yield_now().await;
    }
    let intents = stored_intents(&reference);
    assert_eq!(intents.len(), 1);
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
    assert_eq!(stored_intents(&reference), intents);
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
    assert_eq!(commit_calls(&reference), 2);
    assert_never_signed_or_deleted(&keys);
  }

  #[tokio::test]
  async fn identity_records_lifecycle_intent_commit_unknown_stops_before_custody_until_reopen() {
    for (fault, applied) in [
      (CommitFault::UnknownApplied, true),
      (CommitFault::UnknownNotApplied, false),
    ] {
      let (reference, factory) = fresh_reference();
      let keys = ScriptedKeys::full();
      let entropy = Arc::new(SequenceEntropy::default());
      let faulting = FaultingFactory::new(&reference, vec![fault]);
      let error = open_with(faulting.as_factory(), keys.clone(), entropy.clone())
        .await
        .unwrap_err();
      assert_eq!(error.kind(), ErrorKind::CommitUnknown);
      assert_eq!(error.context(), "storage commit");
      assert_eq!(faulting.committed_ops().len(), 1);
      assert!(keys.take_calls().is_empty());
      assert!(stored_local(&reference).is_none());
      assert_eq!(stored_intents(&reference).len(), usize::from(applied));
      assert_eq!(commit_calls(&reference), usize::from(applied));

      let context = open_with(factory, keys.clone(), entropy).await.unwrap();
      let identity = context.identity();
      let mut expected_calls = Vec::new();
      if applied {
        assert_eq!(identity.node(), &node(1));
        assert_eq!(identity.operation(), &operation(2));
        expected_calls.push(KeyCall::ReconcileCreate(operation(2)));
      } else {
        assert_eq!(identity.node(), &node(4));
        assert_eq!(identity.operation(), &operation(5));
      }
      expected_calls.push(KeyCall::Create(
        identity.operation().clone(),
        SignatureAlgorithmId::ml_dsa_65(),
      ));
      expected_calls.push(KeyCall::PublicKey(
        identity.handle().expose_provider_handle().to_vec(),
      ));
      assert_eq!(keys.take_calls(), expected_calls);
      assert_final_state(&reference, identity);
      assert_eq!(commit_calls(&reference), 2);
      assert_never_signed_or_deleted(&keys);
    }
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

  fn valid_intent_bytes(op: KeyOperationId) -> Vec<u8> {
    let (namespace, key) = key_creation_intent_key(&op).unwrap();
    crate::storage::RowEnvelope::seal(
      &namespace,
      &key,
      &StoreRevision::new(Arc::from([1_u8])).unwrap(),
      &crate::LabelSet::new(),
      Arc::from(
        KeyCreationIntent::new(op, node(1), SignatureAlgorithmId::ml_dsa_65())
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
        valid_intent_bytes(operation(2)),
      );
      inject_entry(
        reference,
        key_creation_intent_key(&operation(5)).unwrap(),
        valid_intent_bytes(operation(5)),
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
        valid_intent_bytes(operation(2)),
      );
    })
    .await;

    assert_discovery_corrupt(5, |reference| {
      inject_entry(
        reference,
        key_creation_intent_key(&operation(5)).unwrap(),
        valid_intent_bytes(operation(2)),
      );
    })
    .await;

    assert_discovery_corrupt(6, |reference| {
      inject_entry(
        reference,
        key_creation_intent_key(&operation(2)).unwrap(),
        valid_local_bytes(),
      );
    })
    .await;
  }
}
