//! The default metadata-store-backed ML-DSA-65 key store: the runtime's
//! built-in custody when the caller does not inject a `KeyProvider`.
//!
//! One reserved metadata family (`metadata/v1/key-seed`) holds one seed row per
//! custody operation, in the same store that journals the key-creation
//! and key-deletion intents referring to it. The custody contract maps
//! onto the storage contract directly:
//!
//! - **The row is the evidence.** A seed row exists if and only if the
//!   conditional `Put` that carried it committed; the store's atomic
//!   transactions leave no torn state. A snapshot proves existence once any
//!   in-flight write for the handle has settled.
//! - **First seed wins.** Create commits one `Put { expected: Absent }`; the
//!   conditional expectation is the idempotency primitive, so across retries
//!   and concurrent creators of one operation id exactly one seed ever reaches
//!   durable storage, and every later call resolves to it. A lost race re-reads
//!   the winner, so the row is never overwritten.
//! - **Deletion is a conditional commit.** Delete removes the row by its exact
//!   content digest, so a concurrent change surfaces as a typed conflict that
//!   re-reads and re-decides, never as a stale overwrite.
//!
//! Signing with a cached seed never touches the store: a seed is loaded
//! once per handle into zeroizing memory, and every
//! completed removal evicts the cached key. The durable seed bytes sit
//! next to the metadata they anchor, so custody and metadata share one
//! exclusive lifetime lock, one backup, and one restart story: the
//! provider that can read the identity record can always sign it.

use std::{collections::BTreeMap, fmt, sync::Arc};

use tokio::sync::{Mutex, MutexGuard};
use zeroize::Zeroizing;

use super::{
  SECRET_LEN, created_key, custody_corrupt, fresh_secret, handle_for, operation_from_handle,
  public_key, sign, signature_scheme, validate_delete_pair,
};
use crate::{
  BoxFuture, Digest, Error, KeyCapabilities, KeyCreateState, KeyDeleteState, KeyHandle,
  KeyOperationId, ProviderErrorContext, PublicKey, Result, Signature, SignatureAlgorithmId,
  StoreExpectation, StoreKey, StoreNamespace, StoreOperation, StoreTransaction, StoreValue,
  TransactionId,
  api::SystemEntropy,
  provider::{CommitOutcome, KeyProvider, ReconcileOutcome, Storage},
  storage::{self, families},
};

/// Custodial ML-DSA-65 seed material per custody operation: the default
/// [`MetadataKeyStore`]'s durable artifact, one row per operation id.
/// Swept only by the provider's own deletion flow, never by a domain wipe.
pub(crate) const KEY_SEED_NAMESPACE: &str = "radiata.woooo.tech/metadata/v1/key-seed";

pub(crate) const FAMILIES: &[families::MetadataFamily] = &[families::MetadataFamily::new(
  families::MetadataDomain::Custody,
  KEY_SEED_NAMESPACE,
  families::default_policy(
    families::FamilyContest::GuardedSingleRecord,
    families::FamilyCleanup::ProviderDeletionFlow,
  ),
)];

/// The bounded retry budget per create or delete against unrelated store
/// traffic: every competing commit advances the base revision, so a busy
/// store may conflict a conditional write without any key-level race.
/// Each attempt re-snapshots and re-decides from the row itself.
const COMMIT_ATTEMPTS: usize = 8;

type SeedCache = BTreeMap<Vec<u8>, CachedSeed>;

enum CachedSeed {
  Loaded(Zeroizing<[u8; SECRET_LEN]>),
  /// A cancelled or indeterminate commit can still land. Keep the receipt
  /// coordinates instead of the seed until storage proves the outcome.
  Pending {
    transaction: TransactionId,
    digest: Digest,
  },
}

/// The durable key store over the node's own metadata storage. The
/// `storage` handle is the same one the metadata store commits through,
/// so custody and metadata share one lifetime lock and one crash domain.
pub(crate) struct MetadataKeyStore {
  storage: Arc<dyn Storage>,
  /// Hold the same async guard from snapshot through publication or
  /// removal. No older read or create can refill a deleted seed.
  loaded: Mutex<SeedCache>,
}

impl MetadataKeyStore {
  pub(crate) fn new(storage: Arc<dyn Storage>) -> Self {
    Self {
      storage,
      loaded: Mutex::new(BTreeMap::new()),
    }
  }

  /// The seed-row namespace: the reserved `metadata/v1/key-seed` catalog
  /// family, parsed through the catalog's single conversion point. The tag is
  /// a compile-time constant; a parse failure is a programming error that
  /// fails closed as a typed provider error.
  fn namespace() -> Result<StoreNamespace> {
    families::namespace(KEY_SEED_NAMESPACE)
  }

  /// The row key of one handle: the handle's own bytes, matching the
  /// built-in adapters' discipline (one handle per operation id, named
  /// and validated by it).
  fn row_key(handle: &KeyHandle) -> StoreKey {
    StoreKey::new(handle.expose_provider_handle().into())
  }

  /// Reads one seed row, proving its shape: the row exists only with
  /// exactly `SECRET_LEN` seed bytes, and anything else is custody
  /// corruption that fabricates no key state.
  async fn load_seed(
    &self, handle: &KeyHandle, context: ProviderErrorContext,
  ) -> Result<Option<Zeroizing<[u8; SECRET_LEN]>>> {
    let namespace = Self::namespace()?;
    let snapshot = self.storage.snapshot().await?;
    let Some(value) = snapshot.get(&namespace, &Self::row_key(handle)).await? else {
      return Ok(None);
    };
    drop(snapshot);
    Ok(Some(Self::seed_from_row(&value, context)?))
  }

  /// Decodes one seed row: exactly `SECRET_LEN` seed bytes, anything
  /// else is custody corruption that fabricates no key state.
  fn seed_from_row(
    value: &StoreValue, context: ProviderErrorContext,
  ) -> Result<Zeroizing<[u8; SECRET_LEN]>> {
    let bytes = value.as_bytes();
    if bytes.len() != SECRET_LEN {
      return Err(custody_corrupt(context));
    }
    let mut seed = Zeroizing::new([0_u8; SECRET_LEN]);
    seed.copy_from_slice(bytes);
    Ok(seed)
  }

  /// The loaded seed for one handle: cache first, then the durable row.
  /// The cache entry lives until eviction, so repeat signatures and
  /// public-key reads are pure memory operations.
  async fn secret(
    &self, handle: &KeyHandle, context: ProviderErrorContext,
  ) -> Result<Zeroizing<[u8; SECRET_LEN]>> {
    operation_from_handle(handle)?;
    let Some(mut cache) = self.settled_cache(handle).await? else {
      return Err(Error::provider(
        crate::ProviderErrorKind::CommitUnknown,
        context,
      ));
    };
    if let Some(CachedSeed::Loaded(secret)) = cache.get(handle.expose_provider_handle()) {
      return Ok(secret.clone());
    }
    let Some(secret) = self.load_seed(handle, context).await? else {
      return Err(custody_corrupt(context));
    };
    cache.insert(
      handle.expose_provider_handle().to_vec(),
      CachedSeed::Loaded(secret.clone()),
    );
    Ok(secret)
  }

  /// A snapshot alone cannot order a read after a detached store write.
  /// Resolve it first, leaving the handle pending only while undecided.
  async fn settled_cache(&self, handle: &KeyHandle) -> Result<Option<MutexGuard<'_, SeedCache>>> {
    let mut cache = self.loaded.lock().await;
    let key = handle.expose_provider_handle();
    if let Some(CachedSeed::Pending {
      transaction,
      digest,
    }) = cache.get(key)
    {
      if matches!(
        self.reconcile(transaction, digest).await?,
        CommitOutcome::Unknown { .. }
      ) {
        return Ok(None);
      }
      cache.remove(key);
    }
    Ok(Some(cache))
  }

  async fn reconcile(&self, transaction: &TransactionId, digest: &Digest) -> Result<CommitOutcome> {
    match self.storage.reconcile(transaction, digest).await? {
      ReconcileOutcome::Committed(receipt) => Ok(CommitOutcome::Committed(receipt)),
      ReconcileOutcome::Aborted => Ok(CommitOutcome::Aborted),
      ReconcileOutcome::Unknown => Ok(CommitOutcome::Unknown {
        transaction: transaction.clone(),
        operation_digest: digest.clone(),
      }),
      ReconcileOutcome::DigestConflict => Err(storage::storage_corrupt(
        ProviderErrorContext::StorageReconcile,
      )),
    }
  }

  async fn commit_with_reconcile(
    &self, cache: &mut SeedCache, handle: &KeyHandle, transaction: StoreTransaction,
  ) -> Result<CommitOutcome> {
    let id = transaction.id().clone();
    let digest = transaction.operation_digest().clone();
    let key = handle.expose_provider_handle();
    cache.insert(
      key.to_vec(),
      CachedSeed::Pending {
        transaction: id.clone(),
        digest: digest.clone(),
      },
    );
    let outcome = match self.storage.commit(transaction).await? {
      CommitOutcome::Unknown { .. } => self.reconcile(&id, &digest).await?,
      settled => settled,
    };
    if !matches!(outcome, CommitOutcome::Unknown { .. }) {
      cache.remove(key);
    }
    Ok(outcome)
  }

  /// The create core: prove the row from the snapshot, or mint one seed
  /// and land it under the absent expectation. `Some` is the decided
  /// `KeyCreateState`; `None` means the attempt conflicted and the
  /// caller should re-snapshot.
  async fn create_attempt(
    &self, handle: &KeyHandle, algorithm: &SignatureAlgorithmId,
  ) -> Result<Option<KeyCreateState>> {
    let Some(mut cache) = self.settled_cache(handle).await? else {
      return Ok(Some(KeyCreateState::Unknown));
    };
    let namespace = Self::namespace()?;
    let snapshot = self.storage.snapshot().await?;
    if let Some(value) = snapshot.get(&namespace, &Self::row_key(handle)).await? {
      // The row exists but cannot prove a key: the create state is
      // unknown, and the store fails closed and never overwrites.
      let Some(secret) = Self::seed_from_row(&value, ProviderErrorContext::KeyCreate).ok() else {
        return Ok(Some(KeyCreateState::Unknown));
      };
      return Ok(Some(KeyCreateState::Present(created_key(
        handle,
        algorithm,
        &secret[..],
      )?)));
    }
    let secret = fresh_secret()?;
    let created = created_key(handle, algorithm, &secret[..])?;
    let transaction = StoreTransaction::new(
      TransactionId::generate(&SystemEntropy)?,
      snapshot.revision().clone(),
      vec![StoreOperation::Put {
        namespace,
        key: Self::row_key(handle),
        expected: StoreExpectation::Absent,
        value: StoreValue::new(Arc::from(&secret[..])),
      }],
    )?;
    drop(snapshot);
    match self
      .commit_with_reconcile(&mut cache, handle, transaction)
      .await?
    {
      // This call's seed is durable: warm the cache and report it.
      CommitOutcome::Committed(_) => {
        cache.insert(
          handle.expose_provider_handle().to_vec(),
          CachedSeed::Loaded(secret),
        );
        Ok(Some(KeyCreateState::Present(created)))
      }
      // A proven non-apply leaves nothing durable under the operation:
      // retry with a fresh snapshot (and a fresh seed, since nothing
      // ever reached storage).
      CommitOutcome::Aborted | CommitOutcome::Conflict => Ok(None),
      // create's contract maps an undecided create to Unknown.
      CommitOutcome::Unknown { .. } => Ok(Some(KeyCreateState::Unknown)),
    }
  }
}

impl fmt::Debug for MetadataKeyStore {
  fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
    formatter
      .debug_struct("MetadataKeyStore")
      .finish_non_exhaustive()
  }
}

impl KeyProvider for MetadataKeyStore {
  fn capabilities(&self) -> KeyCapabilities {
    KeyCapabilities::new()
      .signature_algorithm(SignatureAlgorithmId::ml_dsa_65())
      .reconciliation(true)
      .deletion(true)
  }

  fn create<'a>(
    &'a self, operation: &'a KeyOperationId, algorithm: SignatureAlgorithmId,
  ) -> BoxFuture<'a, Result<KeyCreateState>> {
    Box::pin(async move {
      signature_scheme(&algorithm)?;
      let handle = handle_for(operation)?;
      for _ in 0..COMMIT_ATTEMPTS {
        if let Some(decided) = self.create_attempt(&handle, &algorithm).await? {
          return Ok(decided);
        }
      }
      Err(Error::conflict("key seed create"))
    })
  }

  fn reconcile_create<'a>(
    &'a self, operation: &'a KeyOperationId,
  ) -> BoxFuture<'a, Result<KeyCreateState>> {
    Box::pin(async move {
      let handle = handle_for(operation)?;
      let Some(_cache) = self.settled_cache(&handle).await? else {
        return Ok(KeyCreateState::Unknown);
      };
      let namespace = Self::namespace()?;
      let snapshot = self.storage.snapshot().await?;
      let row = snapshot.get(&namespace, &Self::row_key(&handle)).await?;
      drop(snapshot);
      match row {
        // The store's atomic transactions leave no torn state; an
        // undecodable row is foreign corruption that proves nothing,
        // so the state is unknown: fail closed, never overwrite.
        Some(value) => match Self::seed_from_row(&value, ProviderErrorContext::KeyReconcile) {
          Ok(secret) => Ok(KeyCreateState::Present(created_key(
            &handle,
            &SignatureAlgorithmId::ml_dsa_65(),
            &secret[..],
          )?)),
          Err(_) => Ok(KeyCreateState::Unknown),
        },
        // An absent row provably never received a seed under this
        // operation, so the caller may create it.
        None => Ok(KeyCreateState::Absent),
      }
    })
  }

  fn public_key<'a>(&'a self, handle: &'a KeyHandle) -> BoxFuture<'a, Result<PublicKey>> {
    Box::pin(async move {
      let secret = self
        .secret(handle, ProviderErrorContext::KeyPublicKey)
        .await?;
      public_key(&SignatureAlgorithmId::ml_dsa_65(), &secret[..])
    })
  }

  fn sign<'a>(
    &'a self, handle: &'a KeyHandle, message: &'a [u8],
  ) -> BoxFuture<'a, Result<Signature>> {
    Box::pin(async move {
      let secret = self.secret(handle, ProviderErrorContext::KeySign).await?;
      sign(&SignatureAlgorithmId::ml_dsa_65(), &secret[..], message)
    })
  }

  fn delete<'a>(
    &'a self, operation: &'a KeyOperationId, handle: &'a KeyHandle,
  ) -> BoxFuture<'a, Result<KeyDeleteState>> {
    Box::pin(async move {
      validate_delete_pair(operation, handle)?;
      let Some(mut cache) = self.settled_cache(handle).await? else {
        return Ok(KeyDeleteState::Unknown);
      };
      for _ in 0..COMMIT_ATTEMPTS {
        let namespace = Self::namespace()?;
        let snapshot = self.storage.snapshot().await?;
        let Some(value) = snapshot.get(&namespace, &Self::row_key(handle)).await? else {
          cache.remove(handle.expose_provider_handle());
          return Ok(KeyDeleteState::Absent);
        };
        let expected = value.digest().clone();
        let base_revision = snapshot.revision().clone();
        drop(snapshot);
        let transaction = StoreTransaction::new(
          TransactionId::generate(&SystemEntropy)?,
          base_revision,
          vec![StoreOperation::Delete {
            namespace,
            key: Self::row_key(handle),
            expected,
          }],
        )?;
        match self
          .commit_with_reconcile(&mut cache, handle, transaction)
          .await?
        {
          CommitOutcome::Committed(_) => return Ok(KeyDeleteState::Present),
          CommitOutcome::Aborted | CommitOutcome::Conflict => {}
          // delete's contract maps an undecided removal to Unknown.
          CommitOutcome::Unknown { .. } => return Ok(KeyDeleteState::Unknown),
        }
      }
      Err(Error::conflict("key seed delete"))
    })
  }

  fn reconcile_delete<'a>(
    &'a self, operation: &'a KeyOperationId, handle: &'a KeyHandle,
  ) -> BoxFuture<'a, Result<KeyDeleteState>> {
    Box::pin(async move {
      validate_delete_pair(operation, handle)?;
      let Some(mut cache) = self.settled_cache(handle).await? else {
        return Ok(KeyDeleteState::Unknown);
      };
      let namespace = Self::namespace()?;
      let snapshot = self.storage.snapshot().await?;
      match snapshot.get(&namespace, &Self::row_key(handle)).await? {
        // The row survived: the removal did not land and the caller may
        // re-issue it.
        Some(_) => Ok(KeyDeleteState::Present),
        None => {
          cache.remove(handle.expose_provider_handle());
          Ok(KeyDeleteState::Absent)
        }
      }
    })
  }
}

#[cfg(test)]
mod tests {
  use std::sync::Arc;

  use super::*;
  use crate::{
    KeyCreateState, KeyDeleteState, StoreExpectation, StoreOperation, StoreRequirements,
    StoreValue,
    identity::testing::{CommitFault, FaultingFactory},
    provider::{StorageFactory, StoreSnapshot},
    storage::contract::{ReferenceFactory, required_capabilities},
  };

  fn operation(tag: u128) -> KeyOperationId {
    KeyOperationId::parse(&format!("keyop-{tag:021}")).unwrap()
  }

  async fn fresh_storage() -> Arc<dyn Storage> {
    let reference = Arc::new(ReferenceFactory::new(required_capabilities()));
    let factory: Arc<dyn StorageFactory> = reference;
    factory
      .open(StoreRequirements::metadata())
      .await
      .unwrap()
      .into()
  }

  async fn store() -> MetadataKeyStore {
    MetadataKeyStore::new(fresh_storage().await)
  }

  trait TestCreate {
    fn create_key<'a>(
      &'a self, operation: &'a KeyOperationId,
    ) -> crate::BoxFuture<'a, crate::Result<KeyCreateState>>;
  }

  impl TestCreate for MetadataKeyStore {
    fn create_key<'a>(
      &'a self, operation: &'a KeyOperationId,
    ) -> crate::BoxFuture<'a, crate::Result<KeyCreateState>> {
      self.create(operation, SignatureAlgorithmId::ml_dsa_65())
    }
  }

  /// Pause the first cold read after it selected a snapshot. Subsequent
  /// snapshots (including deletion) are immediately ready.
  #[derive(Debug)]
  struct SlowFirstSnapshot {
    storage: Arc<dyn Storage>,
    first: std::sync::atomic::AtomicBool,
  }

  impl Storage for SlowFirstSnapshot {
    fn capabilities(&self) -> crate::StoreCapabilities {
      self.storage.capabilities()
    }

    fn snapshot(&self) -> BoxFuture<'_, Result<Box<dyn StoreSnapshot>>> {
      Box::pin(async move {
        let snapshot = self.storage.snapshot().await?;
        if self.first.swap(false, std::sync::atomic::Ordering::Relaxed) {
          tokio::task::yield_now().await;
        }
        Ok(snapshot)
      })
    }

    fn commit(&self, transaction: StoreTransaction) -> BoxFuture<'_, Result<CommitOutcome>> {
      self.storage.commit(transaction)
    }

    fn reconcile<'a>(
      &'a self, transaction: &'a TransactionId, digest: &'a Digest,
    ) -> BoxFuture<'a, Result<ReconcileOutcome>> {
      self.storage.reconcile(transaction, digest)
    }

    fn flush(&self) -> BoxFuture<'_, Result<()>> {
      self.storage.flush()
    }
  }

  #[tokio::test]
  async fn cold_public_key_read_cannot_publish_after_delete() {
    let storage = fresh_storage().await;
    let op = operation(9);
    let KeyCreateState::Present(created) = MetadataKeyStore::new(storage.clone())
      .create_key(&op)
      .await
      .unwrap()
    else {
      panic!("missing key")
    };
    let keys = MetadataKeyStore::new(Arc::new(SlowFirstSnapshot {
      storage,
      first: true.into(),
    }));
    let handle = created.handle();
    let mut read = keys.public_key(handle);
    assert!(futures_util::poll!(&mut read).is_pending());
    let mut deletion = keys.delete(&op, handle);
    assert!(futures_util::poll!(&mut deletion).is_pending());
    assert_eq!(read.await.unwrap(), *created.public_key());
    assert_eq!(deletion.await.unwrap(), KeyDeleteState::Present);
    assert!(keys.sign(handle, b"after deletion").await.is_err());
    assert!(keys.public_key(handle).await.is_err());
  }

  async fn faulting_store(
    script: Vec<CommitFault>, outcomes: Vec<ReconcileOutcome>,
  ) -> MetadataKeyStore {
    let reference = Arc::new(ReferenceFactory::new(required_capabilities()));
    let factory = FaultingFactory::new(&reference, script);
    for outcome in outcomes {
      factory.push_reconcile_fault(outcome);
    }
    MetadataKeyStore::new(
      factory
        .open(StoreRequirements::metadata())
        .await
        .unwrap()
        .into(),
    )
  }

  #[tokio::test]
  async fn undecided_commits_remain_unknown_until_storage_proves_the_outcome() {
    let keys = faulting_store(
      vec![CommitFault::UnknownApplied],
      vec![ReconcileOutcome::Unknown],
    )
    .await;
    let op = operation(10);
    assert_eq!(keys.create_key(&op).await.unwrap(), KeyCreateState::Unknown);
    assert!(matches!(
      keys.reconcile_create(&op).await.unwrap(),
      KeyCreateState::Present(_)
    ));

    let keys = faulting_store(
      vec![CommitFault::Pass, CommitFault::UnknownApplied],
      vec![ReconcileOutcome::Unknown; 2],
    )
    .await;
    let KeyCreateState::Present(created) = keys.create_key(&op).await.unwrap() else {
      panic!("missing key")
    };
    let handle = created.handle();
    assert_eq!(
      keys.delete(&op, handle).await.unwrap(),
      KeyDeleteState::Unknown
    );
    assert_eq!(
      keys.public_key(handle).await.unwrap_err().kind(),
      crate::ErrorKind::CommitUnknown
    );
    assert_eq!(
      keys.reconcile_delete(&op, handle).await.unwrap(),
      KeyDeleteState::Absent
    );
    assert!(keys.sign(handle, b"deleted").await.is_err());

    let keys = faulting_store(
      vec![CommitFault::Pass, CommitFault::UnknownNotApplied],
      vec![ReconcileOutcome::Unknown; 2],
    )
    .await;
    let KeyCreateState::Present(created) = keys.create_key(&op).await.unwrap() else {
      panic!("missing key")
    };
    let handle = created.handle();
    assert_eq!(
      keys.delete(&op, handle).await.unwrap(),
      KeyDeleteState::Unknown
    );
    assert_eq!(
      keys.reconcile_delete(&op, handle).await.unwrap(),
      KeyDeleteState::Unknown
    );
    assert_eq!(
      keys.public_key(handle).await.unwrap(),
      *created.public_key()
    );
  }

  #[tokio::test]
  async fn contradictory_receipt_is_corruption_not_unknown() {
    let op = operation(13);
    let keys = faulting_store(
      vec![CommitFault::UnknownNotApplied],
      vec![ReconcileOutcome::DigestConflict],
    )
    .await;
    assert_eq!(
      keys.create_key(&op).await.unwrap_err().kind(),
      crate::ErrorKind::StorageCorrupt
    );
  }

  #[tokio::test]
  async fn cancelled_delete_cannot_retain_a_cached_seed() {
    let keys = faulting_store(vec![CommitFault::Pass, CommitFault::HangApplied], vec![]).await;
    let op = operation(11);
    let KeyCreateState::Present(created) = keys.create_key(&op).await.unwrap() else {
      panic!("missing key")
    };
    let handle = created.handle();
    let mut deletion = keys.delete(&op, handle);
    assert!(futures_util::poll!(&mut deletion).is_pending());
    drop(deletion);
    assert!(keys.public_key(handle).await.is_err());
    assert_eq!(
      keys.reconcile_delete(&op, handle).await.unwrap(),
      KeyDeleteState::Absent
    );
  }

  #[tokio::test]
  async fn rejected_deletes_leave_a_live_key_available() {
    let mut script = vec![CommitFault::Pass];
    script.extend(
      [CommitFault::PureConflict, CommitFault::PureAborted]
        .into_iter()
        .cycle()
        .take(COMMIT_ATTEMPTS),
    );
    let keys = faulting_store(script, vec![]).await;
    let op = operation(12);
    let KeyCreateState::Present(created) = keys.create_key(&op).await.unwrap() else {
      panic!("missing key")
    };
    assert_eq!(
      keys.delete(&op, created.handle()).await.unwrap_err().kind(),
      crate::ErrorKind::Conflict
    );
    assert_eq!(
      keys.public_key(created.handle()).await.unwrap(),
      *created.public_key()
    );
  }

  /// Creates the same operation twice and through the reconcile path:
  /// one durable seed wins, and every later answer resolves to it.
  #[tokio::test]
  async fn create_is_idempotent_per_operation_id() {
    let keys = store().await;
    let op = operation(1);
    let first = match keys.create_key(&op).await.unwrap() {
      KeyCreateState::Present(created) => created,
      other => panic!("expected Present, got {other:?}"),
    };
    let second = match keys.create_key(&op).await.unwrap() {
      KeyCreateState::Present(created) => created,
      other => panic!("expected Present, got {other:?}"),
    };
    assert_eq!(first, second);
    assert_eq!(
      keys.reconcile_create(&op).await.unwrap(),
      KeyCreateState::Present(first)
    );
    // A different operation id proves absent: nothing was ever stored.
    assert_eq!(
      keys.reconcile_create(&operation(2)).await.unwrap(),
      KeyCreateState::Absent
    );
  }

  /// A concurrent creator that won the race keeps its seed: the losing
  /// create reports the winner's key and leaves the row untouched.
  #[tokio::test]
  async fn lost_create_race_resolves_to_the_winner() {
    let storage = fresh_storage().await;
    let keys = MetadataKeyStore::new(Arc::clone(&storage));
    let op = operation(3);
    // The winner lands a seed out-of-band (any other creator).
    let winner = {
      let rival = MetadataKeyStore::new(storage);
      match rival.create_key(&op).await.unwrap() {
        KeyCreateState::Present(created) => created,
        other => panic!("expected Present, got {other:?}"),
      }
    };
    match keys.create_key(&op).await.unwrap() {
      KeyCreateState::Present(created) => assert_eq!(created, winner),
      other => panic!("expected Present, got {other:?}"),
    }
  }

  /// Delete follows the tri-state contract: absent deletion is a no-op,
  /// present deletion reports Present, and reconcile reads the durable
  /// evidence. A deleted key refuses to sign or expose a public key.
  #[tokio::test]
  async fn delete_follows_the_tri_state_contract() {
    let keys = store().await;
    let op = operation(4);
    let handle = match keys.create_key(&op).await.unwrap() {
      KeyCreateState::Present(created) => created.handle().clone(),
      other => panic!("expected Present, got {other:?}"),
    };
    // Reconcile before any deletion: the removal did not land.
    assert_eq!(
      keys.reconcile_delete(&op, &handle).await.unwrap(),
      KeyDeleteState::Present
    );
    assert_eq!(
      keys.delete(&op, &handle).await.unwrap(),
      KeyDeleteState::Present
    );
    assert_eq!(
      keys.reconcile_delete(&op, &handle).await.unwrap(),
      KeyDeleteState::Absent
    );
    // Deleting again is a proven no-op.
    assert_eq!(
      keys.delete(&op, &handle).await.unwrap(),
      KeyDeleteState::Absent
    );
    // The cached signing key is evicted: every later use fails closed.
    assert!(keys.sign(&handle, b"message").await.is_err());
    assert!(keys.public_key(&handle).await.is_err());
  }

  /// The same storage reopened through a fresh store signs with the same
  /// identity: custody follows the metadata, not the process.
  #[tokio::test]
  async fn signatures_survive_a_store_reopen() {
    let storage = fresh_storage().await;
    let op = operation(5);
    let created = match MetadataKeyStore::new(Arc::clone(&storage))
      .create_key(&op)
      .await
      .unwrap()
    {
      KeyCreateState::Present(created) => created,
      other => panic!("expected Present, got {other:?}"),
    };
    let reopened = MetadataKeyStore::new(storage);
    assert_eq!(
      reopened.public_key(created.handle()).await.unwrap(),
      *created.public_key()
    );
    let signature = reopened.sign(created.handle(), b"message").await.unwrap();
    crate::CryptoRegistry::builtin()
      .signature_scheme(&SignatureAlgorithmId::ml_dsa_65())
      .unwrap()
      .verify(created.public_key(), b"message", &signature)
      .unwrap();
  }

  /// A handle issued by another provider is a caller error, never a
  /// lookup; a delete against a mismatched operation id never lands.
  #[tokio::test]
  async fn foreign_handles_are_caller_errors() {
    let keys = store().await;
    let foreign = KeyHandle::from_provider_bytes(Arc::from(b"not-a-keyop".as_slice())).unwrap();
    assert!(keys.public_key(&foreign).await.is_err());
    assert!(keys.sign(&foreign, b"message").await.is_err());
    let op = operation(6);
    let handle = match keys.create_key(&op).await.unwrap() {
      KeyCreateState::Present(created) => created.handle().clone(),
      other => panic!("expected Present, got {other:?}"),
    };
    assert_eq!(
      keys
        .delete(&operation(7), &handle)
        .await
        .unwrap_err()
        .kind(),
      crate::ErrorKind::InvalidInput
    );
  }

  /// A row that does not parse as a seed fabricates no key state: the
  /// load fails closed as custody corruption.
  #[tokio::test]
  async fn unparseable_seed_rows_fail_closed() {
    let storage = fresh_storage().await;
    let keys = MetadataKeyStore::new(Arc::clone(&storage));
    let op = operation(8);
    let handle = handle_for(&op).unwrap();
    let namespace = MetadataKeyStore::namespace().unwrap();
    let snapshot = storage.snapshot().await.unwrap();
    let revision = snapshot.revision().clone();
    drop(snapshot);
    let transaction = StoreTransaction::new(
      crate::TransactionId::generate(&SystemEntropy).unwrap(),
      revision,
      vec![StoreOperation::Put {
        namespace,
        key: MetadataKeyStore::row_key(&handle),
        expected: StoreExpectation::Absent,
        value: StoreValue::new(Arc::from(&b"short"[..])),
      }],
    )
    .unwrap();
    match storage.commit(transaction).await.unwrap() {
      CommitOutcome::Committed(_) => {}
      other => panic!("expected Committed, got {other:?}"),
    }
    // Reconcile reports Unknown: the row exists but proves no key, and
    // reads fail closed.
    assert!(matches!(
      keys.reconcile_create(&op).await.unwrap(),
      KeyCreateState::Unknown
    ));
    assert!(matches!(
      keys.create_key(&op).await.unwrap(),
      KeyCreateState::Unknown
    ));
    assert!(keys.public_key(&handle).await.is_err());
    // Deletion still lands: the row is removable by digest.
    assert_eq!(
      keys.delete(&op, &handle).await.unwrap(),
      KeyDeleteState::Present
    );
  }
}
