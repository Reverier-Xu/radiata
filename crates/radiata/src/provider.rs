use std::{fmt, sync::Arc};

use sha2::{Digest as ShaDigest, Sha256};

use crate::{
  BoxFuture, Digest, Error, PublicKey, QualifiedTag, Result, Signature, SignatureAlgorithmId,
  TransactionId,
  identity::id::{Id, IdFamily, IdGenerator, Sealed},
};

const STORE_VALUE_DOMAIN: &str = "radiata/store-value/v1";

pub struct KeyOperationFamily;
impl Sealed for KeyOperationFamily {}
impl IdFamily for KeyOperationFamily {
  const GENERATOR: IdGenerator = IdGenerator::new("KeyOperationId", "keyop", "key operation id");
}
pub type KeyOperationId = Id<KeyOperationFamily>;

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct KeyCapabilities {
  signature_algorithms: Vec<SignatureAlgorithmId>,
  reconciliation: bool,
  deletion: bool,
}

impl KeyCapabilities {
  pub fn new() -> Self {
    Self::default()
  }

  /// Advertises support for one signature algorithm.
  pub fn signature_algorithm(mut self, algorithm: SignatureAlgorithmId) -> Self {
    if !self.signature_algorithms.contains(&algorithm) {
      self.signature_algorithms.push(algorithm);
    }
    self
  }

  /// Advertises support for one signature algorithm when `supported` is true.
  pub fn with_signature_algorithm(self, algorithm: SignatureAlgorithmId, supported: bool) -> Self {
    if supported {
      self.signature_algorithm(algorithm)
    } else {
      self
    }
  }

  pub fn reconciliation(mut self, supported: bool) -> Self {
    self.reconciliation = supported;
    self
  }

  pub fn deletion(mut self, supported: bool) -> Self {
    self.deletion = supported;
    self
  }

  pub fn signature_algorithms(&self) -> &[SignatureAlgorithmId] {
    &self.signature_algorithms
  }

  pub fn has_signature_algorithm(&self, algorithm: &SignatureAlgorithmId) -> bool {
    self.signature_algorithms.contains(algorithm)
  }

  pub fn has_reconciliation(&self) -> bool {
    self.reconciliation
  }

  pub fn has_deletion(&self) -> bool {
    self.deletion
  }
}

/// An opaque, stable identifier for one generation of a provider key.
/// Its bytes must never identify another key, even after deletion or
/// restart. A provider that recycles physical slots must include a durable
/// generation in the handle (or use another unique identifier), not just
/// the slot number.
#[derive(Clone, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct KeyHandle(Arc<[u8]>);

impl KeyHandle {
  /// Wraps nonempty, opaque custody bytes. For node keys the handle,
  /// public key and identity coordinates must fit together in the 64 KiB
  /// local identity record. The provider must ensure generation uniqueness.
  pub fn from_provider_bytes(value: Arc<[u8]>) -> Result<Self> {
    if value.is_empty() {
      return Err(Error::invalid_input("key handle"));
    }
    Ok(Self(value))
  }

  pub fn expose_provider_handle(&self) -> &[u8] {
    &self.0
  }
}

impl fmt::Debug for KeyHandle {
  fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
    formatter.write_str("KeyHandle(..)")
  }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CreatedKey {
  handle: KeyHandle,
  public_key: PublicKey,
}

impl CreatedKey {
  pub fn new(handle: KeyHandle, public_key: PublicKey) -> Self {
    Self { handle, public_key }
  }

  pub fn handle(&self) -> &KeyHandle {
    &self.handle
  }

  pub fn public_key(&self) -> &PublicKey {
    &self.public_key
  }
}

#[non_exhaustive]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum KeyCreateState {
  /// The key exists and its public part is returned.
  Present(CreatedKey),
  /// The key provably does not exist: the caller may create it.
  Absent,
  /// Existence cannot be decided (for example a crashed or torn create
  /// left an unparseable artifact): fail closed, never overwrite.
  Unknown,
}

#[non_exhaustive]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KeyDeleteState {
  /// The key existed and was deleted by this call.
  Present,
  /// The key provably does not exist: deletion is a no-op.
  Absent,
  /// Deletion cannot be decided: fail closed, never assume absence.
  Unknown,
}

/// The customer-side key custody contract.
///
/// Creation, deletion and their reconciliation take an explicit
/// [`KeyOperationId`] and must be idempotent with respect to it:
/// a retried operation resolves to the same durable outcome as the first
/// attempt, whatever crashed in between. If the provider cannot prove
/// `Present` or `Absent`, it must report `Unknown`, because the node's
/// identity survives crashes only if custody is exact:
///
/// - `create` keyed by one operation id must never mint two different secrets
///   across retries: the first secret that reaches durable storage wins, and
///   every later call with the same id returns that same key. The requested
///   signature algorithm is part of the operation: a provider that already
///   holds the operation for a different algorithm fails typed.
/// - `reconcile_create` reports what is on disk without creating: it is how a
///   restarted node resolves an intent whose outcome it never observed.
/// - `delete` removes the key named by the handle; `reconcile_delete` reports
///   whether the removal landed. A returned secret must be destroyed, not
///   archived.
///
/// Callers must use a fresh operation ID for each key generation. Reuse
/// an ID only to retry or reconcile the same operation, never to create
/// again after deletion. The built-in adapters use the ID as the handle
/// and do not keep a second history of retired IDs.
///
/// All handle-based operations must respect the full [`KeyHandle`]. A
/// stale handle must never read, sign with, or delete a later occupant of
/// the same slot. The node retains deletion intents and tombstones as
/// guards against handle reuse. Returning a guarded handle for a replacement
/// fails the identity swap with [`crate::ErrorKind::Conflict`]. Restarting
/// with the same mapping repeats the conflict; it cannot repair the
/// provider's mapping or safely discard the guard.
///
/// Errors mean "this provider cannot answer right now" (io, permission,
/// entropy): the runtime fails the operation closed and the caller
/// retries. They never mean "the key is gone".
pub trait KeyProvider: fmt::Debug + Send + Sync + 'static {
  fn capabilities(&self) -> KeyCapabilities;

  fn create<'a>(
    &'a self, operation: &'a KeyOperationId, algorithm: SignatureAlgorithmId,
  ) -> BoxFuture<'a, Result<KeyCreateState>>;

  fn reconcile_create<'a>(
    &'a self, operation: &'a KeyOperationId,
  ) -> BoxFuture<'a, Result<KeyCreateState>>;

  fn public_key<'a>(&'a self, handle: &'a KeyHandle) -> BoxFuture<'a, Result<PublicKey>>;

  /// Success must return a signature over exactly `message` that verifies
  /// under the public key for `handle`. The issuer may persist the result
  /// directly; report a provider error if signing failed.
  fn sign<'a>(
    &'a self, handle: &'a KeyHandle, message: &'a [u8],
  ) -> BoxFuture<'a, Result<Signature>>;

  fn delete<'a>(
    &'a self, operation: &'a KeyOperationId, handle: &'a KeyHandle,
  ) -> BoxFuture<'a, Result<KeyDeleteState>>;

  fn reconcile_delete<'a>(
    &'a self, operation: &'a KeyOperationId, handle: &'a KeyHandle,
  ) -> BoxFuture<'a, Result<KeyDeleteState>>;
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum DurabilityLevel {
  /// No persistence guarantee after the store and its factory are dropped.
  Ephemeral,
  ProcessCrashAtomic,
  OsCrashDurable,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StoreRequirements {
  required_durability: DurabilityLevel,
  conditional_batch: bool,
  ordered_scan: bool,
  exclusive_lifetime_lock: bool,
}

impl StoreRequirements {
  pub(crate) const fn metadata() -> Self {
    Self {
      required_durability: DurabilityLevel::OsCrashDurable,
      conditional_batch: true,
      ordered_scan: true,
      exclusive_lifetime_lock: true,
    }
  }

  /// Requires the full metadata contract without crash durability.
  pub const fn ephemeral_metadata() -> Self {
    Self {
      required_durability: DurabilityLevel::Ephemeral,
      ..Self::metadata()
    }
  }

  pub fn required_durability(&self) -> DurabilityLevel {
    self.required_durability
  }

  pub fn requires_conditional_batch(&self) -> bool {
    self.conditional_batch
  }

  pub fn requires_ordered_scan(&self) -> bool {
    self.ordered_scan
  }

  pub fn requires_exclusive_lifetime_lock(&self) -> bool {
    self.exclusive_lifetime_lock
  }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StoreCapabilities {
  durability: DurabilityLevel,
  conditional_batch: bool,
  ordered_scan: bool,
  exclusive_lifetime_lock: bool,
}

impl StoreCapabilities {
  pub fn new(durability: DurabilityLevel) -> Self {
    Self {
      durability,
      conditional_batch: false,
      ordered_scan: false,
      exclusive_lifetime_lock: false,
    }
  }

  /// The complete metadata capability set every built-in backend
  /// advertises: conditional batches, ordered scans, and the exclusive
  /// lifetime lock, at the caller's durability level.
  pub fn full_metadata(durability: DurabilityLevel) -> Self {
    Self::new(durability)
      .conditional_batch(true)
      .ordered_scan(true)
      .exclusive_lifetime_lock(true)
  }

  pub fn conditional_batch(mut self, supported: bool) -> Self {
    self.conditional_batch = supported;
    self
  }

  pub fn ordered_scan(mut self, supported: bool) -> Self {
    self.ordered_scan = supported;
    self
  }

  pub fn exclusive_lifetime_lock(mut self, supported: bool) -> Self {
    self.exclusive_lifetime_lock = supported;
    self
  }

  pub fn durability(&self) -> DurabilityLevel {
    self.durability
  }

  pub fn has_conditional_batch(&self) -> bool {
    self.conditional_batch
  }

  pub fn has_ordered_scan(&self) -> bool {
    self.ordered_scan
  }

  pub fn has_exclusive_lifetime_lock(&self) -> bool {
    self.exclusive_lifetime_lock
  }

  /// Checks the minimum durability and every required metadata capability.
  pub const fn satisfies(&self, requirements: &StoreRequirements) -> bool {
    durability_satisfies(self.durability, requirements.required_durability)
      && (!requirements.conditional_batch || self.conditional_batch)
      && (!requirements.ordered_scan || self.ordered_scan)
      && (!requirements.exclusive_lifetime_lock || self.exclusive_lifetime_lock)
  }
}

const fn durability_satisfies(actual: DurabilityLevel, required: DurabilityLevel) -> bool {
  matches!(
    (actual, required),
    (_, DurabilityLevel::Ephemeral)
      | (DurabilityLevel::OsCrashDurable, _)
      | (
        DurabilityLevel::ProcessCrashAtomic,
        DurabilityLevel::ProcessCrashAtomic
      )
  )
}

#[derive(Clone, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct StoreRevision(Arc<[u8]>);

impl StoreRevision {
  pub fn new(value: Arc<[u8]>) -> Result<Self> {
    if value.is_empty() {
      return Err(Error::invalid_input("store revision"));
    }
    Ok(Self(value))
  }

  pub fn as_bytes(&self) -> &[u8] {
    &self.0
  }
}

impl fmt::Debug for StoreRevision {
  fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
    formatter
      .debug_struct("StoreRevision")
      .field("bytes", &self.0.len())
      .finish()
  }
}

#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct StoreNamespace(QualifiedTag);

impl StoreNamespace {
  /// The namespace is a plain wrapper over an already-validated
  /// [`QualifiedTag`]; construction cannot fail and performs no further
  /// validation.
  pub const fn new(value: QualifiedTag) -> Self {
    Self(value)
  }

  pub fn as_str(&self) -> &str {
    self.0.as_str()
  }
}

#[derive(Clone, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct StoreKey(Arc<[u8]>);

impl StoreKey {
  pub fn new(value: Arc<[u8]>) -> Self {
    Self(value)
  }

  pub fn as_bytes(&self) -> &[u8] {
    &self.0
  }
}

impl fmt::Debug for StoreKey {
  fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
    formatter.write_str("StoreKey(..)")
  }
}

#[derive(Clone, Eq, PartialEq)]
pub struct StoreValue {
  value: Arc<[u8]>,
  digest: Digest,
}

impl StoreValue {
  pub fn new(value: Arc<[u8]>) -> Self {
    let digest = digest_store_value(&value);
    Self { value, digest }
  }

  /// Reassembles a value from bytes and a digest that a backend persisted
  /// alongside them, so reads do not recompute the digest. The caller
  /// guarantees the pair is consistent; a backend that persists digests
  /// writes both sides in one atomic transaction and fails closed when a
  /// digest row is missing. Without a digest-persisting backend the only
  /// callers live in that backend's feature build, which is intentionally
  /// allowed.
  #[cfg_attr(not(feature = "redb"), allow(dead_code))]
  pub(crate) fn from_parts(value: Arc<[u8]>, digest: Digest) -> Self {
    Self { value, digest }
  }

  pub fn as_bytes(&self) -> &[u8] {
    &self.value
  }

  pub fn digest(&self) -> &Digest {
    &self.digest
  }
}

impl fmt::Debug for StoreValue {
  fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
    formatter
      .debug_struct("StoreValue")
      .field("bytes", &self.value.len())
      .field("digest", &self.digest)
      .finish()
  }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StoreEntry {
  namespace: StoreNamespace,
  key: StoreKey,
  value: StoreValue,
}

impl StoreEntry {
  pub fn new(namespace: StoreNamespace, key: StoreKey, value: StoreValue) -> Self {
    Self {
      namespace,
      key,
      value,
    }
  }

  pub fn namespace(&self) -> &StoreNamespace {
    &self.namespace
  }

  pub fn key(&self) -> &StoreKey {
    &self.key
  }

  pub fn value(&self) -> &StoreValue {
    &self.value
  }
}

#[non_exhaustive]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum StoreExpectation {
  Absent,
  Exact(Digest),
}

impl StoreExpectation {
  pub(crate) fn from_snapshot_value(value: Option<&StoreValue>) -> Self {
    match value {
      Some(current) => Self::Exact(current.digest().clone()),
      None => Self::Absent,
    }
  }
}

/// Builds the per-key expectation for a conditional write from one
/// snapshot view, so the expectation and the CAS revision handed to
/// `prepare_transaction` cannot disagree (single source for the
/// snapshot-view CAS pattern).
pub(crate) async fn snapshot_expectation(
  snapshot: &dyn StoreSnapshot, namespace: &StoreNamespace, key: &StoreKey,
) -> Result<StoreExpectation> {
  let value = snapshot.get(namespace, key).await?;
  Ok(StoreExpectation::from_snapshot_value(value.as_ref()))
}

#[non_exhaustive]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum StoreOperation {
  Check {
    namespace: StoreNamespace,
    key: StoreKey,
    expected: StoreExpectation,
  },
  Put {
    namespace: StoreNamespace,
    key: StoreKey,
    expected: StoreExpectation,
    value: StoreValue,
  },
  Delete {
    namespace: StoreNamespace,
    key: StoreKey,
    expected: Digest,
  },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StoreTransaction {
  id: TransactionId,
  base_revision: StoreRevision,
  operations: Arc<[StoreOperation]>,
}

impl StoreTransaction {
  pub(crate) fn new(
    id: TransactionId, base_revision: StoreRevision, operations: Vec<StoreOperation>,
  ) -> Result<Self> {
    if operations.is_empty() {
      return Err(Error::invalid_input("storage transaction operations"));
    }
    validate_distinct_operations(&operations)?;

    Ok(Self {
      id,
      base_revision,
      operations: operations.into(),
    })
  }

  /// Identifies this attempt for correlation only. Storage providers must
  /// not reserve this ID or use it to deduplicate commits.
  pub fn id(&self) -> &TransactionId {
    &self.id
  }

  pub fn base_revision(&self) -> &StoreRevision {
    &self.base_revision
  }

  pub fn operations(&self) -> &[StoreOperation] {
    &self.operations
  }
}

fn validate_distinct_operations(operations: &[StoreOperation]) -> Result<()> {
  let mut identities = Vec::new();
  identities
    .try_reserve_exact(operations.len())
    .map_err(|_| Error::resource_exhausted("storage transaction operations"))?;
  for operation in operations {
    identities.push(match operation {
      StoreOperation::Check { namespace, key, .. }
      | StoreOperation::Put { namespace, key, .. }
      | StoreOperation::Delete { namespace, key, .. } => (namespace, key),
    });
  }
  identities.sort_unstable();
  if identities.windows(2).any(|pair| pair[0] == pair[1]) {
    return Err(Error::invalid_input("storage transaction operations"));
  }
  Ok(())
}

#[non_exhaustive]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CommitOutcome {
  /// The entire transaction applied at this new revision.
  Committed(StoreRevision),
  /// The base revision or a conditional expectation failed. Nothing applied.
  Conflict,
  /// The provider proved the transaction did not apply.
  Aborted,
}

/// Maps a failed condition or a proven abort to the caller's typed conflict.
pub(crate) fn commit_verdict(outcome: CommitOutcome, conflict: &'static str) -> Result<()> {
  match outcome {
    CommitOutcome::Committed(_) => Ok(()),
    CommitOutcome::Conflict | CommitOutcome::Aborted => Err(Error::conflict(conflict)),
  }
}

pub trait StoreScan: fmt::Debug + Send {
  fn next<'a>(&'a mut self) -> BoxFuture<'a, Result<Option<StoreEntry>>>;
}

/// Converts one provider [`StoreScan`] into the standard stream view.
///
/// **This is the extension-author surface.** Custom storage providers
/// implement the explicit cursor [`StoreScan::next`]; this bridge adapts
/// it to `Stream<Item = Result<StoreEntry>>` so ecosystem stream
/// combinators compose over provider scans without the crate itself
/// taking a stream-runtime dependency. The crate has zero internal
/// callers by design, and the boundary exists for code outside the crate;
/// an external-driver integration test
/// (`store_scan_stream_is_externally_drivable`) pins the contract: items,
/// order, end-of-scan, and the typed error match an explicit `next()` loop
/// exactly.
pub fn store_scan_stream(
  scan: Box<dyn StoreScan + '_>,
) -> futures_core::stream::BoxStream<'_, Result<StoreEntry>> {
  use futures_util::TryStreamExt;
  Box::pin(
    futures_util::stream::try_unfold(scan, |mut scan| async move {
      scan
        .next()
        .await
        .map(|entry| entry.map(|entry| (entry, scan)))
    })
    .into_stream(),
  )
}

pub trait StoreSnapshot: fmt::Debug + Send + Sync + 'static {
  /// Opaque identifier for this snapshot. Providers must keep every
  /// revision within 64 KiB. The metadata store rejects oversized
  /// tokens with [`crate::ErrorKind::UnsupportedCapability`].
  fn revision(&self) -> &StoreRevision;

  fn get<'a>(
    &'a self, namespace: &'a StoreNamespace, key: &'a StoreKey,
  ) -> BoxFuture<'a, Result<Option<StoreValue>>>;

  fn scan<'a>(
    &'a self, namespace: &'a StoreNamespace, prefix: &'a [u8],
  ) -> BoxFuture<'a, Result<Box<dyn StoreScan + 'a>>>;

  /// Positioned ordered scan (the seek primitive behind keyset-cursor
  /// paging). The full contract, at the same level as the commit-ordering
  /// contract on [`Storage`]:
  ///
  /// - **Ordering identity.** Entries stream in the exact unsigned-byte key
  ///   order and namespace/prefix filter of [`StoreSnapshot::scan`];
  ///   positioning never reorders or refilters.
  /// - **Strict positioning.** `Some(from)` yields the first key *strictly
  ///   greater than* `from` first, the keyset-cursor semantics, where a
  ///   continuation cursor is the last key already seen and the next page
  ///   resumes after it. Positioning is by key order, so `from` need not exist
  ///   in the store.
  /// - **`None` equivalence.** `None` observes exactly [`StoreSnapshot::scan`].
  /// - **Out of bounds is empty.** A `from` at or past the namespace or prefix
  ///   end is an empty scan, never an error.
  /// - **One revision.** The positioned scan observes the same single snapshot
  ///   revision as `get`/`scan` (the snapshot-immutability contract on
  ///   [`Storage`]).
  ///
  /// The default implementation delegates to [`StoreSnapshot::scan`] and
  /// skips the ordered head at or before `from`, which is correct but
  /// linear in the skip distance; backends with native range starts
  /// override it.
  fn scan_from<'a>(
    &'a self, namespace: &'a StoreNamespace, prefix: &'a [u8], from: Option<&'a [u8]>,
  ) -> BoxFuture<'a, Result<Box<dyn StoreScan + 'a>>> {
    let Some(from) = from else {
      return self.scan(namespace, prefix);
    };
    let from = from.to_vec();
    Box::pin(async move {
      let inner = self.scan(namespace, prefix).await?;
      Ok(Box::new(SkippingScan { inner, from }) as Box<dyn StoreScan>)
    })
  }
}

/// The default [`StoreSnapshot::scan_from`] path: the backend scan
/// already streams the namespace's prefix range in key order, so the
/// wrapper drops the ordered head at or before `from` and then passes
/// every strictly-greater entry through untouched.
#[derive(Debug)]
struct SkippingScan<'a> {
  inner: Box<dyn StoreScan + 'a>,
  from: Vec<u8>,
}

impl StoreScan for SkippingScan<'_> {
  fn next<'a>(&'a mut self) -> BoxFuture<'a, Result<Option<StoreEntry>>> {
    Box::pin(async move {
      loop {
        match self.inner.next().await? {
          // The scan is ordered, so this drops exactly the cursor head
          // and stops skipping at the first strictly-greater key.
          Some(entry) if entry.key().as_bytes() <= self.from.as_slice() => {}
          other => return Ok(other),
        }
      }
    })
  }
}

pub trait StorageFactory: fmt::Debug + Send + Sync + 'static {
  /// Metadata requires OS-crash durability by default. Ephemeral factories
  /// must explicitly return [`StoreRequirements::ephemeral_metadata`].
  /// Transparent wrappers should forward this method to the inner factory.
  fn metadata_requirements(&self) -> StoreRequirements {
    StoreRequirements::metadata()
  }

  /// The future borrows the factory; the opened store can outlive it.
  /// While the store owns its exclusive lock, opening it again must
  /// return [`crate::ErrorKind::StorageLocked`]. A later successful open
  /// on this factory observes the committed state and revision, including
  /// for an ephemeral factory that has remained alive.
  fn open<'a>(&'a self, requirements: StoreRequirements)
  -> BoxFuture<'a, Result<Box<dyn Storage>>>;
}

/// The conditionally-transactional key-value storage contract.
///
/// One store owns a single key space of ([`StoreNamespace`], [`StoreKey`])
/// records. Every adapter must provide the following guarantees:
///
/// - **Atomic commit.** In one atomic operation, compare the base revision with
///   the current revision, then check each expectation in order against that
///   same state. The first mismatch returns [`CommitOutcome::Conflict`] without
///   changing anything. On success apply the entire batch, advance the revision
///   exactly once and return [`CommitOutcome::Committed`] with that revision at
///   the advertised durability level. Concurrent commits from the same base
///   revision cannot both succeed.
/// - **Unknown outcomes.** If the provider cannot prove whether a commit
///   applied, return [`Error::provider`] with
///   [`crate::ProviderErrorKind::CommitUnknown`] and
///   [`crate::ProviderErrorContext::StorageCommit`]. All other returned errors,
///   including an explicit [`crate::ProviderErrorKind::Cancelled`], guarantee
///   that nothing applied or can still apply.
/// - **Cancellation and reopen.** Dropping an in-flight commit future without
///   receiving a verdict does not prove rollback. After such a drop or an
///   unknown outcome the node stops writing until reopen. The provider must
///   prevent work from the old instance from landing after reopen. The reopened
///   state must reflect all or none of the batch, including the revision
///   change. Recovery reads authoritative records and outstanding intents; it
///   never infers success or blindly retries a transaction by ID.
/// - **Snapshot immutability.** [`Storage::snapshot`] observes exactly one
///   revision; later commits never mutate an outstanding snapshot.
/// - **Positioned scans.** [`StoreSnapshot::scan_from`] is the read-side seek
///   primitive: `Some(from)` starts at the first key strictly greater than
///   `from` in the exact [`StoreSnapshot::scan`] order (a keyset continuation
///   cursor is the last key already seen), `None` equals a plain scan, and a
///   `from` past the namespace or prefix end is an empty scan, never an error.
pub trait Storage: fmt::Debug + Send + Sync + 'static {
  fn capabilities(&self) -> StoreCapabilities;

  fn snapshot<'a>(&'a self) -> BoxFuture<'a, Result<Box<dyn StoreSnapshot>>>;

  /// Checks and applies one conditional transaction atomically as specified
  /// by [`Storage`], even if the caller drops the future before completion.
  fn commit<'a>(&'a self, transaction: StoreTransaction) -> BoxFuture<'a, Result<CommitOutcome>>;

  /// Flushes every in-flight execution to durability before returning:
  /// implementations must resolve only once no spawned commit or read
  /// execution still holds the backend. The node shutdown
  /// relies on this barrier: the reply returns only after flush
  /// resolves, so reopening the same backend cannot race a landing
  /// execution. The wait is deliberately unbounded: it awaits
  /// durability obligations, not cancellable effects; a caller that
  /// leaks a snapshot handle can hold the barrier open.
  fn flush<'a>(&'a self) -> BoxFuture<'a, Result<()>>;
}

fn digest_store_value(value: &[u8]) -> Digest {
  let mut hasher = Sha256::new();
  hasher.update(STORE_VALUE_DOMAIN.as_bytes());
  hasher.update((value.len() as u128).to_be_bytes());
  hasher.update(value);
  Digest::from_bytes(hasher.finalize().into())
}

/// Tests one operation against the committing state. `entry` returns the
/// record's content digest or `None` when absent. `Check` and `Put` test
/// their [`StoreExpectation`]; `Delete` requires an existing record with
/// the exact expected digest.
#[cfg_attr(not(feature = "redb"), allow(dead_code))]
pub fn condition_matches(
  mut entry: impl FnMut(&StoreNamespace, &StoreKey) -> Result<Option<Digest>>,
  operation: &StoreOperation,
) -> Result<bool> {
  Ok(match operation {
    StoreOperation::Check {
      namespace,
      key,
      expected,
    }
    | StoreOperation::Put {
      namespace,
      key,
      expected,
      ..
    } => expectation_matches(entry(namespace, key)?, expected),
    StoreOperation::Delete {
      namespace,
      key,
      expected,
    } => entry(namespace, key)?.is_some_and(|digest| &digest == expected),
  })
}

fn expectation_matches(digest: Option<Digest>, expected: &StoreExpectation) -> bool {
  match (digest, expected) {
    (None, StoreExpectation::Absent) => true,
    (Some(digest), StoreExpectation::Exact(expected)) => &digest == expected,
    _ => false,
  }
}

/// Checks the base revision before testing each operation in order via
/// [`condition_matches`]. Return a `Some` outcome without applying anything.
/// On `None`, the provider must apply the batch and advance the revision
/// in the same atomic transaction as these checks (see [`Storage`]).
#[cfg_attr(not(feature = "redb"), allow(dead_code))]
pub fn commit_precheck(
  transaction: &StoreTransaction, current_revision: impl FnOnce() -> Result<StoreRevision>,
  mut entry: impl FnMut(&StoreNamespace, &StoreKey) -> Result<Option<Digest>>,
) -> Result<Option<CommitOutcome>> {
  if transaction.base_revision() != &current_revision()? {
    return Ok(Some(CommitOutcome::Conflict));
  }
  for operation in transaction.operations() {
    if !condition_matches(&mut entry, operation)? {
      return Ok(Some(CommitOutcome::Conflict));
    }
  }
  Ok(None)
}

#[cfg(test)]
mod tests {
  use std::sync::Arc;

  use super::{
    CommitOutcome, StoreExpectation, StoreKey, StoreNamespace, StoreOperation, StoreRevision,
    StoreTransaction, StoreValue, commit_precheck,
  };
  use crate::{Digest, QualifiedTag, TransactionId};

  #[test]
  fn core_store_transaction_preserves_value_digest_and_redacts_contents() {
    let transaction = transaction_fixture();
    assert_eq!(transaction.id().as_str(), "txn-0123456789abcdefghijk");
    assert_eq!(transaction.base_revision().as_bytes(), &[1]);
    let [StoreOperation::Put { value, .. }] = transaction.operations() else {
      panic!("expected a single put");
    };
    let same = StoreValue::new(Arc::from(b"secret-value".as_slice()));
    let changed = StoreValue::new(Arc::from(b"other-value".as_slice()));
    assert_eq!(value.digest(), same.digest());
    assert_ne!(value.digest(), changed.digest());

    let debug = format!("{transaction:?}");
    assert!(!debug.contains("secret-key"));
    assert!(!debug.contains("secret-value"));
  }

  #[test]
  fn commit_precheck_checks_revision_before_conditions_on_every_attempt() {
    let transaction = transaction_fixture();
    let current = || Ok(transaction.base_revision().clone());
    assert_eq!(
      commit_precheck(&transaction, current, |_, _| Ok(None)).unwrap(),
      None
    );
    let stale = commit_precheck(
      &transaction,
      || StoreRevision::new(Arc::from([2])),
      |_, _| panic!("a stale base revision must short-circuit entry lookups"),
    );
    assert_eq!(stale.unwrap(), Some(CommitOutcome::Conflict));
    let occupied = commit_precheck(&transaction, current, |_, _| {
      Ok(Some(Digest::from_bytes([1; 32])))
    });
    assert_eq!(occupied.unwrap(), Some(CommitOutcome::Conflict));
  }

  #[test]
  fn core_store_transaction_rejects_duplicate_identities_across_variants() {
    let namespace =
      StoreNamespace::new(QualifiedTag::parse("radiata.woooo.tech/metadata/duplicates").unwrap());
    let key = StoreKey::new(Arc::from(b"same-key".as_slice()));
    let revision = StoreRevision::new(Arc::from([1])).unwrap();
    let operations = [
      StoreOperation::Check {
        namespace: namespace.clone(),
        key: key.clone(),
        expected: StoreExpectation::Absent,
      },
      StoreOperation::Put {
        namespace: namespace.clone(),
        key: key.clone(),
        expected: StoreExpectation::Absent,
        value: StoreValue::new(Arc::from(b"value".as_slice())),
      },
      StoreOperation::Delete {
        namespace,
        key,
        expected: Digest::from_bytes([0; 32]),
      },
    ];
    for first in 0..operations.len() {
      for second in first..operations.len() {
        assert!(
          StoreTransaction::new(
            TransactionId::parse(&format!("txn-{first:010}{second:011}")).unwrap(),
            revision.clone(),
            vec![operations[first].clone(), operations[second].clone()],
          )
          .is_err()
        );
      }
    }
  }

  #[test]
  fn core_store_transaction_accepts_large_unique_operation_set() {
    const OPERATION_COUNT: usize = 16_384;
    let namespace =
      StoreNamespace::new(QualifiedTag::parse("radiata.woooo.tech/metadata/large").unwrap());
    let operations = (0..OPERATION_COUNT)
      .map(|index| StoreOperation::Check {
        namespace: namespace.clone(),
        key: StoreKey::new(Arc::from(index.to_be_bytes())),
        expected: StoreExpectation::Absent,
      })
      .collect();
    let transaction = StoreTransaction::new(
      TransactionId::parse("txn-333333333333333333333").unwrap(),
      StoreRevision::new(Arc::from([1])).unwrap(),
      operations,
    )
    .unwrap();

    assert_eq!(transaction.operations().len(), OPERATION_COUNT);
  }

  fn transaction_fixture() -> StoreTransaction {
    let namespace =
      StoreNamespace::new(QualifiedTag::parse("radiata.woooo.tech/metadata/identity").unwrap());
    StoreTransaction::new(
      TransactionId::parse("txn-0123456789abcdefghijk").unwrap(),
      StoreRevision::new(Arc::from([1])).unwrap(),
      vec![StoreOperation::Put {
        namespace,
        key: StoreKey::new(Arc::from(b"secret-key".as_slice())),
        expected: StoreExpectation::Absent,
        value: StoreValue::new(Arc::from(b"secret-value".as_slice())),
      }],
    )
    .unwrap()
  }
}
