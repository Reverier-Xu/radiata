use std::{fmt, sync::Arc};

use sha2::{Digest as ShaDigest, Sha256};

use crate::{
  BoxFuture, Digest, Error, ProviderErrorContext, ProviderErrorKind, PublicKey, QualifiedTag,
  Result, Signature, SignatureAlgorithmId, TransactionId,
  identity::id::{Id, IdFamily, IdGenerator, Sealed},
};

const STORE_VALUE_DOMAIN: &str = "radiata/store-value/v1";
const STORE_TRANSACTION_DOMAIN: &str = "radiata/store-transaction/v1";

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
  reconciliation: bool,
  exclusive_lifetime_lock: bool,
}

impl StoreRequirements {
  pub(crate) const fn metadata() -> Self {
    Self {
      required_durability: DurabilityLevel::OsCrashDurable,
      conditional_batch: true,
      ordered_scan: true,
      reconciliation: true,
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

  pub fn requires_reconciliation(&self) -> bool {
    self.reconciliation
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
  reconciliation: bool,
  exclusive_lifetime_lock: bool,
}

impl StoreCapabilities {
  pub fn new(durability: DurabilityLevel) -> Self {
    Self {
      durability,
      conditional_batch: false,
      ordered_scan: false,
      reconciliation: false,
      exclusive_lifetime_lock: false,
    }
  }

  /// The complete metadata capability set every built-in backend
  /// advertises: conditional batches, ordered scans, reconciliation, and
  /// the exclusive lifetime lock, at the caller's durability level. One
  /// named constructor so a newly required capability extends a single
  /// chain.
  pub fn full_metadata(durability: DurabilityLevel) -> Self {
    Self::new(durability)
      .conditional_batch(true)
      .ordered_scan(true)
      .reconciliation(true)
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

  pub fn reconciliation(mut self, supported: bool) -> Self {
    self.reconciliation = supported;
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

  pub fn has_reconciliation(&self) -> bool {
    self.reconciliation
  }

  pub fn has_exclusive_lifetime_lock(&self) -> bool {
    self.exclusive_lifetime_lock
  }

  /// Checks the minimum durability and every required metadata capability.
  pub const fn satisfies(&self, requirements: &StoreRequirements) -> bool {
    durability_satisfies(self.durability, requirements.required_durability)
      && (!requirements.conditional_batch || self.conditional_batch)
      && (!requirements.ordered_scan || self.ordered_scan)
      && (!requirements.reconciliation || self.reconciliation)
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
  ForgetReceipt {
    transaction: TransactionId,
    expected_operation_digest: Digest,
  },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StoreTransaction {
  id: TransactionId,
  operation_digest: Digest,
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

    let operations: Arc<[StoreOperation]> = operations.into();
    let operation_digest = digest_store_operations(&base_revision, &operations);
    Ok(Self {
      id,
      operation_digest,
      base_revision,
      operations,
    })
  }

  pub fn id(&self) -> &TransactionId {
    &self.id
  }

  pub fn operation_digest(&self) -> &Digest {
    &self.operation_digest
  }

  pub fn computed_operation_digest(&self) -> Digest {
    digest_store_operations(&self.base_revision, &self.operations)
  }

  pub fn base_revision(&self) -> &StoreRevision {
    &self.base_revision
  }

  pub fn operations(&self) -> &[StoreOperation] {
    &self.operations
  }
}

#[derive(Eq, Ord, PartialEq, PartialOrd)]
enum StoreOperationIdentity<'a> {
  Key(&'a StoreNamespace, &'a StoreKey),
  Receipt(&'a TransactionId),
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
      | StoreOperation::Delete { namespace, key, .. } => {
        StoreOperationIdentity::Key(namespace, key)
      }
      StoreOperation::ForgetReceipt { transaction, .. } => {
        StoreOperationIdentity::Receipt(transaction)
      }
    });
  }
  identities.sort_unstable();
  if identities.windows(2).any(|pair| pair[0] == pair[1]) {
    return Err(Error::invalid_input("storage transaction operations"));
  }
  Ok(())
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CommitReceipt {
  transaction: TransactionId,
  operation_digest: Digest,
  committed_revision: StoreRevision,
}

impl CommitReceipt {
  pub fn new(
    transaction: TransactionId, operation_digest: Digest, committed_revision: StoreRevision,
  ) -> Self {
    Self {
      transaction,
      operation_digest,
      committed_revision,
    }
  }

  pub fn transaction(&self) -> &TransactionId {
    &self.transaction
  }

  pub fn operation_digest(&self) -> &Digest {
    &self.operation_digest
  }

  pub fn committed_revision(&self) -> &StoreRevision {
    &self.committed_revision
  }
}

#[non_exhaustive]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CommitOutcome {
  Committed(CommitReceipt),
  Aborted,
  Conflict,
  Unknown {
    transaction: TransactionId,
    operation_digest: Digest,
  },
}

/// Classifies one conditional [`CommitOutcome`] into the shared verdict:
/// a commit passes its receipt through, a lost exact-version race or a
/// proven abort surfaces as the caller's typed conflict, and an unknown
/// outcome fails closed with the commit-unknown error (the store stays
/// frozen until reconciliation). One source for every plain
/// commit-site mapping so the error contexts cannot drift per lane;
/// sites with post-conflict classification (such as idempotent replays)
/// keep their own match arms.
pub(crate) fn commit_verdict(
  outcome: CommitOutcome, conflict: &'static str,
) -> Result<CommitReceipt> {
  match outcome {
    CommitOutcome::Committed(receipt) => Ok(receipt),
    CommitOutcome::Conflict | CommitOutcome::Aborted => Err(Error::conflict(conflict)),
    CommitOutcome::Unknown { .. } => Err(Error::provider(
      ProviderErrorKind::CommitUnknown,
      ProviderErrorContext::StorageCommit,
    )),
  }
}

#[non_exhaustive]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ReconcileOutcome {
  Committed(CommitReceipt),
  Aborted,
  DigestConflict,
  Unknown,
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
  /// revision within 64 KiB: recovery records can embed both a complete
  /// identity and a revision. The metadata store rejects oversized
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
  fn open<'a>(&'a self, requirements: StoreRequirements)
  -> BoxFuture<'a, Result<Box<dyn Storage>>>;
}

/// The conditionally-transactional key-value storage contract.
///
/// One store owns a single key space of ([`StoreNamespace`],
/// [`StoreKey`]) records plus the receipts of the transactions that
/// changed them. Every adapter must provide the same observable
/// behavior at the five contract points:
///
/// - **Commit ordering.** [`Storage::commit`] evaluates one prepared
///   transaction against the committing state in a fixed order, and the first
///   failing check wins without applying anything: the receipt replay first (a
///   transaction id that already carries a receipt returns
///   [`CommitOutcome::Committed`] when the prepared operation digest matches
///   (the idempotent replay) and [`CommitOutcome::Conflict`] otherwise), then
///   the base-revision check ([`CommitOutcome::Conflict`] for a transaction
///   prepared on any revision but the current one), then every operation's
///   conditional expectation including `ForgetReceipt`'s digest expectation
///   ([`CommitOutcome::Conflict`] on the first miss). Only then do the changes
///   apply atomically, the revision advances by exactly one, and the receipt
///   persists under the transaction's own identity. While that receipt is
///   retained, a retry of the same id and digest replays to the same receipt.
/// - **Unknown outcomes.** An adapter that cannot decide whether a commit
///   applied (a crash or an indeterminate backend answer) must return
///   [`CommitOutcome::Unknown`] carrying the exact transaction identity it was
///   handed (the original id and operation digest) and leave classification to
///   [`Storage::reconcile`].
/// - **Snapshot immutability.** [`Storage::snapshot`] observes exactly one
///   revision; later commits never mutate an outstanding snapshot, so a
///   decision made on it stays authoritative until the caller's own commit
///   lands.
/// - **Positioned scans.** [`StoreSnapshot::scan_from`] is the read-side seek
///   primitive: `Some(from)` starts at the first key strictly greater than
///   `from` in the exact [`StoreSnapshot::scan`] order (a keyset continuation
///   cursor is the last key already seen), `None` equals a plain scan, and a
///   `from` past the namespace or prefix end is an empty scan, never an error.
/// - **Reconciliation.** [`Storage::reconcile`] classifies a past transaction
///   exactly three ways: [`ReconcileOutcome::Committed`] when a receipt exists
///   for the id with the exact digest, [`ReconcileOutcome::DigestConflict`]
///   when the id exists with a different digest, and
///   [`ReconcileOutcome::Aborted`] when no receipt exists. After
///   [`StoreOperation::ForgetReceipt`], even a committed transaction can return
///   `Aborted`. Receipt absence alone does not prove the transaction never
///   applied or that retrying it is safe.
pub trait Storage: fmt::Debug + Send + Sync + 'static {
  fn capabilities(&self) -> StoreCapabilities;

  fn snapshot<'a>(&'a self) -> BoxFuture<'a, Result<Box<dyn StoreSnapshot>>>;

  /// Atomically applies one prepared conditional transaction in the
  /// contract order documented on [`Storage`]: receipt replay, base
  /// revision, conditional expectations, then the atomic change
  /// application with the single revision bump and receipt persistence.
  fn commit<'a>(&'a self, transaction: StoreTransaction) -> BoxFuture<'a, Result<CommitOutcome>>;

  fn reconcile<'a>(
    &'a self, transaction: &'a TransactionId, digest: &'a Digest,
  ) -> BoxFuture<'a, Result<ReconcileOutcome>>;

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
  update_bytes(&mut hasher, value);
  Digest::from_bytes(hasher.finalize().into())
}

/// Evaluates one conditional operation against closure lookups over the
/// committing state: `entry` resolves one record to its content digest
/// (None when absent) and `receipt` resolves one transaction id to its
/// operation digest. This is the single definition behind every storage
/// adapter; the storage-contract reference oracle deliberately keeps its
/// own derivation of the expectation table (see
/// `src/storage/contract/reference.rs`) so the oracle and the
/// adapters cannot drift in lockstep.
///
/// # Storage-author contract
///
/// Public for third-party [`Storage`](crate::extension::Storage)
/// authors: a backend that evaluates conditional operations through this
/// function inherits the exact commit semantics every built-in adapter
/// enforces. The lookups are per-site closures so the caller keeps its
/// own read order and error contexts. The clause set (per
/// [`StoreOperation`]): `Check`/`Put` hold their
/// [`StoreExpectation`] against the entry's content digest, `Delete`
/// holds only over an exactly-matching existing record, and
/// `ForgetReceipt` holds only over a stored receipt carrying the exact
/// operation digest. The result is a pure predicate: it mutates nothing
/// and never observes anything outside the closures.
#[cfg_attr(not(feature = "redb"), allow(dead_code))]
pub fn condition_matches(
  mut entry: impl FnMut(&StoreNamespace, &StoreKey) -> Result<Option<Digest>>,
  mut receipt: impl FnMut(&TransactionId) -> Result<Option<Digest>>, operation: &StoreOperation,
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
    StoreOperation::ForgetReceipt {
      transaction,
      expected_operation_digest,
    } => receipt(transaction)?.is_some_and(|digest| &digest == expected_operation_digest),
  })
}

fn expectation_matches(digest: Option<Digest>, expected: &StoreExpectation) -> bool {
  match (digest, expected) {
    (None, StoreExpectation::Absent) => true,
    (Some(digest), StoreExpectation::Exact(expected)) => &digest == expected,
    _ => false,
  }
}

/// Evaluates the commit precheck in the one pinned order documented on
/// [`Storage`]: receipt replay first (a stored receipt with the same
/// operation digest is the idempotent [`CommitOutcome::Committed`] replay,
/// a different digest is [`CommitOutcome::Conflict`]), then the
/// base-revision check, then every conditional expectation through
/// [`condition_matches`]. `None` means the caller may apply the change;
/// `Some` is the decided outcome. The lookups are per-site closures so
/// every storage adapter keeps its exact read order and error contexts
/// (the reference oracle re-derives this order on its own, see
/// `src/storage/contract/reference.rs`): `receipt` resolves one
/// transaction id to its stored receipt (the replay source and, derived
/// from it, the `ForgetReceipt` digest expectation), `current_revision`
/// resolves the current store revision, and `entry` resolves one record
/// to its content digest.
///
/// # Storage-author contract
///
/// Public for third-party [`Storage`](crate::extension::Storage) authors:
/// a backend that runs this precheck in its own `commit` inherits the
/// exact commit ordering every built-in adapter enforces (receipt
/// replay, base revision, then conditional expectations, in that order,
/// first miss conflicts and nothing applies), and a `Some` outcome must
/// be returned to the caller without applying anything. The function is
/// a pure decision over the closures: it mutates nothing and the apply
/// phase after a `None` remains the backend's own atomic obligation.
#[cfg_attr(not(feature = "redb"), allow(dead_code))]
pub fn commit_precheck(
  transaction: &StoreTransaction,
  mut receipt: impl FnMut(&TransactionId) -> Result<Option<CommitReceipt>>,
  current_revision: impl FnOnce() -> Result<StoreRevision>,
  mut entry: impl FnMut(&StoreNamespace, &StoreKey) -> Result<Option<Digest>>,
) -> Result<Option<CommitOutcome>> {
  if let Some(existing) = receipt(transaction.id())? {
    return Ok(Some(
      if existing.operation_digest() == transaction.operation_digest() {
        CommitOutcome::Committed(existing)
      } else {
        CommitOutcome::Conflict
      },
    ));
  }
  // Development tripwire: the digest is fixed at prepare over private
  // immutable fields; recomputing it here is never a release-time gate.
  debug_assert_eq!(
    transaction.operation_digest(),
    &transaction.computed_operation_digest()
  );
  if transaction.base_revision() != &current_revision()? {
    return Ok(Some(CommitOutcome::Conflict));
  }
  for operation in transaction.operations() {
    let receipt_digest = |forgotten: &TransactionId| {
      receipt(forgotten).map(|stored| stored.map(|receipt| receipt.operation_digest().clone()))
    };
    if !condition_matches(&mut entry, receipt_digest, operation)? {
      return Ok(Some(CommitOutcome::Conflict));
    }
  }
  Ok(None)
}

/// Classifies one stored-receipt lookup into the three-way
/// [`ReconcileOutcome`], the single reconcile verdict behind every
/// storage adapter (the reference oracle keeps its own derivation, see
/// `src/storage/contract/reference.rs`): a receipt carrying the
/// exact digest is [`ReconcileOutcome::Committed`], the same transaction
/// id under a different digest is [`ReconcileOutcome::DigestConflict`],
/// and no receipt is [`ReconcileOutcome::Aborted`]. The lookup itself
/// stays at each call site so every adapter keeps its exact read order
/// and error contexts.
#[cfg_attr(not(feature = "redb"), allow(dead_code))]
pub(crate) fn classify_receipt(
  receipt: Option<CommitReceipt>, digest: &Digest,
) -> ReconcileOutcome {
  match receipt {
    Some(receipt) if receipt.operation_digest() == digest => ReconcileOutcome::Committed(receipt),
    Some(_) => ReconcileOutcome::DigestConflict,
    None => ReconcileOutcome::Aborted,
  }
}

fn digest_store_operations(base_revision: &StoreRevision, operations: &[StoreOperation]) -> Digest {
  let mut hasher = Sha256::new();
  hasher.update(STORE_TRANSACTION_DOMAIN.as_bytes());
  update_bytes(&mut hasher, base_revision.as_bytes());
  update_length(&mut hasher, operations.len());
  for operation in operations {
    match operation {
      StoreOperation::Check {
        namespace,
        key,
        expected,
      } => {
        hasher.update([0]);
        update_namespace_and_key(&mut hasher, namespace, key);
        update_expectation(&mut hasher, expected);
      }
      StoreOperation::Put {
        namespace,
        key,
        expected,
        value,
      } => {
        hasher.update([1]);
        update_namespace_and_key(&mut hasher, namespace, key);
        update_expectation(&mut hasher, expected);
        update_bytes(&mut hasher, value.as_bytes());
      }
      StoreOperation::Delete {
        namespace,
        key,
        expected,
      } => {
        hasher.update([2]);
        update_namespace_and_key(&mut hasher, namespace, key);
        hasher.update(expected.as_bytes());
      }
      StoreOperation::ForgetReceipt {
        transaction,
        expected_operation_digest,
      } => {
        hasher.update([3]);
        update_bytes(&mut hasher, transaction.as_str().as_bytes());
        hasher.update(expected_operation_digest.as_bytes());
      }
    }
  }
  Digest::from_bytes(hasher.finalize().into())
}

fn update_namespace_and_key(hasher: &mut Sha256, namespace: &StoreNamespace, key: &StoreKey) {
  update_bytes(hasher, namespace.as_str().as_bytes());
  update_bytes(hasher, key.as_bytes());
}

fn update_expectation(hasher: &mut Sha256, expectation: &StoreExpectation) {
  match expectation {
    StoreExpectation::Absent => hasher.update([0]),
    StoreExpectation::Exact(digest) => {
      hasher.update([1]);
      hasher.update(digest.as_bytes());
    }
  }
}

fn update_bytes(hasher: &mut Sha256, value: &[u8]) {
  update_length(hasher, value.len());
  hasher.update(value);
}

fn update_length(hasher: &mut Sha256, value: usize) {
  hasher.update((value as u128).to_be_bytes());
}

#[cfg(test)]
mod tests {
  use std::sync::Arc;

  use super::{
    StoreExpectation, StoreKey, StoreNamespace, StoreOperation, StoreRevision, StoreTransaction,
    StoreValue,
  };
  use crate::{Digest, QualifiedTag, TransactionId};

  #[test]
  fn core_store_transaction_digest_is_canonical_and_redacted() {
    let mut transaction = transaction_fixture(1, b"secret-value");
    let computed = transaction.computed_operation_digest();
    transaction.operation_digest = computed.clone();

    assert_eq!(transaction.id().as_str(), "txn-0123456789abcdefghijk");
    assert_eq!(transaction.operation_digest(), &computed);
    assert_eq!(transaction.computed_operation_digest(), computed);
    assert_eq!(transaction.base_revision().as_bytes(), &[1]);
    assert_eq!(transaction.operations().len(), 1);

    let same = transaction_fixture(1, b"secret-value").computed_operation_digest();
    let changed_revision = transaction_fixture(2, b"secret-value").computed_operation_digest();
    let changed_value = transaction_fixture(1, b"other-value").computed_operation_digest();
    assert_eq!(computed, same);
    assert_ne!(computed, changed_revision);
    assert_ne!(computed, changed_value);

    let raw_value_digest = StoreValue::new(Arc::from(b"secret-value".as_slice()))
      .digest()
      .clone();
    assert_ne!(computed, raw_value_digest);

    let debug = format!("{transaction:?}");
    assert!(!debug.contains("secret-key"));
    assert!(!debug.contains("secret-value"));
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
      for second in first + 1..operations.len() {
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

    let receipt = TransactionId::parse("txn-111111111111111111111").unwrap();
    assert!(
      StoreTransaction::new(
        TransactionId::parse("txn-222222222222222222222").unwrap(),
        revision,
        vec![
          StoreOperation::ForgetReceipt {
            transaction: receipt.clone(),
            expected_operation_digest: Digest::from_bytes([1; 32]),
          },
          StoreOperation::ForgetReceipt {
            transaction: receipt,
            expected_operation_digest: Digest::from_bytes([2; 32]),
          },
        ],
      )
      .is_err()
    );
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

  fn transaction_fixture(revision: u8, value: &[u8]) -> StoreTransaction {
    let namespace =
      StoreNamespace::new(QualifiedTag::parse("radiata.woooo.tech/metadata/identity").unwrap());
    let operations = Arc::from([StoreOperation::Put {
      namespace,
      key: StoreKey::new(Arc::from(b"secret-key".as_slice())),
      expected: StoreExpectation::Absent,
      value: StoreValue::new(Arc::from(value)),
    }]);
    StoreTransaction {
      id: TransactionId::parse("txn-0123456789abcdefghijk").unwrap(),
      operation_digest: Digest::from_bytes([0; 32]),
      base_revision: StoreRevision::new(Arc::from([revision])).unwrap(),
      operations,
    }
  }
}
