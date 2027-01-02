//! The redb production storage adapter implementing the backend-neutral
//! storage SPI.
//!
//! Logical layout: one `&[u8] -> &[u8]` entries table keyed by
//! `namespace-tag ++ 0x00 ++ key`, its value-digest sidecar, and a meta
//! table holding the strictly increasing generation counter as the store
//! revision. Each commit persists all three atomically with
//! `Durability::Immediate`. Read transactions are immutable snapshots;
//! scans stream one ordered redb range without materializing the namespace.
//!
//! The database file may host key custody: the default key store persists
//! raw ML-DSA-65 seed rows into the same metadata store that journals the
//! key intents referring to them (see `crate::keys::metadata`). The file
//! therefore carries its final 0600 mode from creation and is tightened
//! back to 0600 on every open, warning once when an existing file was
//! found wider (mirroring the custody hygiene of `crate::keys::file`).

use std::{
  fmt,
  path::PathBuf,
  sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
  },
};

use redb::{
  Database, Durability, ReadableDatabase, ReadableTable, ReadableTableMetadata, TableDefinition,
};

use crate::{
  BoxFuture, CommitOutcome, Digest, DurabilityLevel, Error, ProviderErrorContext,
  ProviderErrorKind, Result, StoreCapabilities, StoreEntry, StoreKey, StoreNamespace,
  StoreOperation, StoreRequirements, StoreRevision, StoreTransaction, StoreValue, TransactionId,
  provider::{Storage, StorageFactory, StoreScan, StoreSnapshot},
};

// The `relay-*` table names are frozen wire names persisted inside
// existing redb files, so they must never change.
const ENTRIES_TABLE: TableDefinition<&[u8], &[u8]> = TableDefinition::new("relay-entries-v1");
const DIGESTS_TABLE: TableDefinition<&[u8], &[u8]> = TableDefinition::new("relay-digests-v1");
const VALUE_DIGEST_BYTES: usize = 32;
const META_TABLE: TableDefinition<&[u8], &[u8]> = TableDefinition::new("relay-meta-v1");
const REVISION_META_KEY: &str = "revision";

/// Test-only crash injection for the subprocess durability matrix.
///
/// The hook table is compiled only into test builds; production code carries
/// an empty inlined stub. A child test process selects one commit boundary
/// through the environment and aborts when execution reaches it. The abort
/// goes through the shared record-then-abort helper, so the parent can prove
/// the scripted boundary was reached.
#[cfg(test)]
static CRASH_POINT: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);

#[cfg(test)]
pub(crate) fn select_crash_point(point: u8) {
  CRASH_POINT.store(point, std::sync::atomic::Ordering::SeqCst);
}

/// First crash point at which the redb commit is already durable, so a
/// crash from here on reopens to the committed state and every earlier
/// point (`1..6`: after begin, after conditions, after one operation,
/// after all operations, after the revision bump) to the old one.
#[cfg(test)]
pub(crate) const FIRST_COMMITTED_POINT: u8 = 6;
/// Highest live `crash_hook` boundary of this commit path; the crash
/// matrices scan points `1..=LAST_POINT`. Must track the `crash_hook`
/// numbering in this module.
#[cfg(test)]
pub(crate) const LAST_POINT: u8 = FIRST_COMMITTED_POINT;

#[cfg(test)]
fn crash_hook(point: u8) {
  if CRASH_POINT.load(std::sync::atomic::Ordering::SeqCst) == point {
    crate::storage::test_util::abort_at_crash_point(point);
  }
}

#[cfg(not(test))]
#[inline(always)]
fn crash_hook(_point: u8) {}

/// Test-only deterministic landing hold for cancellation tests: when
/// armed, the commit blocks its blocking thread just before the durable
/// commit (the revision is staged but not yet durable), so a test can
/// observe the not-yet-landed state, cancel the caller, and then release
/// the landing. The reached set names every held transaction, so a
/// waiting test observes its own commit holding the landing even while
/// other tests' commits run concurrently (each holds its own entry until
/// the release clears the set). Mirrors the crash-hook pattern: test
/// builds only.
#[cfg(test)]
static HOLD_BEFORE_COMMIT_ARMED: std::sync::atomic::AtomicBool =
  std::sync::atomic::AtomicBool::new(false);

#[cfg(test)]
static HOLD_BEFORE_COMMIT_REACHED: std::sync::Mutex<std::collections::BTreeSet<TransactionId>> =
  std::sync::Mutex::new(std::collections::BTreeSet::new());

#[cfg(test)]
pub(crate) fn arm_landing_hold() {
  HOLD_BEFORE_COMMIT_ARMED.store(true, std::sync::atomic::Ordering::SeqCst);
}

#[cfg(test)]
pub(crate) fn landing_hold_reached_by(transaction: &TransactionId) -> bool {
  HOLD_BEFORE_COMMIT_REACHED
    .lock()
    .unwrap_or_else(|poisoned| poisoned.into_inner())
    .contains(transaction)
}

#[cfg(test)]
pub(crate) fn release_landing_hold() {
  HOLD_BEFORE_COMMIT_ARMED.store(false, std::sync::atomic::Ordering::Release);
  HOLD_BEFORE_COMMIT_REACHED
    .lock()
    .unwrap_or_else(|poisoned| poisoned.into_inner())
    .clear();
}

/// Serializes every armed hold across the whole test binary: the
/// park/release signal is global, so two concurrently armed holds
/// would release each other's parked commits and turn each test's
/// "still parked" window into a race. The guard is held for the
/// [`LandingHold`] struct's life (the test's armed window) and
/// released by its drop.
#[cfg(test)]
static LANDING_HOLD_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// RAII releaser for the landing hold: arms on construction and
/// releases on drop, so a panicking test cannot leave the hold armed
/// and wedge every later commit in the binary. Drop it explicitly at
/// the moment the landing should proceed. Construction takes the
/// test-binary-wide hold lock, so concurrently armed holds serialize
/// behind it.
#[cfg(test)]
pub(crate) struct LandingHold {
  _lock: std::sync::MutexGuard<'static, ()>,
}

#[cfg(test)]
impl LandingHold {
  pub(crate) fn arm() -> Self {
    let lock = LANDING_HOLD_TEST_LOCK
      .lock()
      .unwrap_or_else(|poisoned| poisoned.into_inner());
    arm_landing_hold();
    LandingHold { _lock: lock }
  }
}

#[cfg(test)]
impl Drop for LandingHold {
  fn drop(&mut self) {
    release_landing_hold();
  }
}

#[cfg(test)]
fn hold_before_commit(transaction: &TransactionId) {
  if HOLD_BEFORE_COMMIT_ARMED.load(std::sync::atomic::Ordering::Acquire) {
    HOLD_BEFORE_COMMIT_REACHED
      .lock()
      .unwrap_or_else(|poisoned| poisoned.into_inner())
      .insert(transaction.clone());
    while HOLD_BEFORE_COMMIT_ARMED.load(std::sync::atomic::Ordering::Acquire) {
      std::thread::sleep(std::time::Duration::from_millis(1));
    }
  }
}

#[cfg(not(test))]
#[inline(always)]
fn hold_before_commit(_transaction: &TransactionId) {}

/// Test-only one-shot commit-failure injection for the final durable
/// commit (see [`commit_durable`]): armed as one entry per transaction
/// id, so concurrent tests' arms never overwrite each other and only
/// the armed transaction's final `write.commit()` fails. The registry
/// is global, so armed ids must be unique across the whole test binary
/// (the contract suite shares the `test_util::transaction_id` id
/// space). Mirrors the crash-hook and landing-hold pattern: test
/// builds only.
#[cfg(test)]
static COMMIT_FAILURE_FAULT: std::sync::Mutex<Vec<(TransactionId, redb::CommitError)>> =
  std::sync::Mutex::new(Vec::new());

#[cfg(test)]
pub(crate) fn arm_commit_failure(transaction: TransactionId, error: redb::CommitError) {
  COMMIT_FAILURE_FAULT
    .lock()
    .unwrap_or_else(|poisoned| poisoned.into_inner())
    .push((transaction, error));
}

#[cfg(test)]
fn take_commit_failure(transaction: &TransactionId) -> Option<redb::CommitError> {
  let mut fault = COMMIT_FAILURE_FAULT
    .lock()
    .unwrap_or_else(|poisoned| poisoned.into_inner());
  let armed = fault
    .iter()
    .position(|(armed, _)| armed == transaction)
    .map(|index| fault.swap_remove(index));
  armed.map(|(_, error)| error)
}

/// Test-only count of the write transactions one factory's opens took.
#[derive(Clone, Default)]
struct OpenWriteCounter {
  #[cfg(test)]
  transactions: Arc<std::sync::atomic::AtomicUsize>,
}

impl OpenWriteCounter {
  /// Records the one write transaction an open step is about to take.
  fn note(&self) {
    #[cfg(test)]
    self
      .transactions
      .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
  }
}

/// A factory for redb stores rooted at one database file.
pub(crate) struct RedbStoreFactory {
  path: PathBuf,
  /// The write transactions this factory's opens took: zero-sized in
  /// production, counted in test builds so a reopen's no-write contract
  /// is observable.
  open_writes: OpenWriteCounter,
}

impl RedbStoreFactory {
  pub(crate) fn new(path: PathBuf) -> Self {
    Self {
      path,
      open_writes: OpenWriteCounter::default(),
    }
  }

  /// The write transactions this factory's opens have taken so far.
  #[cfg(test)]
  fn open_write_transactions(&self) -> usize {
    self
      .open_writes
      .transactions
      .load(std::sync::atomic::Ordering::SeqCst)
  }

  fn capabilities() -> StoreCapabilities {
    StoreCapabilities::full_metadata(DurabilityLevel::OsCrashDurable)
  }
}

impl fmt::Debug for RedbStoreFactory {
  fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
    formatter
      .debug_struct("RedbStoreFactory")
      .finish_non_exhaustive()
  }
}

impl StorageFactory for RedbStoreFactory {
  fn open<'a>(
    &'a self, requirements: StoreRequirements,
  ) -> BoxFuture<'a, Result<Box<dyn Storage>>> {
    Box::pin(async move {
      let capabilities = Self::capabilities();
      if !capabilities.satisfies(&requirements) {
        return Err(Error::provider(
          ProviderErrorKind::UnsupportedCapability,
          ProviderErrorContext::StorageOpen,
        ));
      }
      let path = self.path.clone();
      let open_writes = self.open_writes.clone();
      let database = tokio::task::spawn_blocking(move || {
        prepare_store_file(&path, ProviderErrorContext::StorageOpen)?;
        let database = Database::create(&path)
          .map_err(|error| map_database_error(error, ProviderErrorContext::StorageOpen))?;
        if needs_initialization(&database)? {
          open_writes.note();
          initialize(&database)?;
        }
        Ok::<_, Error>(Arc::new(database))
      })
      .await
      .map_err(|_| internal(ProviderErrorContext::StorageOpen))??;
      Ok(Box::new(RedbStorage {
        database,
        executions: Arc::default(),
      }) as Box<dyn Storage>)
    })
  }
}

struct RedbStorage {
  database: Arc<Database>,
  executions: Arc<Executions>,
}

/// A cancelled caller can leave a blocking task behind. Flush waits for
/// all admitted tasks and outstanding snapshot handles to drain together.
#[derive(Default)]
struct Executions {
  live: AtomicUsize,
  drained: tokio::sync::Notify,
}

impl Executions {
  fn acquire(self: &Arc<Self>) -> ExecutionGuard {
    self.live.fetch_add(1, Ordering::SeqCst);
    ExecutionGuard(self.clone())
  }

  async fn drain(&self) {
    loop {
      // Subscribe before checking: notify_waiters covers unpolled futures.
      let notified = self.drained.notified();
      if self.live.load(Ordering::SeqCst) == 0 {
        return;
      }
      tracing::debug!("storage flush waiting for redb executions to drain");
      notified.await;
    }
  }
}

struct ExecutionGuard(Arc<Executions>);

impl Drop for ExecutionGuard {
  fn drop(&mut self) {
    if self.0.live.fetch_sub(1, Ordering::SeqCst) == 1 {
      self.0.drained.notify_waiters();
    }
  }
}

/// Field order releases the database before signaling completion, even
/// on panic or when a queued blocking task is dropped without running.
struct BlockingExecution {
  database: Arc<Database>,
  guard: ExecutionGuard,
}

impl BlockingExecution {
  fn snapshot(self) -> Result<RedbSnapshot> {
    let transaction = self
      .database
      .begin_read()
      .map_err(|error| map_transaction_error(error, ProviderErrorContext::StorageSnapshot))?;
    let revision = snapshot_revision(&transaction)?;
    Ok(RedbSnapshot {
      transaction,
      revision,
      _guard: self.guard,
    })
  }

  fn commit(self, transaction: StoreTransaction) -> Result<CommitOutcome> {
    commit_blocking(&self.database, transaction)
  }
}

impl fmt::Debug for RedbStorage {
  fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
    formatter
      .debug_struct("RedbStorage")
      .finish_non_exhaustive()
  }
}

impl Storage for RedbStorage {
  fn capabilities(&self) -> StoreCapabilities {
    RedbStoreFactory::capabilities()
  }

  fn snapshot<'a>(&'a self) -> BoxFuture<'a, Result<Box<dyn StoreSnapshot>>> {
    Box::pin(async move {
      // Register before spawning; a successful read transfers its slot
      // to the handle, which continues to pin the file lock.
      let read = BlockingExecution {
        guard: self.executions.acquire(),
        database: Arc::clone(&self.database),
      };
      let snapshot = tokio::task::spawn_blocking(move || read.snapshot())
        .await
        .map_err(|_| internal(ProviderErrorContext::StorageSnapshot))??;
      Ok(Box::new(snapshot) as Box<dyn StoreSnapshot>)
    })
  }

  fn commit<'a>(&'a self, transaction: StoreTransaction) -> BoxFuture<'a, Result<CommitOutcome>> {
    // Admit before spawning: dropping the caller's unpolled future
    // detaches the task but cannot release its registration.
    let commit = BlockingExecution {
      guard: self.executions.acquire(),
      database: Arc::clone(&self.database),
    };
    let execution = tokio::task::spawn_blocking(move || commit.commit(transaction));
    // Losing the worker's result cannot prove that the write rolled back.
    Box::pin(async move { execution.await.map_err(|_| commit_unknown())? })
  }

  fn flush<'a>(&'a self) -> BoxFuture<'a, Result<()>> {
    // Commits already use Durability::Immediate. Flush is a completion
    // barrier, not a second fsync or a ban on future work.
    Box::pin(async move {
      self.executions.drain().await;
      Ok(())
    })
  }
}

struct RedbSnapshot {
  transaction: redb::ReadTransaction,
  revision: StoreRevision,
  /// Drop the read transaction before releasing its barrier slot.
  _guard: ExecutionGuard,
}

impl fmt::Debug for RedbSnapshot {
  fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
    formatter
      .debug_struct("RedbSnapshot")
      .field("revision", &self.revision)
      .finish_non_exhaustive()
  }
}

impl StoreSnapshot for RedbSnapshot {
  fn revision(&self) -> &StoreRevision {
    &self.revision
  }

  fn get<'a>(
    &'a self, namespace: &'a StoreNamespace, key: &'a StoreKey,
  ) -> BoxFuture<'a, Result<Option<StoreValue>>> {
    Box::pin(async move {
      let entries = self
        .transaction
        .open_table(ENTRIES_TABLE)
        .map_err(|error| map_table_error(error, ProviderErrorContext::StorageSnapshot))?;
      let composite = composite_key(namespace, key);
      let stored = entries
        .get(&*composite)
        .map_err(|error| map_storage_error(error, ProviderErrorContext::StorageSnapshot))?;
      let Some(guard) = stored else {
        return Ok(None);
      };
      // Reads trust the persisted digest: the commit path wrote both
      // sides in one atomic transaction, so a missing row is corruption.
      // The guards are the owned variants: they keep the read transaction
      // alive on their own, so the table handle does not have to outlive
      // the statement that opened it.
      let persisted = self
        .transaction
        .open_table(DIGESTS_TABLE)
        .map_err(|error| map_table_error(error, ProviderErrorContext::StorageSnapshot))?
        .get_owned(&*composite)
        .map_err(|error| map_storage_error(error, ProviderErrorContext::StorageSnapshot))?
        .ok_or_else(|| super::super::storage_corrupt(ProviderErrorContext::StorageSnapshot))?;
      let digest_bytes: [u8; VALUE_DIGEST_BYTES] = persisted
        .value()
        .try_into()
        .map_err(|_| super::super::storage_corrupt(ProviderErrorContext::StorageSnapshot))?;
      Ok(Some(StoreValue::from_parts(
        Arc::from(guard.value()),
        Digest::from_bytes(digest_bytes),
      )))
    })
  }

  fn scan<'a>(
    &'a self, namespace: &'a StoreNamespace, prefix: &'a [u8],
  ) -> BoxFuture<'a, Result<Box<dyn StoreScan + 'a>>> {
    self.scan_from(namespace, prefix, None)
  }

  fn scan_from<'a>(
    &'a self, namespace: &'a StoreNamespace, prefix: &'a [u8], from: Option<&'a [u8]>,
  ) -> BoxFuture<'a, Result<Box<dyn StoreScan + 'a>>> {
    Box::pin(async move {
      let entries = self
        .transaction
        .open_table(ENTRIES_TABLE)
        .map_err(|error| map_table_error(error, ProviderErrorContext::StorageScan))?;
      let digests = self
        .transaction
        .open_table(DIGESTS_TABLE)
        .map_err(|error| map_table_error(error, ProviderErrorContext::StorageScan))?;
      // The composite key is `namespace-tag ++ 0x00 ++ user key` in the
      // exact scan order: one lower bound starts the range at the prefix
      // (or, positioned, strictly past `from`), and `next` ends the scan
      // at the first key outside the composite prefix, keeping
      // out-of-bounds starts empty.
      let prefix_bound = composite_prefix(namespace, prefix);
      let positioned_start = from.map(|from| composite_prefix(namespace, from));
      let lower = match positioned_start.as_deref() {
        None => std::ops::Bound::Included(prefix_bound.as_slice()),
        // A `from` exactly on the prefix start excludes that exact key.
        Some(start) if start == prefix_bound.as_slice() => {
          std::ops::Bound::Excluded(prefix_bound.as_slice())
        }
        // Positioning only ever moves the bound forward: a `from` beyond
        // the prefix start positions strictly past it, a `from` before
        // it keeps the inclusive prefix start (the range must not begin
        // inside keys the prefix filter would end the scan on).
        Some(start) if start > prefix_bound.as_slice() => std::ops::Bound::Excluded(start),
        Some(_) => std::ops::Bound::Included(prefix_bound.as_slice()),
      };
      let range = entries
        .range_owned((lower, std::ops::Bound::Unbounded))
        .map_err(|error| map_storage_error(error, ProviderErrorContext::StorageScan))?;
      let digest_range = digests
        .range_owned((lower, std::ops::Bound::Unbounded))
        .map_err(|error| map_storage_error(error, ProviderErrorContext::StorageScan))?;
      Ok(Box::new(RedbScan {
        range,
        digest_range,
        namespace: namespace.clone(),
        prefix: prefix_bound,
        base_len: namespace.as_str().len() + 1,
      }) as Box<dyn StoreScan + 'a>)
    })
  }
}

struct RedbScan {
  // Owned ranges: the scan outlives the `open_table` call it was built
  // from and keeps the read transaction alive until it is dropped.
  range: redb::OwnedRange<&'static [u8], &'static [u8]>,
  // The digest sidecar iterates in lockstep: both tables carry the same
  // composite keys, written and removed in the same transactions.
  digest_range: redb::OwnedRange<&'static [u8], &'static [u8]>,
  namespace: StoreNamespace,
  prefix: Vec<u8>,
  base_len: usize,
}

impl fmt::Debug for RedbScan {
  fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
    formatter.debug_struct("RedbScan").finish_non_exhaustive()
  }
}

impl StoreScan for RedbScan {
  fn next<'a>(&'a mut self) -> BoxFuture<'a, Result<Option<StoreEntry>>> {
    Box::pin(async move {
      // The range starts at the composite prefix bound, so the first
      // non-matching key ends the ordered scan without materializing the
      // namespace.
      match (self.range.next(), self.digest_range.next()) {
        (Some(Ok((key, value))), Some(Ok((digest_key, digest)))) => {
          let bytes = key.value();
          if bytes != digest_key.value() {
            return Err(super::super::storage_corrupt(
              ProviderErrorContext::StorageScan,
            ));
          }
          if !bytes.starts_with(&self.prefix) {
            return Ok(None);
          }
          let user_key = &bytes[self.base_len..];
          let digest_bytes: [u8; VALUE_DIGEST_BYTES] = digest
            .value()
            .try_into()
            .map_err(|_| super::super::storage_corrupt(ProviderErrorContext::StorageScan))?;
          let entry = StoreEntry::new(
            self.namespace.clone(),
            StoreKey::new(Arc::from(user_key)),
            StoreValue::from_parts(Arc::from(value.value()), Digest::from_bytes(digest_bytes)),
          );
          Ok(Some(entry))
        }
        (Some(Err(error)), _) | (_, Some(Err(error))) => {
          Err(map_storage_error(error, ProviderErrorContext::StorageScan))
        }
        (None, None) => Ok(None),
        _ => Err(super::super::storage_corrupt(
          ProviderErrorContext::StorageScan,
        )),
      }
    })
  }
}

fn internal(context: ProviderErrorContext) -> Error {
  Error::provider(ProviderErrorKind::Internal, context)
}

/// Prepares the database file for a create-or-open with custody-grade
/// permissions: on unix the file is pre-created with its final 0600 mode
/// before redb's create-or-open (a mode applied only after creation would
/// leave a crash window with a world-readable seed), and an existing file
/// whose permissions are wider than 0600 is tightened before its bytes
/// are read, warning once per open: a mode defect surfaces as custody
/// hygiene. Non-unix platforms keep
/// their volume defaults, like the file-backed key store; the mapping of
/// the underlying filesystem errors is the key store's own
/// [`crate::keys::io_error`].
#[cfg(unix)]
fn prepare_store_file(path: &std::path::Path, context: ProviderErrorContext) -> Result<()> {
  use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _};
  std::fs::OpenOptions::new()
    .write(true)
    .create(true)
    .truncate(false)
    .mode(0o600)
    .open(path)
    .map_err(|error| crate::keys::io_error(&error, context))?;
  let metadata = std::fs::metadata(path).map_err(|error| crate::keys::io_error(&error, context))?;
  if metadata.mode() & 0o777 != 0o600 {
    tracing::warn!(
      path = %path.display(),
      "metadata store file permissions were wider than 0600; tightened"
    );
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
      .map_err(|error| crate::keys::io_error(&error, context))?;
  }
  Ok(())
}

/// The non-unix counterpart of [`prepare_store_file`]: no mode to
/// enforce, like the file-backed key store on these platforms.
#[cfg(not(unix))]
fn prepare_store_file(_path: &std::path::Path, _context: ProviderErrorContext) -> Result<()> {
  Ok(())
}

fn composite_key(namespace: &StoreNamespace, key: &StoreKey) -> Vec<u8> {
  composite_prefix(namespace, key.as_bytes())
}

fn composite_prefix(namespace: &StoreNamespace, prefix: &[u8]) -> Vec<u8> {
  let mut bytes = Vec::with_capacity(namespace.as_str().len() + 1 + prefix.len());
  bytes.extend_from_slice(namespace.as_str().as_bytes());
  bytes.push(0);
  bytes.extend_from_slice(prefix);
  bytes
}

fn current_generation(
  meta: &impl ReadableTable<&'static [u8], &'static [u8]>, context: ProviderErrorContext,
) -> Result<u64> {
  let stored = meta
    .get(REVISION_META_KEY.as_bytes())
    .map_err(|error| map_storage_error(error, context))?
    .ok_or_else(|| super::super::storage_corrupt(context))?;
  decode_revision(stored.value(), context)
}

/// Decodes the persisted 8-byte big-endian generation counter. Any
/// other shape in the on-disk revision row is storage corruption.
fn decode_revision(bytes: &[u8], context: ProviderErrorContext) -> Result<u64> {
  let raw: [u8; 8] = bytes
    .try_into()
    .map_err(|_| super::super::storage_corrupt(context))?;
  Ok(u64::from_be_bytes(raw))
}

fn snapshot_revision(transaction: &redb::ReadTransaction) -> Result<StoreRevision> {
  let meta = transaction
    .open_table(META_TABLE)
    .map_err(|error| map_table_error(error, ProviderErrorContext::StorageSnapshot))?;
  let generation = current_generation(&meta, ProviderErrorContext::StorageSnapshot)?;
  StoreRevision::new(Arc::from(generation.to_be_bytes()))
}

/// Only an empty database may start at revision zero. Check table
/// metadata on reopen; individual sidecars are validated as rows are read.
fn needs_initialization(database: &Database) -> Result<bool> {
  let context = ProviderErrorContext::StorageOpen;
  let read = database
    .begin_read()
    .map_err(|error| map_transaction_error(error, context))?;
  if read
    .list_tables()
    .map_err(|error| map_storage_error(error, context))?
    .next()
    .is_none()
    && read
      .list_multimap_tables()
      .map_err(|error| map_storage_error(error, context))?
      .next()
      .is_none()
  {
    return Ok(true);
  }
  let open = |table| {
    read
      .open_table(table)
      .map_err(|error| map_table_error(error, context))
  };
  current_generation(&open(META_TABLE)?, context)?;
  let count = |table| {
    open(table)?
      .len()
      .map_err(|error| map_storage_error(error, context))
  };
  if count(ENTRIES_TABLE)? != count(DIGESTS_TABLE)? {
    return Err(super::super::storage_corrupt(context));
  }
  Ok(false)
}

fn initialize(database: &Database) -> Result<()> {
  let mut write = database
    .begin_write()
    .map_err(|error| map_transaction_error(error, ProviderErrorContext::StorageOpen))?;
  write
    .set_durability(Durability::Immediate)
    .map_err(|error| map_durability_error(error, ProviderErrorContext::StorageOpen))?;
  {
    let mut meta = write
      .open_table(META_TABLE)
      .map_err(|error| map_table_error(error, ProviderErrorContext::StorageOpen))?;
    meta
      .insert(REVISION_META_KEY.as_bytes(), 0_u64.to_be_bytes().as_slice())
      .map_err(|error| map_storage_error(error, ProviderErrorContext::StorageOpen))?;
    write
      .open_table(ENTRIES_TABLE)
      .map_err(|error| map_table_error(error, ProviderErrorContext::StorageOpen))?;
    write
      .open_table(DIGESTS_TABLE)
      .map_err(|error| map_table_error(error, ProviderErrorContext::StorageOpen))?;
  }
  write
    .commit()
    .map_err(|error| map_commit_error(error, ProviderErrorContext::StorageOpen))?;
  Ok(())
}

/// Drives the final durable commit of [`commit_blocking`]: production
/// calls [`redb::WriteTransaction::commit`]; a test build first
/// consults the one-shot fault armed for exactly this transaction (see
/// [`COMMIT_FAILURE_FAULT`]) and surfaces that failure instead. The
/// fault path never runs the real commit, so the staged transaction
/// rolls back deterministically and the injected failure exercises the
/// outcome classification below.
#[cfg_attr(not(test), allow(unused_variables))]
fn commit_durable(
  write: redb::WriteTransaction, transaction: &TransactionId,
) -> std::result::Result<(), redb::CommitError> {
  #[cfg(test)]
  if let Some(error) = take_commit_failure(transaction) {
    return Err(error);
  }
  write.commit()
}

fn commit_blocking(database: &Database, transaction: StoreTransaction) -> Result<CommitOutcome> {
  let mut write = database
    .begin_write()
    .map_err(|error| map_transaction_error(error, ProviderErrorContext::StorageCommit))?;
  crash_hook(1);
  write
    .set_durability(Durability::Immediate)
    .map_err(|error| map_durability_error(error, ProviderErrorContext::StorageCommit))?;

  let revision = {
    let mut entries = write
      .open_table(ENTRIES_TABLE)
      .map_err(|error| map_table_error(error, ProviderErrorContext::StorageCommit))?;
    let mut digests = write
      .open_table(DIGESTS_TABLE)
      .map_err(|error| map_table_error(error, ProviderErrorContext::StorageCommit))?;
    let mut meta = write
      .open_table(META_TABLE)
      .map_err(|error| map_table_error(error, ProviderErrorContext::StorageCommit))?;

    let generation = current_generation(&meta, ProviderErrorContext::StorageCommit)?;
    if let Some(outcome) = crate::provider::commit_precheck(
      &transaction,
      || StoreRevision::new(Arc::from(generation.to_be_bytes())),
      |namespace: &StoreNamespace, key: &StoreKey| {
        let composite = composite_key(namespace, key);
        let stored = entries
          .get(&*composite)
          .map_err(|error| map_storage_error(error, ProviderErrorContext::StorageCommit))?;
        // Both halves must agree even when testing absence. Equal table
        // lengths alone cannot rule out an orphan digest at another key.
        let digest = digests
          .get(&*composite)
          .map_err(|error| map_storage_error(error, ProviderErrorContext::StorageCommit))?;
        let persisted = match (stored, digest) {
          (None, None) => return Ok(None),
          (Some(_), Some(digest)) => digest,
          _ => {
            return Err(super::super::storage_corrupt(
              ProviderErrorContext::StorageCommit,
            ));
          }
        };
        let bytes: [u8; VALUE_DIGEST_BYTES] = persisted
          .value()
          .try_into()
          .map_err(|_| super::super::storage_corrupt(ProviderErrorContext::StorageCommit))?;
        Ok(Some(Digest::from_bytes(bytes)))
      },
    )? {
      return Ok(outcome);
    }
    let next_generation = generation.checked_add(1).ok_or_else(|| {
      Error::provider(
        ProviderErrorKind::ResourceExhausted,
        ProviderErrorContext::StorageCommit,
      )
    })?;
    crash_hook(2);
    for (index, operation) in transaction.operations().iter().enumerate() {
      match operation {
        StoreOperation::Check { .. } => {}
        StoreOperation::Put {
          namespace,
          key,
          value,
          ..
        } => {
          let composite = composite_key(namespace, key);
          entries
            .insert(&*composite, value.as_bytes())
            .map_err(|error| map_storage_error(error, ProviderErrorContext::StorageCommit))?;
          digests
            .insert(&*composite, value.digest().as_bytes().as_slice())
            .map_err(|error| map_storage_error(error, ProviderErrorContext::StorageCommit))?;
        }
        StoreOperation::Delete { namespace, key, .. } => {
          let composite = composite_key(namespace, key);
          entries
            .remove(&*composite)
            .map_err(|error| map_storage_error(error, ProviderErrorContext::StorageCommit))?;
          digests
            .remove(&*composite)
            .map_err(|error| map_storage_error(error, ProviderErrorContext::StorageCommit))?;
        }
      }
      if index == 0 {
        crash_hook(3);
      }
    }
    crash_hook(4);
    meta
      .insert(
        REVISION_META_KEY.as_bytes(),
        next_generation.to_be_bytes().as_slice(),
      )
      .map_err(|error| map_storage_error(error, ProviderErrorContext::StorageCommit))?;
    crash_hook(5);
    StoreRevision::new(Arc::from(next_generation.to_be_bytes()))?
  };
  hold_before_commit(transaction.id());
  // redb 5.0.1 WriteTransaction::commit guarantees rollback only for
  // TransactionPoisoned. Every other failure may already be durable.
  match commit_durable(write, transaction.id()) {
    Ok(()) => {
      crash_hook(6);
      Ok(CommitOutcome::Committed(revision))
    }
    Err(redb::CommitError::TransactionPoisoned) => Ok(CommitOutcome::Aborted),
    Err(_) => {
      tracing::warn!(transaction = %transaction.id(), "redb durable commit outcome unknown; reopen required");
      Err(commit_unknown())
    }
  }
}

fn map_database_error(error: redb::DatabaseError, context: ProviderErrorContext) -> Error {
  match error {
    // A second handle in this process and a handle from another process
    // holding the file are the same outcome for the caller: the store is
    // locked. `LockProtocolMismatch` is redb 5.0's byte-range-locking
    // generation check (a redb 4.3/4.4 read-only handle, or a 4.2-or-
    // earlier writer, holds the file under the old protocol), so it is
    // a lock, not an I/O fault.
    redb::DatabaseError::DatabaseAlreadyOpen | redb::DatabaseError::LockProtocolMismatch => {
      Error::provider(ProviderErrorKind::StorageLocked, context)
    }
    redb::DatabaseError::UpgradeRequired(_) => {
      Error::provider(ProviderErrorKind::UnsupportedSchema, context)
    }
    redb::DatabaseError::Storage(storage) => map_storage_error(storage, context),
    redb::DatabaseError::RepairAborted | redb::DatabaseError::TransactionInProgress => {
      Error::provider(ProviderErrorKind::Io, context)
    }
    _ => Error::provider(ProviderErrorKind::Io, context),
  }
}

fn map_storage_error(error: redb::StorageError, context: ProviderErrorContext) -> Error {
  let kind = match &error {
    redb::StorageError::Corrupted(_) => ProviderErrorKind::StorageCorrupt,
    redb::StorageError::ValueTooLarge(_) => ProviderErrorKind::ResourceExhausted,
    redb::StorageError::Io(io_error) => match io_error.kind() {
      std::io::ErrorKind::PermissionDenied => ProviderErrorKind::PermissionDenied,
      _ => ProviderErrorKind::Io,
    },
    redb::StorageError::PreviousIo => ProviderErrorKind::Io,
    _ => ProviderErrorKind::Internal,
  };
  Error::provider(kind, context)
}

fn map_commit_error(error: redb::CommitError, context: ProviderErrorContext) -> Error {
  match error {
    redb::CommitError::Storage(storage) => map_storage_error(storage, context),
    _ => Error::provider(ProviderErrorKind::Io, context),
  }
}

fn commit_unknown() -> Error {
  Error::provider(
    ProviderErrorKind::CommitUnknown,
    ProviderErrorContext::StorageCommit,
  )
}

fn map_durability_error(error: redb::SetDurabilityError, context: ProviderErrorContext) -> Error {
  match error {
    redb::SetDurabilityError::PersistentSavepointModified => super::super::storage_corrupt(context),
    _ => Error::provider(ProviderErrorKind::Io, context),
  }
}

fn map_transaction_error(error: redb::TransactionError, context: ProviderErrorContext) -> Error {
  match error {
    redb::TransactionError::Storage(storage) => map_storage_error(storage, context),
    _ => Error::provider(ProviderErrorKind::Internal, context),
  }
}

fn map_table_error(error: redb::TableError, context: ProviderErrorContext) -> Error {
  match error {
    redb::TableError::TableDoesNotExist(_)
    | redb::TableError::TableTypeMismatch { .. }
    | redb::TableError::TypeDefinitionChanged { .. } => super::super::storage_corrupt(context),
    redb::TableError::Storage(storage) => map_storage_error(storage, context),
    redb::TableError::TableIsMultimap(_)
    | redb::TableError::TableIsNotMultimap(_)
    | redb::TableError::TableExists(_) => Error::provider(ProviderErrorKind::Io, context),
    _ => Error::provider(ProviderErrorKind::Io, context),
  }
}

/// Adapter-local regressions for the physical layout, read-only reopen
/// and flush completion barrier.
#[cfg(test)]
mod followup_tests {
  use std::sync::Arc;

  use redb::{ReadableDatabase, ReadableTableMetadata};
  use tempfile::TempDir;

  use super::{
    DIGESTS_TABLE, ENTRIES_TABLE, LandingHold, RedbStoreFactory, composite_prefix,
    landing_hold_reached_by,
  };
  use crate::{
    CommitOutcome, ErrorKind, StoreExpectation, StoreOperation, StoreRequirements,
    StoreTransaction, StoreValue,
    provider::{Storage, StorageFactory},
    storage::test_util,
  };

  #[tokio::test]
  async fn overwriting_one_key_keeps_only_one_entry_digest_and_revision() {
    let directory = TempDir::new().unwrap();
    let path = directory.path().join("store.redb");
    let factory = RedbStoreFactory::new(path.clone());
    let namespace = test_util::namespace(PUT_NAMESPACE);
    let key = test_util::key(b"fixed");
    let mut expected = StoreExpectation::Absent;
    // Check the fresh schema and the logical row counts before and after
    // repeated overwrites. File size includes redb's own page allocations.
    let mut generation = 0_u64;
    for target in [0_u64, 1, 64] {
      let storage = factory.open(StoreRequirements::metadata()).await.unwrap();
      let mut revision = storage.snapshot().await.unwrap().revision().clone();
      while generation < target {
        generation += 1;
        let value = test_util::value(&generation.to_be_bytes());
        let transaction = StoreTransaction::new(
          test_util::transaction_id(10000 + generation),
          revision,
          vec![StoreOperation::Put {
            namespace: namespace.clone(),
            key: key.clone(),
            expected,
            value: value.clone(),
          }],
        )
        .unwrap();
        let CommitOutcome::Committed(next) = storage.commit(transaction).await.unwrap() else {
          panic!("overwrite must commit");
        };
        revision = next;
        expected = StoreExpectation::Exact(value.digest().clone());
      }
      let snapshot = storage.snapshot().await.unwrap();
      assert_eq!(snapshot.revision(), &revision);
      assert_eq!(revision.as_bytes(), &target.to_be_bytes());
      assert_eq!(
        snapshot.get(&namespace, &key).await.unwrap(),
        (target > 0).then(|| test_util::value(&target.to_be_bytes()))
      );
      drop(snapshot);
      drop(storage);
      let database = redb::Database::open(&path).unwrap();
      let read = database.begin_read().unwrap();
      assert_eq!(read.list_tables().unwrap().count(), 3);
      assert_eq!(read.list_multimap_tables().unwrap().count(), 0);
      assert_eq!(
        read.open_table(super::META_TABLE).unwrap().len().unwrap(),
        1
      );
      for table in [ENTRIES_TABLE, DIGESTS_TABLE] {
        assert_eq!(
          read.open_table(table).unwrap().len().unwrap(),
          u64::from(target > 0)
        );
      }
    }
  }

  /// Exercise corruption both on an open adapter (snapshot and commit
  /// must fail closed) and on a subsequent open (no attempted upgrade).
  #[tokio::test]
  async fn redb_adapter_corrupted_persisted_revision_surfaces_storage_corrupt() {
    let directory = TempDir::new().unwrap();
    let path = directory.path().join("store.redb");
    {
      let database = Arc::new(redb::Database::create(&path).unwrap());
      super::initialize(&database).unwrap();
      let storage: Arc<dyn Storage> = Arc::new(super::RedbStorage {
        database: database.clone(),
        executions: Arc::default(),
      });
      let transaction = put(&storage, 9004, b"never-written", b"never-lands").await;
      let write = database.begin_write().unwrap();
      write
        .open_table(super::META_TABLE)
        .unwrap()
        .insert(super::REVISION_META_KEY.as_bytes(), b"malformed".as_slice())
        .unwrap();
      write.commit().unwrap();
      assert_eq!(
        storage.snapshot().await.unwrap_err().kind(),
        ErrorKind::StorageCorrupt
      );
      assert_eq!(
        storage.commit(transaction).await.unwrap_err().kind(),
        ErrorKind::StorageCorrupt
      );
    }
    let factory = RedbStoreFactory::new(path);
    assert_eq!(
      factory
        .open(StoreRequirements::metadata())
        .await
        .unwrap_err()
        .kind(),
      ErrorKind::StorageCorrupt
    );
    assert_eq!(factory.open_write_transactions(), 0);
  }

  #[tokio::test]
  async fn missing_authoritative_tables_are_not_recreated_on_open() {
    for missing in [ENTRIES_TABLE, DIGESTS_TABLE, super::META_TABLE] {
      let directory = TempDir::new().unwrap();
      let path = directory.path().join("store.redb");
      let factory = RedbStoreFactory::new(path.clone());
      let storage: Arc<dyn Storage> = factory
        .open(StoreRequirements::metadata())
        .await
        .unwrap()
        .into();
      let transaction = put(&storage, 67, b"first", b"committed").await;
      assert!(matches!(
        storage.commit(transaction).await.unwrap(),
        CommitOutcome::Committed(_)
      ));
      drop(storage);
      {
        let database = redb::Database::open(&path).unwrap();
        let write = database.begin_write().unwrap();
        assert!(write.delete_table(missing).unwrap());
        write.commit().unwrap();
      }
      let error = factory
        .open(StoreRequirements::metadata())
        .await
        .unwrap_err();
      assert_eq!(error.kind(), ErrorKind::StorageCorrupt);
      assert_eq!(error.context(), "storage open");
      assert_eq!(factory.open_write_transactions(), 1);
    }
  }

  #[tokio::test]
  async fn a_misplaced_digest_cannot_be_overwritten_as_an_absent_key() {
    let directory = TempDir::new().unwrap();
    let path = directory.path().join("store.redb");
    let factory = RedbStoreFactory::new(path.clone());
    let storage: Arc<dyn Storage> = factory
      .open(StoreRequirements::metadata())
      .await
      .unwrap()
      .into();
    let transaction = put(&storage, 71, b"first", b"committed").await;
    let CommitOutcome::Committed(revision) = storage.commit(transaction).await.unwrap() else {
      panic!("seed")
    };
    drop(storage);
    let ns = test_util::namespace(PUT_NAMESPACE);
    {
      let database = redb::Database::open(&path).unwrap();
      let write = database.begin_write().unwrap();
      {
        let mut table = write.open_table(DIGESTS_TABLE).unwrap();
        let digest = table
          .remove(composite_prefix(&ns, b"first").as_slice())
          .unwrap()
          .unwrap()
          .value()
          .to_vec();
        table
          .insert(
            composite_prefix(&ns, b"second").as_slice(),
            digest.as_slice(),
          )
          .unwrap();
      }
      write.commit().unwrap();
    }
    let storage: Arc<dyn Storage> = factory
      .open(StoreRequirements::metadata())
      .await
      .unwrap()
      .into();
    for key in [b"first".as_slice(), b"second"] {
      let transaction = put(&storage, 72, key, b"unexpected").await;
      assert_eq!(
        storage.commit(transaction).await.unwrap_err().kind(),
        ErrorKind::StorageCorrupt
      );
      assert_eq!(storage.snapshot().await.unwrap().revision(), &revision);
    }
  }

  #[tokio::test]
  async fn a_missing_digest_fails_open_without_repairing_the_entry() {
    let directory = TempDir::new().unwrap();
    let path = directory.path().join("store.redb");
    let factory = RedbStoreFactory::new(path.clone());
    let storage: Arc<dyn Storage> = factory
      .open(StoreRequirements::metadata())
      .await
      .unwrap()
      .into();
    let transaction = put(&storage, 68, b"first", b"committed").await;
    let CommitOutcome::Committed(revision) = storage.commit(transaction).await.unwrap() else {
      panic!("commit")
    };
    drop(storage);
    let key = composite_prefix(&test_util::namespace(PUT_NAMESPACE), b"first");
    {
      let database = redb::Database::open(&path).unwrap();
      let write = database.begin_write().unwrap();
      assert!(
        write
          .open_table(DIGESTS_TABLE)
          .unwrap()
          .remove(key.as_slice())
          .unwrap()
          .is_some()
      );
      write.commit().unwrap();
    }
    let error = factory
      .open(StoreRequirements::metadata())
      .await
      .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::StorageCorrupt);
    assert_eq!(error.context(), "storage open");
    assert_eq!(factory.open_write_transactions(), 1);
    let database = redb::Database::open(&path).unwrap();
    let read = database.begin_read().unwrap();
    assert_eq!(super::snapshot_revision(&read).unwrap(), revision);
    assert_eq!(read.open_table(DIGESTS_TABLE).unwrap().len().unwrap(), 0);
    assert_eq!(
      read
        .open_table(ENTRIES_TABLE)
        .unwrap()
        .get_owned(key.as_slice())
        .unwrap()
        .unwrap()
        .value(),
      b"committed"
    );
  }

  #[tokio::test]
  async fn missing_revision_after_commit_fails_open_without_resetting_the_generation() {
    let directory = TempDir::new().unwrap();
    let path = directory.path().join("store.redb");
    let factory = RedbStoreFactory::new(path.clone());
    let storage: Arc<dyn Storage> = factory
      .open(StoreRequirements::metadata())
      .await
      .unwrap()
      .into();
    let transaction = put(&storage, 66, b"first", b"committed").await;
    assert!(matches!(
      storage.commit(transaction).await.unwrap(),
      CommitOutcome::Committed(_)
    ));
    drop(storage);

    // Losing a second table must not make the remaining entries look fresh.
    for remove_digests in [false, true] {
      {
        let database = redb::Database::open(&path).unwrap();
        let write = database.begin_write().unwrap();
        if remove_digests {
          assert!(write.delete_table(DIGESTS_TABLE).unwrap());
        } else {
          let mut meta = write.open_table(super::META_TABLE).unwrap();
          assert!(
            meta
              .remove(super::REVISION_META_KEY.as_bytes())
              .unwrap()
              .is_some()
          );
        }
        write.commit().unwrap();
        let snapshot = database.begin_read().unwrap();
        assert_eq!(
          super::snapshot_revision(&snapshot).unwrap_err().kind(),
          ErrorKind::StorageCorrupt
        );
      }
      let error = factory
        .open(StoreRequirements::metadata())
        .await
        .unwrap_err();
      assert_eq!(error.kind(), ErrorKind::StorageCorrupt);
      assert_eq!(error.context(), "storage open");
      assert_eq!(factory.open_write_transactions(), 1);
    }
  }

  #[tokio::test]
  async fn missing_revision_in_an_initialized_empty_store_fails_open() {
    let directory = TempDir::new().unwrap();
    let path = directory.path().join("store.redb");
    let factory = RedbStoreFactory::new(path.clone());
    factory.open(StoreRequirements::metadata()).await.unwrap();
    {
      let database = redb::Database::open(&path).unwrap();
      let write = database.begin_write().unwrap();
      assert!(write.delete_table(super::META_TABLE).unwrap());
      write.commit().unwrap();
    }
    let error = factory
      .open(StoreRequirements::metadata())
      .await
      .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::StorageCorrupt);
    assert_eq!(factory.open_write_transactions(), 1);
  }

  /// A fully initialized store reopens read-only. The fresh open is the
  /// counter's positive control.
  #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
  async fn reopening_an_initialized_store_takes_no_write_transaction() {
    let directory = TempDir::new().unwrap();
    let factory = RedbStoreFactory::new(directory.path().join("store.redb"));
    let storage: Arc<dyn Storage> = factory
      .open(StoreRequirements::metadata())
      .await
      .unwrap()
      .into();
    assert_eq!(
      factory.open_write_transactions(),
      1,
      "the fresh open initializes the file with exactly one write transaction"
    );

    // One committed entry populates its digest sidecar row through the
    // real commit path, so the reopen has nothing left to write.
    let transaction = put(&storage, 63, b"initialized", b"lands").await;
    assert!(matches!(
      storage.commit(transaction).await.unwrap(),
      CommitOutcome::Committed(_)
    ));
    drop(storage);

    factory.open(StoreRequirements::metadata()).await.unwrap();
    assert_eq!(
      factory.open_write_transactions(),
      1,
      "a fully initialized reopen takes no write transaction"
    );
  }

  const PUT_NAMESPACE: &str = "redb-flush-barrier";

  /// Prepares one absent-put transaction over the store's current
  /// revision: the tests that need a real committed-eligible shape use
  /// it.
  async fn put(
    storage: &Arc<dyn Storage>, index: u64, key: &[u8], value: &[u8],
  ) -> StoreTransaction {
    let namespace = test_util::namespace(PUT_NAMESPACE);
    let base = storage.snapshot().await.unwrap().revision().clone();
    StoreTransaction::new(
      test_util::transaction_id(index),
      base,
      vec![StoreOperation::Put {
        namespace,
        key: test_util::key(key),
        expected: StoreExpectation::Absent,
        value: StoreValue::new(Arc::from(value)),
      }],
    )
    .unwrap()
  }

  async fn hold_blocking_worker(
    runtime: &tokio::runtime::Runtime,
  ) -> (
    tokio::sync::oneshot::Sender<()>,
    tokio::task::JoinHandle<()>,
  ) {
    let (started, ready) = tokio::sync::oneshot::channel();
    let (release, held) = tokio::sync::oneshot::channel();
    let blocker = runtime.spawn_blocking(move || {
      started.send(()).unwrap();
      let _ = held.blocking_recv();
    });
    ready.await.unwrap();
    (release, blocker)
  }

  #[test]
  fn flush_waits_for_a_cancelled_snapshot_still_queued_on_the_blocking_pool() {
    use futures_util::FutureExt;
    use tokio::runtime::Builder;

    let runtime = Builder::new_current_thread()
      .max_blocking_threads(1)
      .build()
      .unwrap();
    runtime.block_on(async {
      let directory = TempDir::new().unwrap();
      let factory = RedbStoreFactory::new(directory.path().join("store.redb"));
      let storage = factory.open(StoreRequirements::metadata()).await.unwrap();
      let (release, blocker) = hold_blocking_worker(&runtime).await;
      // Poll once and drop the caller before the blocking read can start.
      assert!(storage.snapshot().now_or_never().is_none());
      let mut flush = storage.flush();
      assert!(flush.as_mut().now_or_never().is_none());
      release.send(()).unwrap();
      flush.await.unwrap();
      drop(storage);
      factory.open(StoreRequirements::metadata()).await.unwrap();
      blocker.await.unwrap();
    });
  }

  #[test]
  fn flush_waits_for_every_execution_of_a_duplicate_id() {
    use futures_util::FutureExt;
    use tokio::runtime::Builder;

    let queued = Builder::new_current_thread()
      .max_blocking_threads(1)
      .build()
      .unwrap();
    let runtime = Builder::new_current_thread().enable_all().build().unwrap();
    runtime.block_on(async {
      let directory = TempDir::new().unwrap();
      let factory = RedbStoreFactory::new(directory.path().join("store.redb"));
      let storage: Arc<dyn Storage> = factory
        .open(StoreRequirements::metadata())
        .await
        .unwrap()
        .into();
      let transaction = put(&storage, 64, b"duplicate", b"lands").await;

      // Start a barrier while only a reader pins the database. A commit
      // registered before its release must keep that same barrier pending.
      let reader = storage.snapshot().await.unwrap();
      let mut overlap = storage.flush();
      assert!(overlap.as_mut().now_or_never().is_none());

      // Occupy the separate pool's only worker. The abandoned commit is
      // registered but cannot run until we explicitly release the worker.
      let (release, blocker) = hold_blocking_worker(&queued).await;
      {
        let _entered = queued.enter();
        drop(storage.commit(transaction.clone()));
      }
      drop(reader);
      assert!(
        overlap.as_mut().now_or_never().is_none(),
        "flush crossed a still-queued commit"
      );
      let mut flush = storage.flush();
      assert!(flush.as_mut().now_or_never().is_none());

      // The second execution can finish on this runtime, but neither
      // waiter may bypass the first execution still queued on the other.
      let CommitOutcome::Committed(revision) = storage.commit(transaction).await.unwrap() else {
        panic!("the duplicate must commit");
      };
      assert!(overlap.as_mut().now_or_never().is_none());
      assert!(flush.as_mut().now_or_never().is_none());

      release.send(()).unwrap();
      tokio::try_join!(flush, overlap).unwrap();
      drop(storage);
      let reopened = factory.open(StoreRequirements::metadata()).await.unwrap();
      let snapshot = reopened.snapshot().await.unwrap();
      assert_eq!(snapshot.revision(), &revision);
      assert_eq!(
        snapshot
          .get(
            &test_util::namespace(PUT_NAMESPACE),
            &test_util::key(b"duplicate")
          )
          .await
          .unwrap(),
        Some(test_util::value(b"lands"))
      );
      blocker.await.unwrap();
    });
  }

  /// `flush` is the execution completion barrier: while a commit is
  /// parked just before its durable landing, flush must not resolve (an
  /// immediate `Ok(())` is exactly the shutdown race), and once the
  /// execution ends, flush resolves and the parked commit has landed.
  #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
  async fn flush_waits_for_an_in_flight_execution_to_end() {
    let directory = TempDir::new().unwrap();
    let factory = RedbStoreFactory::new(directory.path().join("store.redb"));
    let storage: Arc<dyn Storage> = factory
      .open(StoreRequirements::metadata())
      .await
      .unwrap()
      .into();
    let transaction = put(&storage, 61, b"barrier", b"lands").await;
    let id = transaction.id().clone();

    // Park the commit just before its durable landing.
    let hold = LandingHold::arm();
    let commit = tokio::spawn({
      let storage = Arc::clone(&storage);
      async move { storage.commit(transaction).await }
    });
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
      while !landing_hold_reached_by(&id) {
        tokio::task::yield_now().await;
      }
    })
    .await
    .expect("the landing hold is reached within the box");

    // The barrier holds while the execution is mid-commit.
    let flush = tokio::spawn({
      let storage = Arc::clone(&storage);
      async move { storage.flush().await }
    });
    tokio::time::sleep(std::time::Duration::from_millis(150)).await;
    assert!(
      !flush.is_finished(),
      "flush must not resolve while an execution is still mid-commit"
    );

    // The execution ends and the barrier resolves behind it.
    drop(hold);
    flush.await.unwrap().unwrap();
    assert!(matches!(
      commit.await.unwrap().unwrap(),
      CommitOutcome::Committed(_)
    ));
  }

  /// The barrier covers the detached case the shutdown path actually
  /// meets: the commit's caller is cancelled mid-flight, the execution
  /// keeps running, and flush still waits for the true landing before
  /// resolving, so the durable evidence is there to read.
  #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
  async fn flush_waits_for_a_cancelled_callers_detached_execution() {
    let directory = TempDir::new().unwrap();
    let factory = RedbStoreFactory::new(directory.path().join("store.redb"));
    let storage: Arc<dyn Storage> = factory
      .open(StoreRequirements::metadata())
      .await
      .unwrap()
      .into();
    let transaction = put(&storage, 62, b"detached-barrier", b"lands").await;
    let id = transaction.id().clone();

    let hold = LandingHold::arm();
    let commit = tokio::spawn({
      let storage = Arc::clone(&storage);
      async move { storage.commit(transaction).await }
    });
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
      while !landing_hold_reached_by(&id) {
        tokio::task::yield_now().await;
      }
    })
    .await
    .expect("the landing hold is reached within the box");
    // The caller is cancelled; the blocking execution keeps running.
    commit.abort();
    assert!(commit.await.unwrap_err().is_cancelled());

    let flush = tokio::spawn({
      let storage = Arc::clone(&storage);
      async move { storage.flush().await }
    });
    tokio::time::sleep(std::time::Duration::from_millis(150)).await;
    assert!(
      !flush.is_finished(),
      "flush must not resolve behind a cancelled caller's still-running execution"
    );

    drop(hold);
    flush.await.unwrap().unwrap();
    drop(storage);
    let reopened = factory.open(StoreRequirements::metadata()).await.unwrap();
    let snapshot = reopened.snapshot().await.unwrap();
    assert_eq!(snapshot.revision().as_bytes(), &1_u64.to_be_bytes());
    assert_eq!(
      snapshot
        .get(
          &test_util::namespace(PUT_NAMESPACE),
          &test_util::key(b"detached-barrier")
        )
        .await
        .unwrap(),
      Some(test_util::value(b"lands"))
    );
  }

  /// The barrier also covers the read side: a
  /// snapshot handle still held, or a snapshot blocking task still
  /// running, clones and pins the `Database` past the shutdown reply,
  /// and a restart on the same factory then races the file-lock release
  /// and observes `StorageLocked`. While a snapshot handle is alive,
  /// flush must not resolve; when the handle drops, flush resolves.
  #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
  async fn flush_waits_for_an_outstanding_snapshot_execution() {
    let directory = TempDir::new().unwrap();
    let factory = RedbStoreFactory::new(directory.path().join("store.redb"));
    let storage: Arc<dyn Storage> = factory
      .open(StoreRequirements::metadata())
      .await
      .unwrap()
      .into();

    // The snapshot's blocking read has already returned, but the
    // handle keeps the reader slot, exactly the shape the shutdown
    // path leaves behind when a plane's snapshot outlives the barrier.
    let snapshot = storage.snapshot().await.unwrap();
    let flush = tokio::spawn({
      let storage = Arc::clone(&storage);
      async move { storage.flush().await }
    });
    tokio::time::sleep(std::time::Duration::from_millis(150)).await;
    assert!(
      !flush.is_finished(),
      "flush must not resolve while a snapshot handle still pins the database"
    );

    // Dropping the handle releases the slot; the barrier resolves
    // behind it, and the factory (the shutdown contract this guards)
    // can reopen the same file immediately afterwards.
    drop(snapshot);
    flush.await.unwrap().unwrap();
    drop(storage);
    factory.open(StoreRequirements::metadata()).await.unwrap();
  }

  /// The store file is created with its final private 0600 mode (unix):
  /// the metadata store may host key custody, so a umask-default
  /// world-readable seed file is a custody defect from the first byte.
  #[cfg(unix)]
  #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
  async fn store_file_is_created_with_private_permissions() {
    use std::os::unix::fs::MetadataExt as _;

    let directory = TempDir::new().unwrap();
    let path = directory.path().join("store.redb");
    RedbStoreFactory::new(path.clone())
      .open(StoreRequirements::metadata())
      .await
      .unwrap();
    let mode = std::fs::metadata(&path).unwrap().mode() & 0o777;
    assert_eq!(mode, 0o600);
  }

  /// A pre-existing store file whose permissions are wider than 0600 is
  /// tightened on open (unix): mode defects surface as custody hygiene,
  /// never as silent exposure.
  #[cfg(unix)]
  #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
  async fn wide_store_file_permissions_are_tightened_on_open() {
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

    let directory = TempDir::new().unwrap();
    let path = directory.path().join("store.redb");
    let factory = RedbStoreFactory::new(path.clone());
    factory.open(StoreRequirements::metadata()).await.unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();

    drop(factory.open(StoreRequirements::metadata()).await.unwrap());
    let mode = std::fs::metadata(&path).unwrap().mode() & 0o777;
    assert_eq!(mode, 0o600);
  }
}
