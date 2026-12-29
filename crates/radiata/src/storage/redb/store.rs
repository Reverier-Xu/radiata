//! The redb production storage adapter implementing the backend-neutral
//! storage SPI.
//!
//! Logical layout: one `&[u8] -> &[u8]` entries table keyed by
//! `namespace-tag ++ 0x00 ++ key`, one receipts table keyed by transaction
//! text, and one meta table holding the strictly increasing generation
//! counter as the store revision. Every commit fsyncs
//! (`Durability::Immediate`), so a receipt survives process and OS
//! crashes. Read transactions are provider-owned immutable snapshots;
//! scans stream one ordered redb range without materializing the namespace.
//!
//! The database file may host key custody: the default key store persists
//! raw ML-DSA-65 seed rows into the same metadata store that journals the
//! key intents referring to them (see `crate::keys::metadata`). The file
//! therefore carries its final 0600 mode from creation and is tightened
//! back to 0600 on every open, warning once when an existing file was
//! found wider (mirroring the custody hygiene of `crate::keys::file`).

use std::{fmt, path::PathBuf, sync::Arc};

use redb::{Database, Durability, ReadableDatabase, ReadableTable, TableDefinition};

use crate::{
  BoxFuture, CommitOutcome, CommitReceipt, Digest, DurabilityLevel, Error, ProviderErrorContext,
  ProviderErrorKind, ReconcileOutcome, Result, StoreCapabilities, StoreEntry, StoreKey,
  StoreNamespace, StoreOperation, StoreRequirements, StoreRevision, StoreTransaction, StoreValue,
  TransactionId,
  provider::{Storage, StorageFactory, StoreScan, StoreSnapshot},
};

// The `relay-*` table names are frozen wire names persisted inside
// existing redb files, so they must never change.
const ENTRIES_TABLE: TableDefinition<&[u8], &[u8]> = TableDefinition::new("relay-entries-v1");
const DIGESTS_TABLE: TableDefinition<&[u8], &[u8]> = TableDefinition::new("relay-digests-v1");
const RECEIPTS_TABLE: TableDefinition<&[u8], &[u8]> = TableDefinition::new("relay-receipts-v1");
const VALUE_DIGEST_BYTES: usize = 32;
const META_TABLE: TableDefinition<&[u8], &[u8]> = TableDefinition::new("relay-meta-v1");
const REVISION_META_KEY: &str = "revision";
const RECEIPT_VALUE_BYTES: usize = 40;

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
/// point (`1..6`: after begin, after conditions, after mutations, after
/// the revision bump, after the receipt insert) to the old one. The
/// crash matrices import this, so renumbering a hook desyncs nothing.
/// Must track the `crash_hook`
/// numbering in this module.
#[cfg(test)]
pub(crate) const FIRST_COMMITTED_POINT: u8 = 6;
/// Highest live `crash_hook` boundary of this commit path; the crash
/// matrices scan points `1..=LAST_POINT`. Must track the `crash_hook`
/// numbering in this module.
#[cfg(test)]
pub(crate) const LAST_POINT: u8 = 6;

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
/// commit (the receipt row is staged but not yet durable), so a test can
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

/// Test-only scan-failure injection for the backfill regression,
/// owned by the one factory that armed it: armed as
/// the number of entries the scan may yield before failing, and
/// consumed one-shot by the first scan of an open on that factory that
/// reaches the threshold, so the fault can never leak into another
/// test's open. `usize::MAX` disarms. The threshold is compiled only
/// into test builds; production carries the zero-sized disarmed shape,
/// so the open path keeps no extra branch or field weight. Mirrors the
/// crash-hook and landing-hold pattern: test builds only.
#[derive(Clone)]
struct BackfillScanFault {
  /// The armed threshold, `usize::MAX` when disarmed. Shared through an
  /// `Arc` so the open's blocking task observes and disarms this
  /// factory's own fault, and no copy can fire again on a later open.
  #[cfg(test)]
  after: Arc<std::sync::atomic::AtomicUsize>,
}

impl BackfillScanFault {
  /// The disarmed fault every production factory and every unarmed test
  /// factory carries.
  fn disarmed() -> Self {
    Self {
      #[cfg(test)]
      after: Arc::new(std::sync::atomic::AtomicUsize::new(usize::MAX)),
    }
  }

  /// Arms the one-shot fault to fail the scan once it has yielded
  /// `after` entries.
  #[cfg(test)]
  fn armed(after: usize) -> Self {
    Self {
      after: Arc::new(std::sync::atomic::AtomicUsize::new(after)),
    }
  }

  /// Consults the fault at the top of one scan iteration: an armed
  /// threshold fails the open typed and disarms itself, so the next
  /// scan on the same factory runs clean. The non-test body is just
  /// `Ok(())`, so the production open path carries no branch.
  fn check(&self, _scanned: usize) -> Result<()> {
    #[cfg(test)]
    self.check_armed(_scanned)?;
    Ok(())
  }

  /// The test-build half of [`BackfillScanFault::check`]: fires once
  /// the scan reaches the armed count and disarms itself.
  #[cfg(test)]
  fn check_armed(&self, scanned: usize) -> Result<()> {
    use std::sync::atomic::Ordering;
    if scanned < self.after.load(Ordering::SeqCst) {
      return Ok(());
    }
    self.after.store(usize::MAX, Ordering::SeqCst);
    Err(Error::provider(
      ProviderErrorKind::Io,
      ProviderErrorContext::StorageOpen,
    ))
  }
}

/// Test-only count of the write transactions one factory's opens took
/// (the initialize and backfill steps, one transaction each). The field
/// is compiled only into test builds, so production carries the
/// zero-sized shape and the open path keeps no extra state. Mirrors the
/// [`BackfillScanFault`] pattern.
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
  /// The backfill scan fault this factory owns: disarmed in production
  /// (a zero-sized field), armed only through
  /// [`RedbStoreFactory::with_backfill_scan_fault`] in test builds.
  backfill_scan_fault: BackfillScanFault,
  /// The write transactions this factory's opens took: zero-sized in
  /// production, counted in test builds so a reopen's no-write contract
  /// is observable.
  open_writes: OpenWriteCounter,
}

impl RedbStoreFactory {
  pub(crate) fn new(path: PathBuf) -> Self {
    Self {
      path,
      backfill_scan_fault: BackfillScanFault::disarmed(),
      open_writes: OpenWriteCounter::default(),
    }
  }

  /// Builds a factory whose next backfill scan fails once it has
  /// yielded `after` entries. The fault lives
  /// on this factory alone, so a concurrent test's open can never
  /// consume it.
  #[cfg(test)]
  pub(crate) fn with_backfill_scan_fault(path: PathBuf, after: usize) -> Self {
    Self {
      path,
      backfill_scan_fault: BackfillScanFault::armed(after),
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
      let backfill_scan_fault = self.backfill_scan_fault.clone();
      let open_writes = self.open_writes.clone();
      let database = tokio::task::spawn_blocking(move || {
        prepare_store_file(&path, ProviderErrorContext::StorageOpen)?;
        Database::create(&path)
          .map_err(|error| map_database_error(error, ProviderErrorContext::StorageOpen))
      })
      .await
      .map_err(|_| internal(ProviderErrorContext::StorageOpen))??;
      let database = Arc::new(database);
      let init_database = Arc::clone(&database);
      tokio::task::spawn_blocking(move || {
        upgrade_on_open(&init_database, &backfill_scan_fault, &open_writes)
      })
      .await
      .map_err(|_| internal(ProviderErrorContext::StorageOpen))??;
      Ok(Box::new(RedbStorage {
        database,
        detached: Arc::new(DetachedCommits::default()),
        readers: Arc::new(SnapshotReaders::default()),
      }) as Box<dyn Storage>)
    })
  }
}

struct RedbStorage {
  database: Arc<Database>,
  /// Blocking commits can outlive their callers. Reconciliation waits for
  /// all executions of its id; flush waits for the entire registry.
  detached: Arc<DetachedCommits>,
  /// The in-flight snapshot executions: a
  /// snapshot's `spawn_blocking` read clones the database and the
  /// returned handle keeps the read transaction open, so a live slot
  /// pins the `Database`, and its file lock, exactly like a detached
  /// commit does. [`Storage::flush`] awaits the gate draining, so the
  /// barrier covers every execution that holds the database, not only
  /// commits.
  readers: Arc<SnapshotReaders>,
}

/// Counts the snapshot executions that still hold the database: one
/// slot per [`Storage::snapshot`] call, from the moment its blocking
/// read is admitted until the returned snapshot handle drops. The
/// detached-commit registry cannot see these executions (they never
/// register a transaction), yet they can hold the last
/// `Arc<Database>` past the shutdown reply, so a restart then loses the
/// race for the file lock and observes `StorageLocked`. The flush
/// barrier therefore drains this gate as well.
#[derive(Default)]
struct SnapshotReaders {
  live: std::sync::Mutex<usize>,
  settled: tokio::sync::Notify,
}

impl SnapshotReaders {
  fn acquire(self: &Arc<Self>) -> SnapshotReadGuard {
    *self
      .live
      .lock()
      .unwrap_or_else(|poisoned| poisoned.into_inner()) += 1;
    SnapshotReadGuard {
      readers: Arc::clone(self),
    }
  }

  fn is_idle(&self) -> bool {
    *self
      .live
      .lock()
      .unwrap_or_else(|poisoned| poisoned.into_inner())
      == 0
  }
}

/// Holds one [`SnapshotReaders`] slot: acquired before the snapshot's
/// blocking task is spawned, moved into the returned snapshot handle on
/// success, and dropped on every other exit path (read failure, task
/// panic, or an abandoned result), so the gate counts exactly the
/// executions that still pin the database.
struct SnapshotReadGuard {
  readers: Arc<SnapshotReaders>,
}

impl Drop for SnapshotReadGuard {
  fn drop(&mut self) {
    *self
      .readers
      .live
      .lock()
      .unwrap_or_else(|poisoned| poisoned.into_inner()) -= 1;
    self.readers.settled.notify_waiters();
  }
}

#[derive(Default)]
struct DetachedCommits {
  live: std::sync::Mutex<std::collections::BTreeMap<TransactionId, Landing>>,
  drained: tokio::sync::Notify,
}

#[derive(Default)]
struct Landing {
  executions: usize,
  landed: Arc<tokio::sync::Notify>,
}

impl DetachedCommits {
  fn acquire(self: &Arc<Self>, id: TransactionId) -> DetachedLandingGuard {
    self
      .live
      .lock()
      .unwrap_or_else(|poisoned| poisoned.into_inner())
      .entry(id.clone())
      .or_default()
      .executions += 1;
    DetachedLandingGuard {
      registry: Arc::clone(self),
      id,
    }
  }

  async fn wait_for_landing(&self, id: &TransactionId) {
    loop {
      // Subscribe under the lock: notify_waiters covers even unpolled
      // futures. On wake, check again in case the id was readmitted.
      let notified = self
        .live
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .get(id)
        .map(|landing| Arc::clone(&landing.landed).notified_owned());
      let Some(notified) = notified else { return };
      notified.await;
    }
  }

  async fn drain(&self) {
    loop {
      let notified = self.drained.notified();
      if self
        .live
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .is_empty()
      {
        return;
      }
      notified.await;
    }
  }
}

struct DetachedLandingGuard {
  registry: Arc<DetachedCommits>,
  id: TransactionId,
}

impl Drop for DetachedLandingGuard {
  fn drop(&mut self) {
    let mut live = self
      .registry
      .live
      .lock()
      .unwrap_or_else(|poisoned| poisoned.into_inner());
    let Some(landing) = live.get_mut(&self.id) else {
      return;
    };
    landing.executions -= 1;
    if landing.executions != 0 {
      return;
    }
    let landed = Arc::clone(&landing.landed);
    live.remove(&self.id);
    let drained = live.is_empty();
    drop(live);
    landed.notify_waiters();
    if drained {
      self.registry.drained.notify_waiters();
    }
  }
}

/// Field order releases the database before signaling completion, even
/// on panic or when a queued blocking task is dropped without running.
struct DetachedCommit {
  database: Arc<Database>,
  _landing: DetachedLandingGuard,
}

impl DetachedCommit {
  fn run(self, transaction: StoreTransaction) -> Result<CommitOutcome> {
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
    let database = Arc::clone(&self.database);
    let readers = Arc::clone(&self.readers);
    Box::pin(async move {
      // `begin_read` takes the database's internal file lock and can
      // block behind a durable commit, so the open (and the revision
      // read it seeds) runs on the blocking pool: write pressure can
      // never stall the async runtime thread. The reader slot is taken
      // before the task is admitted and rides the returned handle:
      // the blocking task clones the database,
      // so an execution the awaiting future abandoned still pins the
      // `Database`, and its file lock, until the handle drops, and
      // the flush barrier must see it.
      let guard = readers.acquire();
      let snapshot = tokio::task::spawn_blocking(move || {
        let transaction = database
          .begin_read()
          .map_err(|error| map_transaction_error(error, ProviderErrorContext::StorageSnapshot))?;
        let revision = snapshot_revision(&transaction)?;
        Ok::<RedbSnapshot, Error>(RedbSnapshot {
          transaction,
          revision,
          _readers: guard,
        })
      })
      .await
      .map_err(|_| internal(ProviderErrorContext::StorageSnapshot))??;
      Ok(Box::new(snapshot) as Box<dyn StoreSnapshot>)
    })
  }

  fn commit<'a>(&'a self, transaction: StoreTransaction) -> BoxFuture<'a, Result<CommitOutcome>> {
    // Admit before spawning: dropping the caller's unpolled future
    // detaches the task but cannot release its registration.
    let commit = DetachedCommit {
      _landing: self.detached.acquire(transaction.id().clone()),
      database: Arc::clone(&self.database),
    };
    let execution = tokio::task::spawn_blocking(move || commit.run(transaction));
    Box::pin(async move {
      execution
        .await
        .map_err(|_| internal(ProviderErrorContext::StorageCommit))?
    })
  }

  fn reconcile<'a>(
    &'a self, transaction: &'a TransactionId, digest: &'a Digest,
  ) -> BoxFuture<'a, Result<ReconcileOutcome>> {
    Box::pin(async move {
      self.detached.wait_for_landing(transaction).await;
      let read = self
        .database
        .begin_read()
        .map_err(|error| map_transaction_error(error, ProviderErrorContext::StorageReconcile))?;
      let receipts = read
        .open_table(RECEIPTS_TABLE)
        .map_err(|error| map_table_error(error, ProviderErrorContext::StorageReconcile))?;
      let receipt = read_receipt(&receipts, transaction)?;
      Ok(crate::provider::classify_receipt(receipt, digest))
    })
  }

  fn flush<'a>(&'a self) -> BoxFuture<'a, Result<()>> {
    // The completion barrier, deliberately distinct from the durability
    // guarantee: every commit already fsyncs (`Durability::Immediate`),
    // so a landed transaction needs no second flush. What a shutdown
    // caller must additionally know is that no in-flight execution
    // still holds the database or is about to commit. This awaits the
    // detached registry draining to empty, so every registered
    // execution has ended (committed, failed, or rolled back) before
    // the caller resumes, and then the
    // snapshot readers draining to idle: a
    // snapshot execution (its blocking read still running or its
    // handle still held) pins the database exactly like a commit
    // does, and leaving it outside the barrier would let the file lock
    // outlive the shutdown reply. Sequencing is sound because the
    // barrier runs only after every runtime plane is torn down, so no
    // new execution of either kind can be admitted behind it.
    let readers = Arc::clone(&self.readers);
    Box::pin(async move {
      self.detached.drain().await;
      loop {
        if readers.is_idle() {
          return Ok(());
        }
        // A caller that leaks a snapshot handle holds the barrier open;
        // surface the wait so the shutdown never hangs silently.
        tracing::debug!("storage flush waiting for snapshot readers to drain");
        let notified = readers.settled.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        // Re-check under the slot accounting the enable observed: a
        // handle dropped between the idle check and the enable already
        // released its slot, and the gate is already idle.
        if readers.is_idle() {
          return Ok(());
        }
        notified.await;
      }
    })
  }
}

struct RedbSnapshot {
  transaction: redb::ReadTransaction,
  revision: StoreRevision,
  /// The reader slot this snapshot holds (see [`SnapshotReadGuard`]):
  /// dropping the handle, not the blocking read's return, is what
  /// releases the database, so the barrier waits for handles too.
  /// Drop-only, like the landing hold's `_lock`.
  _readers: SnapshotReadGuard,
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

/// A persisted digest sidecar row is missing or malformed: the commit
/// path maintains both sides atomically, so this is storage corruption.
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

fn owned_value(bytes: &[u8]) -> StoreValue {
  StoreValue::new(Arc::from(bytes))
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

/// Decodes the persisted 8-byte big-endian generation counter. The
/// bytes come from the on-disk revision row (or a receipt tail), never
/// from the caller, so any other shape is storage corruption that
/// fails closed.
fn decode_revision(bytes: &[u8], context: ProviderErrorContext) -> Result<u64> {
  let raw: [u8; 8] = bytes
    .try_into()
    .map_err(|_| super::super::storage_corrupt(context))?;
  Ok(u64::from_be_bytes(raw))
}

fn encode_receipt(digest: &Digest, generation: u64) -> Vec<u8> {
  let mut bytes = Vec::with_capacity(RECEIPT_VALUE_BYTES);
  bytes.extend_from_slice(digest.as_bytes());
  bytes.extend_from_slice(&generation.to_be_bytes());
  bytes
}

fn read_receipt(
  receipts: &impl ReadableTable<&'static [u8], &'static [u8]>, transaction: &TransactionId,
) -> Result<Option<CommitReceipt>> {
  let stored = receipts
    .get(transaction.as_str().as_bytes())
    .map_err(|error| map_storage_error(error, ProviderErrorContext::StorageReconcile))?;
  Ok(match stored {
    Some(guard) => {
      let bytes = guard.value();
      if bytes.len() != RECEIPT_VALUE_BYTES {
        return Err(super::super::storage_corrupt(
          ProviderErrorContext::StorageReconcile,
        ));
      }
      let (digest_bytes, revision_bytes) = bytes.split_at(32);
      let digest_digest: [u8; 32] = digest_bytes
        .try_into()
        .map_err(|_| super::super::storage_corrupt(ProviderErrorContext::StorageReconcile))?;
      let generation = decode_revision(revision_bytes, ProviderErrorContext::StorageReconcile)?;
      Some(CommitReceipt::new(
        transaction.clone(),
        Digest::from_bytes(digest_digest),
        StoreRevision::new(Arc::from(generation.to_be_bytes()))?,
      ))
    }
    None => None,
  })
}

fn snapshot_revision(transaction: &redb::ReadTransaction) -> Result<StoreRevision> {
  let meta = transaction
    .open_table(META_TABLE)
    .map_err(|error| map_table_error(error, ProviderErrorContext::StorageSnapshot))?;
  let generation = current_generation(&meta, ProviderErrorContext::StorageSnapshot)?;
  StoreRevision::new(Arc::from(generation.to_be_bytes()))
}

/// What an open's write phase still has to do, as decided by one
/// read-only preflight transaction: the schema rows (the meta revision
/// and the four tables) and every entry's value-digest sidecar row.
struct OpenWrite {
  /// A fresh database or an upgrade from before the digest sidecar.
  initialize: bool,
  /// At least one entry has no persisted value-digest sidecar row.
  backfill: bool,
}

/// Runs an open's write phase: nothing at all when the read-only
/// preflight found the file fully initialized, otherwise exactly the
/// steps it found missing, each one a `Durability::Immediate` write
/// transaction, so a needed upgrade keeps the store's crash-safety.
fn upgrade_on_open(
  database: &Database, scan_fault: &BackfillScanFault, writes: &OpenWriteCounter,
) -> Result<()> {
  let Some(steps) = open_write_steps(database)? else {
    return Ok(());
  };
  if steps.initialize {
    writes.note();
    initialize(database)?;
  }
  if steps.backfill {
    writes.note();
    backfill_value_digests(database, scan_fault)?;
  }
  Ok(())
}

/// Decides an open's write phase from one read-only transaction: the
/// schema is complete when the meta revision row and every table exist,
/// and the value digests are complete when no entry lacks its sidecar
/// row. `None` means nothing is missing, so reopening an initialized
/// store takes no write transaction: no write lock and no fsync.
fn open_write_steps(database: &Database) -> Result<Option<OpenWrite>> {
  let read = database
    .begin_read()
    .map_err(|error| map_transaction_error(error, ProviderErrorContext::StorageOpen))?;
  let open = |table| match read.open_table(table) {
    Ok(table) => Ok(Some(table)),
    Err(redb::TableError::TableDoesNotExist(_)) => Ok(None),
    Err(error) => Err(map_table_error(error, ProviderErrorContext::StorageOpen)),
  };
  let meta = open(META_TABLE)?;
  let entries = open(ENTRIES_TABLE)?;
  let digests = open(DIGESTS_TABLE)?;
  let receipts = open(RECEIPTS_TABLE)?;
  // Only a fresh or entries-only file can start at generation zero.
  // The original layout already created meta, entries and receipts in
  // one transaction. Only the digest sidecar can be rebuilt from them.
  match (&meta, &entries, &receipts, &digests) {
    (None, _, None, None) => {}
    (Some(meta), Some(_), Some(_), _) => {
      current_generation(meta, ProviderErrorContext::StorageOpen)?;
    }
    _ => {
      return Err(super::super::storage_corrupt(
        ProviderErrorContext::StorageOpen,
      ));
    }
  }
  let initialize = digests.is_none();
  // The first entry without a sidecar row settles the verdict: a
  // complete file is scanned once, read-only, and a file needing the
  // upgrade never scans past its first gap.
  let mut backfill = false;
  if let Some(entries) = &entries {
    let mut cursor = entries
      .iter()
      .map_err(|error| map_storage_error(error, ProviderErrorContext::StorageOpen))?;
    while let Some((key, _)) = cursor
      .next()
      .transpose()
      .map_err(|error| map_storage_error(error, ProviderErrorContext::StorageOpen))?
    {
      let present = match &digests {
        Some(digests) => digests
          .get(key.value())
          .map_err(|error| map_storage_error(error, ProviderErrorContext::StorageOpen))?
          .is_some(),
        None => false,
      };
      if !present {
        backfill = true;
        break;
      }
    }
  }
  if !initialize && !backfill {
    return Ok(None);
  }
  Ok(Some(OpenWrite {
    initialize,
    backfill,
  }))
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
    if meta
      .get(REVISION_META_KEY.as_bytes())
      .map_err(|error| map_storage_error(error, ProviderErrorContext::StorageOpen))?
      .is_none()
    {
      meta
        .insert(REVISION_META_KEY.as_bytes(), 0_u64.to_be_bytes().as_slice())
        .map_err(|error| map_storage_error(error, ProviderErrorContext::StorageOpen))?;
    }
    write
      .open_table(ENTRIES_TABLE)
      .map_err(|error| map_table_error(error, ProviderErrorContext::StorageOpen))?;
    write
      .open_table(DIGESTS_TABLE)
      .map_err(|error| map_table_error(error, ProviderErrorContext::StorageOpen))?;
    write
      .open_table(RECEIPTS_TABLE)
      .map_err(|error| map_table_error(error, ProviderErrorContext::StorageOpen))?;
  }
  write
    .commit()
    .map_err(|error| map_commit_error(error, ProviderErrorContext::StorageOpen))?;
  Ok(())
}

/// Backfills persisted value digests for entries that carry no digest
/// sidecar row. One write transaction over the whole table: a pre-digest
/// file upgrades transparently on its first open, and a crash
/// leaves the file at the complete old or new state. Fresh files find
/// nothing to backfill. The factory's scan fault is consulted at the
/// top of every iteration, so a test can fail the open between two
/// entries.
fn backfill_value_digests(database: &Database, scan_fault: &BackfillScanFault) -> Result<()> {
  let mut write = database
    .begin_write()
    .map_err(|error| map_transaction_error(error, ProviderErrorContext::StorageOpen))?;
  write
    .set_durability(Durability::Immediate)
    .map_err(|error| map_durability_error(error, ProviderErrorContext::StorageOpen))?;
  {
    let entries = write
      .open_table(ENTRIES_TABLE)
      .map_err(|error| map_table_error(error, ProviderErrorContext::StorageOpen))?;
    let mut digests = write
      .open_table(DIGESTS_TABLE)
      .map_err(|error| map_table_error(error, ProviderErrorContext::StorageOpen))?;
    let mut pending: Vec<(Vec<u8>, Digest)> = Vec::new();
    let mut cursor = entries
      .iter()
      .map_err(|error| map_storage_error(error, ProviderErrorContext::StorageOpen))?;
    let mut scanned = 0_usize;
    // A failing iterator is the open's failure, never a silent early
    // EOF: the loop surfaces every error before the write transaction
    // commits, so a partial backfill can never pose as a completed
    // upgrade.
    loop {
      scan_fault.check(scanned)?;
      let entry = cursor
        .next()
        .transpose()
        .map_err(|error| map_storage_error(error, ProviderErrorContext::StorageOpen))?;
      let Some((key, value)) = entry else {
        break;
      };
      scanned += 1;
      if digests
        .get(key.value())
        .map_err(|error| map_storage_error(error, ProviderErrorContext::StorageOpen))?
        .is_none()
      {
        pending.push((
          key.value().to_vec(),
          owned_value(value.value()).digest().clone(),
        ));
      }
    }
    for (key, digest) in pending {
      digests
        .insert(key.as_slice(), digest.as_bytes().as_slice())
        .map_err(|error| map_storage_error(error, ProviderErrorContext::StorageCommit))?;
    }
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

  let receipt = {
    let mut entries = write
      .open_table(ENTRIES_TABLE)
      .map_err(|error| map_table_error(error, ProviderErrorContext::StorageCommit))?;
    let mut digests = write
      .open_table(DIGESTS_TABLE)
      .map_err(|error| map_table_error(error, ProviderErrorContext::StorageCommit))?;
    let mut receipts = write
      .open_table(RECEIPTS_TABLE)
      .map_err(|error| map_table_error(error, ProviderErrorContext::StorageCommit))?;
    let mut meta = write
      .open_table(META_TABLE)
      .map_err(|error| map_table_error(error, ProviderErrorContext::StorageCommit))?;

    // Idempotent replay: an existing receipt for the same transaction is
    // authoritative; a different digest for that identity fails closed.
    // The base check is the only reader of the current generation and it
    // must run strictly between the receipt replay and the condition
    // loop, so the apply phase reuses the value the check closure stored.
    let mut generation_slot = None;
    if let Some(outcome) = crate::provider::commit_precheck(
      &transaction,
      |id: &TransactionId| read_receipt(&receipts, id),
      || {
        let generation = current_generation(&meta, ProviderErrorContext::StorageCommit)?;
        generation_slot = Some(generation);
        StoreRevision::new(Arc::from(generation.to_be_bytes()))
      },
      |namespace: &StoreNamespace, key: &StoreKey| {
        let composite = composite_key(namespace, key);
        let stored = entries
          .get(&*composite)
          .map_err(|error| map_storage_error(error, ProviderErrorContext::StorageCommit))?;
        if stored.is_none() {
          return Ok(None);
        }
        // The commit path keeps every entry's digest row current in the
        // same transaction, so a missing row is storage corruption.
        let persisted = digests
          .get(&*composite)
          .map_err(|error| map_storage_error(error, ProviderErrorContext::StorageCommit))?
          .ok_or_else(|| super::super::storage_corrupt(ProviderErrorContext::StorageCommit))?;
        let bytes: [u8; VALUE_DIGEST_BYTES] = persisted
          .value()
          .try_into()
          .map_err(|_| super::super::storage_corrupt(ProviderErrorContext::StorageCommit))?;
        Ok(Some(Digest::from_bytes(bytes)))
      },
    )? {
      return Ok(outcome);
    }
    let generation = generation_slot.ok_or_else(|| Error::internal("redb generation"))?;
    let next_generation = generation.checked_add(1).ok_or_else(|| {
      Error::provider(
        ProviderErrorKind::ResourceExhausted,
        ProviderErrorContext::StorageCommit,
      )
    })?;
    crash_hook(2);
    for operation in transaction.operations() {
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
        StoreOperation::ForgetReceipt {
          transaction: forgotten,
          ..
        } => {
          receipts
            .remove(forgotten.as_str().as_bytes())
            .map_err(|error| map_storage_error(error, ProviderErrorContext::StorageCommit))?;
        }
      }
    }
    crash_hook(3);
    meta
      .insert(
        REVISION_META_KEY.as_bytes(),
        next_generation.to_be_bytes().as_slice(),
      )
      .map_err(|error| map_storage_error(error, ProviderErrorContext::StorageCommit))?;
    crash_hook(4);
    let receipt = CommitReceipt::new(
      transaction.id().clone(),
      transaction.operation_digest().clone(),
      StoreRevision::new(Arc::from(next_generation.to_be_bytes()))?,
    );
    receipts
      .insert(
        transaction.id().as_str().as_bytes(),
        encode_receipt(transaction.operation_digest(), next_generation).as_slice(),
      )
      .map_err(|error| map_storage_error(error, ProviderErrorContext::StorageCommit))?;
    crash_hook(5);
    receipt
  };
  hold_before_commit(transaction.id());
  // The final durable commit is the one outcome-unknown boundary: a
  // failure here is classified, because a failed write-out can leave the
  // durable state indeterminate, and no
  // blanket mapping could tell that from a provable rollback.
  if let Err(error) = commit_durable(write, transaction.id()) {
    return classify_commit_failure(error, &transaction);
  }
  crash_hook(6);
  Ok(CommitOutcome::Committed(receipt))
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

/// Classifies a failed final durable commit ([`commit_durable`]). An
/// I/O failure during the write-out, or the sticky [`PreviousIo`]
/// aftermath of a prior one, can neither prove the transaction landed
/// nor prove it rolled back, so the in-doubt identity surfaces as
/// [`CommitOutcome::Unknown`] and the metadata store freezes on
/// reconcile evidence. Every other commit failure is provably not committed
/// (`TransactionPoisoned`, a closed database, ...) and stays a
/// definite-abort error through [`map_commit_error`]. Deliberately
/// narrow: only these two indeterminate variants freeze
/// the store, and pre-mutation begin/table failures upstream of the
/// commit are definite aborts by construction.
///
/// [`PreviousIo`]: redb::StorageError::PreviousIo
fn classify_commit_failure(
  error: redb::CommitError, transaction: &StoreTransaction,
) -> Result<CommitOutcome> {
  if matches!(
    &error,
    redb::CommitError::Storage(redb::StorageError::Io(_))
      | redb::CommitError::Storage(redb::StorageError::PreviousIo)
  ) {
    tracing::warn!(
      transaction = %transaction.id(),
      "redb durable commit failed with an indeterminate outcome; deferring to reconcile evidence"
    );
    return Ok(CommitOutcome::Unknown {
      transaction: transaction.id().clone(),
      operation_digest: transaction.operation_digest().clone(),
    });
  }
  Err(map_commit_error(error, ProviderErrorContext::StorageCommit))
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

/// The adapter-local regression lanes for the backfill scan's error
/// contract, the reopen no-write contract, and the flush completion
/// barrier. Every test drives the real
/// factory open and the real commit path; the only injections are the
/// module's established test-only fault hooks.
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
    CommitOutcome, ErrorKind, ReconcileOutcome, StoreExpectation, StoreOperation,
    StoreRequirements, StoreTransaction, StoreValue,
    provider::{Storage, StorageFactory},
    storage::test_util,
  };

  /// A failing backfill scan is the open's failure, never a silent
  /// early EOF that commits a partial digest upgrade and reports the
  /// open successful: the injected iterator
  /// error fails the open typed, the digest table stays empty (no
  /// partial upgrade was committed), and a later open completes the
  /// whole backfill.
  #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
  async fn backfill_scan_failure_fails_the_open_and_commits_nothing() {
    let directory = TempDir::new().unwrap();
    let path = directory.path().join("store.redb");
    // A pre-digest file: two entries whose digest sidecar rows are absent
    // (written through the real entries table), keyed with the composite
    // prefix the scan iterates.
    let namespace = test_util::namespace("redb-backfill-fault");
    let legacy: [(&[u8], &[u8]); 2] = [(b"legacy-a", b"value-a"), (b"legacy-b", b"value-b")];
    {
      let database = redb::Database::create(&path).unwrap();
      let write = database.begin_write().unwrap();
      {
        let mut entries = write.open_table(ENTRIES_TABLE).unwrap();
        for (key, value) in legacy {
          let composite = composite_prefix(&namespace, key);
          entries.insert(composite.as_slice(), value).unwrap();
        }
      }
      write.commit().unwrap();
    }

    // The scan fails after the first entry: the open must fail
    // with the mapped iterator error, never succeeding over a
    // partial scan.
    let factory = RedbStoreFactory::with_backfill_scan_fault(path.clone(), 1);
    let error = factory
      .open(StoreRequirements::metadata())
      .await
      .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Io);
    assert_eq!(error.context(), "storage open");

    // No partial upgrade was committed: the digest table is exactly as
    // empty as the pre-digest file left it.
    {
      let database = redb::Database::create(&path).unwrap();
      let read = database.begin_read().unwrap();
      let digests = read.open_table(DIGESTS_TABLE).unwrap();
      assert_eq!(
        digests.len().unwrap(),
        0,
        "a failed backfill must not commit partial digests"
      );
    }

    // The retry completes the whole upgrade: both entries read back
    // with their persisted digest sidecars through the public snapshot.
    let factory = RedbStoreFactory::new(path);
    let storage = factory.open(StoreRequirements::metadata()).await.unwrap();
    let snapshot = storage.snapshot().await.unwrap();
    for (key, value) in legacy {
      let stored = snapshot
        .get(&namespace, &test_util::key(key))
        .await
        .unwrap()
        .unwrap_or_else(|| panic!("the entry {:?} must survive the backfill", key));
      assert_eq!(stored.as_bytes(), value);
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
        detached: Arc::default(),
        readers: Arc::default(),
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
    for missing in [ENTRIES_TABLE, super::RECEIPTS_TABLE] {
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
  async fn a_pre_digest_store_preserves_the_revision_receipt_and_entry() {
    let directory = TempDir::new().unwrap();
    let path = directory.path().join("store.redb");
    let factory = RedbStoreFactory::new(path.clone());
    let storage: Arc<dyn Storage> = factory
      .open(StoreRequirements::metadata())
      .await
      .unwrap()
      .into();
    let transaction = put(&storage, 68, b"first", b"committed").await;
    let CommitOutcome::Committed(receipt) = storage.commit(transaction).await.unwrap() else {
      panic!("commit")
    };
    let revision = storage.snapshot().await.unwrap().revision().clone();
    drop(storage);
    {
      let database = redb::Database::open(&path).unwrap();
      let write = database.begin_write().unwrap();
      assert!(write.delete_table(DIGESTS_TABLE).unwrap());
      write.commit().unwrap();
    }
    let storage = factory.open(StoreRequirements::metadata()).await.unwrap();
    let snapshot = storage.snapshot().await.unwrap();
    assert_eq!(snapshot.revision(), &revision);
    assert_eq!(
      snapshot
        .get(
          &test_util::namespace(PUT_NAMESPACE),
          &test_util::key(b"first")
        )
        .await
        .unwrap(),
      Some(test_util::value(b"committed"))
    );
    assert_eq!(
      storage
        .reconcile(receipt.transaction(), receipt.operation_digest())
        .await
        .unwrap(),
      ReconcileOutcome::Committed(receipt)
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

    // First lose only the revision. Even without the digest table, a
    // surviving receipt still rules out a fresh generation zero.
    for pre_digest in [false, true] {
      {
        let database = redb::Database::open(&path).unwrap();
        let write = database.begin_write().unwrap();
        if pre_digest {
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

  /// Reopening a fully initialized store takes no write transaction: the
  /// open's read-only preflight finds the meta revision row, the four
  /// tables, and every entry's value-digest sidecar row in place, so the
  /// `Durability::Immediate` initialize and the whole-table backfill
  /// never run. The fresh open is the counter's positive control.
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

  #[test]
  fn reconcile_and_flush_wait_for_every_execution_of_a_duplicate_id() {
    use futures_util::FutureExt;
    use tokio::{runtime::Builder, sync::oneshot};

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
      let id = transaction.id().clone();
      let digest = transaction.operation_digest().clone();

      // Occupy the separate pool's only worker. The abandoned commit is
      // registered but cannot run until we explicitly release the worker.
      let (started, ready) = oneshot::channel();
      let (release, held) = oneshot::channel();
      let blocker = queued.spawn_blocking(move || {
        started.send(()).unwrap();
        let _ = held.blocking_recv();
      });
      ready.await.unwrap();
      {
        let _entered = queued.enter();
        drop(storage.commit(transaction.clone()));
      }
      let mut reconcile = storage.reconcile(&id, &digest);
      let mut flush = storage.flush();
      assert!(reconcile.as_mut().now_or_never().is_none());
      assert!(flush.as_mut().now_or_never().is_none());

      // The second execution can finish on this runtime, but its receipt
      // must not let either waiter bypass the first execution.
      let CommitOutcome::Committed(receipt) = storage.commit(transaction).await.unwrap() else {
        panic!("the duplicate must commit");
      };
      assert!(reconcile.as_mut().now_or_never().is_none());
      assert!(flush.as_mut().now_or_never().is_none());
      assert!(storage.reconcile(&id, &digest).now_or_never().is_none());
      assert_eq!(
        storage
          .reconcile(&test_util::transaction_id(65), &digest)
          .now_or_never()
          .expect("an unrelated id does not wait")
          .unwrap(),
        ReconcileOutcome::Aborted
      );

      release.send(()).unwrap();
      let (outcome, ()) = tokio::try_join!(reconcile, flush).unwrap();
      assert_eq!(outcome, ReconcileOutcome::Committed(receipt));
      drop(storage);
      factory.open(StoreRequirements::metadata()).await.unwrap();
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
    let digest = transaction.operation_digest().clone();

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
    assert!(matches!(
      storage.reconcile(&id, &digest).await.unwrap(),
      ReconcileOutcome::Committed(_)
    ));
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
