//! Shared integration-test providers implementing the public provider SPI.
//!
//! The in-memory storage factory ports the `src/storage/contract.rs`
//! reference semantics (immutable snapshots, ordered streaming scans,
//! conditional all-or-nothing commits, receipt reconciliation, exclusive
//! lifetime locking, and checked revision exhaustion) so integration tests
//! exercise the runtime through the exact provider contract. The scripted
//! key provider derives deterministic ML-DSA-65 keys from fixed seeds and
//! records every call for exact-order assertions.
#![allow(dead_code)]

pub mod links;

use std::{
  collections::{BTreeMap, HashMap, VecDeque},
  sync::{
    Arc, Mutex,
    atomic::{AtomicUsize, Ordering},
  },
  time::Duration,
};

use radiata::{
  BoxFuture, CommitOutcome, CommitReceipt, CreatedKey, CryptoRegistry, Digest, DurabilityLevel,
  Error, KeyCapabilities, KeyCreateState, KeyDeleteState, KeyHandle, KeyOperationId,
  ProviderErrorContext, ProviderErrorKind, PublicKey, QualifiedTag, ReconcileOutcome, Result,
  Signature, SignatureAlgorithmId, StoreCapabilities, StoreEntry, StoreExpectation, StoreKey,
  StoreNamespace, StoreOperation, StoreRequirements, StoreRevision, StoreTransaction, StoreValue,
  TransactionId,
  extension::{
    Entropy, KeyProvider, SignatureScheme, Storage, StorageFactory, StoreScan, StoreSnapshot,
  },
};
use tokio::sync::Notify;

/// Integration-side mirrors of the catalog's `*_NAMESPACE` constants in
/// `src/storage/families.rs`: the constants are `pub(crate)`, so the
/// public-API test lane re-declares the tags it inspects here. The
/// `metadata_namespace_literals_are_single_sourced` guard holds these
/// mirrors catalog-backed; integration tests reference these constants,
/// never a bare literal.
pub const LOCAL_IDENTITY_NAMESPACE: &str = "radiata.woooo.tech/metadata/v1/local-identity";
pub const KEY_CREATION_INTENT_NAMESPACE: &str =
  "radiata.woooo.tech/metadata/v1/key-creation-intent";
pub const PENDING_NAMESPACE: &str = "radiata.woooo.tech/metadata/v1/pending-transaction";
pub const CHECKPOINT_NAMESPACE: &str = "radiata.woooo.tech/metadata/v1/cleanup-checkpoint";

/// Issue one stable credential. Only a transiently busy store may
/// require resubmission beyond the merge task's own retry policy.
pub async fn merge_with_retry(
  node: &radiata::NodeHandle, issuer: &radiata::NodeHandle, endpoint: radiata::Endpoint,
) {
  let issued = issuer
    .credentials()
    .rotate()
    .await
    .unwrap()
    // The rotated secret is once-only: the first wait collects it.
    .wait()
    .await
    .unwrap();
  merge_with_secret_retry(node, endpoint, issued.credential().expose_secret()).await;
}

/// Retry the merge with an already issued secret, without rotating it again.
pub async fn merge_with_secret_retry(
  node: &radiata::NodeHandle, endpoint: radiata::Endpoint, secret: &str,
) {
  tokio::time::timeout(Duration::from_secs(60), async {
    let mut backoff = Duration::from_millis(200);
    loop {
      let credential = radiata::MergeCredential::parse(secret).unwrap();
      let merged = match node.merge(endpoint.clone(), credential).await {
        Ok(task) => task.wait().await,
        Err(error) => Err(error),
      };
      match merged {
        Ok(_) => return,
        Err(error) if error.kind() == radiata::ErrorKind::NotReady => {
          tokio::time::sleep(backoff).await;
          backoff = (backoff * 2).min(Duration::from_millis(1600));
        }
        Err(error) => panic!("merge failed: {error:?}"),
      }
    }
  })
  .await
  .expect("merge did not finish within 60 seconds");
}

/// Membership does not require an observed path to the subject.
pub async fn wait_member(observer: &radiata::NodeHandle, subject: &radiata::NodeId) {
  tokio::time::timeout(Duration::from_secs(90), async {
    while observer
      .members()
      .get(subject.clone())
      .await
      .unwrap()
      .is_none()
    {
      observer.sync().await.unwrap();
      tokio::time::sleep(Duration::from_millis(5)).await;
    }
  })
  .await
  .unwrap_or_else(|_| panic!("{subject} never appeared in membership"));
}

/// Retained Leave records can push the trust list beyond the live cluster size.
pub async fn leave_ids(observer: &radiata::NodeHandle) -> Vec<radiata::NodeId> {
  let mut ids = Vec::new();
  let mut spec = radiata::PageSpec::first(64).unwrap();
  loop {
    let page = observer.trust().list(spec).await.unwrap();
    ids.extend(
      page
        .items()
        .iter()
        .filter(|view| view.has_leave())
        .map(|view| view.node_id().clone()),
    );
    let Some(next) = page.next() else {
      return ids;
    };
    spec = radiata::PageSpec::after(next.clone(), 64).unwrap();
  }
}

/// Absence alone could mean the descriptor has not arrived or GC already ran.
pub async fn leave_observed(observer: &radiata::NodeHandle, subject: &radiata::NodeId) -> bool {
  if !leave_ids(observer).await.contains(subject)
    || observer
      .members()
      .get(subject.clone())
      .await
      .unwrap()
      .is_some()
  {
    return false;
  }
  let mut spec = radiata::PageSpec::first(64).unwrap();
  loop {
    let page = observer.members().list(spec).await.unwrap();
    if page.items().iter().any(|view| view.node_id() == subject) {
      return false;
    }
    let Some(next) = page.next() else {
      return true;
    };
    spec = radiata::PageSpec::after(next.clone(), 64).unwrap();
  }
}

pub async fn wait_leave(observer: &radiata::NodeHandle, subject: &radiata::NodeId) {
  tokio::time::timeout(Duration::from_secs(90), async {
    while !leave_observed(observer, subject).await {
      observer.sync().await.unwrap();
      tokio::time::sleep(Duration::from_millis(5)).await;
    }
  })
  .await
  .unwrap_or_else(|_| panic!("Leave never observed for {subject}"));
}

/// One resource write with bounded retries: a commit racing the
/// anti-entropy driver's writes transiently refuses with NotReady (the
/// single-store in-flight-commit rule). Retries with a bound, matching
/// the merge harness precedent. `write` rebuilds the write intent for
/// each attempt (put futures are single-use values).
///
/// The retry ladder covers both halves of the write: the
/// admission (a stopping node refuses admission typed) and the effect
/// (the store race, observed through the task's `wait`).
pub async fn put_resource_with_retry(
  node: &radiata::NodeHandle, mut write: impl FnMut() -> radiata::ResourceWrite,
) {
  let deadline = std::time::Instant::now() + Duration::from_secs(30);
  loop {
    let committed = match node.resources().put(write()).await {
      Ok(task) => task.wait().await,
      Err(error) => Err(error),
    };
    match committed {
      Ok(_) => return,
      Err(error) => {
        assert!(
          deadline.elapsed() < Duration::from_secs(30),
          "put never committed: {error:?}"
        );
        assert_eq!(error.kind(), radiata::ErrorKind::NotReady);
        tokio::time::sleep(Duration::from_millis(50)).await;
      }
    }
  }
}

pub fn required_capabilities() -> StoreCapabilities {
  StoreCapabilities::new(DurabilityLevel::OsCrashDurable)
    .conditional_batch(true)
    .ordered_scan(true)
    .reconciliation(true)
    .exclusive_lifetime_lock(true)
}

pub fn namespace(tag: &str) -> StoreNamespace {
  StoreNamespace::new(QualifiedTag::parse(tag).unwrap())
}

/// An ordered, cross-provider event log for startup-order assertions.
#[derive(Debug, Default)]
pub struct EventLog {
  events: Mutex<Vec<&'static str>>,
}

impl EventLog {
  pub fn push(&self, event: &'static str) {
    self.events.lock().unwrap().push(event);
  }

  pub fn events(&self) -> Vec<&'static str> {
    self.events.lock().unwrap().clone()
  }
}

/// Counts provider drops and notifies waiters.
#[derive(Debug, Default)]
pub struct DropTracker {
  count: AtomicUsize,
  changed: Notify,
}

impl DropTracker {
  pub fn record(&self) {
    self.count.fetch_add(1, Ordering::SeqCst);
    self.changed.notify_waiters();
  }

  pub fn count(&self) -> usize {
    self.count.load(Ordering::SeqCst)
  }

  pub async fn wait_for(&self, expected: usize) {
    loop {
      let changed = self.changed.notified();
      if self.count() >= expected {
        return;
      }
      changed.await;
    }
  }
}

/// Deterministic entropy: every fill yields the next counter in big-endian
/// bytes right-aligned into the output. Sixteen-byte fills stay far below
/// the lowercase base-36 suffix space, so generated IDs are `...1`,
/// `...2`, and so on.
#[derive(Debug, Default)]
pub struct SequenceEntropy {
  next: Mutex<u128>,
  fills: Mutex<Vec<usize>>,
  events: Option<Arc<EventLog>>,
}

impl SequenceEntropy {
  pub fn with_events(events: Arc<EventLog>) -> Self {
    Self {
      events: Some(events),
      ..Self::default()
    }
  }

  pub fn fills(&self) -> Vec<usize> {
    self.fills.lock().unwrap().clone()
  }
}

impl Entropy for SequenceEntropy {
  fn fill(&self, output: &mut [u8]) -> Result<()> {
    if let Some(events) = &self.events {
      events.push("entropy");
    }
    let mut next = self.next.lock().unwrap();
    *next = next.checked_add(1).ok_or_else(|| {
      Error::provider(
        ProviderErrorKind::ResourceExhausted,
        ProviderErrorContext::Entropy,
      )
    })?;
    self.fills.lock().unwrap().push(output.len());
    output.fill(0);
    let bytes = next.to_be_bytes();
    let length = output.len();
    let tail = bytes.len().min(length);
    output[length - tail..].copy_from_slice(&bytes[bytes.len() - tail..]);
    Ok(())
  }
}

/// Entropy that succeeds `successes` times and then fails with a typed,
/// redacted provider error.
#[derive(Debug)]
pub struct FailingEntropy {
  successes: Mutex<usize>,
}

impl FailingEntropy {
  pub fn new(successes: usize) -> Self {
    Self {
      successes: Mutex::new(successes),
    }
  }
}

impl Entropy for FailingEntropy {
  fn fill(&self, output: &mut [u8]) -> Result<()> {
    let mut left = self.successes.lock().unwrap();
    if *left == 0 {
      return Err(Error::provider(
        ProviderErrorKind::Io,
        ProviderErrorContext::Entropy,
      ));
    }
    *left -= 1;
    output.fill(0xA5);
    Ok(())
  }
}

#[derive(Debug)]
pub struct MemoryState {
  generation: u64,
  open: bool,
  entries: BTreeMap<(StoreNamespace, StoreKey), StoreValue>,
  receipts: HashMap<TransactionId, CommitReceipt>,
}

/// A persistent in-memory `StorageFactory` implementing the full public
/// storage SPI with the reference contract semantics.
#[derive(Debug)]
pub struct MemoryStorageFactory {
  capabilities: StoreCapabilities,
  state: Arc<Mutex<MemoryState>>,
  commit_calls: Arc<AtomicUsize>,
  open_calls: Arc<AtomicUsize>,
  open_error: Option<ProviderErrorKind>,
  events: Option<Arc<EventLog>>,
  factory_drops: Option<Arc<DropTracker>>,
  storage_drops: Option<Arc<DropTracker>>,
}

impl MemoryStorageFactory {
  pub fn new(capabilities: StoreCapabilities) -> Self {
    Self {
      capabilities,
      state: Arc::new(Mutex::new(MemoryState {
        generation: 1,
        open: false,
        entries: BTreeMap::new(),
        receipts: HashMap::new(),
      })),
      commit_calls: Arc::new(AtomicUsize::new(0)),
      open_calls: Arc::new(AtomicUsize::new(0)),
      open_error: None,
      events: None,
      factory_drops: None,
      storage_drops: None,
    }
  }

  pub fn with_events(mut self, events: Arc<EventLog>) -> Self {
    self.events = Some(events);
    self
  }

  pub fn with_open_error(mut self, kind: ProviderErrorKind) -> Self {
    self.open_error = Some(kind);
    self
  }

  pub fn with_factory_drops(mut self, drops: Arc<DropTracker>) -> Self {
    self.factory_drops = Some(drops);
    self
  }

  pub fn with_storage_drops(mut self, drops: Arc<DropTracker>) -> Self {
    self.storage_drops = Some(drops);
    self
  }

  pub fn open_calls(&self) -> usize {
    self.open_calls.load(Ordering::SeqCst)
  }

  pub fn commit_calls(&self) -> usize {
    self.commit_calls.load(Ordering::SeqCst)
  }

  pub fn entries(&self) -> BTreeMap<(StoreNamespace, StoreKey), StoreValue> {
    self.state.lock().unwrap().entries.clone()
  }

  pub fn receipt_count(&self) -> usize {
    self.state.lock().unwrap().receipts.len()
  }

  /// Injects a raw entry, bypassing the commit path, to set up corruption
  /// and recovery scenarios.
  pub fn inject_entry(&self, namespace: StoreNamespace, key: StoreKey, bytes: Vec<u8>) {
    self.state.lock().unwrap().entries.insert(
      (namespace, key),
      StoreValue::new(Arc::from(bytes.as_slice())),
    );
  }

  /// Removes one durable receipt, bypassing the commit path, to set up
  /// the lost-provider-evidence recovery scenarios.
  pub fn forget_receipt(&self, transaction: &TransactionId) {
    self.state.lock().unwrap().receipts.remove(transaction);
  }
}

impl Drop for MemoryStorageFactory {
  fn drop(&mut self) {
    if let Some(drops) = &self.factory_drops {
      drops.record();
    }
  }
}

impl StorageFactory for MemoryStorageFactory {
  fn open<'a>(
    &'a self, requirements: StoreRequirements,
  ) -> BoxFuture<'a, Result<Box<dyn Storage>>> {
    self.open_calls.fetch_add(1, Ordering::SeqCst);
    if let Some(events) = &self.events {
      events.push("open");
    }
    let capabilities = self.capabilities;
    let state = Arc::clone(&self.state);
    let commit_calls = Arc::clone(&self.commit_calls);
    let open_error = self.open_error;
    let events = self.events.clone();
    let drops = self.storage_drops.clone();
    Box::pin(async move {
      if let Some(kind) = open_error {
        return Err(Error::provider(kind, ProviderErrorContext::StorageOpen));
      }
      if !capabilities.satisfies(&requirements) {
        return Err(Error::provider(
          ProviderErrorKind::UnsupportedCapability,
          ProviderErrorContext::StorageOpen,
        ));
      }
      {
        let mut state = state.lock().unwrap();
        if state.open {
          return Err(Error::provider(
            ProviderErrorKind::StorageLocked,
            ProviderErrorContext::StorageOpen,
          ));
        }
        state.open = true;
      }
      Ok(Box::new(MemoryStorage {
        capabilities,
        state,
        commit_calls,
        events,
        drops,
      }) as Box<dyn Storage>)
    })
  }
}

#[derive(Debug)]
struct MemoryStorage {
  capabilities: StoreCapabilities,
  state: Arc<Mutex<MemoryState>>,
  commit_calls: Arc<AtomicUsize>,
  events: Option<Arc<EventLog>>,
  drops: Option<Arc<DropTracker>>,
}

impl Drop for MemoryStorage {
  fn drop(&mut self) {
    self.state.lock().unwrap().open = false;
    if let Some(drops) = &self.drops {
      drops.record();
    }
  }
}

impl Storage for MemoryStorage {
  fn capabilities(&self) -> StoreCapabilities {
    if let Some(events) = &self.events {
      events.push("capabilities");
    }
    self.capabilities
  }

  fn snapshot<'a>(&'a self) -> BoxFuture<'a, Result<Box<dyn StoreSnapshot>>> {
    if let Some(events) = &self.events {
      events.push("snapshot");
    }
    let state = self.state.lock().unwrap();
    let snapshot = MemorySnapshot {
      revision: memory_revision(state.generation),
      entries: state.entries.clone(),
      events: self.events.clone(),
    };
    Box::pin(async move { Ok(Box::new(snapshot) as Box<dyn StoreSnapshot>) })
  }

  fn commit<'a>(&'a self, transaction: StoreTransaction) -> BoxFuture<'a, Result<CommitOutcome>> {
    if let Some(events) = &self.events {
      events.push("commit");
    }
    self.commit_calls.fetch_add(1, Ordering::SeqCst);
    let outcome = memory_commit(&self.state, transaction);
    Box::pin(async move { outcome })
  }

  fn reconcile<'a>(
    &'a self, transaction: &'a TransactionId, digest: &'a Digest,
  ) -> BoxFuture<'a, Result<ReconcileOutcome>> {
    if let Some(events) = &self.events {
      events.push("reconcile");
    }
    let state = self.state.lock().unwrap();
    let outcome = match state.receipts.get(transaction) {
      Some(receipt) if receipt.operation_digest() == digest => {
        ReconcileOutcome::Committed(receipt.clone())
      }
      Some(_) => ReconcileOutcome::DigestConflict,
      None => ReconcileOutcome::Aborted,
    };
    Box::pin(async move { Ok(outcome) })
  }

  fn flush<'a>(&'a self) -> BoxFuture<'a, Result<()>> {
    if let Some(events) = &self.events {
      events.push("flush");
    }
    Box::pin(async { Ok(()) })
  }
}

#[derive(Debug)]
struct MemorySnapshot {
  revision: StoreRevision,
  entries: BTreeMap<(StoreNamespace, StoreKey), StoreValue>,
  events: Option<Arc<EventLog>>,
}

impl StoreSnapshot for MemorySnapshot {
  fn revision(&self) -> &StoreRevision {
    &self.revision
  }

  fn get<'a>(
    &'a self, namespace: &'a StoreNamespace, key: &'a StoreKey,
  ) -> BoxFuture<'a, Result<Option<StoreValue>>> {
    if let Some(events) = &self.events {
      events.push("get");
    }
    let value = self.entries.get(&(namespace.clone(), key.clone())).cloned();
    Box::pin(async move { Ok(value) })
  }

  fn scan<'a>(
    &'a self, namespace: &'a StoreNamespace, prefix: &'a [u8],
  ) -> BoxFuture<'a, Result<Box<dyn StoreScan + 'a>>> {
    if let Some(events) = &self.events {
      events.push("scan");
    }
    let scan = MemoryScan {
      entries: self.entries.iter(),
      namespace,
      prefix,
    };
    Box::pin(async move { Ok(Box::new(scan) as Box<dyn StoreScan + 'a>) })
  }
}

#[derive(Debug)]
struct MemoryScan<'a> {
  entries: std::collections::btree_map::Iter<'a, (StoreNamespace, StoreKey), StoreValue>,
  namespace: &'a StoreNamespace,
  prefix: &'a [u8],
}

impl StoreScan for MemoryScan<'_> {
  fn next<'a>(&'a mut self) -> BoxFuture<'a, Result<Option<StoreEntry>>> {
    let next = self.entries.find_map(|((namespace, key), value)| {
      (namespace == self.namespace && key.as_bytes().starts_with(self.prefix))
        .then(|| StoreEntry::new(namespace.clone(), key.clone(), value.clone()))
    });
    Box::pin(async move { Ok(next) })
  }
}

fn memory_revision(generation: u64) -> StoreRevision {
  StoreRevision::new(Arc::from(generation.to_be_bytes())).unwrap()
}

fn memory_commit(
  state: &Mutex<MemoryState>, transaction: StoreTransaction,
) -> Result<CommitOutcome> {
  let mut state = state.lock().unwrap();
  if let Some(receipt) = state.receipts.get(transaction.id()) {
    return if receipt.operation_digest() == transaction.operation_digest() {
      Ok(CommitOutcome::Committed(receipt.clone()))
    } else {
      Ok(CommitOutcome::Conflict)
    };
  }
  if transaction.operation_digest() != &transaction.computed_operation_digest() {
    return Ok(CommitOutcome::Conflict);
  }
  if transaction.base_revision() != &memory_revision(state.generation) {
    return Ok(CommitOutcome::Conflict);
  }
  if !transaction
    .operations()
    .iter()
    .all(|operation| condition_matches(&state, operation))
  {
    return Ok(CommitOutcome::Conflict);
  }

  let next_generation = state.generation.checked_add(1).ok_or_else(|| {
    Error::provider(
      ProviderErrorKind::ResourceExhausted,
      ProviderErrorContext::StorageCommit,
    )
  })?;
  let mut entries = state.entries.clone();
  for operation in transaction.operations() {
    match operation {
      StoreOperation::Check { .. } => {}
      StoreOperation::Put {
        namespace,
        key,
        value,
        ..
      } => {
        entries.insert((namespace.clone(), key.clone()), value.clone());
      }
      StoreOperation::Delete { namespace, key, .. } => {
        entries.remove(&(namespace.clone(), key.clone()));
      }
      StoreOperation::ForgetReceipt {
        transaction,
        expected_operation_digest,
      } if state
        .receipts
        .get(transaction)
        .is_some_and(|receipt| receipt.operation_digest() == expected_operation_digest) =>
      {
        state.receipts.remove(transaction);
      }
      _ => {}
    }
  }
  state.generation = next_generation;
  state.entries = entries;
  let receipt = CommitReceipt::new(
    transaction.id().clone(),
    transaction.operation_digest().clone(),
    memory_revision(state.generation),
  );
  state
    .receipts
    .insert(transaction.id().clone(), receipt.clone());
  Ok(CommitOutcome::Committed(receipt))
}

fn condition_matches(state: &MemoryState, operation: &StoreOperation) -> bool {
  match operation {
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
    } => expectation_matches(
      state.entries.get(&(namespace.clone(), key.clone())),
      expected,
    ),
    StoreOperation::Delete {
      namespace,
      key,
      expected,
    } => state
      .entries
      .get(&(namespace.clone(), key.clone()))
      .is_some_and(|value| value.digest() == expected),
    StoreOperation::ForgetReceipt {
      transaction,
      expected_operation_digest,
    } => state
      .receipts
      .get(transaction)
      .is_some_and(|receipt| receipt.operation_digest() == expected_operation_digest),
    _ => false,
  }
}

fn expectation_matches(value: Option<&StoreValue>, expected: &StoreExpectation) -> bool {
  match (value, expected) {
    (None, StoreExpectation::Absent) => true,
    (Some(value), StoreExpectation::Exact(digest)) => value.digest() == digest,
    _ => false,
  }
}

/// Commit-fault injection over the in-memory storage for exact crash
/// recovery scenarios.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CommitFault {
  Pass,
  Aborted,
  UnknownApplied,
  UnknownNotApplied,
  /// Answers unknown after applying, but only to a journaled
  /// transaction (one carrying its pending-record put); every other
  /// commit passes through. The permanent-contradiction scenarios need
  /// the freeze pinned to the journaled commit exactly.
  JournalUnknownApplied,
}

/// The pending-transaction journal namespace: a journaled commit is
/// recognizable by its pending-record put into this namespace.
fn pending_journal_namespace() -> StoreNamespace {
  namespace(PENDING_NAMESPACE)
}

#[derive(Debug)]
pub struct FaultingFactory {
  memory: Arc<MemoryStorageFactory>,
  script: Arc<Mutex<VecDeque<CommitFault>>>,
  reconcile_unknowns: Arc<Mutex<usize>>,
  last_unknown_applied: Arc<Mutex<Option<TransactionId>>>,
}

impl FaultingFactory {
  pub fn new(memory: Arc<MemoryStorageFactory>, script: Vec<CommitFault>) -> Self {
    Self {
      memory,
      script: Arc::new(Mutex::new(script.into())),
      reconcile_unknowns: Arc::new(Mutex::new(0)),
      last_unknown_applied: Arc::new(Mutex::new(None)),
    }
  }

  pub fn add_reconcile_unknowns(&self, count: usize) {
    *self.reconcile_unknowns.lock().unwrap() += count;
  }

  /// The transaction of the most recent unknown-after-apply fault
  /// (`UnknownApplied` or `JournalUnknownApplied`): the
  /// durable-evidence scenarios remove exactly that receipt.
  pub fn last_unknown_applied(&self) -> Option<TransactionId> {
    self.last_unknown_applied.lock().unwrap().clone()
  }

  /// Replaces the commit-fault script; the runtime lane uses this to pin
  /// an abort to the merge commit regardless of how many earlier
  /// setup commits (identity, rotation, listen) were consumed.
  pub fn reset_script(&self, script: Vec<CommitFault>) {
    *self.script.lock().unwrap() = script.into();
  }
}

impl StorageFactory for FaultingFactory {
  fn open<'a>(
    &'a self, requirements: StoreRequirements,
  ) -> BoxFuture<'a, Result<Box<dyn Storage>>> {
    Box::pin(async move {
      let memory = self.memory.open(requirements).await?;
      Ok(Box::new(FaultingStorage {
        memory,
        script: Arc::clone(&self.script),
        reconcile_unknowns: Arc::clone(&self.reconcile_unknowns),
        last_unknown_applied: Arc::clone(&self.last_unknown_applied),
      }) as Box<dyn Storage>)
    })
  }
}

#[derive(Debug)]
struct FaultingStorage {
  memory: Box<dyn Storage>,
  script: Arc<Mutex<VecDeque<CommitFault>>>,
  reconcile_unknowns: Arc<Mutex<usize>>,
  last_unknown_applied: Arc<Mutex<Option<TransactionId>>>,
}

impl Storage for FaultingStorage {
  fn capabilities(&self) -> StoreCapabilities {
    self.memory.capabilities()
  }

  fn snapshot<'a>(&'a self) -> BoxFuture<'a, Result<Box<dyn StoreSnapshot>>> {
    self.memory.snapshot()
  }

  fn commit<'a>(&'a self, transaction: StoreTransaction) -> BoxFuture<'a, Result<CommitOutcome>> {
    let mut fault = self
      .script
      .lock()
      .unwrap()
      .pop_front()
      .unwrap_or(CommitFault::Pass);
    Box::pin(async move {
      let id = transaction.id().clone();
      let digest = transaction.operation_digest().clone();
      if fault == CommitFault::JournalUnknownApplied
        && !transaction.operations().iter().any(|operation| {
          matches!(operation, StoreOperation::Put { namespace, .. } if *namespace == pending_journal_namespace())
        })
      {
        fault = CommitFault::Pass;
      }
      match fault {
        CommitFault::Pass => self.memory.commit(transaction).await,
        CommitFault::Aborted => Ok(CommitOutcome::Aborted),
        CommitFault::UnknownNotApplied => Ok(CommitOutcome::Unknown {
          transaction: id,
          operation_digest: digest,
        }),
        CommitFault::UnknownApplied | CommitFault::JournalUnknownApplied => {
          assert!(matches!(
            self.memory.commit(transaction).await?,
            CommitOutcome::Committed(_)
          ));
          *self.last_unknown_applied.lock().unwrap() = Some(id.clone());
          Ok(CommitOutcome::Unknown {
            transaction: id,
            operation_digest: digest,
          })
        }
      }
    })
  }

  fn reconcile<'a>(
    &'a self, transaction: &'a TransactionId, digest: &'a Digest,
  ) -> BoxFuture<'a, Result<ReconcileOutcome>> {
    let unknown = {
      let mut left = self.reconcile_unknowns.lock().unwrap();
      if *left > 0 {
        *left -= 1;
        true
      } else {
        false
      }
    };
    Box::pin(async move {
      if unknown {
        return Ok(ReconcileOutcome::Unknown);
      }
      self.memory.reconcile(transaction, digest).await
    })
  }

  fn flush<'a>(&'a self) -> BoxFuture<'a, Result<()>> {
    self.memory.flush()
  }
}

/// Slow-storage injection over the in-memory storage: every commit pays
/// a configured delay and commits serialize, the slow-flash shape behind
/// the admission-deadline calibration (device writes never overlap, so N
/// concurrent commits cost N x delay at the tail). The delay starts at
/// zero and is armed once setup commits are done, so node startup stays
/// fast and only the scenario's own writes pay the latency.
#[derive(Debug)]
pub struct DelayingFactory {
  memory: Arc<MemoryStorageFactory>,
  commit_delay: Arc<std::sync::Mutex<Duration>>,
  write_gate: Arc<tokio::sync::Mutex<()>>,
}

impl DelayingFactory {
  pub fn new(memory: Arc<MemoryStorageFactory>) -> Self {
    Self {
      memory,
      commit_delay: Arc::new(std::sync::Mutex::new(Duration::ZERO)),
      write_gate: Arc::new(tokio::sync::Mutex::new(())),
    }
  }

  /// Sets the delay every subsequent commit pays. Commits already in
  /// flight keep the delay they read when they acquired the gate.
  pub fn set_commit_delay(&self, delay: Duration) {
    *self.commit_delay.lock().unwrap() = delay;
  }
}

impl StorageFactory for DelayingFactory {
  fn open<'a>(
    &'a self, requirements: StoreRequirements,
  ) -> BoxFuture<'a, Result<Box<dyn Storage>>> {
    Box::pin(async move {
      let memory = self.memory.open(requirements).await?;
      Ok(Box::new(DelayingStorage {
        memory,
        commit_delay: Arc::clone(&self.commit_delay),
        write_gate: Arc::clone(&self.write_gate),
      }) as Box<dyn Storage>)
    })
  }
}

#[derive(Debug)]
struct DelayingStorage {
  memory: Box<dyn Storage>,
  commit_delay: Arc<std::sync::Mutex<Duration>>,
  write_gate: Arc<tokio::sync::Mutex<()>>,
}

impl Storage for DelayingStorage {
  fn capabilities(&self) -> StoreCapabilities {
    self.memory.capabilities()
  }

  fn snapshot<'a>(&'a self) -> BoxFuture<'a, Result<Box<dyn StoreSnapshot>>> {
    self.memory.snapshot()
  }

  fn commit<'a>(&'a self, transaction: StoreTransaction) -> BoxFuture<'a, Result<CommitOutcome>> {
    let write_gate = Arc::clone(&self.write_gate);
    let delay = *self.commit_delay.lock().unwrap();
    Box::pin(async move {
      // Hold the device gate across the delay and the write: a slow
      // commit blocks the queued ones behind it, exactly like flash.
      let _gate = write_gate.lock().await;
      tokio::time::sleep(delay).await;
      self.memory.commit(transaction).await
    })
  }

  fn reconcile<'a>(
    &'a self, transaction: &'a TransactionId, digest: &'a Digest,
  ) -> BoxFuture<'a, Result<ReconcileOutcome>> {
    self.memory.reconcile(transaction, digest)
  }

  fn flush<'a>(&'a self) -> BoxFuture<'a, Result<()>> {
    self.memory.flush()
  }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum KeyCall {
  Create(KeyOperationId),
  ReconcileCreate(KeyOperationId),
  PublicKey(Vec<u8>),
  Sign,
  Delete,
  ReconcileDelete,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CreateScript {
  Apply,
  ApplyReportUnknown,
  ReportAbsent,
}

#[derive(Clone)]
pub struct ScriptedSigningKey {
  secret: Vec<u8>,
  public: PublicKey,
}

impl std::fmt::Debug for ScriptedSigningKey {
  fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    formatter.write_str("ScriptedSigningKey(..)")
  }
}

impl ScriptedSigningKey {
  pub fn from_seed(seed: [u8; 32]) -> Self {
    let scheme = builtin_signature_scheme();
    let public = scheme.public_key(&seed).unwrap();
    Self {
      secret: seed.to_vec(),
      public,
    }
  }

  pub fn public_key(&self) -> PublicKey {
    self.public.clone()
  }

  pub fn sign(&self, message: &[u8]) -> Signature {
    builtin_signature_scheme()
      .sign(&self.secret, message)
      .unwrap()
  }
}

fn builtin_signature_scheme() -> Arc<dyn SignatureScheme> {
  CryptoRegistry::builtin()
    .signature_scheme(&SignatureAlgorithmId::ml_dsa_65())
    .unwrap()
}

/// Derives the deterministic signing key for a fixed-seed index.
pub fn scripted_signing(index: u64) -> ScriptedSigningKey {
  let mut seed = [0_u8; 32];
  seed[..8].copy_from_slice(&index.to_be_bytes());
  ScriptedSigningKey::from_seed(seed)
}

pub fn scripted_public_key(index: u64) -> PublicKey {
  scripted_signing(index).public_key()
}

pub fn scripted_public_key_from_seed(seed: [u8; 32]) -> PublicKey {
  ScriptedSigningKey::from_seed(seed).public_key()
}

pub fn forged_signature() -> Signature {
  Signature::from_bytes(SignatureAlgorithmId::ml_dsa_65(), vec![0x5A; 64]).unwrap()
}

pub fn ml_dsa_65() -> SignatureAlgorithmId {
  SignatureAlgorithmId::ml_dsa_65()
}

/// Deterministic identity keys with working deletion for active-leave tests.
#[derive(Debug, Default)]
pub struct LeaveCapableKeys {
  records: Mutex<BTreeMap<Vec<u8>, ScriptedSigningKey>>,
  operations: Mutex<BTreeMap<KeyOperationId, Vec<u8>>>,
  deleted: AtomicUsize,
  next: Mutex<u64>,
}

impl LeaveCapableKeys {
  fn created(&self, handle: &[u8]) -> Option<CreatedKey> {
    let records = self.records.lock().unwrap();
    let signing = records.get(handle)?;
    Some(CreatedKey::new(
      KeyHandle::from_provider_bytes(Arc::from(handle)).unwrap(),
      signing.public_key(),
    ))
  }

  fn create_at(&self, operation: &KeyOperationId) -> CreatedKey {
    let mut operations = self.operations.lock().unwrap();
    if let Some(created) = operations
      .get(operation)
      .and_then(|handle| self.created(handle))
    {
      return created;
    }
    let mut next = self.next.lock().unwrap();
    let index = *next;
    *next += 1;
    let signing =
      ScriptedSigningKey::from_seed((index + 1).to_le_bytes().repeat(4).try_into().unwrap());
    let handle = format!("leave-handle-{index}").into_bytes();
    let created = CreatedKey::new(
      KeyHandle::from_provider_bytes(Arc::from(handle.clone())).unwrap(),
      signing.public_key(),
    );
    operations.insert(operation.clone(), handle.clone());
    self.records.lock().unwrap().insert(handle, signing);
    created
  }

  fn signing_of(&self, handle: &KeyHandle) -> Option<ScriptedSigningKey> {
    self
      .records
      .lock()
      .unwrap()
      .get(handle.expose_provider_handle())
      .cloned()
  }

  pub fn deleted_count(&self) -> usize {
    self.deleted.load(Ordering::SeqCst)
  }
}

impl KeyProvider for LeaveCapableKeys {
  fn capabilities(&self) -> KeyCapabilities {
    KeyCapabilities::new()
      .signature_algorithm(SignatureAlgorithmId::ml_dsa_65())
      .reconciliation(true)
      .deletion(true)
  }

  fn create<'a>(
    &'a self, operation: &'a KeyOperationId, _algorithm: SignatureAlgorithmId,
  ) -> BoxFuture<'a, Result<KeyCreateState>> {
    let created = self.create_at(operation);
    Box::pin(async move { Ok(KeyCreateState::Present(created)) })
  }

  fn reconcile_create<'a>(
    &'a self, operation: &'a KeyOperationId,
  ) -> BoxFuture<'a, Result<KeyCreateState>> {
    let operations = self.operations.lock().unwrap();
    let created = operations
      .get(operation)
      .and_then(|handle| self.created(handle));
    Box::pin(async move { Ok(created.map_or(KeyCreateState::Absent, KeyCreateState::Present)) })
  }

  fn public_key<'a>(&'a self, handle: &'a KeyHandle) -> BoxFuture<'a, Result<PublicKey>> {
    let result = self
      .signing_of(handle)
      .map(|signing| signing.public_key())
      .ok_or_else(|| {
        Error::provider(
          ProviderErrorKind::Internal,
          ProviderErrorContext::KeyPublicKey,
        )
      });
    Box::pin(async move { result })
  }

  fn sign<'a>(
    &'a self, handle: &'a KeyHandle, message: &'a [u8],
  ) -> BoxFuture<'a, Result<Signature>> {
    let result = self
      .signing_of(handle)
      .map(|signing| signing.sign(message))
      .ok_or_else(|| Error::provider(ProviderErrorKind::Internal, ProviderErrorContext::KeySign));
    Box::pin(async move { result })
  }

  fn delete<'a>(
    &'a self, _operation: &'a KeyOperationId, handle: &'a KeyHandle,
  ) -> BoxFuture<'a, Result<KeyDeleteState>> {
    let removed = self
      .records
      .lock()
      .unwrap()
      .remove(handle.expose_provider_handle());
    if removed.is_some() {
      self.deleted.fetch_add(1, Ordering::SeqCst);
    }
    Box::pin(async move { Ok(KeyDeleteState::Absent) })
  }

  fn reconcile_delete<'a>(
    &'a self, _operation: &'a KeyOperationId, handle: &'a KeyHandle,
  ) -> BoxFuture<'a, Result<KeyDeleteState>> {
    let present = self
      .records
      .lock()
      .unwrap()
      .contains_key(handle.expose_provider_handle());
    Box::pin(async move {
      Ok(if present {
        KeyDeleteState::Present
      } else {
        KeyDeleteState::Absent
      })
    })
  }
}

/// A deterministic scripted `KeyProvider` with opaque handles, configurable
/// capabilities, and a full call log.
#[derive(Debug)]
pub struct ScriptedKeys {
  capabilities: KeyCapabilities,
  inner: Arc<ScriptedKeyInner>,
}

#[derive(Debug)]
pub struct ScriptedKeyInner {
  records: Mutex<BTreeMap<Vec<u8>, (KeyOperationId, ScriptedSigningKey)>>,
  operations: Mutex<BTreeMap<KeyOperationId, Vec<u8>>>,
  calls: Mutex<Vec<KeyCall>>,
  create_script: Mutex<VecDeque<CreateScript>>,
  reconcile_unknowns: Mutex<usize>,
  public_key_override: Mutex<Option<PublicKey>>,
  next_handle: AtomicUsize,
  events: Option<Arc<EventLog>>,
  drops: Option<Arc<DropTracker>>,
}

impl ScriptedKeys {
  pub fn new(capabilities: KeyCapabilities) -> Self {
    Self {
      capabilities,
      inner: Arc::new(ScriptedKeyInner {
        records: Mutex::new(BTreeMap::new()),
        operations: Mutex::new(BTreeMap::new()),
        calls: Mutex::new(Vec::new()),
        create_script: Mutex::new(VecDeque::new()),
        reconcile_unknowns: Mutex::new(0),
        public_key_override: Mutex::new(None),
        next_handle: AtomicUsize::new(0),
        events: None,
        drops: None,
      }),
    }
  }

  pub fn full() -> Self {
    Self::full_at(0)
  }

  /// Full capabilities with handle allocation starting at `base`, so two
  /// nodes never derive the same identity key.
  pub fn full_at(base: u64) -> Self {
    let mut keys = Self::new(
      KeyCapabilities::new()
        .signature_algorithm(SignatureAlgorithmId::ml_dsa_65())
        .reconciliation(true)
        .deletion(true),
    );
    Arc::get_mut(&mut keys.inner)
      .expect("scripted keys must be uniquely owned")
      .next_handle = AtomicUsize::new(base as usize);
    keys
  }

  pub fn with_events(mut self, events: Arc<EventLog>) -> Self {
    Arc::get_mut(&mut self.inner)
      .expect("scripted keys must be uniquely owned")
      .events = Some(events);
    self
  }

  pub fn with_drops(mut self, drops: Arc<DropTracker>) -> Self {
    Arc::get_mut(&mut self.inner)
      .expect("scripted keys must be uniquely owned")
      .drops = Some(drops);
    self
  }

  pub fn take_calls(&self) -> Vec<KeyCall> {
    std::mem::take(&mut *self.inner.calls.lock().unwrap())
  }

  pub fn push_create_script(&self, script: CreateScript) {
    self.inner.create_script.lock().unwrap().push_back(script);
  }

  pub fn add_reconcile_unknowns(&self, count: usize) {
    *self.inner.reconcile_unknowns.lock().unwrap() += count;
  }

  pub fn override_public_key(&self, public_key: PublicKey) {
    *self.inner.public_key_override.lock().unwrap() = Some(public_key);
  }

  pub fn lookup_operation(&self, operation: &KeyOperationId) -> Option<CreatedKey> {
    self.inner.lookup_operation(operation)
  }
}

impl Drop for ScriptedKeys {
  fn drop(&mut self) {
    if let Some(drops) = &self.inner.drops {
      drops.record();
    }
  }
}

impl ScriptedKeyInner {
  fn push_call(&self, call: KeyCall) {
    self.calls.lock().unwrap().push(call);
  }

  fn push_event(&self, event: &'static str) {
    if let Some(events) = &self.events {
      events.push(event);
    }
  }

  fn apply_create(&self, operation: &KeyOperationId) -> CreatedKey {
    let mut operations = self.operations.lock().unwrap();
    if let Some(handle) = operations.get(operation) {
      let records = self.records.lock().unwrap();
      let (_, signing) = records.get(handle).unwrap();
      return CreatedKey::new(
        KeyHandle::from_provider_bytes(Arc::from(handle.clone())).unwrap(),
        signing.public_key(),
      );
    }
    let index = self.next_handle.fetch_add(1, Ordering::SeqCst) as u64;
    let signing = scripted_signing(index);
    let handle = format!("scripted-handle-{index}").into_bytes();
    let created = CreatedKey::new(
      KeyHandle::from_provider_bytes(Arc::from(handle.clone())).unwrap(),
      signing.public_key(),
    );
    operations.insert(operation.clone(), handle.clone());
    self
      .records
      .lock()
      .unwrap()
      .insert(handle, (operation.clone(), signing));
    created
  }

  fn lookup_operation(&self, operation: &KeyOperationId) -> Option<CreatedKey> {
    let handle = self.operations.lock().unwrap().get(operation).cloned()?;
    let records = self.records.lock().unwrap();
    let (_, signing) = records.get(&handle).unwrap();
    Some(CreatedKey::new(
      KeyHandle::from_provider_bytes(Arc::from(handle)).unwrap(),
      signing.public_key(),
    ))
  }
}

impl KeyProvider for ScriptedKeys {
  fn capabilities(&self) -> KeyCapabilities {
    self.inner.push_event("key-capabilities");
    self.capabilities.clone()
  }

  fn create<'a>(
    &'a self, operation: &'a KeyOperationId, _algorithm: SignatureAlgorithmId,
  ) -> BoxFuture<'a, Result<KeyCreateState>> {
    self.inner.push_event("create");
    self.inner.push_call(KeyCall::Create(operation.clone()));
    let script = self
      .inner
      .create_script
      .lock()
      .unwrap()
      .pop_front()
      .unwrap_or(CreateScript::Apply);
    Box::pin(async move {
      match script {
        CreateScript::Apply => Ok(KeyCreateState::Present(self.inner.apply_create(operation))),
        CreateScript::ApplyReportUnknown => {
          self.inner.apply_create(operation);
          Ok(KeyCreateState::Unknown)
        }
        CreateScript::ReportAbsent => Ok(KeyCreateState::Absent),
      }
    })
  }

  fn reconcile_create<'a>(
    &'a self, operation: &'a KeyOperationId,
  ) -> BoxFuture<'a, Result<KeyCreateState>> {
    self.inner.push_event("reconcile-create");
    self
      .inner
      .push_call(KeyCall::ReconcileCreate(operation.clone()));
    let unknown = {
      let mut left = self.inner.reconcile_unknowns.lock().unwrap();
      if *left > 0 {
        *left -= 1;
        true
      } else {
        false
      }
    };
    let present = self.inner.lookup_operation(operation);
    Box::pin(async move {
      if unknown {
        return Ok(KeyCreateState::Unknown);
      }
      Ok(match present {
        Some(created) => KeyCreateState::Present(created),
        None => KeyCreateState::Absent,
      })
    })
  }

  fn public_key<'a>(&'a self, handle: &'a KeyHandle) -> BoxFuture<'a, Result<PublicKey>> {
    self.inner.push_event("public-key");
    self
      .inner
      .push_call(KeyCall::PublicKey(handle.expose_provider_handle().to_vec()));
    let override_key = self.inner.public_key_override.lock().unwrap().clone();
    let result = match &override_key {
      Some(key) => Ok(key.clone()),
      None => self
        .inner
        .records
        .lock()
        .unwrap()
        .get(handle.expose_provider_handle())
        .map(|(_, signing)| signing.public_key())
        .ok_or_else(|| {
          Error::provider(
            ProviderErrorKind::Internal,
            ProviderErrorContext::KeyPublicKey,
          )
        }),
    };
    Box::pin(async move { result })
  }

  fn sign<'a>(
    &'a self, handle: &'a KeyHandle, message: &'a [u8],
  ) -> BoxFuture<'a, Result<Signature>> {
    self.inner.push_event("sign");
    self.inner.push_call(KeyCall::Sign);
    let result = self
      .inner
      .records
      .lock()
      .unwrap()
      .get(handle.expose_provider_handle())
      .map(|(_, signing)| signing.sign(message))
      .ok_or_else(|| Error::provider(ProviderErrorKind::Internal, ProviderErrorContext::KeySign));
    Box::pin(async move { result })
  }

  fn delete<'a>(
    &'a self, _operation: &'a KeyOperationId, _handle: &'a KeyHandle,
  ) -> BoxFuture<'a, Result<KeyDeleteState>> {
    self.inner.push_event("delete");
    self.inner.push_call(KeyCall::Delete);
    Box::pin(async {
      Err(Error::provider(
        ProviderErrorKind::Internal,
        ProviderErrorContext::KeyDelete,
      ))
    })
  }

  fn reconcile_delete<'a>(
    &'a self, _operation: &'a KeyOperationId, _handle: &'a KeyHandle,
  ) -> BoxFuture<'a, Result<KeyDeleteState>> {
    self.inner.push_event("reconcile-delete");
    self.inner.push_call(KeyCall::ReconcileDelete);
    Box::pin(async {
      Err(Error::provider(
        ProviderErrorKind::Internal,
        ProviderErrorContext::KeyDelete,
      ))
    })
  }
}

/// Installs the process-wide tracing subscriber once, honoring
/// `RUST_LOG` with a fallback that keeps the crate's debug diagnostics
/// plus every test binary's own warnings, so a local run keeps its
/// diagnostics and a CI job can raise or silence them by environment
/// alone. `with_test_writer` routes through the test harness's captured
/// output, which CI reports on failures.
pub fn init_tracing() {
  use std::sync::Once;
  static INIT: Once = Once::new();
  INIT.call_once(|| {
    let _ = tracing_subscriber::fmt()
      .with_env_filter(
        tracing_subscriber::EnvFilter::try_from_default_env()
          .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn,radiata=debug")),
      )
      .with_test_writer()
      .try_init();
  });
}
