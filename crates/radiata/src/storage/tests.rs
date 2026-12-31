use std::{
  collections::VecDeque,
  future, io, pin,
  sync::{
    Arc, Mutex,
    atomic::{AtomicUsize, Ordering},
  },
  time::Duration,
};

use crate::{
  BoxFuture, CommitOutcome, CommitReceipt, Digest, Error, ErrorKind, ProviderErrorContext,
  ProviderErrorKind, QualifiedTag, ReconcileOutcome, Result, StoreCapabilities, StoreEntry,
  StoreExpectation, StoreKey, StoreNamespace, StoreOperation, StoreRequirements, StoreRevision,
  StoreTransaction, StoreValue, TransactionId,
  identity::records::IDENTITY_BINDING_NAMESPACE,
  membership::NODE_DESCRIPTOR_NAMESPACE,
  provider::{Storage, StorageFactory, StoreScan, StoreSnapshot},
  resource::{feed::RESOURCE_CHANGE_FEED_NAMESPACE, store::RESOURCE_RECORD_NAMESPACE},
  storage::{
    CommitPhase, CommitState, MetadataStore, PendingCommit,
    contract::{ReferenceFactory, helpers},
    families, migration,
    receipt::{PreparedTransaction, prepare_internal_transaction},
    test_util::transaction_id,
  },
};

#[derive(Clone, Debug)]
enum CommitScript {
  Outcome(CommitOutcome),
  Wait(Arc<tokio::sync::Notify>, CommitOutcome),
  Error(ProviderErrorKind),
  Pending,
}

#[derive(Clone, Debug)]
enum ReconcileScript {
  Outcome(ReconcileOutcome),
  Error,
  Pending,
}

#[derive(Debug)]
struct ScriptState {
  commits: Mutex<VecDeque<CommitScript>>,
  reconciles: Mutex<VecDeque<ReconcileScript>>,
  commit_calls: AtomicUsize,
  reconcile_calls: AtomicUsize,
  snapshot_calls: AtomicUsize,
  revision: Mutex<StoreRevision>,
  reconcile_arguments: Mutex<Vec<(TransactionId, Digest)>>,
}

#[derive(Debug)]
struct ScriptStorage {
  state: Arc<ScriptState>,
}

#[derive(Debug)]
struct ScriptFactory {
  state: Arc<ScriptState>,
}

#[derive(Debug)]
struct EmptySnapshot {
  revision: StoreRevision,
}

#[derive(Debug)]
struct EmptyScan;

impl StoreScan for EmptyScan {
  fn next<'a>(&'a mut self) -> BoxFuture<'a, Result<Option<StoreEntry>>> {
    Box::pin(async { Ok(None) })
  }
}

impl StoreSnapshot for EmptySnapshot {
  fn revision(&self) -> &StoreRevision {
    &self.revision
  }

  fn get<'a>(
    &'a self, namespace: &'a StoreNamespace, key: &'a StoreKey,
  ) -> BoxFuture<'a, Result<Option<StoreValue>>> {
    Box::pin(async move {
      // The scripted store presents the production schema baseline, so
      // the open-time schema gate accepts it without writing, and the
      // scripted commits stay reserved for the test's own transactions.
      let schema = migration::schema_namespace()?;
      if namespace == &schema && key == &migration::schema_key() {
        return Ok(Some(migration::encode_schema_record(
          migration::BASE_RECORD_KIND,
          migration::METADATA_SCHEMA,
        )));
      }
      Ok(None)
    })
  }

  fn scan<'a>(
    &'a self, _namespace: &'a StoreNamespace, _prefix: &'a [u8],
  ) -> BoxFuture<'a, Result<Box<dyn StoreScan + 'a>>> {
    Box::pin(async { Ok(Box::new(EmptyScan) as Box<dyn StoreScan>) })
  }
}

impl Storage for ScriptStorage {
  fn capabilities(&self) -> StoreCapabilities {
    complete_capabilities()
  }

  fn snapshot<'a>(&'a self) -> BoxFuture<'a, Result<Box<dyn StoreSnapshot>>> {
    self.state.snapshot_calls.fetch_add(1, Ordering::SeqCst);
    Box::pin(async {
      Ok(Box::new(EmptySnapshot {
        revision: self.state.revision.lock().unwrap().clone(),
      }) as Box<dyn StoreSnapshot>)
    })
  }

  fn commit<'a>(&'a self, _transaction: StoreTransaction) -> BoxFuture<'a, Result<CommitOutcome>> {
    self.state.commit_calls.fetch_add(1, Ordering::SeqCst);
    let script = self.state.commits.lock().unwrap().pop_front().unwrap();
    Box::pin(async move {
      match script {
        CommitScript::Outcome(outcome) => Ok(outcome),
        CommitScript::Wait(release, outcome) => {
          release.notified().await;
          Ok(outcome)
        }
        CommitScript::Error(kind) => {
          Err(Error::provider(kind, ProviderErrorContext::StorageCommit))
        }
        CommitScript::Pending => future::pending().await,
      }
    })
  }

  fn reconcile<'a>(
    &'a self, transaction: &'a TransactionId, digest: &'a Digest,
  ) -> BoxFuture<'a, Result<ReconcileOutcome>> {
    self.state.reconcile_calls.fetch_add(1, Ordering::SeqCst);
    self
      .state
      .reconcile_arguments
      .lock()
      .unwrap()
      .push((transaction.clone(), digest.clone()));
    let script = self.state.reconciles.lock().unwrap().pop_front().unwrap();
    Box::pin(async move {
      match script {
        ReconcileScript::Outcome(outcome) => Ok(outcome),
        ReconcileScript::Error => Err(Error::provider(
          ProviderErrorKind::Io,
          ProviderErrorContext::StorageReconcile,
        )),
        ReconcileScript::Pending => future::pending().await,
      }
    })
  }

  fn flush<'a>(&'a self) -> BoxFuture<'a, Result<()>> {
    Box::pin(async { Ok(()) })
  }
}

impl StorageFactory for ScriptFactory {
  fn open<'a>(
    &'a self, _requirements: StoreRequirements,
  ) -> BoxFuture<'a, Result<Box<dyn Storage>>> {
    let state = Arc::clone(&self.state);
    Box::pin(async { Ok(Box::new(ScriptStorage { state }) as Box<dyn Storage>) })
  }
}

#[tokio::test]
async fn storage_contract_engine_definitive_outcomes_and_ordinary_errors_restore_ready() {
  let first = transaction(0);
  let receipt = CommitReceipt::new(
    first.id().clone(),
    first.operation_digest().clone(),
    revision(2),
  );
  let (store, state) = scripted(
    vec![
      CommitScript::Outcome(CommitOutcome::Committed(receipt)),
      CommitScript::Outcome(CommitOutcome::Aborted),
      CommitScript::Outcome(CommitOutcome::Conflict),
      CommitScript::Error(ProviderErrorKind::Io),
      CommitScript::Outcome(CommitOutcome::Aborted),
    ],
    vec![],
  )
  .await;

  assert!(matches!(
    store.commit(first).await.unwrap(),
    CommitOutcome::Committed(_)
  ));
  assert!(matches!(
    store.commit(transaction(1)).await.unwrap(),
    CommitOutcome::Aborted
  ));
  assert!(matches!(
    store.commit(transaction(2)).await.unwrap(),
    CommitOutcome::Conflict
  ));
  assert_eq!(
    store.commit(transaction(3)).await.unwrap_err().kind(),
    ErrorKind::Io
  );
  assert!(matches!(
    store.commit(transaction(4)).await.unwrap(),
    CommitOutcome::Aborted
  ));
  assert_eq!(state.commit_calls.load(Ordering::SeqCst), 5);
}

#[tokio::test]
async fn storage_contract_engine_malformed_commit_outcomes_retain_freeze() {
  let submitted = transaction(0);
  let malformed_receipt = CommitReceipt::new(
    transaction_id(1),
    submitted.operation_digest().clone(),
    revision(2),
  );
  let (store, state) = scripted(
    vec![CommitScript::Outcome(CommitOutcome::Committed(
      malformed_receipt,
    ))],
    vec![],
  )
  .await;

  let error = store.commit(transaction(0)).await.unwrap_err();
  assert_eq!(error.kind(), ErrorKind::StorageCorrupt);
  assert_eq!(
    store.commit(transaction(2)).await.unwrap_err().kind(),
    ErrorKind::NotReady,
  );
  assert_eq!(state.commit_calls.load(Ordering::SeqCst), 1);

  let malformed_digest_receipt = CommitReceipt::new(
    submitted.id().clone(),
    Digest::from_bytes([8; 32]),
    revision(2),
  );
  let (store, state) = scripted(
    vec![CommitScript::Outcome(CommitOutcome::Committed(
      malformed_digest_receipt,
    ))],
    vec![],
  )
  .await;
  assert_eq!(
    store.commit(transaction(0)).await.unwrap_err().kind(),
    ErrorKind::StorageCorrupt,
  );
  assert_eq!(
    store.commit(transaction(2)).await.unwrap_err().kind(),
    ErrorKind::NotReady,
  );
  assert_eq!(state.commit_calls.load(Ordering::SeqCst), 1);

  let malformed_unknown = CommitOutcome::Unknown {
    transaction: transaction_id(4),
    operation_digest: Digest::from_bytes([9; 32]),
  };
  let (store, state) = scripted(vec![CommitScript::Outcome(malformed_unknown)], vec![]).await;
  assert_eq!(
    store.commit(transaction(0)).await.unwrap_err().kind(),
    ErrorKind::StorageCorrupt,
  );
  assert_eq!(
    store.commit(transaction(2)).await.unwrap_err().kind(),
    ErrorKind::NotReady,
  );
  assert_eq!(state.commit_calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn storage_contract_engine_unknown_and_commit_unknown_freeze_writes_but_allow_snapshots() {
  let submitted = transaction(0);
  let unknown = CommitOutcome::Unknown {
    transaction: submitted.id().clone(),
    operation_digest: submitted.operation_digest().clone(),
  };
  let (store, state) = scripted(vec![CommitScript::Outcome(unknown)], vec![]).await;
  assert!(matches!(
    store.commit(submitted).await.unwrap(),
    CommitOutcome::Unknown { .. }
  ));
  assert!(store.snapshot().await.is_ok());
  // One snapshot from the test, one from the open-time schema pass.
  assert_eq!(state.snapshot_calls.load(Ordering::SeqCst), 2);
  assert_eq!(
    store.commit(transaction(1)).await.unwrap_err().kind(),
    ErrorKind::NotReady,
  );
  assert_eq!(state.commit_calls.load(Ordering::SeqCst), 1);

  let (store, state) = scripted(
    vec![CommitScript::Error(ProviderErrorKind::CommitUnknown)],
    vec![],
  )
  .await;
  assert_eq!(
    store.commit(transaction(0)).await.unwrap_err().kind(),
    ErrorKind::CommitUnknown,
  );
  assert_eq!(
    store.commit(transaction(1)).await.unwrap_err().kind(),
    ErrorKind::NotReady,
  );
  assert_eq!(state.commit_calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn reconcile_waiter_stops_when_commit_succeeds() {
  let submitted = transaction(0);
  let receipt = CommitReceipt::new(
    submitted.id().clone(),
    submitted.operation_digest().clone(),
    revision(2),
  );
  let release = Arc::new(tokio::sync::Notify::new());
  let (store, state) = scripted(
    vec![CommitScript::Wait(
      release.clone(),
      CommitOutcome::Committed(receipt),
    )],
    vec![],
  )
  .await;
  let mut commit = pin::pin!(store.commit(submitted));
  assert!(futures_util::poll!(commit.as_mut()).is_pending());
  assert!(!store.is_blocked().unwrap(), "ordinary commit in progress");
  let mut waiter = pin::pin!(store.reconcile());
  assert!(futures_util::poll!(waiter.as_mut()).is_pending());
  release.notify_one();
  assert!(matches!(commit.await.unwrap(), CommitOutcome::Committed(_)));
  assert!(matches!(
    futures_util::poll!(waiter.as_mut()),
    std::task::Poll::Ready(Err(error)) if error.kind() == ErrorKind::NotReady
  ));
  assert_eq!(state.reconcile_calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn reconcile_waiters_only_enter_for_the_original_frozen_transaction() {
  let first = transaction(0);
  let second = transaction(1);
  let unknown = |tx: &PreparedTransaction| CommitOutcome::Unknown {
    transaction: tx.id().clone(),
    operation_digest: tx.operation_digest().clone(),
  };
  let release = Arc::new(tokio::sync::Notify::new());
  let (store, state) = scripted(
    vec![
      CommitScript::Wait(release.clone(), unknown(&first)),
      CommitScript::Outcome(unknown(&second)),
    ],
    vec![
      ReconcileScript::Outcome(ReconcileOutcome::Aborted),
      ReconcileScript::Outcome(ReconcileOutcome::Aborted),
    ],
  )
  .await;
  let expected = (first.id().clone(), first.operation_digest().clone());
  let mut commit = pin::pin!(store.commit(first));
  assert!(futures_util::poll!(commit.as_mut()).is_pending());
  let mut waiter = pin::pin!(store.reconcile());
  let mut stale = pin::pin!(store.reconcile());
  assert!(futures_util::poll!(waiter.as_mut()).is_pending());
  assert!(futures_util::poll!(stale.as_mut()).is_pending());
  release.notify_one();
  assert!(matches!(
    commit.await.unwrap(),
    CommitOutcome::Unknown { .. }
  ));
  assert!(matches!(waiter.await.unwrap(), ReconcileOutcome::Aborted));

  // Reuse the slot before the other waiter gets its wake-up.
  store.commit(second).await.unwrap();
  assert_eq!(stale.await.unwrap_err().kind(), ErrorKind::NotReady);
  assert!(store.is_blocked().unwrap());
  assert_eq!(
    state.reconcile_arguments.lock().unwrap().as_slice(),
    &[expected]
  );
}

#[tokio::test]
async fn reconcile_waiter_wakes_when_the_provider_call_is_cancelled() {
  let (store, _) = scripted(
    vec![CommitScript::Pending],
    vec![ReconcileScript::Outcome(ReconcileOutcome::Aborted)],
  )
  .await;
  let mut commit = Box::pin(store.commit(transaction(0)));
  assert!(futures_util::poll!(commit.as_mut()).is_pending());
  let mut waiter = pin::pin!(store.reconcile());
  assert!(futures_util::poll!(waiter.as_mut()).is_pending());
  drop(commit);
  assert!(matches!(
    futures_util::poll!(waiter.as_mut()),
    std::task::Poll::Ready(Ok(ReconcileOutcome::Aborted))
  ));
}

#[tokio::test]
async fn storage_contract_engine_cancelled_commit_remains_frozen_and_reconciles_pending_identity() {
  let submitted = transaction(0);
  let expected_id = submitted.id().clone();
  let expected_digest = submitted.operation_digest().clone();
  let receipt = CommitReceipt::new(expected_id.clone(), expected_digest.clone(), revision(2));
  let (store, state) = scripted(
    vec![
      CommitScript::Pending,
      CommitScript::Outcome(CommitOutcome::Aborted),
    ],
    vec![ReconcileScript::Outcome(ReconcileOutcome::Committed(
      receipt,
    ))],
  )
  .await;
  let store = Arc::new(store);
  let task_store = Arc::clone(&store);
  let task = tokio::spawn(async move { task_store.commit(submitted).await });
  while state.commit_calls.load(Ordering::SeqCst) == 0 {
    tokio::task::yield_now().await;
  }
  task.abort();
  assert!(task.await.unwrap_err().is_cancelled());

  assert_eq!(
    store.commit(transaction(1)).await.unwrap_err().kind(),
    ErrorKind::NotReady,
  );
  assert!(matches!(
    store.reconcile().await.unwrap(),
    ReconcileOutcome::Committed(_)
  ));
  assert_eq!(
    state.reconcile_arguments.lock().unwrap().as_slice(),
    &[(expected_id, expected_digest)],
  );
  assert!(matches!(
    store.commit(transaction(2)).await.unwrap(),
    CommitOutcome::Aborted
  ));
}

#[tokio::test]
async fn storage_contract_engine_cancelled_reconcile_preserves_frozen_identity() {
  let submitted = transaction(0);
  let expected_id = submitted.id().clone();
  let expected_digest = submitted.operation_digest().clone();
  let unknown = CommitOutcome::Unknown {
    transaction: expected_id.clone(),
    operation_digest: expected_digest.clone(),
  };
  let receipt = CommitReceipt::new(expected_id.clone(), expected_digest.clone(), revision(2));
  let (store, state) = scripted(
    vec![
      CommitScript::Outcome(unknown),
      CommitScript::Outcome(CommitOutcome::Aborted),
    ],
    vec![
      ReconcileScript::Pending,
      ReconcileScript::Outcome(ReconcileOutcome::Committed(receipt)),
    ],
  )
  .await;
  let store = Arc::new(store);
  store.commit(submitted).await.unwrap();

  let task_store = Arc::clone(&store);
  assert!(store.is_blocked().unwrap());
  let task = tokio::spawn(async move { task_store.reconcile().await });
  while state.reconcile_calls.load(Ordering::SeqCst) == 0 {
    tokio::task::yield_now().await;
  }
  assert!(
    store.is_blocked().unwrap(),
    "pending reconciliation reopened admission"
  );
  assert!(store.snapshot().await.is_ok());
  task.abort();
  assert!(task.await.unwrap_err().is_cancelled());
  assert!(store.is_blocked().unwrap());
  assert_eq!(
    store.commit(transaction(1)).await.unwrap_err().kind(),
    ErrorKind::NotReady,
  );
  assert!(matches!(
    store.reconcile().await.unwrap(),
    ReconcileOutcome::Committed(_)
  ));
  assert!(!store.is_blocked().unwrap());
  assert_eq!(
    state.reconcile_arguments.lock().unwrap().as_slice(),
    &[
      (expected_id.clone(), expected_digest.clone()),
      (expected_id, expected_digest),
    ],
  );
  assert!(matches!(
    store.commit(transaction(2)).await.unwrap(),
    CommitOutcome::Aborted
  ));
}

#[tokio::test]
async fn storage_contract_engine_reconcile_retains_or_clears_freeze_exactly() {
  let submitted = transaction(0);
  let unknown = CommitOutcome::Unknown {
    transaction: submitted.id().clone(),
    operation_digest: submitted.operation_digest().clone(),
  };
  let (store, state) = scripted(
    vec![
      CommitScript::Outcome(unknown),
      CommitScript::Outcome(CommitOutcome::Aborted),
    ],
    vec![
      ReconcileScript::Outcome(ReconcileOutcome::Unknown),
      ReconcileScript::Outcome(ReconcileOutcome::DigestConflict),
      ReconcileScript::Error,
      ReconcileScript::Outcome(ReconcileOutcome::Aborted),
    ],
  )
  .await;
  store.commit(submitted).await.unwrap();
  assert!(matches!(
    store.reconcile().await.unwrap(),
    ReconcileOutcome::Unknown
  ));
  assert!(matches!(
    store.reconcile().await.unwrap(),
    ReconcileOutcome::DigestConflict
  ));
  assert_eq!(store.reconcile().await.unwrap_err().kind(), ErrorKind::Io);
  assert!(store.is_blocked().unwrap());
  assert!(matches!(
    store.reconcile().await.unwrap(),
    ReconcileOutcome::Aborted
  ));
  assert!(!store.is_blocked().unwrap());
  assert!(matches!(
    store.commit(transaction(1)).await.unwrap(),
    CommitOutcome::Aborted
  ));
  assert_eq!(state.reconcile_calls.load(Ordering::SeqCst), 4);
  assert_eq!(state.commit_calls.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn storage_contract_engine_malformed_reconcile_receipt_retains_freeze() {
  let submitted = transaction(0);
  let unknown = CommitOutcome::Unknown {
    transaction: submitted.id().clone(),
    operation_digest: submitted.operation_digest().clone(),
  };
  let malformed = CommitReceipt::new(
    transaction_id(7),
    submitted.operation_digest().clone(),
    revision(2),
  );
  let (store, state) = scripted(
    vec![CommitScript::Outcome(unknown)],
    vec![ReconcileScript::Outcome(ReconcileOutcome::Committed(
      malformed,
    ))],
  )
  .await;
  store.commit(submitted).await.unwrap();
  assert_eq!(
    store.reconcile().await.unwrap_err().kind(),
    ErrorKind::StorageCorrupt,
  );
  assert_eq!(
    store.commit(transaction(1)).await.unwrap_err().kind(),
    ErrorKind::NotReady,
  );
  assert_eq!(state.commit_calls.load(Ordering::SeqCst), 1);

  let submitted = transaction(0);
  let unknown = CommitOutcome::Unknown {
    transaction: submitted.id().clone(),
    operation_digest: submitted.operation_digest().clone(),
  };
  let malformed_digest = CommitReceipt::new(
    submitted.id().clone(),
    Digest::from_bytes([6; 32]),
    revision(2),
  );
  let (store, state) = scripted(
    vec![CommitScript::Outcome(unknown)],
    vec![ReconcileScript::Outcome(ReconcileOutcome::Committed(
      malformed_digest,
    ))],
  )
  .await;
  store.commit(submitted).await.unwrap();
  assert_eq!(
    store.reconcile().await.unwrap_err().kind(),
    ErrorKind::StorageCorrupt,
  );
  assert_eq!(
    store.commit(transaction(1)).await.unwrap_err().kind(),
    ErrorKind::NotReady,
  );
  assert_eq!(state.commit_calls.load(Ordering::SeqCst), 1);
}

/// The journal-recovery unfreeze only fires while the slot still holds
/// the exact resolved identity: a permit-holding resolver always meets
/// that condition, while the declared-uncommitted command must not
/// clobber a slot that another resolver unfroze or a new in-flight
/// commit re-purposed during its delete await.
#[tokio::test]
async fn journal_recovery_unfreeze_skips_a_slot_that_moved_on() {
  let (store, _state) = scripted(vec![], vec![]).await;
  let resolved = PendingCommit {
    transaction: transaction_id(1),
    digest: Digest::from_bytes([1; 32]),
    journal_proven: true,
    registers: Vec::new(),
  };
  {
    let mut state = store.lock_state().unwrap();
    *state = CommitState::Occupied {
      pending: resolved.clone(),
      phase: CommitPhase::InDoubt,
    };
  }
  store.finish_journal_recovery(&resolved).unwrap();
  assert!(matches!(*store.lock_state().unwrap(), CommitState::Ready));

  let replaced = PendingCommit {
    transaction: transaction_id(2),
    digest: Digest::from_bytes([2; 32]),
    journal_proven: false,
    registers: Vec::new(),
  };
  {
    let mut state = store.lock_state().unwrap();
    *state = CommitState::Occupied {
      pending: replaced,
      phase: CommitPhase::Committing,
    };
  }
  store.finish_journal_recovery(&resolved).unwrap();
  assert!(matches!(
    *store.lock_state().unwrap(),
    CommitState::Occupied {
      phase: CommitPhase::Committing,
      ..
    }
  ));

  // A slot another resolver already unfroze stays ready: the skipped
  // unfreeze changes nothing and reports no error.
  {
    let mut state = store.lock_state().unwrap();
    *state = CommitState::Ready;
  }
  store.finish_journal_recovery(&resolved).unwrap();
  assert!(matches!(*store.lock_state().unwrap(), CommitState::Ready));
}

/// Captures the emitted log lines of one test thread (see
/// `tracing::subscriber::set_default`), so a diagnostic can be asserted
/// without a process-global subscriber.
#[derive(Clone, Default)]
struct LogCapture {
  buffer: Arc<Mutex<Vec<u8>>>,
}

impl LogCapture {
  fn subscribe(
    &self, level: tracing::Level,
  ) -> (tracing::subscriber::DefaultGuard, tracing::Dispatch) {
    // Other tests can register the same callsites on threads without a
    // subscriber. Keep both interests registered so their silence cannot
    // be cached as the only filter for these events.
    let silent = tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default());
    let capture = tracing::subscriber::set_default(
      tracing_subscriber::fmt()
        .with_max_level(level)
        .with_ansi(false)
        .with_writer(self.clone())
        .finish(),
    );
    (capture, silent)
  }
}

impl io::Write for LogCapture {
  fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
    self
      .buffer
      .lock()
      .map_err(|_| io::Error::other("log capture"))?
      .extend_from_slice(bytes);
    Ok(bytes.len())
  }

  fn flush(&mut self) -> io::Result<()> {
    Ok(())
  }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for LogCapture {
  type Writer = Self;

  fn make_writer(&self) -> Self::Writer {
    self.clone()
  }
}

#[tokio::test]
async fn legacy_key_deletion_journal_recovers_without_exposing_the_handle() {
  use crate::{
    KeyOperationId, LabelSet,
    identity::{
      deletion::delete_unreferenced_key,
      records::{KeyDeleted, key_deleted_key},
      testing::{ScriptedKeys, SequenceEntropy, fresh_reference, open_context, pending_keys},
    },
    provider::KeyProvider,
    storage::{
      RowEnvelope,
      pending::discover_pending,
      receipt::{ReceiptReferenceChange, ReceiptReferenceToken},
    },
  };

  let (reference, factory) = fresh_reference();
  let keys = ScriptedKeys::full();
  let entropy = Arc::new(SequenceEntropy::default());
  let context = open_context(&factory, &keys, &entropy).await.unwrap();
  let operation = KeyOperationId::parse("keyop-000000000000000000098").unwrap();
  let handle = keys.create_detached(&operation).handle().clone();
  keys.delete(&operation, &handle).await.unwrap();
  let hex = crate::hex::encode(handle.expose_provider_handle());
  let purpose = format!("key-delete-{hex}");
  let (namespace, key) = key_deleted_key(&handle).unwrap();
  let token = ReceiptReferenceToken::for_record(&namespace, &key);
  let store = context.store();
  let snapshot = store.snapshot().await.unwrap();
  let tombstone = KeyDeleted::new(operation.clone(), handle.clone());
  let value = RowEnvelope::seal(
    &namespace,
    &key,
    snapshot.revision(),
    &LabelSet::new(),
    Arc::from(tombstone.encode().unwrap()),
  )
  .unwrap();
  let transaction = store
    .prepare_journaled_transaction(
      snapshot.as_ref(),
      transaction_id(99),
      &purpose,
      vec![StoreOperation::Put {
        namespace,
        key,
        value,
        expected: StoreExpectation::Absent,
      }],
      vec![ReceiptReferenceChange::AddSelf(vec![token])],
    )
    .await
    .unwrap();
  drop(snapshot);
  assert!(matches!(
    store.commit(transaction).await.unwrap(),
    CommitOutcome::Committed(_)
  ));
  drop(context);

  let context = open_context(&factory, &keys, &entropy).await.unwrap();
  let store = context.store();
  let snapshot = store.snapshot().await.unwrap();
  let (_, record) = discover_pending(snapshot.as_ref(), &purpose)
    .await
    .unwrap()
    .unwrap();
  drop(snapshot);
  let capture = LogCapture::default();
  let _guard = capture.subscribe(tracing::Level::DEBUG);
  let calls = keys.all_calls();
  let permit = store.write_permit().await.unwrap();
  delete_unreferenced_key(
    &permit,
    store,
    &keys.as_provider(),
    entropy.as_ref(),
    &operation,
    &handle,
  )
  .await
  .unwrap();
  assert!(pending_keys(&reference).is_empty());
  assert_eq!(keys.all_calls(), calls);
  let logs = String::from_utf8(capture.buffer.lock().unwrap().clone()).unwrap();
  #[cfg(feature = "audit")]
  assert!(logs.contains("journal resolved") && logs.contains("key-delete"));
  let debug = format!("{record:?}");
  assert!(debug.contains("key-delete"));
  for diagnostic in [logs, debug] {
    assert!(!diagnostic.contains(&hex));
    assert!(!diagnostic.contains(std::str::from_utf8(handle.expose_provider_handle()).unwrap()));
  }
}

/// A settled freeze (frozen with no provider call in flight) never clears
/// on its own, so a commit against it parks the whole entry bound and then
/// surfaces `NotReady`. The diagnostic names the pending transaction
/// exactly once per commit attempt, so the field report says which
/// transaction needs the reconcile.
#[tokio::test(start_paused = true)]
async fn settled_freeze_commit_entry_warns_once_and_surfaces_not_ready() {
  let (store, state) = scripted(vec![], vec![]).await;
  let settled = PendingCommit {
    transaction: transaction_id(9),
    digest: Digest::from_bytes([9; 32]),
    journal_proven: false,
    registers: Vec::new(),
  };
  {
    let mut slot = store.lock_state().unwrap();
    *slot = CommitState::Occupied {
      pending: settled.clone(),
      phase: CommitPhase::InDoubt,
    };
  }
  let capture = LogCapture::default();
  let _guard = capture.subscribe(tracing::Level::WARN);

  let started = tokio::time::Instant::now();
  let error = store.commit(transaction(1)).await.unwrap_err();
  assert_eq!(error.kind(), ErrorKind::NotReady);
  assert!(started.elapsed() >= super::ENTRY_WAIT_BOUND);
  assert_eq!(state.commit_calls.load(Ordering::SeqCst), 0);
  assert!(matches!(
    *store.lock_state().unwrap(),
    CommitState::Occupied {
      phase: CommitPhase::InDoubt,
      ..
    }
  ));

  let logs = String::from_utf8(capture.buffer.lock().unwrap().clone()).unwrap();
  assert_eq!(
    logs.matches("frozen on a settled commit").count(),
    1,
    "one diagnostic per commit attempt: {logs}"
  );
  assert!(
    logs.contains(settled.transaction.as_str()),
    "the diagnostic names the pending transaction: {logs}"
  );
  assert!(
    logs.contains("needs reconcile"),
    "the diagnostic names the required action: {logs}"
  );
}

#[tokio::test]
async fn metadata_checks_the_live_revision_before_preparing_identity_writes() {
  let (store, state) = scripted(vec![], vec![]).await;
  let token = |size| StoreRevision::new(Arc::from(vec![0x56; size])).unwrap();
  *state.revision.lock().unwrap() = token(65_536);
  assert_eq!(store.snapshot().await.unwrap().revision(), &token(65_536));
  *state.revision.lock().unwrap() = token(65_537);
  assert_eq!(
    store.snapshot().await.unwrap_err().kind(),
    ErrorKind::UnsupportedCapability
  );
  assert_eq!(state.commit_calls.load(Ordering::SeqCst), 0);
}

async fn scripted(
  commits: Vec<CommitScript>, reconciles: Vec<ReconcileScript>,
) -> (MetadataStore, Arc<ScriptState>) {
  let state = Arc::new(ScriptState {
    commits: Mutex::new(commits.into()),
    reconciles: Mutex::new(reconciles.into()),
    commit_calls: AtomicUsize::new(0),
    reconcile_calls: AtomicUsize::new(0),
    snapshot_calls: AtomicUsize::new(0),
    revision: Mutex::new(revision(1)),
    reconcile_arguments: Mutex::new(Vec::new()),
  });
  let factory: Arc<dyn StorageFactory> = Arc::new(ScriptFactory {
    state: Arc::clone(&state),
  });
  (
    MetadataStore::open(&factory, Duration::from_secs(30))
      .await
      .unwrap(),
    state,
  )
}

fn complete_capabilities() -> StoreCapabilities {
  helpers::required_capabilities()
}

fn transaction(index: u8) -> PreparedTransaction {
  let namespace =
    StoreNamespace::new(QualifiedTag::parse("radiata.woooo.tech/metadata/engine-test").unwrap());
  prepare_internal_transaction(
    transaction_id(u64::from(index)),
    revision(1),
    vec![StoreOperation::Put {
      namespace,
      key: StoreKey::new(Arc::from([index])),
      expected: StoreExpectation::Absent,
      value: StoreValue::new(Arc::from([index])),
    }],
  )
  .unwrap()
}

fn revision(index: u8) -> StoreRevision {
  StoreRevision::new(Arc::from([index])).unwrap()
}

/// The namespace-granular write epochs (the reconciliation plane's
/// incremental scan input): a namespaced note lands the namespace in
/// the dirty set past the caller's watermark, a second query from the
/// advanced watermark sees it clean, and an un-namespaced note degrades
/// the query to the untracked fallback so no write can hide behind an
/// uncovered path.
#[tokio::test]
async fn namespace_write_epochs_drive_the_incremental_scan() {
  let (store, _state) = scripted(vec![], vec![]).await;
  let descriptors = families::namespace(NODE_DESCRIPTOR_NAMESPACE).unwrap();
  let bindings = families::namespace(IDENTITY_BINDING_NAMESPACE).unwrap();
  store.note_local_write_in(&descriptors);
  store.note_local_write_in(&bindings);
  let first = store.dirty_namespaces_since(0);
  assert!(!first.untracked, "no untracked note landed");
  assert!(first.namespaces.contains(&descriptors) && first.namespaces.contains(&bindings));
  // Consumed at the observed epoch: the steady state is zero dirty.
  let steady = store.dirty_namespaces_since(first.epoch);
  assert_eq!(steady.epoch, first.epoch);
  assert!(steady.namespaces.is_empty() && !steady.untracked);
  // A write after sampling must survive acknowledgement of that sample.
  store.note_local_write_in(&descriptors);
  let second = store.dirty_namespaces_since(first.epoch);
  assert!(second.epoch > first.epoch);
  assert!(!second.untracked);
  assert_eq!(
    second.namespaces.len(),
    1,
    "only the written family is dirty"
  );
  assert!(second.namespaces.contains(&descriptors));
  // The untracked note degrades to the full-rescan fallback.
  store.note_local_write();
  let third = store.dirty_namespaces_since(second.epoch);
  assert!(third.epoch > second.epoch);
  assert!(third.namespaces.is_empty());
  assert!(third.untracked, "the untracked note forces the fallback");
}

/// The writer exclusion is a plain async mutex, with no task-identity
/// reentrancy inference: two sibling futures of the same task (the legs
/// of a `join!`) contend for it like any other callers, so the second
/// parks and receives it only once the first releases.
#[tokio::test]
async fn writer_permit_queues_sibling_futures_in_the_same_task() {
  let (store, _state) = scripted(vec![], vec![]).await;
  let held = store.write_permit().await.unwrap();
  let mut sibling = pin::pin!(store.write_permit());
  assert!(
    futures_util::poll!(sibling.as_mut()).is_pending(),
    "a sibling future in the same task must wait for the section, not share it"
  );
  drop(held);
  assert!(
    futures_util::poll!(sibling.as_mut()).is_ready(),
    "the sibling acquires only after the holder releases"
  );
}

/// A flow that spans helper calls keeps one permit owner: the helper
/// receives the permit by reference as proof of the held section and
/// commits inside it, while a concurrent sibling stays parked for the
/// whole nested call.
#[tokio::test]
async fn writer_permit_transfers_into_an_inner_section_without_reacquiring() {
  let submitted = transaction(0);
  let receipt = CommitReceipt::new(
    submitted.id().clone(),
    submitted.operation_digest().clone(),
    revision(2),
  );
  let (store, state) = scripted(
    vec![CommitScript::Outcome(CommitOutcome::Committed(receipt))],
    vec![],
  )
  .await;
  let permit = store.write_permit().await.unwrap();
  let mut sibling = pin::pin!(store.write_permit());
  assert!(futures_util::poll!(sibling.as_mut()).is_pending());
  assert!(matches!(
    commit_inside_section(&permit, &store, submitted)
      .await
      .unwrap(),
    CommitOutcome::Committed(_)
  ));
  assert_eq!(state.commit_calls.load(Ordering::SeqCst), 1);
  assert!(
    futures_util::poll!(sibling.as_mut()).is_pending(),
    "the inner section runs under the caller's permit, not a nested acquisition"
  );
  drop(permit);
  assert!(futures_util::poll!(sibling.as_mut()).is_ready());
}

/// The in-crate shape of a journaled helper: the caller's permit is the
/// permission to commit, so the helper never re-acquires the mutex.
async fn commit_inside_section(
  _permit: &crate::storage::WriterPermit<'_>, store: &MetadataStore,
  transaction: PreparedTransaction,
) -> Result<CommitOutcome> {
  store.commit(transaction).await
}

/// The enforced family admission at the store's write seam: the plain
/// (external-shape) prepare entry refuses every core-verb-gated family,
/// and every namespace outside the closed catalog, with the typed
/// admission denial, while the multiwriter register and the node-local
/// feed go through, and the core-verb entry keeps its authority over
/// every catalog family.
#[tokio::test]
async fn the_plain_write_entry_refuses_core_verb_gated_families() {
  let factory: Arc<dyn StorageFactory> = Arc::new(ReferenceFactory::new(complete_capabilities()));
  let store = MetadataStore::open(&factory, Duration::from_secs(30))
    .await
    .unwrap();
  let put = |namespace: StoreNamespace| StoreOperation::Put {
    namespace: namespace.clone(),
    key: StoreKey::new(Arc::from(b"admission-probe".as_slice())),
    expected: StoreExpectation::Absent,
    value: StoreValue::new(Arc::from(b"probe".to_vec())),
  };
  let descriptor_namespace = families::namespace(NODE_DESCRIPTOR_NAMESPACE).unwrap();
  let register_namespace = families::namespace(RESOURCE_RECORD_NAMESPACE).unwrap();
  let feed_namespace = families::namespace(RESOURCE_CHANGE_FEED_NAMESPACE).unwrap();
  let foreign_namespace =
    StoreNamespace::new(QualifiedTag::parse("radiata.woooo.tech/metadata/not-a-family").unwrap());

  let snapshot = store.snapshot().await.unwrap();
  let base = snapshot.revision().clone();
  drop(snapshot);

  // A core family refuses the external-shape write.
  let error = store
    .prepare_transaction(
      transaction_id(1),
      base.clone(),
      vec![put(descriptor_namespace.clone())],
    )
    .unwrap_err();
  assert_eq!(error.kind(), ErrorKind::PermissionDenied, "{error:?}");

  // So does a namespace outside the closed catalog (fail closed).
  let error = store
    .prepare_transaction(
      transaction_id(2),
      base.clone(),
      vec![put(foreign_namespace)],
    )
    .unwrap_err();
  assert_eq!(error.kind(), ErrorKind::PermissionDenied, "{error:?}");

  // The multiwriter register and the node-local feed admit it, and the
  // commits land.
  for (index, namespace) in [
    (3_u64, register_namespace.clone()),
    (4, feed_namespace.clone()),
  ] {
    let revision = store.snapshot().await.unwrap().revision().clone();
    let prepared = store
      .prepare_transaction(transaction_id(index), revision, vec![put(namespace)])
      .unwrap();
    assert!(matches!(
      store.commit(prepared).await.unwrap(),
      CommitOutcome::Committed(_)
    ));
  }

  // The core-verb entry keeps its authority over the same core family.
  let prepared = store
    .prepare_core_verb_transaction(
      transaction_id(5),
      store.snapshot().await.unwrap().revision().clone(),
      vec![put(descriptor_namespace.clone())],
    )
    .unwrap();
  assert!(matches!(
    store.commit(prepared).await.unwrap(),
    CommitOutcome::Committed(_)
  ));
  let stored = store
    .snapshot()
    .await
    .unwrap()
    .get(
      &families::namespace(NODE_DESCRIPTOR_NAMESPACE).unwrap(),
      &StoreKey::new(Arc::from(b"admission-probe".as_slice())),
    )
    .await
    .unwrap();
  assert!(stored.is_some(), "the core-verb write landed");

  // Deletes and expectation checks gate exactly like puts: a check on a
  // core family through the external shape refuses.
  let error = store
    .prepare_transaction(
      transaction_id(6),
      store.snapshot().await.unwrap().revision().clone(),
      vec![StoreOperation::Check {
        namespace: descriptor_namespace,
        key: StoreKey::new(Arc::from(b"admission-probe".as_slice())),
        expected: StoreExpectation::Absent,
      }],
    )
    .unwrap_err();
  assert_eq!(error.kind(), ErrorKind::PermissionDenied, "{error:?}");
}

/// The catalog's admission declarations are the gate's source: exactly
/// the two resource namespaces admit external-shape writers, and every
/// other family is core-verb-gated.
#[test]
fn the_catalog_admits_external_writes_only_for_the_resource_namespaces() {
  for family in families::metadata_families() {
    let namespace = family.namespace().unwrap();
    let admitted = families::external_write_admitted(&namespace).unwrap();
    assert_eq!(
      admitted,
      matches!(
        family.namespace_tag(),
        RESOURCE_RECORD_NAMESPACE | RESOURCE_CHANGE_FEED_NAMESPACE
      ),
      "family {}",
      family.namespace_tag()
    );
  }
  let unknown =
    StoreNamespace::new(QualifiedTag::parse("radiata.woooo.tech/metadata/not-a-family").unwrap());
  assert_eq!(
    families::external_write_admitted(&unknown)
      .unwrap_err()
      .kind(),
    ErrorKind::InvalidInput,
    "an unknown namespace fails closed outside the catalog"
  );
}

/// The public read seam's visibility gate: the resource register is
/// declared publicly readable, so the gate admits the public read
/// helpers; a core-only family keeps its own core read helpers.
#[test]
fn the_resource_register_is_declared_publicly_readable() {
  crate::resource::store::require_public_read().unwrap();

  // The declaration itself is pinned: exactly the resource register
  // carries PublicRead visibility.
  for family in families::metadata_families() {
    let public_read = family.policy().visibility() == families::FamilyVisibility::PublicRead;
    assert_eq!(
      public_read,
      family.namespace_tag() == RESOURCE_RECORD_NAMESPACE,
      "family {}",
      family.namespace_tag()
    );
  }
}
