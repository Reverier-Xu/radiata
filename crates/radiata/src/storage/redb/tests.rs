//! redb adapter unit tests.
//!
//! Every test name is prefixed `redb_adapter_` so the task verifier can
//! prove a nonempty lane. The all-family contract runs unchanged against
//! the redb adapter through the shared contract runner.

use std::{io, sync::Arc, time::Duration};

use tempfile::TempDir;

use super::{RedbStoreFactory, store};
use crate::{
  CommitOutcome, Digest, ErrorKind, ReconcileOutcome, StoreExpectation, StoreNamespace,
  StoreOperation, StoreRequirements, StoreRevision, StoreTransaction, StoreValue, TransactionId,
  contract::run_storage_contract,
  provider::{Storage, StorageFactory},
  storage::{MetadataStore, receipt, test_util},
};

fn factory(directory: &TempDir) -> Arc<dyn StorageFactory> {
  Arc::new(RedbStoreFactory::new(directory.path().join("store.redb")))
}

#[tokio::test]
async fn redb_adapter_passes_the_unchanged_all_family_storage_contract() {
  run_storage_contract(|| {
    let directory = TempDir::new().unwrap();
    Arc::new(RedbStoreFactory::new(directory.keep().join("store.redb"))) as Arc<dyn StorageFactory>
  })
  .await;
}

#[tokio::test]
async fn redb_adapter_reopen_preserves_entries_receipts_and_revision() {
  let directory = TempDir::new().unwrap();
  let path = directory.path().join("store.redb");
  let transaction_id = TransactionId::parse("txn-000000000000000000042").unwrap();
  {
    let factory = Arc::new(RedbStoreFactory::new(path.clone()));
    let storage = factory.open(StoreRequirements::metadata()).await.unwrap();
    let snapshot = storage.snapshot().await.unwrap();
    let namespace = test_util::namespace("redb-reopen");
    let transaction = StoreTransaction::new(
      transaction_id.clone(),
      snapshot.revision().clone(),
      vec![StoreOperation::Put {
        namespace,
        key: test_util::key(b"persisted"),
        expected: StoreExpectation::Absent,
        value: StoreValue::new(Arc::from(b"survives-reopen".as_slice())),
      }],
    )
    .unwrap();
    let receipt = match storage.commit(transaction).await.unwrap() {
      CommitOutcome::Committed(receipt) => receipt,
      outcome => panic!("unexpected outcome: {outcome:?}"),
    };
    let outcome = storage
      .reconcile(receipt.transaction(), receipt.operation_digest())
      .await
      .unwrap();
    assert!(matches!(outcome, ReconcileOutcome::Committed(_)));
  }

  let factory = Arc::new(RedbStoreFactory::new(path));
  let reopened = factory.open(StoreRequirements::metadata()).await.unwrap();
  let snapshot = reopened.snapshot().await.unwrap();
  let namespace = test_util::namespace("redb-reopen");
  let stored = snapshot
    .get(&namespace, &test_util::key(b"persisted"))
    .await
    .unwrap()
    .unwrap();
  assert_eq!(stored.as_bytes(), b"survives-reopen");
  let outcome = reopened
    .reconcile(&transaction_id, &Digest::from_bytes([0; 32]))
    .await
    .unwrap();
  assert!(matches!(outcome, ReconcileOutcome::DigestConflict));
}

/// A commit whose caller future is cancelled still lands durably, and a
/// reconcile of the same transaction waits for that detached landing
/// before reading evidence, so the landing is judged by its final
/// receipt, never misjudged as `Aborted` while the not-yet-landed
/// receipt is still absent.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn redb_adapter_reconcile_waits_for_a_detached_landing_before_judging() {
  let directory = TempDir::new().unwrap();
  let factory = factory(&directory);
  let storage: Arc<dyn Storage> = factory
    .open(StoreRequirements::metadata())
    .await
    .unwrap()
    .into();
  let base = storage.snapshot().await.unwrap().revision().clone();
  let namespace = test_util::namespace("redb-detach-reconcile");
  let transaction = StoreTransaction::new(
    test_util::transaction_id(9005),
    base,
    vec![StoreOperation::Put {
      namespace: namespace.clone(),
      key: test_util::key(b"detached-verdict"),
      expected: StoreExpectation::Absent,
      value: StoreValue::new(Arc::from(b"lands-anyway".as_slice())),
    }],
  )
  .unwrap();
  let id = transaction.id().clone();
  let digest = transaction.operation_digest().clone();

  let hold = store::LandingHold::arm();
  let task = tokio::spawn({
    let storage = Arc::clone(&storage);
    async move { storage.commit(transaction).await }
  });
  // Wait until THIS transaction holds the landing: the hold-reached
  // record names the held transaction, so a concurrent test's commit
  // arriving at the armed hold first cannot satisfy the wait and let
  // the abort below land before this commit is even in flight.
  tokio::time::timeout(Duration::from_secs(5), async {
    while !store::landing_hold_reached_by(&id) {
      tokio::task::yield_now().await;
    }
  })
  .await
  .expect("the landing hold is reached within the box");
  // The caller future is cancelled while the landing is held; the
  // execution task detaches and still lands once released.
  task.abort();
  assert!(task.await.unwrap_err().is_cancelled());

  // The reconcile must wait for the detached landing before judging
  // the staged-but-not-durable absence as aborted.
  let reconcile = tokio::spawn({
    let storage = Arc::clone(&storage);
    async move { storage.reconcile(&id, &digest).await }
  });
  tokio::time::sleep(Duration::from_millis(50)).await;
  drop(hold);
  let outcome = reconcile.await.unwrap().unwrap();
  assert!(
    matches!(outcome, ReconcileOutcome::Committed(_)),
    "a detached landing was misjudged: {outcome:?}"
  );
  let stored = storage
    .snapshot()
    .await
    .unwrap()
    .get(&namespace, &test_util::key(b"detached-verdict"))
    .await
    .unwrap()
    .unwrap();
  assert_eq!(stored.as_bytes(), b"lands-anyway");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn redb_adapter_concurrent_same_generation_commits_exactly_once() {
  let directory = TempDir::new().unwrap();
  let factory = factory(&directory);
  let storage = Arc::new(factory.open(StoreRequirements::metadata()).await.unwrap());
  let base = storage.snapshot().await.unwrap().revision().clone();
  let namespace = test_util::namespace("redb-race");

  let make = |id: u64, value: &'static [u8]| {
    StoreTransaction::new(
      test_util::transaction_id(id),
      base.clone(),
      vec![StoreOperation::Put {
        namespace: namespace.clone(),
        key: test_util::key(b"contended"),
        expected: StoreExpectation::Absent,
        value: StoreValue::new(Arc::from(value)),
      }],
    )
    .unwrap()
  };
  let first = make(31, b"first");
  let second = make(32, b"second");

  let storage_a = Arc::clone(&storage);
  let storage_b = Arc::clone(&storage);
  let (outcome_a, outcome_b) =
    tokio::join!(async move { storage_a.commit(first).await }, async move {
      storage_b.commit(second).await
    },);
  let committed = [outcome_a.unwrap(), outcome_b.unwrap()]
    .into_iter()
    .filter(|outcome| matches!(outcome, CommitOutcome::Committed(_)))
    .count();
  assert_eq!(committed, 1, "exactly one contending transaction commits");

  let snapshot = storage.snapshot().await.unwrap();
  let stored = snapshot
    .get(&namespace, &test_util::key(b"contended"))
    .await
    .unwrap()
    .unwrap();
  assert!(
    stored.as_bytes() == b"first" || stored.as_bytes() == b"second",
    "the surviving value must come from the committed transaction"
  );
}

#[tokio::test]
async fn redb_adapter_transaction_digest_conflicts_fail_closed() {
  let directory = TempDir::new().unwrap();
  let factory = factory(&directory);
  let storage = factory.open(StoreRequirements::metadata()).await.unwrap();
  let base = storage.snapshot().await.unwrap().revision().clone();
  let namespace = test_util::namespace("redb-digest");

  let put = |id, revision, key: &[u8], value: &[u8]| {
    StoreTransaction::new(
      test_util::transaction_id(id),
      revision,
      vec![StoreOperation::Put {
        namespace: namespace.clone(),
        key: test_util::key(key),
        expected: StoreExpectation::Absent,
        value: test_util::value(value),
      }],
    )
    .unwrap()
  };
  let original = put(41, base, b"bound", b"original");
  let receipt = match storage.commit(original).await.unwrap() {
    CommitOutcome::Committed(receipt) => receipt,
    outcome => panic!("unexpected outcome: {outcome:?}"),
  };

  // The revision and key condition are valid: only the ID reuse conflicts.
  let current = receipt.committed_revision().clone();
  let forged = put(41, current.clone(), b"other", b"forged");
  assert!(matches!(
    storage.commit(forged).await.unwrap(),
    CommitOutcome::Conflict
  ));

  assert!(matches!(
    storage
      .reconcile(receipt.transaction(), receipt.operation_digest())
      .await
      .unwrap(),
    ReconcileOutcome::Committed(_)
  ));

  // Forgetting the original must leave this unrelated receipt intact.
  let other = put(42, current, b"other", b"other");
  let other_receipt = match storage.commit(other).await.unwrap() {
    CommitOutcome::Committed(receipt) => receipt,
    outcome => panic!("unexpected outcome: {outcome:?}"),
  };
  let exact_forget = StoreTransaction::new(
    test_util::transaction_id(43),
    other_receipt.committed_revision().clone(),
    vec![StoreOperation::ForgetReceipt {
      transaction: receipt.transaction().clone(),
      expected_operation_digest: receipt.operation_digest().clone(),
    }],
  )
  .unwrap();
  assert!(matches!(
    storage.commit(exact_forget).await.unwrap(),
    CommitOutcome::Committed(_)
  ));
  assert!(matches!(
    storage
      .reconcile(receipt.transaction(), receipt.operation_digest())
      .await
      .unwrap(),
    ReconcileOutcome::Aborted
  ));
  assert!(matches!(
    storage
      .reconcile(
        other_receipt.transaction(),
        other_receipt.operation_digest()
      )
      .await
      .unwrap(),
    ReconcileOutcome::Committed(_)
  ));
}

/// A final `write.commit()` failing with an outcome-unknown error (an
/// I/O failure during the durable write-out, or the sticky `PreviousIo`
/// aftermath of a prior one) must surface as `CommitOutcome::Unknown`
/// and freeze the metadata store on reconcile evidence: never as a
/// definite-abort error that unfreezes the store and
/// lets a fresh retry proceed while the durable state may already hold
/// the "failed" write. The injected fault skips the real commit, so
/// reconcile later proves the transaction aborted.
#[tokio::test]
async fn redb_adapter_outcome_unknown_commit_failure_freezes_the_store() {
  let directory = TempDir::new().unwrap();
  let factory = factory(&directory);
  let store = MetadataStore::open(&factory, Duration::from_secs(30))
    .await
    .unwrap();
  let namespace = test_util::namespace("redb-commit-unknown");

  async fn put(
    store: &MetadataStore, namespace: &StoreNamespace, id: u64, key: &'static [u8],
  ) -> receipt::PreparedTransaction {
    let base = store.snapshot().await.unwrap().revision().clone();
    receipt::prepare_internal_transaction(
      test_util::transaction_id(id),
      base,
      vec![StoreOperation::Put {
        namespace: namespace.clone(),
        key: test_util::key(key),
        expected: StoreExpectation::Absent,
        value: test_util::value(b"maybe-landed"),
      }],
    )
    .unwrap()
  }

  // An I/O failure during the durable write-out leaves the outcome
  // indeterminate: the commit surfaces Unknown and the store freezes.
  let first = put(&store, &namespace, 9001, b"io-failure").await;
  store::arm_commit_failure(
    first.id().clone(),
    redb::CommitError::Storage(redb::StorageError::Io(io::Error::other(
      "injected durable write-out failure",
    ))),
  );
  assert!(matches!(
    store.commit(first).await.unwrap(),
    CommitOutcome::Unknown { .. }
  ));
  assert!(
    store.is_blocked().unwrap(),
    "an outcome-unknown commit failure must leave the store frozen (reconcile-pending), not Ready"
  );
  // Durable evidence settles the in-doubt transaction: nothing landed
  // (the fault skipped the real commit), the verdict is Aborted, and
  // only then does the store return to Ready.
  assert!(matches!(
    store.reconcile().await.unwrap(),
    ReconcileOutcome::Aborted
  ));
  assert!(!store.is_blocked().unwrap());
  let snapshot = store.snapshot().await.unwrap();
  assert!(
    snapshot
      .get(&namespace, &test_util::key(b"io-failure"))
      .await
      .unwrap()
      .is_none()
  );
  drop(snapshot);

  // The sticky PreviousIo aftermath of a prior I/O failure classifies
  // the same way.
  let second = put(&store, &namespace, 9002, b"previous-io").await;
  store::arm_commit_failure(
    second.id().clone(),
    redb::CommitError::Storage(redb::StorageError::PreviousIo),
  );
  assert!(matches!(
    store.commit(second).await.unwrap(),
    CommitOutcome::Unknown { .. }
  ));
  assert!(store.is_blocked().unwrap());
  assert!(matches!(
    store.reconcile().await.unwrap(),
    ReconcileOutcome::Aborted
  ));
  assert!(!store.is_blocked().unwrap());
}

/// A persisted revision row that is not the 8-byte big-endian
/// generation is on-disk corruption, never caller input:
/// every reader that reaches the decoder from persisted data (here
/// the snapshot revision and the commit precheck) must surface
/// `StorageCorrupt` and fail closed.
#[tokio::test]
async fn redb_adapter_corrupted_persisted_revision_surfaces_storage_corrupt() {
  let directory = TempDir::new().unwrap();
  let path = directory.path().join("store.redb");
  {
    // Inject the corruption through the real meta table before the
    // store ever opens, so the malformed row is genuine on-disk state
    // and no injected fault.
    let database = redb::Database::create(&path).unwrap();
    let write = database.begin_write().unwrap();
    {
      let mut meta = write.open_table(store::META_TABLE).unwrap();
      meta
        .insert(store::REVISION_META_KEY.as_bytes(), b"malformed".as_slice())
        .unwrap();
    }
    write.commit().unwrap();
  }
  let factory = factory(&directory);
  let storage = factory.open(StoreRequirements::metadata()).await.unwrap();

  let error = storage.snapshot().await.unwrap_err();
  assert_eq!(error.kind(), ErrorKind::StorageCorrupt);

  // The commit path's precheck decodes the same persisted revision row
  // and must fail closed the same way.
  let base = StoreRevision::new(Arc::from(0_u64.to_be_bytes())).unwrap();
  let transaction = StoreTransaction::new(
    test_util::transaction_id(9004),
    base,
    vec![StoreOperation::Put {
      namespace: test_util::namespace("redb-revision-corrupt"),
      key: test_util::key(b"never-written"),
      expected: StoreExpectation::Absent,
      value: test_util::value(b"never-lands"),
    }],
  )
  .unwrap();
  let error = storage.commit(transaction).await.unwrap_err();
  assert_eq!(error.kind(), ErrorKind::StorageCorrupt);
}

/// A definite-abort commit failure (here a poisoned transaction)
/// must stay a definite abort (the narrow boundary above): the metadata
/// store unfreezes and returns to Ready.
#[tokio::test]
async fn redb_adapter_definite_abort_commit_failure_returns_to_ready() {
  let directory = TempDir::new().unwrap();
  let factory = factory(&directory);
  let store = MetadataStore::open(&factory, Duration::from_secs(30))
    .await
    .unwrap();
  let namespace = test_util::namespace("redb-commit-definite");
  let base = store.snapshot().await.unwrap().revision().clone();
  let prepared = receipt::prepare_internal_transaction(
    test_util::transaction_id(9003),
    base,
    vec![StoreOperation::Put {
      namespace: namespace.clone(),
      key: test_util::key(b"definitely-aborted"),
      expected: StoreExpectation::Absent,
      value: test_util::value(b"never-lands"),
    }],
  )
  .unwrap();
  store::arm_commit_failure(
    prepared.id().clone(),
    redb::CommitError::TransactionPoisoned,
  );
  let error = store.commit(prepared).await.unwrap_err();
  assert_ne!(error.kind(), ErrorKind::CommitUnknown);
  assert!(
    !store.is_blocked().unwrap(),
    "a definite-abort commit failure must unfreeze the store"
  );
}
