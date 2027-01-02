//! redb adapter unit tests and shared storage contract.

use std::{io, sync::Arc, time::Duration};

use tempfile::TempDir;

use super::{RedbStoreFactory, store};
use crate::{
  CommitOutcome, ErrorKind, StoreExpectation, StoreOperation, StoreRequirements, StoreTransaction,
  contract::run_storage_contract,
  provider::StorageFactory,
  storage::{MetadataStore, PreparedTransaction, test_util},
};

fn factory(directory: &TempDir) -> Arc<dyn StorageFactory> {
  Arc::new(RedbStoreFactory::new(directory.path().join("store.redb")))
}

fn put(key: &[u8], value: &[u8]) -> StoreOperation {
  StoreOperation::Put {
    namespace: test_util::namespace("redb-adapter"),
    key: test_util::key(key),
    expected: StoreExpectation::Absent,
    value: test_util::value(value),
  }
}

async fn prepare_put(
  store: &MetadataStore, id: u64, key: &[u8], value: &[u8],
) -> PreparedTransaction {
  let base = store.snapshot().await.unwrap().revision().clone();
  store
    .prepare_core_verb_transaction(test_util::transaction_id(id), base, vec![put(key, value)])
    .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn redb_adapter_passes_the_unchanged_all_family_storage_contract() {
  let directory = TempDir::new().unwrap();
  let next = std::sync::atomic::AtomicUsize::new(0);
  run_storage_contract(|| {
    let index = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    Arc::new(RedbStoreFactory::new(
      directory.path().join(format!("store-{index}.redb")),
    ))
  })
  .await;
}

#[tokio::test]
async fn redb_adapter_reopen_preserves_entries_and_revision() {
  let directory = TempDir::new().unwrap();
  let factory = factory(&directory);
  let storage = factory.open(StoreRequirements::metadata()).await.unwrap();
  let base = storage.snapshot().await.unwrap().revision().clone();
  let transaction = StoreTransaction::new(
    test_util::transaction_id(42),
    base,
    vec![put(b"persisted", b"survives-reopen")],
  )
  .unwrap();
  let CommitOutcome::Committed(revision) = storage.commit(transaction.clone()).await.unwrap()
  else {
    panic!("commit must succeed");
  };
  drop(storage);

  let reopened = factory.open(StoreRequirements::metadata()).await.unwrap();
  assert_eq!(
    reopened.commit(transaction).await.unwrap(),
    CommitOutcome::Conflict
  );
  let snapshot = reopened.snapshot().await.unwrap();
  assert_eq!(snapshot.revision(), &revision);
  assert_eq!(
    snapshot
      .get(
        &test_util::namespace("redb-adapter"),
        &test_util::key(b"persisted")
      )
      .await
      .unwrap(),
    Some(test_util::value(b"survives-reopen"))
  );
}

/// The caller drops its commit future while the write is staged. Neither
/// an absent row nor a successful flush releases the instance's write ban.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn redb_adapter_cancelled_commit_blocks_writes_until_reopen() {
  let directory = TempDir::new().unwrap();
  let factory = factory(&directory);
  let storage = Arc::new(MetadataStore::open(&factory).await.unwrap());
  let namespace = test_util::namespace("redb-adapter");
  let key = test_util::key(b"detached");
  let transaction = prepare_put(&storage, 9005, key.as_bytes(), b"lands-anyway").await;
  let id = test_util::transaction_id(9005);
  let base = storage.snapshot().await.unwrap().revision().clone();
  let hold = store::LandingHold::arm();
  let task = tokio::spawn({
    let storage = Arc::clone(&storage);
    async move { storage.commit(transaction).await }
  });
  tokio::time::timeout(Duration::from_secs(5), async {
    while !store::landing_hold_reached_by(&id) {
      tokio::task::yield_now().await;
    }
  })
  .await
  .expect("the staged commit reached the landing hold");
  task.abort();
  assert!(task.await.unwrap_err().is_cancelled());
  assert!(storage.is_blocked().unwrap());
  let before = storage.snapshot().await.unwrap();
  assert_eq!(before.revision(), &base);
  assert_eq!(before.get(&namespace, &key).await.unwrap(), None);
  drop(before);
  drop(hold);
  storage.provider().flush().await.unwrap();
  assert!(storage.is_blocked().unwrap());
  assert!(storage.write_permit().await.is_err());
  let another = prepare_put(&storage, 9006, b"forbidden", b"never").await;
  assert_eq!(
    storage.commit(another).await.unwrap_err().kind(),
    ErrorKind::NotReady
  );
  drop(storage);

  let reopened = MetadataStore::open(&factory).await.unwrap();
  assert!(!reopened.is_blocked().unwrap());
  let snapshot = reopened.snapshot().await.unwrap();
  assert_ne!(snapshot.revision(), &base);
  assert_eq!(
    snapshot.get(&namespace, &key).await.unwrap(),
    Some(test_util::value(b"lands-anyway"))
  );
  assert_eq!(
    snapshot
      .get(&namespace, &test_util::key(b"forbidden"))
      .await
      .unwrap(),
    None
  );
}

#[tokio::test]
async fn redb_adapter_reused_id_still_checks_revision_and_conditions() {
  let directory = TempDir::new().unwrap();
  let factory = factory(&directory);
  let storage = factory.open(StoreRequirements::metadata()).await.unwrap();
  let base = storage.snapshot().await.unwrap().revision().clone();
  let make = |revision, key: &[u8], value: &[u8]| {
    StoreTransaction::new(
      test_util::transaction_id(41),
      revision,
      vec![put(key, value)],
    )
    .unwrap()
  };
  let original = make(base.clone(), b"bound", b"original");
  let CommitOutcome::Committed(current) = storage.commit(original).await.unwrap() else {
    panic!("first commit must succeed");
  };
  for rejected in [
    make(base, b"other", b"stale"),
    make(current.clone(), b"bound", b"overwrite"),
  ] {
    assert_eq!(
      storage.commit(rejected).await.unwrap(),
      CommitOutcome::Conflict
    );
  }
  let other = make(current, b"other", b"other");
  let CommitOutcome::Committed(revision) = storage.commit(other).await.unwrap() else {
    panic!("a current base and valid conditions must suffice");
  };
  let snapshot = storage.snapshot().await.unwrap();
  assert_eq!(snapshot.revision(), &revision);
  let namespace = test_util::namespace("redb-adapter");
  assert_eq!(
    snapshot
      .get(&namespace, &test_util::key(b"bound"))
      .await
      .unwrap(),
    Some(test_util::value(b"original"))
  );
  assert_eq!(
    snapshot
      .get(&namespace, &test_util::key(b"other"))
      .await
      .unwrap(),
    Some(test_util::value(b"other"))
  );
}

/// redb permits any non-poison commit failure to be durable. The fault
/// skips the real commit; only reopening reveals that nothing landed.
#[tokio::test]
async fn redb_adapter_outcome_unknown_commit_failure_freezes_the_store() {
  for (id, fault) in [
    (
      9001,
      redb::StorageError::Io(io::Error::other("injected durable write-out failure")),
    ),
    (9002, redb::StorageError::PreviousIo),
    (
      9007,
      redb::StorageError::Corrupted("injected commit corruption".into()),
    ),
  ] {
    let directory = TempDir::new().unwrap();
    let factory = factory(&directory);
    let store = MetadataStore::open(&factory).await.unwrap();
    let base = store.snapshot().await.unwrap().revision().clone();
    let first = prepare_put(&store, id, b"uncertain", b"maybe-landed").await;
    store::arm_commit_failure(
      test_util::transaction_id(id),
      redb::CommitError::Storage(fault),
    );
    let error = store.commit(first).await.unwrap_err();
    assert_eq!(error.kind(), ErrorKind::CommitUnknown);
    assert_eq!(error.context(), "storage commit");
    assert!(store.is_blocked().unwrap());
    store.provider().flush().await.unwrap();
    assert!(store.write_permit().await.is_err());
    let another = prepare_put(&store, 9008, b"forbidden", b"never").await;
    assert_eq!(
      store.commit(another).await.unwrap_err().kind(),
      ErrorKind::NotReady
    );
    assert!(store.is_blocked().unwrap());
    drop(store);

    let reopened = MetadataStore::open(&factory).await.unwrap();
    assert!(!reopened.is_blocked().unwrap());
    let snapshot = reopened.snapshot().await.unwrap();
    assert_eq!(snapshot.revision(), &base);
    assert_eq!(
      snapshot
        .get(
          &test_util::namespace("redb-adapter"),
          &test_util::key(b"uncertain")
        )
        .await
        .unwrap(),
      None
    );
    let fresh = prepare_put(&reopened, 9009, b"fresh", b"new").await;
    assert!(matches!(
      reopened.commit(fresh).await.unwrap(),
      CommitOutcome::Committed(_)
    ));
  }
}

#[tokio::test]
async fn redb_adapter_definite_abort_commit_failure_returns_to_ready() {
  let directory = TempDir::new().unwrap();
  let factory = factory(&directory);
  let store = MetadataStore::open(&factory).await.unwrap();
  let base = store.snapshot().await.unwrap().revision().clone();
  let prepared = prepare_put(&store, 9003, b"definitely-aborted", b"never-lands").await;
  store::arm_commit_failure(
    test_util::transaction_id(9003),
    redb::CommitError::TransactionPoisoned,
  );
  assert_eq!(
    store.commit(prepared).await.unwrap(),
    CommitOutcome::Aborted
  );
  assert!(!store.is_blocked().unwrap());
  let snapshot = store.snapshot().await.unwrap();
  assert_eq!(snapshot.revision(), &base);
  assert_eq!(
    snapshot
      .get(
        &test_util::namespace("redb-adapter"),
        &test_util::key(b"definitely-aborted")
      )
      .await
      .unwrap(),
    None
  );
  let fresh = prepare_put(&store, 9010, b"fresh", b"new").await;
  assert!(matches!(
    store.commit(fresh).await.unwrap(),
    CommitOutcome::Committed(_)
  ));
}
