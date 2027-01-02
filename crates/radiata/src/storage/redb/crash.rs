//! Subprocess durability matrix for the redb adapter. The child aborts
//! inside a cross-namespace commit. The parent reopens the database and
//! checks both rows, their digests and the exact revision at each boundary.

use std::{env, sync::Arc};

use tempfile::TempDir;

use super::{
  RedbStoreFactory,
  store::{FIRST_COMMITTED_POINT, LAST_POINT},
};
use crate::{
  CommitOutcome, StoreExpectation, StoreOperation, StoreRequirements, StoreTransaction,
  provider::StorageFactory, storage::test_util,
};

const CRASH_DIR_ENV: &str = "RADIATA_REDB_CRASH_DIR";
const CRASH_POINT_ENV: &str = "RADIATA_REDB_CRASH_POINT";

fn put(namespace: &str, key: &[u8], expected: StoreExpectation, value: &[u8]) -> StoreOperation {
  StoreOperation::Put {
    namespace: test_util::namespace(namespace),
    key: test_util::key(key),
    expected,
    value: test_util::value(value),
  }
}

#[ignore = "crash-matrix child process entry point"]
#[tokio::test]
async fn redb_crash_child_entry() {
  let directory = env::var_os(CRASH_DIR_ENV).expect("crash directory");
  let point: u8 = env::var(CRASH_POINT_ENV)
    .expect("crash point")
    .parse()
    .expect("numeric crash point");
  super::store::select_crash_point(point);
  let factory: Arc<dyn StorageFactory> = Arc::new(RedbStoreFactory::new(directory.into()));
  let storage =
    test_util::crash_reopen::open_provider_with_lock_retry(&factory, StoreRequirements::metadata())
      .await;
  let base = storage.snapshot().await.unwrap().revision().clone();
  let transaction = StoreTransaction::new(
    test_util::transaction_id(2),
    base,
    vec![
      put(
        "redb-items",
        b"key-child",
        StoreExpectation::Absent,
        b"child-value",
      ),
      put(
        "redb-index",
        b"head",
        StoreExpectation::Exact(test_util::value(b"key-seed").digest().clone()),
        b"key-child",
      ),
    ],
  )
  .unwrap();
  let outcome = storage.commit(transaction).await.unwrap();
  panic!("child missed crash point {point}: {outcome:?}");
}

fn run_child(dir: &TempDir, point: u8) {
  test_util::run_crash_child(
    "storage::redb::crash::redb_crash_child_entry",
    CRASH_DIR_ENV,
    CRASH_POINT_ENV,
    &dir.path().join("store.redb"),
    point,
    "redb",
    &[],
  );
}

#[tokio::test]
async fn redb_crash_boundaries_recover_exact_old_or_new_state() {
  for point in 1..=LAST_POINT {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("store.redb");
    let factory: Arc<dyn StorageFactory> = Arc::new(RedbStoreFactory::new(path));
    let seeded = factory.open(StoreRequirements::metadata()).await.unwrap();
    let base = seeded.snapshot().await.unwrap().revision().clone();
    assert_eq!(base.as_bytes(), &0_u64.to_be_bytes());
    let seed = StoreTransaction::new(
      test_util::transaction_id(1),
      base,
      vec![
        put(
          "redb-items",
          b"key-seed",
          StoreExpectation::Absent,
          b"seed-value",
        ),
        put("redb-index", b"head", StoreExpectation::Absent, b"key-seed"),
      ],
    )
    .unwrap();
    let CommitOutcome::Committed(revision) = seeded.commit(seed).await.unwrap() else {
      panic!("seed must commit");
    };
    assert_eq!(revision.as_bytes(), &1_u64.to_be_bytes());
    drop(seeded);

    run_child(&dir, point);

    let reopened = test_util::crash_reopen::open_provider_with_lock_retry(
      &factory,
      StoreRequirements::metadata(),
    )
    .await;
    let snapshot = reopened.snapshot().await.unwrap();
    let committed = point >= FIRST_COMMITTED_POINT;
    let items = test_util::namespace("redb-items");
    assert_eq!(
      snapshot.revision().as_bytes(),
      &(1 + u64::from(committed)).to_be_bytes(),
      "revision at point {point}"
    );
    assert_eq!(
      snapshot
        .get(&items, &test_util::key(b"key-seed"))
        .await
        .unwrap(),
      Some(test_util::value(b"seed-value")),
      "seed at point {point}"
    );
    assert_eq!(
      snapshot
        .get(&items, &test_util::key(b"key-child"))
        .await
        .unwrap(),
      committed.then(|| test_util::value(b"child-value")),
      "new row at point {point}"
    );
    assert_eq!(
      snapshot
        .get(
          &test_util::namespace("redb-index"),
          &test_util::key(b"head")
        )
        .await
        .unwrap(),
      Some(test_util::value(if committed {
        b"key-child"
      } else {
        b"key-seed"
      })),
      "index at point {point}"
    );
  }
}
