//! The storage contract suite: the reference oracle a metadata backend
//! author runs their own backend through.
//!
//! The suite drives one [`StorageFactory`] through the backend-neutral
//! provider contract documented on [`Storage`]:
//! provider-owned immutable snapshots, exact lookup, unsigned-byte
//! ordered scan streams (plain and positioned), base-revision and
//! per-key conditional commits, cross-family atomicity, flush, and
//! exclusive reopen over the metadata catalog. The suite asserts each clause,
//! so a violation fails the caller's own test harness; it is opt-in by
//! construction: nothing in the crate runs it outside the crate's own
//! contract lanes, and a backend author invokes
//! [`run_storage_contract`] from their own tests.
//!
//! The failure style is deliberately the test tool's: the suite
//! `assert!`s and `panic!`s with the violated clause, so a failing run
//! surfaces in the author's test output with the exact divergence. That
//! style is why the unwrapped reads below are allowed in this one
//! module: they are the assertions, not silent invariants.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;

use crate::{
  CommitOutcome, Digest, Error, ErrorKind, QualifiedTag, StoreEntry, StoreExpectation, StoreKey,
  StoreNamespace, StoreOperation, StoreRevision, StoreTransaction, StoreValue, TransactionId,
  provider::{Storage, StorageFactory, StoreScan},
  storage::{
    families::{self, metadata_families},
    open_metadata_provider,
  },
};

/// The full contract suite, five lanes in dependency order: snapshot
/// semantics, conditional-commit semantics, positioned scans, the
/// all-family roundtrip, and cross-family atomicity. `fresh` builds one
/// factory per lane, so each lane starts from an empty store exactly as
/// a backend author's own per-test construction would.
pub async fn run_storage_contract<F>(fresh: F)
where
  F: Fn() -> Arc<dyn StorageFactory>, {
  storage_contract_snapshot_lookup_and_ordering(fresh()).await;
  storage_contract_conflicts_and_atomicity(fresh()).await;
  storage_contract_positioned_scans(fresh()).await;
  storage_contract_all_family_roundtrip(fresh()).await;
  storage_contract_cross_family_atomicity(fresh()).await;
}

// ---- shared fixtures -------------------------------------------------

fn namespace(name: &str) -> StoreNamespace {
  StoreNamespace::new(QualifiedTag::parse(&format!("radiata.woooo.tech/metadata/{name}")).unwrap())
}

fn store_key(bytes: &[u8]) -> StoreKey {
  StoreKey::new(Arc::from(bytes))
}

fn value(bytes: &[u8]) -> StoreValue {
  StoreValue::new(Arc::from(bytes))
}

fn transaction_id(index: u64) -> TransactionId {
  TransactionId::parse(&format!("txn-{index:021}")).unwrap()
}

fn transaction(
  index: u64, base_revision: StoreRevision, operations: Vec<StoreOperation>,
) -> Result<StoreTransaction, Error> {
  StoreTransaction::new(transaction_id(index), base_revision, operations)
}

async fn commit(storage: &dyn Storage, transaction: StoreTransaction) -> StoreRevision {
  let base = transaction.base_revision().clone();
  let revision = match storage.commit(transaction).await.unwrap() {
    CommitOutcome::Committed(revision) => revision,
    outcome => panic!("unexpected outcome: {outcome:?}"),
  };
  assert_ne!(revision, base);
  assert!(revision.as_bytes().len() <= crate::protocol::MAX_BODY_BYTES);
  revision
}

async fn collect_scan(mut scan: Box<dyn StoreScan + '_>) -> Vec<StoreEntry> {
  let mut entries = Vec::new();
  while let Some(entry) = scan.next().await.unwrap() {
    entries.push(entry);
  }
  assert!(scan.next().await.unwrap().is_none());
  entries
}

fn entry(namespace: &StoreNamespace, key: &[u8], contents: &[u8]) -> StoreEntry {
  StoreEntry::new(namespace.clone(), store_key(key), value(contents))
}

fn scan_fixture(
  target: &StoreNamespace, other: &StoreNamespace,
) -> (Vec<StoreEntry>, Vec<StoreOperation>) {
  let keys: [&[u8]; 7] = [
    b"",
    b"\x00",
    b"\x7F",
    b"\x80",
    b"\xFF",
    b"\xFF\x00",
    b"\xFF\xFF",
  ];
  let expected: Vec<_> = keys
    .iter()
    .enumerate()
    .map(|(index, key)| entry(target, key, &[index as u8]))
    .collect();
  let operations = expected
    .iter()
    .map(|row| put(target, row.key().as_bytes(), row.value().as_bytes()))
    .chain([put(other, &[0x00], b"other")])
    .collect();
  (expected, operations)
}

// ---- lane 1: snapshots, lookup, ordering -----------------------------

async fn storage_contract_snapshot_lookup_and_ordering(factory: Arc<dyn StorageFactory>) {
  let storage = open_metadata_provider(factory.as_ref()).await.unwrap();
  let old = storage.snapshot().await.unwrap();
  assert!((1..=crate::protocol::MAX_BODY_BYTES).contains(&old.revision().as_bytes().len()));
  let old_revision = old.revision().clone();
  let target_namespace = namespace("one");
  let other_namespace = namespace("two");
  let (expected, operations) = scan_fixture(&target_namespace, &other_namespace);
  let initial_transaction = transaction(0, old_revision.clone(), operations).unwrap();
  let initial_revision = commit(storage.as_ref(), initial_transaction).await;

  assert_eq!(old.revision(), &old_revision);
  assert!(
    old
      .get(&target_namespace, &store_key(&[]))
      .await
      .unwrap()
      .is_none()
  );
  let current = storage.snapshot().await.unwrap();
  assert!(!current.revision().as_bytes().is_empty());
  assert_eq!(current.revision(), &initial_revision);
  assert_eq!(
    current
      .get(&target_namespace, &store_key(&[0x80]))
      .await
      .unwrap()
      .unwrap()
      .as_bytes(),
    &[3],
  );
  assert!(
    current
      .get(&other_namespace, &store_key(&[0x80]))
      .await
      .unwrap()
      .is_none()
  );

  let all = collect_scan(current.scan(&target_namespace, &[]).await.unwrap()).await;
  assert_eq!(all, expected);
  let ff = collect_scan(current.scan(&target_namespace, &[0xFF]).await.unwrap()).await;
  assert_eq!(ff, expected[4..]);
  let mut empty = current
    .scan(&target_namespace, &[0x01, 0x02])
    .await
    .unwrap();
  assert!(empty.next().await.unwrap().is_none());
  assert!(empty.next().await.unwrap().is_none());
  drop(empty);

  let current_revision = current.revision().clone();
  let overwrite_and_delete = transaction(
    1,
    current_revision.clone(),
    vec![
      StoreOperation::Put {
        namespace: target_namespace.clone(),
        key: store_key(&[0x80]),
        expected: StoreExpectation::Exact(value(&[3]).digest().clone()),
        value: value(b"overwritten"),
      },
      StoreOperation::Delete {
        namespace: target_namespace.clone(),
        key: store_key(&[0x7F]),
        expected: value(&[2]).digest().clone(),
      },
    ],
  )
  .unwrap();
  let latest_revision = commit(storage.as_ref(), overwrite_and_delete).await;
  assert_eq!(current.revision(), &current_revision);
  assert_eq!(
    current
      .get(&target_namespace, &store_key(&[0x80]))
      .await
      .unwrap()
      .unwrap()
      .as_bytes(),
    &[3],
  );
  assert_eq!(
    current
      .get(&target_namespace, &store_key(&[0x7F]))
      .await
      .unwrap()
      .unwrap()
      .as_bytes(),
    &[2],
  );
  let retained = collect_scan(current.scan(&target_namespace, &[]).await.unwrap()).await;
  assert_eq!(retained, expected);
  let positioned = collect_scan(
    current
      .scan_from(&target_namespace, &[], Some(&[0x00]))
      .await
      .unwrap(),
  )
  .await;
  assert_eq!(positioned, expected[2..]);
  let latest = storage.snapshot().await.unwrap();
  assert_eq!(latest.revision(), &latest_revision);
  assert_eq!(
    latest
      .get(&target_namespace, &store_key(&[0x80]))
      .await
      .unwrap()
      .unwrap()
      .as_bytes(),
    b"overwritten",
  );
  assert!(
    latest
      .get(&target_namespace, &store_key(&[0x7F]))
      .await
      .unwrap()
      .is_none()
  );
}

// ---- lane 2: conflicts and atomicity --------------------------------

async fn storage_contract_conflicts_and_atomicity(factory: Arc<dyn StorageFactory>) {
  let storage = open_metadata_provider(factory.as_ref()).await.unwrap();
  let initial = storage.snapshot().await.unwrap();
  let first_namespace = namespace("first");
  let second_namespace = namespace("second");
  let first_key = store_key(b"key");
  let second_key = store_key(b"key");
  let original = transaction(
    10,
    initial.revision().clone(),
    vec![StoreOperation::Put {
      namespace: first_namespace.clone(),
      key: first_key.clone(),
      expected: StoreExpectation::Absent,
      value: value(b"first"),
    }],
  )
  .unwrap();
  let original_revision = commit(storage.as_ref(), original.clone()).await;
  let current = storage.snapshot().await.unwrap();
  assert_eq!(current.revision(), &original_revision);
  assert_eq!(
    current.get(&first_namespace, &first_key).await.unwrap(),
    Some(value(b"first"))
  );

  // Repeating an old batch is a stale-base conflict, even with the same id.
  assert_eq!(
    storage.commit(original.clone()).await.unwrap(),
    CommitOutcome::Conflict
  );

  let stale = transaction(
    11,
    initial.revision().clone(),
    vec![StoreOperation::Put {
      namespace: second_namespace.clone(),
      key: second_key.clone(),
      expected: StoreExpectation::Absent,
      value: value(b"stale"),
    }],
  )
  .unwrap();
  assert!(matches!(
    storage.commit(stale).await.unwrap(),
    CommitOutcome::Conflict
  ));
  let failed_condition = transaction(
    12,
    current.revision().clone(),
    vec![StoreOperation::Put {
      namespace: first_namespace.clone(),
      key: first_key.clone(),
      expected: StoreExpectation::Absent,
      value: value(b"wrong"),
    }],
  )
  .unwrap();
  assert!(matches!(
    storage.commit(failed_condition).await.unwrap(),
    CommitOutcome::Conflict
  ));

  let atomic_failure = transaction(
    13,
    current.revision().clone(),
    vec![
      StoreOperation::Put {
        namespace: first_namespace.clone(),
        key: store_key(b"new"),
        expected: StoreExpectation::Absent,
        value: value(b"new"),
      },
      StoreOperation::Put {
        namespace: second_namespace.clone(),
        key: second_key.clone(),
        expected: StoreExpectation::Exact(Digest::from_bytes([0; 32])),
        value: value(b"second"),
      },
    ],
  )
  .unwrap();
  assert!(matches!(
    storage.commit(atomic_failure).await.unwrap(),
    CommitOutcome::Conflict
  ));
  let unchanged = storage.snapshot().await.unwrap();
  assert_eq!(unchanged.revision(), &original_revision);
  assert!(
    unchanged
      .get(&first_namespace, &store_key(b"new"))
      .await
      .unwrap()
      .is_none()
  );
  assert!(
    unchanged
      .get(&second_namespace, &second_key)
      .await
      .unwrap()
      .is_none()
  );

  let delete_failure = transaction(
    18,
    unchanged.revision().clone(),
    vec![
      StoreOperation::Put {
        namespace: second_namespace.clone(),
        key: store_key(b"delete-rollback"),
        expected: StoreExpectation::Absent,
        value: value(b"must-not-commit"),
      },
      StoreOperation::Delete {
        namespace: first_namespace.clone(),
        key: first_key.clone(),
        expected: Digest::from_bytes([8; 32]),
      },
    ],
  )
  .unwrap();
  assert!(matches!(
    storage.commit(delete_failure).await.unwrap(),
    CommitOutcome::Conflict
  ));
  let after_delete_failure = storage.snapshot().await.unwrap();
  assert_eq!(after_delete_failure.revision(), &original_revision);
  assert!(
    after_delete_failure
      .get(&second_namespace, &store_key(b"delete-rollback"))
      .await
      .unwrap()
      .is_none()
  );
  assert_eq!(
    after_delete_failure
      .get(&first_namespace, &first_key)
      .await
      .unwrap()
      .unwrap()
      .as_bytes(),
    b"first",
  );

  // The id only correlates a request. A different valid batch using that
  // id and a fresh base must commit normally, including its exact guard.
  let exact_digest = value(b"first").digest().clone();
  let successful_batch = StoreTransaction::new(
    original.id().clone(),
    after_delete_failure.revision().clone(),
    vec![
      StoreOperation::Check {
        namespace: first_namespace.clone(),
        key: first_key.clone(),
        expected: StoreExpectation::Exact(exact_digest),
      },
      StoreOperation::Put {
        namespace: second_namespace.clone(),
        key: second_key.clone(),
        expected: StoreExpectation::Absent,
        value: value(b"second"),
      },
    ],
  )
  .unwrap();
  let revision = commit(storage.as_ref(), successful_batch).await;
  let after = storage.snapshot().await.unwrap();
  assert_eq!(after.revision(), &revision);
  assert_eq!(
    after.get(&first_namespace, &first_key).await.unwrap(),
    Some(value(b"first"))
  );
  assert_eq!(
    after.get(&second_namespace, &second_key).await.unwrap(),
    Some(value(b"second"))
  );

  // Here the guard still matches on the second attempt: only the old
  // base revision prevents the same batch from committing twice.
  let guard = transaction(
    14,
    revision,
    vec![StoreOperation::Check {
      namespace: second_namespace.clone(),
      key: second_key.clone(),
      expected: StoreExpectation::Exact(digest_of(b"second")),
    }],
  )
  .unwrap();
  let revision = commit(storage.as_ref(), guard.clone()).await;
  assert_eq!(
    storage.commit(guard).await.unwrap(),
    CommitOutcome::Conflict
  );
  let guarded = storage.snapshot().await.unwrap();
  assert_eq!(guarded.revision(), &revision);
  assert_eq!(
    guarded.get(&second_namespace, &second_key).await.unwrap(),
    Some(value(b"second"))
  );

  let duplicate = vec![
    StoreOperation::Check {
      namespace: first_namespace.clone(),
      key: first_key.clone(),
      expected: StoreExpectation::Absent,
    },
    StoreOperation::Delete {
      namespace: first_namespace,
      key: first_key,
      expected: Digest::from_bytes([0; 32]),
    },
  ];
  assert!(transaction(15, revision.clone(), duplicate).is_err());
  assert!(transaction(16, revision, vec![]).is_err());

  assert_same_base_commits_are_exclusive(storage.as_ref(), guarded.revision()).await;
}

async fn assert_same_base_commits_are_exclusive(storage: &dyn Storage, base: &StoreRevision) {
  // Disjoint keys keep both absence conditions valid. Only the shared
  // base revision can prevent the second write from landing.
  let target = namespace("contended");
  let first = transaction(31, base.clone(), vec![put(&target, b"a", b"first")]).unwrap();
  let second = transaction(32, base.clone(), vec![put(&target, b"b", b"second")]).unwrap();
  let (first, second) = tokio::join!(storage.commit(first), storage.commit(second));
  let (revision, winner, loser) = match (first.unwrap(), second.unwrap()) {
    (CommitOutcome::Committed(revision), CommitOutcome::Conflict) => {
      (revision, entry(&target, b"a", b"first"), store_key(b"b"))
    }
    (CommitOutcome::Conflict, CommitOutcome::Committed(revision)) => {
      (revision, entry(&target, b"b", b"second"), store_key(b"a"))
    }
    outcomes => panic!("exactly one same-base transaction must commit: {outcomes:?}"),
  };
  assert_ne!(&revision, base);
  assert!(revision.as_bytes().len() <= crate::protocol::MAX_BODY_BYTES);
  let snapshot = storage.snapshot().await.unwrap();
  assert_eq!(snapshot.revision(), &revision);
  assert_eq!(
    snapshot.get(&target, winner.key()).await.unwrap().as_ref(),
    Some(winner.value())
  );
  assert_eq!(snapshot.get(&target, &loser).await.unwrap(), None);
  assert_eq!(
    collect_scan(snapshot.scan(&target, &[]).await.unwrap()).await,
    [winner]
  );
}

// ---- lane 3: positioned scans ----------------------------------------

/// The positioned-scan (seek) contract, shared by every storage backend:
/// `scan_from` positions strictly past the keyset cursor with the exact
/// plain-scan order and filters, `None` equals a plain scan, and
/// out-of-bounds positions are empty scans, never errors.
async fn storage_contract_positioned_scans(factory: Arc<dyn StorageFactory>) {
  let storage = open_metadata_provider(factory.as_ref()).await.unwrap();
  let initial = storage.snapshot().await.unwrap();
  let target_namespace = namespace("one");
  let other_namespace = namespace("two");
  let (expected, operations) = scan_fixture(&target_namespace, &other_namespace);
  let batch = transaction(0, initial.revision().clone(), operations).unwrap();
  let revision = commit(storage.as_ref(), batch).await;
  let current = storage.snapshot().await.unwrap();
  assert_eq!(current.revision(), &revision);

  // `None` observes exactly the plain scan.
  let plain = collect_scan(current.scan(&target_namespace, &[]).await.unwrap()).await;
  let unpositioned = collect_scan(
    current
      .scan_from(&target_namespace, &[], None)
      .await
      .unwrap(),
  )
  .await;
  assert_eq!(plain, expected);
  assert_eq!(unpositioned, plain);

  // The first key's cursor returns the remainder; the last key's cursor
  // is an empty scan, and exhaustion stays exhausted.
  let head = collect_scan(
    current
      .scan_from(&target_namespace, &[], Some(&[]))
      .await
      .unwrap(),
  )
  .await;
  assert_eq!(head, expected[1..]);
  let mut tail = current
    .scan_from(&target_namespace, &[], Some(&[0xFF, 0xFF]))
    .await
    .unwrap();
  assert!(tail.next().await.unwrap().is_none());
  assert!(tail.next().await.unwrap().is_none());
  drop(tail);

  // Positioning is by key order: an absent `from` between two stored
  // keys starts at the next stored key.
  let between = collect_scan(
    current
      .scan_from(&target_namespace, &[], Some(&[0xC0]))
      .await
      .unwrap(),
  )
  .await;
  assert_eq!(between, expected[4..]);

  // Prefix and position compose: `from` before the prefix range returns
  // the whole prefixed scan, inside it the strictly-later remainder,
  // past its last key an empty scan.
  let before = collect_scan(
    current
      .scan_from(&target_namespace, &[0xFF], Some(&[0x00]))
      .await
      .unwrap(),
  )
  .await;
  assert_eq!(before, expected[4..]);
  let inside = collect_scan(
    current
      .scan_from(&target_namespace, &[0xFF], Some(&[0xFF, 0x00]))
      .await
      .unwrap(),
  )
  .await;
  assert_eq!(inside, expected[6..]);
  let inside_gap = collect_scan(
    current
      .scan_from(&target_namespace, &[0xFF], Some(&[0xFF, 0x00, 0x00]))
      .await
      .unwrap(),
  )
  .await;
  assert_eq!(inside_gap, expected[6..]);
  let mut past = current
    .scan_from(&target_namespace, &[0xFF], Some(&[0xFF, 0xFF]))
    .await
    .unwrap();
  assert!(past.next().await.unwrap().is_none());
  drop(past);

  // Namespaces bound positioned scans exactly like plain scans: the
  // positioned plain scan of the second namespace yields only its own
  // entries, its own last key's cursor is empty, and a cursor past the
  // first namespace's end never leaks the second namespace's entries.
  let other_plain = collect_scan(
    current
      .scan_from(&other_namespace, &[], None)
      .await
      .unwrap(),
  )
  .await;
  assert_eq!(other_plain, [entry(&other_namespace, &[0x00], b"other")]);
  let other_positioned = collect_scan(
    current
      .scan_from(&other_namespace, &[], Some(&[0x00]))
      .await
      .unwrap(),
  )
  .await;
  assert!(other_positioned.is_empty());
  let beyond = collect_scan(
    current
      .scan_from(&target_namespace, &[], Some(&[0xFF, 0xFF, 0xFF]))
      .await
      .unwrap(),
  )
  .await;
  assert!(beyond.is_empty());
}

// ---- lanes 4 and 5: the metadata catalog ------------------------------

/// One representative key set per family: three keys in unsigned-byte
/// order.
const ROUNDTRIP_KEYS: [&[u8]; 3] = [b"", b"mid", b"\xFF\x00"];

fn family_namespaces() -> Vec<StoreNamespace> {
  metadata_families()
    .iter()
    .map(|family| families::namespace(family.namespace_tag()).unwrap())
    .collect()
}

fn digest_of(bytes: &[u8]) -> Digest {
  value(bytes).digest().clone()
}

fn put(namespace: &StoreNamespace, key: &[u8], contents: &[u8]) -> StoreOperation {
  StoreOperation::Put {
    namespace: namespace.clone(),
    key: store_key(key),
    expected: StoreExpectation::Absent,
    value: value(contents),
  }
}

/// Every family round-trips puts, exact lookup, ordered scans, conditional
/// updates, and conditional deletes through one shared contract body.
async fn storage_contract_all_family_roundtrip(factory: Arc<dyn StorageFactory>) {
  let storage = open_metadata_provider(factory.as_ref()).await.unwrap();
  let families = family_namespaces();

  let initial = storage.snapshot().await.unwrap();
  let operations: Vec<StoreOperation> = families
    .iter()
    .flat_map(|family| {
      ROUNDTRIP_KEYS
        .iter()
        .enumerate()
        .map(move |(index, key)| put(family, key, &[index as u8, 0xAA]))
    })
    .collect();
  let first = transaction(1, initial.revision().clone(), operations).unwrap();
  let first_revision = commit(storage.as_ref(), first).await;
  let current = storage.snapshot().await.unwrap();
  assert_eq!(current.revision(), &first_revision);
  for family in &families {
    let expected: Vec<_> = ROUNDTRIP_KEYS
      .iter()
      .enumerate()
      .map(|(index, key)| entry(family, key, &[index as u8, 0xAA]))
      .collect();
    for row in &expected {
      let stored = current.get(family, row.key()).await.unwrap();
      assert_eq!(
        stored.as_ref(),
        Some(row.value()),
        "exact lookup failed for family {}",
        family.as_str()
      );

      // The empty key also exercises the full ordered scan.
      let prefix = row.key().as_bytes();
      let scanned = collect_scan(current.scan(family, prefix).await.unwrap()).await;
      let matching: Vec<_> = expected
        .iter()
        .filter(|candidate| candidate.key().as_bytes().starts_with(prefix))
        .cloned()
        .collect();
      assert_eq!(
        scanned,
        matching,
        "scan failed for family {}",
        family.as_str()
      );
    }
  }

  // Conditional update and conditional delete per family on the current
  // revision, then a stale-revision and a failed per-key condition must
  // both conflict without mutating any family.
  let updates: Vec<StoreOperation> = families
    .iter()
    .flat_map(|family| {
      [
        StoreOperation::Put {
          namespace: family.clone(),
          key: store_key(b"mid"),
          expected: StoreExpectation::Exact(digest_of(&[1, 0xAA])),
          value: value(b"updated"),
        },
        StoreOperation::Delete {
          namespace: family.clone(),
          key: store_key(b"\xFF\x00"),
          expected: digest_of(&[2, 0xAA]),
        },
      ]
    })
    .collect();
  let second = transaction(2, current.revision().clone(), updates).unwrap();
  let second_revision = commit(storage.as_ref(), second).await;
  let latest = storage.snapshot().await.unwrap();
  assert_eq!(latest.revision(), &second_revision);
  let stale = transaction(
    3,
    initial.revision().clone(),
    vec![put(&families[0], b"stale", b"x")],
  )
  .unwrap();
  assert!(matches!(
    storage.commit(stale).await.unwrap(),
    CommitOutcome::Conflict
  ));
  let failed_condition = transaction(
    4,
    latest.revision().clone(),
    vec![StoreOperation::Put {
      namespace: families[0].clone(),
      key: store_key(b"mid"),
      expected: StoreExpectation::Exact(digest_of(&[1, 0xAA])),
      value: value(b"wrong"),
    }],
  )
  .unwrap();
  assert!(matches!(
    storage.commit(failed_condition).await.unwrap(),
    CommitOutcome::Conflict
  ));

  let unchanged = storage.snapshot().await.unwrap();
  assert_eq!(unchanged.revision(), &second_revision);
  for family in &families {
    assert_eq!(
      unchanged.get(family, &store_key(b"")).await.unwrap(),
      Some(value(&[0, 0xAA]))
    );
    assert!(
      unchanged
        .get(family, &store_key(b"stale"))
        .await
        .unwrap()
        .is_none()
    );
    assert_eq!(
      unchanged
        .get(family, &store_key(b"mid"))
        .await
        .unwrap()
        .unwrap()
        .as_bytes(),
      b"updated"
    );
    assert!(
      unchanged
        .get(family, &store_key(b"\xFF\x00"))
        .await
        .unwrap()
        .is_none()
    );
  }
}

/// A cross-family transaction is all-or-nothing, both in the live
/// store and after a flush and exclusive reopen on the same factory.
async fn storage_contract_cross_family_atomicity(factory: Arc<dyn StorageFactory>) {
  let storage = open_metadata_provider(factory.as_ref()).await.unwrap();
  let families = family_namespaces();

  let initial = storage.snapshot().await.unwrap();
  let mut aborted: Vec<StoreOperation> = families
    .iter()
    .map(|family| put(family, b"cross-aborted", b"must-not-commit"))
    .collect();
  aborted.push(StoreOperation::Check {
    namespace: families[0].clone(),
    key: store_key(b"absent-guard"),
    expected: StoreExpectation::Exact(digest_of(b"no-such-value")),
  });
  let aborted_transaction = transaction(10, initial.revision().clone(), aborted).unwrap();
  assert!(matches!(
    storage.commit(aborted_transaction).await.unwrap(),
    CommitOutcome::Conflict
  ));

  let after_abort = storage.snapshot().await.unwrap();
  assert_eq!(after_abort.revision(), initial.revision());
  for family in &families {
    assert!(
      after_abort
        .get(family, &store_key(b"cross-aborted"))
        .await
        .unwrap()
        .is_none()
    );
  }

  let committed: Vec<StoreOperation> = families
    .iter()
    .map(|family| put(family, b"cross", b"applied"))
    .collect();
  let committed_transaction = transaction(11, after_abort.revision().clone(), committed).unwrap();
  let revision = commit(storage.as_ref(), committed_transaction).await;
  assert_cross_family_state(storage.as_ref(), &families, &revision).await;

  // Snapshots can hold read executions that flush must wait for.
  drop(initial);
  drop(after_abort);
  storage.flush().await.unwrap();
  let locked = open_metadata_provider(factory.as_ref()).await.unwrap_err();
  assert_eq!(locked.kind(), ErrorKind::StorageLocked);
  drop(storage);

  // Keep the factory alive: even an ephemeral store retains its state
  // across this reopen, without a crash-durability requirement.
  let reopened = open_metadata_provider(factory.as_ref()).await.unwrap();
  assert_cross_family_state(reopened.as_ref(), &families, &revision).await;
}

async fn assert_cross_family_state(
  storage: &dyn Storage, families: &[StoreNamespace], revision: &StoreRevision,
) {
  let snapshot = storage.snapshot().await.unwrap();
  assert_eq!(snapshot.revision(), revision);
  for family in families {
    assert_eq!(
      snapshot.get(family, &store_key(b"cross")).await.unwrap(),
      Some(value(b"applied"))
    );
    assert_eq!(
      collect_scan(snapshot.scan(family, &[]).await.unwrap()).await,
      [entry(family, b"cross", b"applied")]
    );
  }
}
