//! Removal retention and exact core-metadata cleanup.
//!
//! A removal is a resource record like any other: it stays the
//! register's convergence-eligible winner until this exact-metadata policy
//! evicts it. The policy cleans only `removed()` records (never live
//! metadata) by conditional deletes whose expectation is the exact stored
//! value digest: a stale expectation (a concurrent writer already moved
//! the register) conflicts without mutating anything, and an eviction is
//! old-or-new at every crash boundary. The URI value carried by a record
//! is opaque bytes to this module: cleanup never dereferences it, never
//! follows it, and never touches anything outside the single core record
//! key, so upper-layer objects and caller data are untouched.

use std::{
  collections::BinaryHeap,
  time::{Duration, SystemTime},
};

use crate::{
  Result, StoreOperation, TransactionId,
  storage::{MetadataStore, deterministic_transaction_value, receipt::RETENTION_SWEEP_BOUND},
  time::WallClock,
};

/// The shipped default removal-evidence retention window: a removal
/// record survives this long after its own timestamp before the
/// ordinary retention pass may drop it. The window is configurable
/// ([`crate::NodeConfig::with_resource_removal_retention`]) because it is
/// also the reconcile plane's reclaimed-knowledge basis; see that
/// setter for the cluster-wide contract.
pub(crate) const RESOURCE_REMOVAL_RETENTION: Duration = Duration::from_secs(30 * 24 * 60 * 60);

/// The deterministic transaction domain of one resource removal sweep:
/// a retried pass on the same scan revision replays the same transaction
/// id as an idempotent no-op, and no other transaction can collide with
/// it (the receipt sweep's derivation contract).
const REMOVAL_SWEEP_DOMAIN: &str = "radiata.woooo.tech/resource-removal/sweep/v1";

crate::task::declare_core_tasks! {
  RESOURCE_REMOVAL_RETENTION, TASK_RESOURCE_REMOVAL_RETENTION_TAG, "radiata.woooo.tech/tasks/resource-removal-retention", Controller, false, Once, None;
}

/// The shipped default cap on stored removal records: once the removal
/// population exceeds this bound, the oldest evict first. Configurable
/// alongside the retention window
/// ([`crate::NodeConfig::with_resource_removal_retention`]).
pub(crate) const RESOURCE_REGISTER_CAP: usize = 262_144;

/// Whether one removal record's retention window has elapsed at `now`:
/// the retention contract this sweep itself enforces. Both read the
/// caller's configured window
/// ([`crate::NodeConfig::with_resource_removal_retention`]), so an
/// elapsed window is the real basis on which a gone store key reads as
/// reclaimed knowledge, never key absence alone. A record stamped in the
/// future (clock skew, or a fixture) is not elapsed: the window runs from
/// the record's own timestamp, conservatively.
pub(crate) fn removal_retention_elapsed(
  record: &super::ResourceRecord, now: SystemTime, retention: Duration,
) -> bool {
  now
    .duration_since(record.timestamp())
    .is_ok_and(|age| age >= retention)
}

/// Reject expired removals for absent keys on receipt. A peer's fresh
/// deletion can be new evidence, unlike a locally cached row: the latter
/// already passed through the register, so the scan can discard it after
/// either kind of eviction without keeping a history of evicted keys.
pub(crate) fn reclaimed(
  key_present: bool, record: &super::ResourceRecord, now: SystemTime, retention: Duration,
) -> bool {
  !key_present && record.removed() && removal_retention_elapsed(record, now, retention)
}

/// Delete at most one batch of expired removals and excess fresh removals,
/// oldest first. A zero cap disables population eviction, not expiration.
/// Returns the number of confirmed deletions.
///
/// Keys are not time ordered, so the count and global oldest candidates
/// require a full snapshot scan. The usual no-work pass takes no writer
/// permit. If writes overtook a nonempty batch, reselect once under the
/// permit so continuous local writes cannot starve reclamation.
pub(crate) async fn sweep_removed(
  store: &MetadataStore, clock: &dyn WallClock, retention: Duration, cap: usize,
) -> Result<usize> {
  let now = clock.now();
  let snapshot = store.snapshot().await?;
  let mut deletes = removal_batch(snapshot.as_ref(), now, retention, cap).await?;
  if deletes.is_empty() {
    return Ok(0);
  }
  let scanned = snapshot.revision().clone();
  drop(snapshot);
  let _permit = store.write_permit().await?;
  let snapshot = store.snapshot().await?;
  if snapshot.revision() != &scanned {
    drop(deletes);
    deletes = removal_batch(snapshot.as_ref(), now, retention, cap).await?;
    if deletes.is_empty() {
      return Ok(0);
    }
  }
  // One revision, one conditional transaction. Never retry an unknown commit.
  let transaction = TransactionId::from_value(deterministic_transaction_value(
    REMOVAL_SWEEP_DOMAIN,
    &[snapshot.revision().as_bytes()],
  )?)?;
  let removed = deletes.len();
  let transaction = store.prepare_transaction(transaction, snapshot.revision().clone(), deletes)?;
  drop(snapshot);
  Ok(if store.commit_sweep_deletes(transaction).await? {
    removed
  } else {
    0
  })
}

async fn removal_batch(
  snapshot: &dyn crate::provider::StoreSnapshot, now: SystemTime, retention: Duration, cap: usize,
) -> Result<Vec<StoreOperation>> {
  let namespace = super::store::namespace()?;
  let mut scan = snapshot.scan(&namespace, &[]).await?;
  let mut expired = 0_usize;
  let mut fresh = 0_usize;
  let mut oldest = BinaryHeap::new();
  while let Some(entry) = scan.next().await? {
    // A provider's scan may always be ready, even for a large namespace.
    tokio::task::consume_budget().await;
    let record = match super::store::decode_stored_row(entry.value().as_bytes()) {
      Ok(record) => record,
      // A stored row that does not decode must not fail the sweep:
      // that would permanently stall retention for the whole namespace.
      // Skip the row with evidence (the recovery plane's scan policy)
      // and keep evicting the records that did decode.
      Err(error) => {
        tracing::warn!(
          namespace = %namespace.as_str(),
          key = %String::from_utf8_lossy(entry.key().as_bytes()),
          kind = ?error.kind(),
          "resource retention sweep skipped an undecodable record",
        );
        continue;
      }
    };
    if !record.removed() {
      // Live metadata is never evicted by retention.
      continue;
    }
    if removal_retention_elapsed(&record, now, retention) {
      expired = expired.saturating_add(1);
    } else if cap == 0 {
      continue;
    } else {
      fresh = fresh.saturating_add(1);
    }
    // With one clock reading and window, all expired records precede all
    // fresh ones. One max-heap suffices; the key breaks timestamp ties.
    let candidate = (
      record.timestamp(),
      entry.key().clone(),
      entry.value().digest().clone(),
    );
    if oldest.len() < RETENTION_SWEEP_BOUND {
      oldest.push(candidate);
    } else if let Some(mut newest) = oldest.peek_mut()
      && candidate < *newest
    {
      *newest = candidate;
    }
  }
  let due = expired.saturating_add(fresh.saturating_sub(cap));
  if due == 0 {
    return Ok(Vec::new());
  }
  Ok(
    oldest
      .into_sorted_vec()
      .into_iter()
      .take(due)
      .map(|(_, key, expected)| StoreOperation::Delete {
        namespace: namespace.clone(),
        key,
        expected,
      })
      .collect(),
  )
}

#[cfg(test)]
mod tests {
  use std::{
    sync::Arc,
    time::{Duration, UNIX_EPOCH},
  };

  use super::sweep_removed;
  use crate::{
    LabelKey, LabelSet, LabelValue, NodeId,
    api::SystemEntropy,
    provider::StorageFactory,
    resource::{ResourceName, ResourceRecord},
    storage::{MetadataStore, contract::helpers::ManualClock},
  };

  fn name(seed: u8) -> ResourceName {
    ResourceName::parse(&format!("radiata.woooo.tech/resources/retention-{seed}")).unwrap()
  }

  fn labels() -> LabelSet {
    LabelSet::new()
      .insert(
        LabelKey::parse("example.org/labels/zone").unwrap(),
        LabelValue::parse("z1").unwrap(),
      )
      .unwrap()
  }

  fn record(
    name: &ResourceName, timestamp_millis: i64, removed: bool, uri: &str,
  ) -> ResourceRecord {
    ResourceRecord::new(
      name.clone(),
      LabelValue::parse("document").unwrap(),
      crate::ResourceUri::parse(uri).unwrap(),
      labels(),
      timestamp_millis,
      NodeId::parse("node-000000000000000000001").unwrap(),
      if removed { 1 } else { 0 },
      removed,
    )
    .unwrap()
  }

  async fn open_store() -> (Arc<dyn StorageFactory>, MetadataStore, Arc<ManualClock>) {
    let factory: Arc<dyn StorageFactory> =
      Arc::new(crate::storage::contract::ReferenceFactory::new(
        crate::storage::contract::required_capabilities(),
      ));
    let store = MetadataStore::open(&factory, Duration::from_secs(10))
      .await
      .unwrap();
    let clock = Arc::new(ManualClock::new(UNIX_EPOCH + Duration::from_secs(10_000)));
    (factory, store, clock)
  }

  async fn install(store: &MetadataStore, record: &ResourceRecord) {
    match crate::resource::store::commit_expected_record(store, &SystemEntropy, record, None)
      .await
      .unwrap()
    {
      crate::resource::store::ResourceCommitOutcome::Installed => {}
      other => panic!("install must commit, got {other:?}"),
    }
  }

  #[tokio::test]
  async fn sweep_removed_distinguishes_unknown_from_rejection() {
    use crate::{
      ErrorKind, ReconcileOutcome,
      identity::testing::{CommitFault, FaultingFactory, fresh_reference},
    };

    for fault in [
      CommitFault::UnknownApplied,
      CommitFault::ErrorUnknownApplied,
      CommitFault::UnknownNotApplied,
      CommitFault::PureConflict,
      CommitFault::PureAborted,
    ] {
      let (reference, _) = fresh_reference();
      let factory = FaultingFactory::new(&reference, vec![]);
      let store = MetadataStore::open(&factory.as_factory(), Duration::from_secs(10))
        .await
        .unwrap();
      install(&store, &record(&name(1), 8_000, true, "file:///gone")).await;
      let clock = ManualClock::new(UNIX_EPOCH + Duration::from_secs(10_000));
      let epoch = store.register_epoch();
      let commits = factory.committed_ops().len();
      factory.push_commit_fault(fault);
      let result = sweep_removed(&store, &clock, Duration::from_secs(1_000), 128).await;
      assert_eq!(factory.committed_ops().len(), commits + 1);
      let applied = matches!(
        fault,
        CommitFault::UnknownApplied | CommitFault::ErrorUnknownApplied
      );
      assert_eq!(
        crate::resource::store::read_record(&store, &name(1))
          .await
          .unwrap()
          .is_none(),
        applied
      );
      if matches!(fault, CommitFault::PureConflict | CommitFault::PureAborted) {
        assert_eq!(result.unwrap(), 0);
        assert_eq!(store.register_epoch(), epoch);
      } else {
        assert_eq!(result.unwrap_err().kind(), ErrorKind::CommitUnknown);
        let namespace = crate::resource::store::namespace().unwrap();
        let changes = store.dirty_namespaces_since(epoch);
        assert!(changes.namespaces.contains(&namespace));
        let outcome = store.reconcile().await.unwrap();
        if applied {
          assert!(matches!(outcome, ReconcileOutcome::Committed(_)));
        } else {
          assert_eq!(outcome, ReconcileOutcome::Aborted);
        }
      }
    }
  }

  /// Expired removal records leave by exact conditional
  /// deletes; live records and fresh removals stay; the sweep returns the
  /// exact count cleaned.
  #[tokio::test]
  async fn sweep_expires_aged_removals_and_never_touches_live_records() {
    let (_factory, store, clock) = open_store().await;
    // Timestamps are epoch millis: 8_000 ms is 8 s, while the sweep clock
    // reads 9_500 s, so the first removal is far past the 1_000 s window
    // and the second is genuinely fresh (9_600 s is after the clock).
    let stale_removal = record(&name(1), 8_000, true, "file:///gone");
    let fresh_removal = record(&name(2), 9_600_000, true, "file:///recent");
    let live = record(&name(3), 9_600_000, false, "file:///live");
    for value in [&stale_removal, &fresh_removal, &live] {
      install(&store, value).await;
    }
    clock.set(UNIX_EPOCH + Duration::from_secs(9_500));
    let removed = sweep_removed(&store, clock.as_ref(), Duration::from_secs(1_000), 128)
      .await
      .unwrap();
    assert_eq!(removed, 1);
    assert!(
      crate::resource::store::read_record(&store, &name(1))
        .await
        .unwrap()
        .is_none()
    );
    assert!(
      crate::resource::store::read_record(&store, &name(2))
        .await
        .unwrap()
        .is_some()
    );
    assert!(
      crate::resource::store::read_record(&store, &name(3))
        .await
        .unwrap()
        .is_some()
    );
  }

  /// Two aged removals that fit in one batch leave in one transaction.
  #[tokio::test]
  async fn one_pass_expires_multiple_aged_removals() {
    let (_factory, store, clock) = open_store().await;
    // Timestamps are epoch millis: both records are hours past the
    // 1_000 s retention window when the sweep clock reads 10_000 s.
    let first = record(&name(7), 7_000, true, "file:///first");
    let second = record(&name(8), 7_500, true, "file:///second");
    install(&store, &first).await;
    install(&store, &second).await;
    clock.set(UNIX_EPOCH + Duration::from_secs(10_000));
    let removed = sweep_removed(&store, clock.as_ref(), Duration::from_secs(1_000), 128)
      .await
      .unwrap();
    assert_eq!(removed, 2);
    assert!(
      crate::resource::store::read_record(&store, &name(7))
        .await
        .unwrap()
        .is_none()
    );
    assert!(
      crate::resource::store::read_record(&store, &name(8))
        .await
        .unwrap()
        .is_none()
    );
  }

  #[tokio::test]
  async fn small_cap_does_not_throttle_sustained_removal_sweeps() {
    let (_factory, store, clock) = open_store().await;
    let mut backlog = Vec::new();
    for round in 0..5 {
      // Four fresh removals per pass exceed the cap but fit in one batch.
      for seed in round * 4..round * 4 + 4 {
        install(
          &store,
          &record(&name(seed), 9_999_000 + i64::from(seed), true, "u://gone"),
        )
        .await;
      }
      sweep_removed(&store, clock.as_ref(), Duration::from_secs(1_000), 2)
        .await
        .unwrap();
      let mut remaining = Vec::new();
      for seed in 0..round * 4 + 4 {
        if crate::resource::store::read_record(&store, &name(seed))
          .await
          .unwrap()
          .is_some()
        {
          remaining.push(seed);
        }
      }
      assert!(remaining.ends_with(&[round * 4 + 2, round * 4 + 3]));
      backlog.push(remaining.len() - 2);
    }
    assert_eq!(backlog, [0; 5]);
  }

  #[tokio::test]
  async fn expired_removals_leave_oldest_first_within_one_batch_budget() {
    use super::RETENTION_SWEEP_BOUND;

    let (_factory, store, clock) = open_store().await;
    // The newest expired removal scans first. It must wait for the next pass.
    let rows: Vec<_> = (0..=RETENTION_SWEEP_BOUND)
      .map(|index| {
        let key =
          ResourceName::parse(&format!("radiata.woooo.tech/resources/expired-{index}")).unwrap();
        record(&key, 9_000_000 - index as i64, true, "u://expired")
      })
      .collect();
    for page in rows.chunks(crate::paging::PAGE_MAX_ITEMS) {
      crate::resource::store::commit_page_batch(&store, &SystemEntropy, page.iter(), Duration::MAX)
        .await
        .unwrap();
    }
    for seed in 1..=2 {
      install(
        &store,
        &record(&name(seed), 9_999_000 + i64::from(seed), true, "u://fresh"),
      )
      .await;
    }
    let sweep = || sweep_removed(&store, clock.as_ref(), Duration::from_secs(1_000), 1);
    assert_eq!(sweep().await.unwrap(), RETENTION_SWEEP_BOUND);
    assert!(
      crate::resource::store::read_record(&store, rows[0].name())
        .await
        .unwrap()
        .is_some()
    );
    assert_eq!(sweep().await.unwrap(), 2);
    assert!(
      crate::resource::store::read_record(&store, &name(2))
        .await
        .unwrap()
        .is_some()
    );
  }

  #[tokio::test]
  async fn uncapped_fresh_removals_need_no_write_permit() {
    let (_factory, store, clock) = open_store().await;
    install(&store, &record(&name(1), 9_999_000, true, "u://gone")).await;
    let _permit = store.write_permit().await.unwrap();
    let sweep = sweep_removed(&store, clock.as_ref(), Duration::from_secs(1_000), 0);
    assert!(matches!(
      futures_util::poll!(std::pin::pin!(sweep)),
      std::task::Poll::Ready(Ok(0))
    ));
    assert!(
      crate::resource::store::read_record(&store, &name(1))
        .await
        .unwrap()
        .is_some()
    );
  }

  #[tokio::test]
  async fn concurrent_winner_replaces_the_stale_batch_without_starving_the_sweep() {
    let (_factory, store, clock) = open_store().await;
    for seed in 1..=2 {
      install(&store, &record(&name(seed), 1_000, true, "u://gone")).await;
    }
    // Queue a writer first so it commits between the sweep's scan and commit.
    let permit = store.write_permit().await.unwrap();
    let live = record(&name(1), 2_000, false, "u://live");
    let mut writer = std::pin::pin!(install(&store, &live));
    assert!(futures_util::poll!(&mut writer).is_pending());
    let mut sweep = std::pin::pin!(sweep_removed(&store, clock.as_ref(), Duration::ZERO, 0));
    assert!(futures_util::poll!(&mut sweep).is_pending());
    drop(permit);
    writer.await;
    assert_eq!(sweep.await.unwrap(), 1);
    assert_eq!(
      crate::resource::store::read_record(&store, &name(1))
        .await
        .unwrap()
        .as_ref(),
      Some(&live)
    );
    assert!(
      crate::resource::store::read_record(&store, &name(2))
        .await
        .unwrap()
        .is_none()
    );
  }

  #[tokio::test]
  async fn an_intervening_write_on_every_pass_still_allows_retention_to_progress() {
    let (_factory, store, clock) = open_store().await;
    for seed in 1..=8 {
      install(&store, &record(&name(seed), 1_000, true, "u://gone")).await;
      let permit = store.write_permit().await.unwrap();
      let live = record(&name(42), 2_000 + i64::from(seed), false, "u://live");
      let mut writer = std::pin::pin!(install(&store, &live));
      assert!(futures_util::poll!(&mut writer).is_pending());
      let mut pass = std::pin::pin!(sweep_removed(&store, clock.as_ref(), Duration::ZERO, 0));
      assert!(futures_util::poll!(&mut pass).is_pending());
      drop(permit);
      writer.await;
      assert_eq!(pass.await.unwrap(), 1);
      assert!(
        crate::resource::store::read_record(&store, &name(seed))
          .await
          .unwrap()
          .is_none()
      );
    }
  }

  /// Removal evidence stays convergence-eligible until
  /// policy removes it, and a cap evicts the oldest removals first while
  /// live winners stay put.
  #[tokio::test]
  async fn cap_evicts_oldest_removals_first_and_never_live_winners() {
    let (_factory, store, clock) = open_store().await;
    for seed in 1..=3_u8 {
      install(
        &store,
        &record(&name(seed), i64::from(seed) * 1_000, true, "u://r"),
      )
      .await;
    }
    install(&store, &record(&name(4), 6_000, false, "u://live")).await;
    let removed = sweep_removed(
      &store,
      clock.as_ref(),
      Duration::from_secs(3_600 * 24 * 365),
      2,
    )
    .await
    .unwrap();
    assert_eq!(removed, 1);
    assert!(
      crate::resource::store::read_record(&store, &name(1))
        .await
        .unwrap()
        .is_none()
    );
    for seed in 2..=4_u8 {
      assert!(
        crate::resource::store::read_record(&store, &name(seed))
          .await
          .unwrap()
          .is_some()
      );
    }
  }

  /// A stored record that does not decode must not fail the sweep:
  /// the corrupt row is skipped with a logged evidence trail, never
  /// mutated, and the eligible removals still leave.
  #[tokio::test]
  async fn a_corrupt_row_does_not_stall_the_removal_sweep() {
    use crate::{
      StoreKey,
      identity::testing::inject_entry,
      storage::contract::{ReferenceFactory, required_capabilities},
    };

    let reference = Arc::new(ReferenceFactory::new(required_capabilities()));
    let factory: Arc<dyn StorageFactory> = reference.clone();
    let store = MetadataStore::open(&factory, Duration::from_secs(10))
      .await
      .unwrap();
    let clock = Arc::new(ManualClock::new(UNIX_EPOCH + Duration::from_secs(9_500)));
    let stale_removal = record(&name(1), 8_000, true, "file:///gone");
    let fresh_removal = record(&name(2), 9_600_000, true, "file:///recent");
    install(&store, &stale_removal).await;
    install(&store, &fresh_removal).await;
    let namespace = crate::resource::store::namespace().unwrap();
    let corrupt_key = StoreKey::new(Arc::from(b"zzz-corrupt-row".to_vec()));
    inject_entry(
      &reference,
      (namespace.clone(), corrupt_key.clone()),
      vec![0x00],
    );

    let removed = sweep_removed(&store, clock.as_ref(), Duration::from_secs(1_000), 128)
      .await
      .unwrap();
    assert_eq!(removed, 1, "only the decodable expired removal left");
    assert!(
      crate::resource::store::read_record(&store, &name(1))
        .await
        .unwrap()
        .is_none()
    );
    assert!(
      crate::resource::store::read_record(&store, &name(2))
        .await
        .unwrap()
        .is_some()
    );
    // The corrupt row survives untouched: it can neither decode nor
    // delete, and the next pass skips it again.
    let snapshot = store.snapshot().await.unwrap();
    let corrupt = snapshot.get(&namespace, &corrupt_key).await.unwrap();
    assert!(
      corrupt.is_some(),
      "the corrupt row is skipped, never mutated"
    );
  }

  /// Cleanup never dereferences or follows the resource
  /// URI: the referenced file survives untouched while the core record
  /// is removed.
  #[tokio::test]
  async fn sweep_never_follows_the_resource_uri() {
    let dir = tempfile::TempDir::new().unwrap();
    let sentinel = dir.path().join("caller-object.bin");
    std::fs::write(&sentinel, b"caller data").unwrap();
    let uri = format!("file://{}", sentinel.display());

    let (_factory, store, clock) = open_store().await;
    install(&store, &record(&name(6), 1_000, true, &uri)).await;
    clock.set(UNIX_EPOCH + Duration::from_secs(20_000));
    let removed = sweep_removed(&store, clock.as_ref(), Duration::ZERO, 0)
      .await
      .unwrap();
    assert_eq!(removed, 1);
    assert!(
      crate::resource::store::read_record(&store, &name(6))
        .await
        .unwrap()
        .is_none()
    );
    assert_eq!(std::fs::read(&sentinel).unwrap(), b"caller data");
  }

  /// The sweep's commit is a resources-lane write the plane observes:
  /// the note lands the resource namespace in the incremental scan's
  /// dirty set, so the next epoch pass prunes the swept removal rows
  /// out of the engines.
  #[tokio::test]
  async fn the_sweep_notes_the_resources_lane_write() {
    let (_factory, store, clock) = open_store().await;
    install(&store, &record(&name(7), 1_000, true, "file:///noted")).await;
    let epoch = store.register_epoch();
    clock.set(UNIX_EPOCH + Duration::from_secs(20_000));
    let removed = sweep_removed(&store, clock.as_ref(), Duration::ZERO, 0)
      .await
      .unwrap();
    assert_eq!(removed, 1, "the removal swept");
    let changes = store.dirty_namespaces_since(epoch);
    let namespace = crate::resource::store::namespace().unwrap();
    assert!(
      changes.namespaces.contains(&namespace),
      "the sweep's deletions arm the resources lane rescan"
    );
  }
}
