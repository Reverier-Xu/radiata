//! Conditional local transactions for resource metadata.
//!
//! One named resource is one register: a put or removal conditionally
//! commits exactly one whole record under the register key, and the
//! commit installs only when the incoming tuple strictly wins over the
//! stored record. Losing records are accepted and store nothing:
//! acceptance never promises a current or future win. A losing,
//! conflicting, or indeterminate outcome never leaves partial labels or a
//! hidden causal ordering behind: the storage contract's conditional
//! transactions reopen to exactly the old or the new whole record, and
//! concurrent exact-version writes resolve to typed conflicts or one
//! commit.

use std::{collections::HashMap, sync::Arc, time::Duration};

use super::{ResourceName, ResourceRecord, ResourceVersion};
/// The durable namespace holding one register per resource name.
pub(crate) const RESOURCE_RECORD_NAMESPACE: &str = "radiata.woooo.tech/metadata/v1/resource-record";

crate::task::declare_core_tasks! {
  PUT_RESOURCE, TASK_PUT_RESOURCE_TAG, "radiata.woooo.tech/tasks/put-resource", Local, false, Once, None;
  DELETE_RESOURCE, TASK_DELETE_RESOURCE_TAG, "radiata.woooo.tech/tasks/delete-resource", Local, false, Once, None;
}

pub(crate) const FAMILIES: &[families::MetadataFamily] = &[families::MetadataFamily::new(
  families::MetadataDomain::Resource,
  RESOURCE_RECORD_NAMESPACE,
  families::FamilyPolicy::new(
    families::FamilyContest::MonotoneMax,
    families::FamilyAdmission::Multiwriter,
    families::FamilyVisibility::PublicRead,
    families::FamilyCleanup::LeaveWipe,
  ),
)];
use crate::{
  Error, Result, StoreExpectation, StoreKey, StoreNamespace, StoreOperation, StoreValue,
  TransactionId,
  api::Entropy,
  storage::{MetadataStore, RegisterTuple, RowEnvelope, RowVersion, families},
};

pub(crate) fn namespace() -> Result<StoreNamespace> {
  families::namespace(RESOURCE_RECORD_NAMESPACE)
}

fn record_key(name: &ResourceName) -> StoreKey {
  StoreKey::new(Arc::from(name.as_str().as_bytes().to_vec()))
}

/// Decodes one stored register row: the row envelope's payload element
/// is the canonical record bytes the record codec decodes. The single
/// stored-row decoder, so every stored-row reader (the register read
/// path, the corrupt-incumbent policy, the retention sweep, the public
/// select page, and the reconcile lane's projection) opens the envelope
/// the same one way.
pub(crate) fn decode_stored_row(bytes: &[u8]) -> Result<ResourceRecord> {
  ResourceRecord::decode(&RowEnvelope::open(bytes)?)
}

/// A corrupt incumbent can be repaired by exact CAS. An unsupported
/// format is not corruption: its ordering tuple cannot be compared.
fn decode_or_absent(
  value: Option<StoreValue>, name: &ResourceName,
) -> Result<Option<ResourceRecord>> {
  let Some(value) = value else {
    return Ok(None);
  };
  match decode_stored_row(value.as_bytes()) {
    Ok(record) => Ok(Some(record)),
    Err(error) if error.kind() == crate::ErrorKind::UnsupportedSchema => Err(error),
    Err(error) => {
      tracing::warn!(
        incumbent = name.as_str(),
        kind = ?error.kind(),
        context = error.context(),
        "stored incumbent is undecodable; treating it as absent"
      );
      Ok(None)
    }
  }
}

/// The register row's content-derived envelope version: the record's own
/// writer-timestamp tuple (see [`RowVersion`]).
fn register_row_version(record: &ResourceRecord) -> RowVersion {
  RowVersion::register_tuple(RegisterTuple {
    timestamp_millis: record.timestamp_millis(),
    writer: record.writer().clone(),
    removal_rank: record.removal_rank(),
    digest: record.digest().clone(),
  })
}

/// Local and replicated writes must encode the same winning tuple and
/// labels into byte-identical register rows.
fn record_put(
  namespace: StoreNamespace, key: StoreKey, expected: StoreExpectation, record: &ResourceRecord,
) -> Result<StoreOperation> {
  let value = RowEnvelope::seal_versioned(
    &namespace,
    &key,
    register_row_version(record),
    record.labels(),
    Arc::from(record.encode()?),
  )?;
  Ok(StoreOperation::Put {
    namespace,
    key,
    expected,
    value,
  })
}

/// The public read seam's visibility gate: the resource register is
/// readable through the crate's public read APIs by declaration (the
/// family's `PublicRead` visibility), and the gate fails closed if the
/// catalog ever declares otherwise: a public read helper refuses a
/// family whose declared visibility does not admit it. The core-only
/// families keep their own core read helpers.
pub(crate) fn require_public_read() -> Result<()> {
  let namespace = namespace()?;
  if families::family_policy(&namespace)?.visibility() != families::FamilyVisibility::PublicRead {
    return Err(Error::permission_denied("metadata family visibility"));
  }
  Ok(())
}

/// The outcome of one conditional resource commit.
#[derive(Debug)]
pub(crate) enum ResourceCommitOutcome {
  /// The record and its feed entry committed together.
  Installed,
  /// The stored winner prevailed. A plain put is accepted without a
  /// change; a conditional mutation reports a version conflict.
  Superseded,
  /// The store retains the pending transaction for reconciliation.
  Indeterminate,
}

/// Reads the stored winner for one resource name, if any.
///
/// An undecodable stored row is an error here, not an absence: the
/// register's content is genuinely unknown, and reporting
/// "no such resource" would be a fabricated answer. The write path is
/// where corruption is repaired: a plain put treats the row as
/// non-evidence and installs over it (see
/// [`commit_expected_record`]), so a corrupt register is readable
/// again after its owner's next plain put.
pub(crate) async fn read_record(
  store: &MetadataStore, name: &ResourceName,
) -> Result<Option<ResourceRecord>> {
  let namespace = namespace()?;
  let value = store
    .snapshot()
    .await?
    .get(&namespace, &record_key(name))
    .await?;
  let Some(value) = value else {
    return Ok(None);
  };
  Ok(Some(decode_stored_row(value.as_bytes())?))
}

/// The preconditioned commit for one resource record, the form
/// every production writer enters (plain puts pass `None`): the caller's
/// observed version (`expected`) is re-verified against the stored
/// winner **inside the commit's own snapshot**, under the writer
/// exclusion, so the precondition and the per-key CAS share one view of
/// the register. The effect's pre-commit check is only an early bail:
/// the asynchronous commit step between it and this commit is exactly
/// the window where a concurrent writer could otherwise land a record
/// the new write beats by tuple order, silently violating the caller's
/// compare-and-swap. Here a register that moved past `expected` refuses
/// the write (`Superseded`, surfaced by the effect as the caller's
/// version conflict). An empty register cannot match a named prior
/// version and reports the same not-found the effect's pre-check does.
///
/// As in a page batch, unsupported formats block the write. A plain put
/// repairs a corrupt row through exact CAS, while a preconditioned write
/// sees the same not-found as for an empty register.
pub(crate) async fn commit_expected_record(
  store: &MetadataStore, entropy: &dyn Entropy, record: &ResourceRecord,
  expected: Option<&ResourceVersion>,
) -> Result<ResourceCommitOutcome> {
  let _permit = store.write_permit().await?;
  let namespace = namespace()?;
  let key = record_key(record.name());
  // One snapshot view for the caller's precondition, the tuple
  // decision, and the per-key CAS expectation, so a concurrent writer
  // can only produce a typed conflict, never an unordered overwrite.
  let snapshot = store.snapshot().await?;
  let incumbent = decode_or_absent(snapshot.get(&namespace, &key).await?, record.name())?;
  match incumbent {
    Some(existing)
      if expected.is_some_and(|version| !version.matches_record(&existing))
        || !record.wins_over(&existing) =>
    {
      return Ok(ResourceCommitOutcome::Superseded);
    }
    None if expected.is_some() => return Err(Error::not_found("resource")),
    _ => {}
  }
  commit_put(
    store,
    entropy,
    snapshot.as_ref(),
    namespace,
    key,
    record,
    "resource record",
  )
  .await
}

/// One batched register commit for a received page: every record that
/// wins over the snapshot's stored winner and wins the page's own
/// same-key ordering lands in ONE durable transaction (one permit hold,
/// one snapshot, one fsync-bound commit). At join fan-out a leaf applies
/// hundreds of records, and the per-record commit queue (every commit a
/// full durable transaction serialized through the single-commit state
/// machine) would serialize the whole page. Returns the installed
/// records in commit order; a conflicted commit landed nothing and retries
/// once from a fresh snapshot before surfacing to the anti-entropy
/// cadence. Corrupt rows can be repaired by exact CAS; an unsupported
/// format aborts the batch before any record or feed entry is written.
pub(crate) async fn commit_page_batch<'a>(
  store: &MetadataStore, entropy: &dyn Entropy,
  records: impl ExactSizeIterator<Item = &'a ResourceRecord> + Clone, retention: Duration,
) -> Result<Vec<ResourceRecord>> {
  crate::paging::check_page_shape(
    records.len(),
    crate::paging::PAGE_MAX_ITEMS,
    "resource page",
  )?;
  let namespace = namespace()?;
  let _permit = store.write_permit().await?;
  let mut attempt = 0_u8;
  loop {
    let snapshot = store.snapshot().await?;
    // Re-evaluate expiry and key presence on every commit snapshot. Only
    // eligible contenders can claim a position in the feed or win a key.
    let now = crate::time::now();
    let mut positions = HashMap::<&ResourceName, usize>::new();
    let mut winners = Vec::<(StoreKey, Option<StoreValue>, &ResourceRecord)>::new();
    for record in records.clone() {
      let key = record_key(record.name());
      let stored = snapshot.get(&namespace, &key).await?;
      if super::retention::reclaimed(stored.is_some(), record, now, retention) {
        continue;
      }
      if let Some(&index) = positions.get(record.name()) {
        let (_, _, winner) = &mut winners[index];
        if record.wins_over(winner) {
          *winner = record;
        }
      } else {
        positions.insert(record.name(), winners.len());
        winners.push((key, stored, record));
      }
    }
    let mut operations = Vec::new();
    let mut installed = Vec::new();
    for (key, stored, record) in winners {
      let expected = StoreExpectation::from_snapshot_value(stored.as_ref());
      let incumbent = decode_or_absent(stored, record.name())?;
      if let Some(incumbent) = incumbent
        && !record.wins_over(&incumbent)
      {
        // Superseded by the stored winner: the register keeps it.
        continue;
      }
      operations.push(record_put(namespace.clone(), key, expected, record)?);
      installed.push(record.clone());
    }
    if operations.is_empty() {
      return Ok(Vec::new());
    }
    // The page's feed entries ride the same transaction as its record
    // puts: one atomic commit, so a landed page appends exactly one entry
    // per installed record and a conflicted attempt appends nothing.
    operations.extend(super::feed::append_operations(snapshot.as_ref(), &installed).await?);
    let transaction = store.prepare_transaction(
      TransactionId::generate(entropy)?,
      snapshot.revision().clone(),
      operations,
    )?;
    let outcome = store.commit(transaction.indexed(namespace.clone())).await?;
    match outcome {
      crate::CommitOutcome::Committed(_) => {}
      // A conflict landed nothing: one re-decide from a fresh snapshot
      // is safe, a second one surfaces to the anti-entropy cadence.
      // An Unknown outcome never retries: durability is indeterminate,
      // and a retry over a frozen store would mask the CommitUnknown.
      crate::CommitOutcome::Conflict | crate::CommitOutcome::Aborted if attempt == 0 => {
        tracing::debug!("resource page batch conflicted; re-deciding from a fresh snapshot");
        attempt = 1;
        continue;
      }
      outcome => {
        crate::provider::commit_verdict(outcome, "resource page")?;
      }
    }
    store.notify_metadata_change();
    return Ok(installed);
  }
}

/// The shared conditional-put tail of both register commits: one
/// snapshot-exact CAS, one typed outcome mapping. The caller's
/// snapshot view stays the single authority for both the per-key
/// expectation and the CAS revision.
async fn commit_put(
  store: &MetadataStore, entropy: &dyn Entropy, snapshot: &dyn crate::provider::StoreSnapshot,
  namespace: StoreNamespace, key: StoreKey, record: &ResourceRecord, conflict: &'static str,
) -> Result<ResourceCommitOutcome> {
  let expected = crate::provider::snapshot_expectation(snapshot, &namespace, &key).await?;
  let mut operations = vec![record_put(namespace.clone(), key, expected, record)?];
  // The feed entry and its counter bump join the record put in the same
  // transaction, built from the same snapshot: the record cannot commit
  // without its entry, and the entry cannot commit without the record.
  operations.extend(super::feed::append_operations(snapshot, std::slice::from_ref(record)).await?);
  let transaction = store.prepare_transaction(
    TransactionId::generate(entropy)?,
    snapshot.revision().clone(),
    operations,
  )?;
  match store.commit(transaction.indexed(namespace)).await? {
    crate::CommitOutcome::Committed(_) => {
      store.notify_metadata_change();
      Ok(ResourceCommitOutcome::Installed)
    }
    // A raced writer moved the register between snapshot and commit: the
    // exact-version expectation fails closed with a typed conflict.
    crate::CommitOutcome::Conflict | crate::CommitOutcome::Aborted => {
      Err(Error::conflict(conflict))
    }
    crate::CommitOutcome::Unknown { .. } => Ok(ResourceCommitOutcome::Indeterminate),
  }
}

/// Conditionally commits one removal record under an exact-version
/// precondition: the stored winner must still be
/// exactly `expected`, and the removal must strictly win the tuple, so a
/// raced or stale removal can never overwrite a newer record or pose as a
/// newer wall-clock winner. The commit is one conditional transaction, so
/// every fault boundary reopens to exactly the old or the new record
/// without touching unrelated metadata.
///
/// This path cannot treat an undecodable stored row
/// as absent: a removal is constructed *from* the stored record (its
/// type, URI, labels, and removal rank), so a row that does not decode
/// yields no removable content and the commit fails closed. The caller's
/// own read of the register fails the same way first. A plain put can
/// repair corruption but cannot replace an unsupported format.
pub(crate) async fn commit_removal(
  store: &MetadataStore, entropy: &dyn Entropy, record: &ResourceRecord, expected: &ResourceRecord,
) -> Result<ResourceCommitOutcome> {
  let _permit = store.write_permit().await?;
  debug_assert!(record.removed(), "removal commits carry removal records");
  let namespace = namespace()?;
  let key = record_key(record.name());
  let snapshot = store.snapshot().await?;
  let Some(existing) = snapshot.get(&namespace, &key).await? else {
    return Err(Error::not_found("resource record"));
  };
  // The stored row is the envelope; the record codec decodes its
  // payload element.
  let existing = decode_stored_row(existing.as_bytes())?;
  // The exact observed version must still occupy the register.
  if &existing != expected {
    return Ok(ResourceCommitOutcome::Superseded);
  }
  // A removal that cannot win the tuple is never committed: the caller
  // sees a typed conflict.
  if !record.wins_over(&existing) {
    return Err(Error::conflict("resource removal tuple"));
  }
  commit_put(
    store,
    entropy,
    snapshot.as_ref(),
    namespace,
    key,
    record,
    "resource removal",
  )
  .await
}

#[cfg(test)]
mod tests {
  use std::{sync::Arc, time::Duration};

  use super::{
    ResourceCommitOutcome, ResourceName, ResourceRecord, ResourceVersion, commit_expected_record,
    read_record,
  };
  use crate::{
    LabelKey, LabelSet, LabelValue, NodeId, api::SystemEntropy, provider::StorageFactory,
    storage::MetadataStore,
  };

  fn name() -> ResourceName {
    ResourceName::parse("radiata.woooo.tech/resources/store-demo").unwrap()
  }

  fn labels() -> LabelSet {
    LabelSet::new()
      .insert(
        LabelKey::parse("example.org/labels/tier").unwrap(),
        LabelValue::parse("gold").unwrap(),
      )
      .unwrap()
  }

  #[allow(clippy::too_many_arguments)]
  fn variant(timestamp_millis: i64, removal_rank: u64, removed: bool, uri: &str) -> ResourceRecord {
    ResourceRecord::new(
      name(),
      LabelValue::parse("document").unwrap(),
      crate::ResourceUri::parse(uri).unwrap(),
      labels(),
      timestamp_millis,
      NodeId::parse("node-000000000000000000001").unwrap(),
      removal_rank,
      removed,
    )
    .unwrap()
  }

  fn put(timestamp_millis: i64, uri: &str) -> ResourceRecord {
    variant(timestamp_millis, 0, false, uri)
  }

  async fn open_store() -> (Arc<dyn StorageFactory>, MetadataStore) {
    let factory: Arc<dyn StorageFactory> =
      Arc::new(crate::storage::contract::ReferenceFactory::new(
        crate::storage::contract::required_capabilities(),
      ));
    let store = MetadataStore::open(&factory, Duration::from_secs(10))
      .await
      .unwrap();
    (factory, store)
  }

  /// With definite outcomes only installs advance the epoch: the sync
  /// driver reads it once per tick and turns an advance into next-tick
  /// pushes, so a losing (superseded) write must leave it alone.
  #[tokio::test]
  async fn the_install_epoch_observes_installs_not_losses() {
    let (_factory, store) = open_store().await;
    assert_eq!(store.register_epoch(), 0);
    let live = put(2_000, "file:///live");
    assert!(matches!(
      commit_expected_record(&store, &SystemEntropy, &live, None)
        .await
        .unwrap(),
      ResourceCommitOutcome::Installed
    ));
    let after_install = store.register_epoch();
    assert_eq!(after_install, 1);
    // An older-stamped write loses the tuple: no install, no bump.
    assert!(matches!(
      commit_expected_record(&store, &SystemEntropy, &put(1_000, "file:///loser"), None)
        .await
        .unwrap(),
      ResourceCommitOutcome::Superseded
    ));
    assert_eq!(
      store.register_epoch(),
      after_install,
      "a superseded write does not arm the sync plane"
    );

    let removal = variant(3_000, 1, true, "file:///live");
    assert!(matches!(
      super::commit_removal(&store, &SystemEntropy, &removal, &live)
        .await
        .unwrap(),
      ResourceCommitOutcome::Installed
    ));
    let changes = store.dirty_namespaces_since(after_install);
    assert_eq!(changes.epoch, after_install + 1);
    assert_eq!(changes.namespaces, [super::namespace().unwrap()].into());
    assert!(!changes.untracked);
  }

  #[tokio::test]
  async fn unsupported_resource_formats_are_not_overwritten_by_puts_or_batches() {
    use crate::{
      ErrorKind,
      identity::testing::inject_entry,
      protocol::encode_canonical,
      resource::{RECORD_LIMITS, ResourceRecordWire},
      storage::{
        RowEnvelope,
        contract::{ReferenceFactory, required_capabilities},
        row::{unsupported_envelopes, with_extended_layout},
      },
    };

    let reference = Arc::new(ReferenceFactory::new(required_capabilities()));
    let factory: Arc<dyn StorageFactory> = reference.clone();
    let store = MetadataStore::open(&factory, Duration::from_secs(10))
      .await
      .unwrap();
    let namespace = super::namespace().unwrap();
    let key = super::record_key(&name());
    let stored = put(1_000, "file:///original");
    let incoming = put(2_000, "file:///replacement");
    let bytes = stored.encode().unwrap();
    let mut unknown_schema: ResourceRecordWire = minicbor::decode(&bytes).unwrap();
    unknown_schema.schema.push_str("-unknown");
    let mut unknown_version: ResourceRecordWire = minicbor::decode(&bytes).unwrap();
    unknown_version.record_version += 1;

    let seal = |payload: Vec<u8>| {
      RowEnvelope::seal_versioned(
        &namespace,
        &key,
        super::register_row_version(&stored),
        stored.labels(),
        Arc::from(payload),
      )
      .unwrap()
    };
    let unsupported_payloads = [unknown_version, unknown_schema]
      .into_iter()
      .flat_map(|wire| with_extended_layout(encode_canonical(&wire, RECORD_LIMITS).unwrap()))
      .map(seal);
    for value in unsupported_payloads.chain(unsupported_envelopes(seal(bytes))) {
      let inject = || {
        inject_entry(
          &reference,
          (namespace.clone(), key.clone()),
          value.as_bytes().to_vec(),
        );
      };
      let unchanged = async || {
        let snapshot = store.snapshot().await.unwrap();
        snapshot.get(&namespace, &key).await.unwrap().unwrap() == value
      };

      inject();
      let read = read_record(&store, &name()).await.unwrap_err();
      let put = commit_expected_record(&store, &SystemEntropy, &incoming, None).await;
      let after_put = unchanged().await;
      inject();
      let batch = super::commit_page_batch(
        &store,
        &SystemEntropy,
        std::iter::once(&incoming),
        Duration::MAX,
      )
      .await;
      assert_eq!(
        (read.kind(), after_put, unchanged().await),
        (ErrorKind::UnsupportedSchema, true, true)
      );
      assert_eq!(put.unwrap_err().kind(), ErrorKind::UnsupportedSchema);
      assert_eq!(batch.unwrap_err().kind(), ErrorKind::UnsupportedSchema);
      assert_eq!(store.register_epoch(), 0);
    }
  }

  /// A corrupt stored winner must not make the register permanently
  /// unwritable. The page batches already treat a corrupt row as
  /// non-evidence; the local writer path applies the same policy, and
  /// a node that is the register's only writer can repair it itself. A
  /// plain put therefore installs over the corrupt row
  /// through the normal exact-CAS Put, and the register reads back
  /// whole. A preconditioned write cannot verify the caller's
  /// observation against a row it cannot decode, so it fails closed
  /// with the same not-found an empty register reports.
  #[tokio::test]
  async fn a_corrupt_register_heals_through_a_plain_put() {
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
    let namespace = super::namespace().unwrap();
    let key = StoreKey::new(Arc::from(name().as_str().as_bytes().to_vec()));
    inject_entry(&reference, (namespace.clone(), key.clone()), vec![0x00]);

    // The corrupt row is not readable: the register's content is
    // genuinely unknown, so a read reports the decode fault.
    let error = read_record(&store, &name()).await.unwrap_err();
    assert_eq!(error.kind(), crate::ErrorKind::InvalidInput);

    // A preconditioned write cannot verify its observation against the
    // corrupt row and refuses exactly as it would on an empty register.
    let expected = ResourceVersion::from_record(&put(1_000, "file:///gone"));
    let error = commit_expected_record(
      &store,
      &SystemEntropy,
      &put(2_000, "file:///candidate"),
      Some(&expected),
    )
    .await
    .unwrap_err();
    assert_eq!(error.kind(), crate::ErrorKind::NotFound);

    // The plain put heals the register: the corrupt row is non-evidence
    // and the verified record replaces it through the exact-CAS Put.
    let healed = put(3_000, "file:///healed");
    match commit_expected_record(&store, &SystemEntropy, &healed, None)
      .await
      .unwrap()
    {
      ResourceCommitOutcome::Installed => {}
      other => panic!("the plain put must install over the corrupt row, got {other:?}"),
    }
    let stored = read_record(&store, &name()).await.unwrap().unwrap();
    assert_eq!(stored.digest(), healed.digest());
  }

  #[tokio::test]
  async fn uncertain_register_writes_rescan_before_and_after_authoritative_resolution() {
    use crate::identity::testing::{CommitFault, FaultingFactory, fresh_reference};

    for fault in [
      CommitFault::UnknownApplied,
      CommitFault::ErrorUnknownApplied,
      CommitFault::HangApplied,
    ] {
      let (reference, _) = fresh_reference();
      let factory = FaultingFactory::new(&reference, vec![]);
      let store = MetadataStore::open(&factory.as_factory(), Duration::from_secs(10))
        .await
        .unwrap();
      let live = put(2_000, "file:///live");
      factory.push_commit_fault(fault);
      match fault {
        CommitFault::HangApplied => {
          let mut attempt =
            std::pin::pin!(commit_expected_record(&store, &SystemEntropy, &live, None));
          assert!(futures_util::poll!(&mut attempt).is_pending());
        }
        CommitFault::UnknownApplied => assert!(matches!(
          commit_expected_record(&store, &SystemEntropy, &live, None)
            .await
            .unwrap(),
          ResourceCommitOutcome::Indeterminate
        )),
        _ => assert_eq!(
          super::commit_page_batch(
            &store,
            &SystemEntropy,
            std::iter::once(&live),
            Duration::MAX
          )
          .await
          .unwrap_err()
          .kind(),
          crate::ErrorKind::CommitUnknown
        ),
      }
      assert!(store.is_blocked().unwrap());
      let early = store.dirty_namespaces_since(0);
      assert_eq!(early.namespaces, [super::namespace().unwrap()].into());
      // An early rescan might precede the provider's final write, notably
      // when a detached commit keeps running after its caller is dropped.
      assert!(matches!(
        store.reconcile().await.unwrap(),
        crate::ReconcileOutcome::Committed(_)
      ));
      assert_eq!(
        store.dirty_namespaces_since(early.epoch).namespaces,
        early.namespaces
      );
      assert_eq!(read_record(&store, &name()).await.unwrap(), Some(live));
      assert_eq!(factory.committed_ops().len(), 1);
    }
  }

  /// A batched page commit never retries an indeterminate outcome: the
  /// provider reports `Unknown` exactly once for the batch's transaction,
  /// the typed `CommitUnknown` error surfaces to the anti-entropy cadence
  /// (the store stays frozen for reconcile), and the provider saw exactly
  /// one commit. A blind retry from a fresh snapshot would both mask the
  /// freeze and risk a second landing of the same page. `Conflict` and
  /// `Aborted` keep their retry-once semantics; only the indeterminate
  /// arm defers.
  #[tokio::test]
  async fn a_page_batch_commit_never_retries_an_unknown_outcome() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use crate::storage::contract::{
      fault::{UnknownFaultFactory, UnknownFaultMode},
      required_capabilities,
    };

    // Stamp the base schema through a plain reference open first: the
    // unknown fault must hit the page commit, not the open-time stamp.
    let reference = Arc::new(crate::storage::contract::ReferenceFactory::new(
      required_capabilities(),
    ));
    let plain: Arc<dyn StorageFactory> = reference.clone();
    drop(
      MetadataStore::open(&plain, Duration::from_secs(10))
        .await
        .unwrap(),
    );

    let commit_calls = Arc::new(AtomicUsize::new(0));
    let fault: Arc<dyn StorageFactory> = Arc::new(UnknownFaultFactory {
      reference,
      // The faulted commit lands nothing and reports Unknown.
      mode: UnknownFaultMode::NotApplied,
      commit_calls: Arc::clone(&commit_calls),
    });
    let store = MetadataStore::open(&fault, Duration::from_secs(10))
      .await
      .unwrap();

    let record = put(1_000, "file:///page-batch");
    let error = super::commit_page_batch(
      &store,
      &SystemEntropy,
      std::iter::once(&record),
      Duration::MAX,
    )
    .await
    .unwrap_err();
    assert_eq!(error.kind(), crate::ErrorKind::CommitUnknown);
    assert_eq!(
      commit_calls.load(Ordering::SeqCst),
      1,
      "an indeterminate page commit must not be retried"
    );
    // The faulted transaction landed nothing.
    assert_eq!(read_record(&store, &name()).await.unwrap(), None);
  }
}
