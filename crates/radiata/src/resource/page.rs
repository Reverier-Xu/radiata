//! Bounded resource apply batches. Only convergence tests page a store
//! by cursor; production receives decoded rows from the reconcile lane.

use super::ResourceRecord;

/// The resource page schema in the built-in registry.
#[cfg(test)]
pub(crate) const RESOURCE_PAGE_SCHEMA: &str = "radiata.woooo.tech/schemas/v1/resource-page";

/// The per-page capacity: a page above this bound fails closed instead
/// of being truncated.
pub(crate) use crate::paging::PAGE_MAX_ITEMS as MAX_PAGE_RECORDS;

pub(crate) mod sync {
  use super::ResourceRecord;
  use crate::{Result, api::Entropy, storage::MetadataStore};

  /// The unfiltered page emit for the convergence tests: one page
  /// over the store's current records after `cursor`. A **test
  /// fixture**: production pages come from the reconcile plane, which
  /// packs rows under its own byte budget. A catalog shorter than the
  /// limit yields a page whose cursor is `None` (pass complete).
  #[cfg(test)]
  pub(crate) async fn emit_test_page(
    store: &MetadataStore, cursor: Option<&[u8]>, limit: usize,
  ) -> Result<crate::paging::Paged<ResourceRecord>> {
    let namespace = super::super::store::namespace()?;
    let snapshot = store.snapshot().await?;
    crate::paging::scan_paged(
      snapshot.as_ref(),
      &namespace,
      &[],
      cursor,
      limit.clamp(1, super::MAX_PAGE_RECORDS),
      |_, value| Ok(super::super::store::decode_stored_row(value).ok()),
    )
    .await
  }

  /// Applies one received page over the running node's metadata store and
  /// reports the committed records: the form the reconciliation plane's
  /// resources arm and the test harnesses both consume.
  ///
  /// The row is trusted through the authenticated session that delivered
  /// it, the same stance member descriptors take: there is no per-record
  /// signature to check and no writer descriptor to resolve. Installation
  /// goes through the conditional register commit, so stale, duplicated,
  /// and losing permutations cannot replace a greater stored winner.
  pub(crate) async fn apply_page<'a>(
    store: &MetadataStore, entropy: &dyn Entropy,
    records: impl ExactSizeIterator<Item = &'a ResourceRecord>,
  ) -> Result<Vec<ResourceRecord>> {
    crate::paging::check_page_shape(records.len(), super::MAX_PAGE_RECORDS, "resource page")?;
    super::super::store::commit_page_batch(store, entropy, records).await
  }
}

#[cfg(test)]
mod tests {
  use std::sync::Arc;

  use super::{ResourceRecord, sync};
  use crate::{
    LabelKey, LabelSet, LabelValue, NodeId, api::SystemEntropy, provider::StorageFactory,
    resource::ResourceName, storage::MetadataStore,
  };

  fn writer() -> NodeId {
    NodeId::parse("node-000000000000000000001").unwrap()
  }

  fn other_writer() -> NodeId {
    NodeId::parse("node-000000000000000000002").unwrap()
  }

  fn name(seed: u8) -> ResourceName {
    ResourceName::parse(&format!("radiata.woooo.tech/resources/sync-{seed}")).unwrap()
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
    name: &ResourceName, timestamp_millis: i64, writer: &NodeId, uri: &str,
  ) -> ResourceRecord {
    ResourceRecord::new(
      name.clone(),
      LabelValue::parse("document").unwrap(),
      crate::ResourceUri::parse(uri).unwrap(),
      labels(),
      timestamp_millis,
      writer.clone(),
      0,
      false,
    )
    .unwrap()
  }

  async fn open_store() -> (Arc<dyn StorageFactory>, MetadataStore) {
    let factory: Arc<dyn StorageFactory> =
      Arc::new(crate::storage::contract::ReferenceFactory::new(
        crate::storage::contract::required_capabilities(),
      ));
    let store = MetadataStore::open(&factory, std::time::Duration::from_secs(10))
      .await
      .unwrap();
    (factory, store)
  }

  #[tokio::test]
  async fn resource_page_enforces_capacity() {
    let (_factory, store) = open_store().await;
    let mut records: Vec<_> = (1..=super::MAX_PAGE_RECORDS)
      .map(|seed| {
        record(
          &name(u8::try_from(seed).unwrap()),
          1_000,
          &writer(),
          "u://x",
        )
      })
      .collect();
    let installed = sync::apply_page(&store, &SystemEntropy, records.iter())
      .await
      .unwrap();
    assert_eq!(installed, records);
    records.push(record(&name(0), 1_000, &writer(), "u://x"));
    let error = sync::apply_page(&store, &SystemEntropy, records.iter())
      .await
      .unwrap_err();
    assert_eq!(error.kind(), crate::ErrorKind::ResourceExhausted);
    assert_eq!(read_current(&store, &name(0)).await, None);
  }

  #[tokio::test]
  async fn same_key_winners_commit_once_in_first_seen_order() {
    let (_factory, store) = open_store().await;
    let older = record(&name(2), 1_000, &writer(), "u://old");
    let newer = record(&name(2), 2_000, &writer(), "u://new");
    let other = record(&name(1), 1_000, &writer(), "u://other");
    let rows = [&older, &other, &newer, &newer, &older];
    let installed = sync::apply_page(&store, &SystemEntropy, rows.into_iter())
      .await
      .unwrap();
    assert_eq!(installed, [newer, other]);
  }

  /// Reordered pages converge to one stable winner set. A second pass
  /// over all winners installs nothing.
  #[tokio::test]
  async fn permuted_pages_converge_to_one_winner_set() {
    let (_source_factory, source) = open_store().await;

    // Two writers write competing permutations for three names.
    let mut truth = Vec::new();
    for seed in 1..=3_u8 {
      truth.push(record(&name(seed), 1_000, &writer(), "u://a"));
      truth.push(record(&name(seed), 2_000, &other_writer(), "u://b"));
      truth.push(record(&name(seed), 3_000, &writer(), "u://c"));
    }
    for record in &truth {
      match super::super::store::commit_expected_record(&source, &SystemEntropy, record, None)
        .await
        .unwrap()
      {
        super::super::store::ResourceCommitOutcome::Installed => {}
        other => panic!("source commit must install, got {other:?}"),
      }
    }

    // Page the whole catalog with a tiny limit.
    let mut pages = Vec::new();
    let mut cursor: Option<Vec<u8>> = None;
    loop {
      let page = sync::emit_test_page(&source, cursor.as_deref(), 2)
        .await
        .unwrap();
      cursor = page.next;
      pages.push(page.items);
      if cursor.is_none() {
        break;
      }
    }
    assert!(
      pages.len() >= 2,
      "three winners at limit two need at least two pages"
    );

    // Two receivers apply the pages in opposite orders onto fresh stores.
    let (_factory_a, store_a) = open_store().await;
    let (_factory_b, store_b) = open_store().await;
    for page in &pages {
      sync::apply_page(&store_a, &SystemEntropy, page.iter())
        .await
        .unwrap();
    }
    for page in pages.iter().rev() {
      sync::apply_page(&store_b, &SystemEntropy, page.iter())
        .await
        .unwrap();
    }

    // Both receivers converge to exactly the source winner set, without
    // materializing the full catalog during any single emit.
    for name_seed in 1..=3_u8 {
      let expected = read_current(&source, &name(name_seed)).await;
      let got_a = read_current(&store_a, &name(name_seed)).await;
      let got_b = read_current(&store_b, &name(name_seed)).await;
      assert_eq!(got_a, expected);
      assert_eq!(got_b, expected);
    }

    let mut applied_second_pass = 0;
    let mut second_pass_records = 0;
    let mut second_pass_pages = 0;
    let mut cursor: Option<Vec<u8>> = None;
    loop {
      let page = sync::emit_test_page(&source, cursor.as_deref(), 2)
        .await
        .unwrap();
      cursor = page.next;
      second_pass_records += page.items.len();
      second_pass_pages += 1;
      applied_second_pass += sync::apply_page(&store_a, &SystemEntropy, page.items.iter())
        .await
        .unwrap()
        .len();
      if cursor.is_none() {
        break;
      }
    }
    assert_eq!(applied_second_pass, 0, "a changeless pass installs nothing");
    assert_eq!(
      second_pass_records, 3,
      "a changeless pass visits the full winner set"
    );
    assert_eq!(
      second_pass_pages,
      pages.len(),
      "a changeless pass pages the catalog identically"
    );
  }

  async fn read_current(store: &MetadataStore, name: &ResourceName) -> Option<ResourceRecord> {
    super::super::store::read_record(store, name).await.unwrap()
  }

  /// The session is the trust boundary: a row delivered over an
  /// authenticated session is accepted with no per-record signature and
  /// no local descriptor for its writer, exactly as member descriptors
  /// are. Record decoding still rejects a digest that does not match
  /// the fields.
  #[tokio::test]
  async fn rows_are_accepted_through_the_session_without_a_writer_descriptor() {
    let (_factory, receiver) = open_store().await;

    // The receiver holds no descriptor for this writer at all.
    let delivered = record(&name(9), 5_000, &writer(), "u://delivered");
    let installed = sync::apply_page(&receiver, &SystemEntropy, std::iter::once(&delivered))
      .await
      .unwrap();
    assert_eq!(installed.as_slice(), std::slice::from_ref(&delivered));
    let mut tampered = delivered.encode().unwrap();
    assert_eq!(read_current(&receiver, &name(9)).await, Some(delivered));
    assert!(ResourceRecord::decode(&tampered[..tampered.len() - 4]).is_err());

    // Change the URI without changing the stored digest.
    let position = tampered
      .windows("u://delivered".len())
      .position(|window| window == b"u://delivered")
      .unwrap();
    tampered[position] ^= 0x01;
    let error = ResourceRecord::decode(&tampered).unwrap_err();
    assert_eq!(error.kind(), crate::ErrorKind::InvalidInput);
  }

  /// Regression: one corrupt stored incumbent must not fail the whole
  /// page batch. The register treats the corrupt value as non-evidence
  /// and installs the incoming record over it with an exact
  /// CAS, so the page applies, the corrupt bytes are replaced, and a
  /// second apply finds the incoming record already stored (no
  /// re-install).
  #[tokio::test]
  async fn an_undecodable_stored_incumbent_is_replaced_by_the_valid_record() {
    let (_factory, store) = open_store().await;

    // Poison one register row with bytes no resource record decodes from.
    let poisoned = name(7);
    let namespace = super::super::store::namespace().unwrap();
    let key = crate::StoreKey::new(Arc::from(poisoned.as_str().as_bytes().to_vec()));
    let corrupt = vec![0xFF_u8, 0x00];
    let snapshot = store.snapshot().await.unwrap();
    let transaction = store
      .prepare_transaction(
        crate::TransactionId::generate(&SystemEntropy).unwrap(),
        snapshot.revision().clone(),
        vec![crate::StoreOperation::Put {
          namespace: namespace.clone(),
          key: key.clone(),
          expected: crate::StoreExpectation::Absent,
          value: crate::StoreValue::new(Arc::from(corrupt.clone())),
        }],
      )
      .unwrap();
    drop(snapshot);
    assert!(matches!(
      store.commit(transaction).await.unwrap(),
      crate::CommitOutcome::Committed(_)
    ));

    let poisoned_record = record(&poisoned, 5_000, &writer(), "u://poisoned");
    let good = record(&name(8), 5_000, &writer(), "u://good");
    let page = [poisoned_record.clone(), good];
    let installed = sync::apply_page(&store, &SystemEntropy, page.iter())
      .await
      .unwrap();
    assert_eq!(
      installed.len(),
      2,
      "both records apply over the corrupt incumbent"
    );

    // The corrupt incumbent is replaced by the incoming record; the
    // stored row is the envelope, so the assertion compares payloads.
    let stored = store
      .snapshot()
      .await
      .unwrap()
      .get(&namespace, &key)
      .await
      .unwrap()
      .expect("the register holds the incoming record");
    assert_eq!(
      super::super::store::decode_stored_row(stored.as_bytes()).unwrap(),
      poisoned_record
    );
    assert_eq!(read_current(&store, &poisoned).await, Some(poisoned_record));

    // A second apply of the same page installs nothing: the register
    // already holds the record.
    let installed = sync::apply_page(&store, &SystemEntropy, page.iter())
      .await
      .unwrap();
    assert_eq!(installed.len(), 0, "a converged page does not re-install");
  }
}
