//! Keyset-cursor paging over unsigned-byte ordered entries (single
//! source): membership pages, resource pages, candidate reads, and the
//! public paged views share one loop and one end-of-stream rule. A page
//! at capacity yields a continuation cursor only when at least one
//! further entry exists. Storage scans use `StoreSnapshot::scan_from`;
//! in-memory views seek by range and project only the requested page.
//! Filtering may visit more raw entries than the number returned.
//!
//! Two independent bounds shape a page, and this module owns only the
//! first:
//!
//! - **Item count**: [`PAGE_MAX_ITEMS`] caps one page at 64 entries and
//!   [`check_page_shape`] fails a page above it closed.
//! - **Bytes**: the shipped anti-entropy wire is [`crate::reconcile::wire`],
//!   whose ROWS messages are packed under the reconcile engine's
//!   `ROW_BYTES_BUDGET` (48 KiB of row bytes, headroom under the 64 KiB
//!   control-body bound of [`crate::protocol::CONTROL_CBOR_LIMITS`]). The 32
//!   KiB chunk bound ([`crate::packet::MAX_CHUNK_BYTES`]) and the 256 KiB
//!   receive bound ([`crate::sync_common::MAX_SYNC_BYTES`] with
//!   [`crate::sync_common::MAX_SYNC_CHUNKS`]) bound the framing around it.

use std::{
  collections::BTreeMap,
  ops::Bound::{Included, Unbounded},
  sync::Arc,
};

use crate::{
  Error, Result,
  identity::id::{Id, IdFamily},
};

/// The maximum item count of one page: a page above this bound fails
/// closed. The count is the only bound this module owns; one shipped
/// page's bytes are bounded by the reconcile
/// plane's row budget (`reconcile::engine::ROW_BYTES_BUDGET`). A caller
/// that supplies no limit gets this cap, so one full-catalog walk costs
/// the fewest round trips the item cap allows.
pub(crate) const PAGE_MAX_ITEMS: usize = 64;

/// Reject an oversized apply batch rather than truncating it.
pub(crate) fn check_page_shape(count: usize, max: usize, context: &'static str) -> Result<()> {
  if count > max {
    return Err(Error::resource_exhausted(context));
  }
  Ok(())
}

/// One decoded page of items plus the continuation cursor (the last
/// processed raw key; pages resume strictly after it).
pub(crate) struct Paged<T> {
  pub(crate) items: Vec<T>,
  pub(crate) next: Option<Vec<u8>>,
}

/// The public continuation cursor carried by every paged view (members,
/// resources, sessions, listeners, topology, trust, candidate reads):
/// a page resumes strictly after the cursor's opaque bytes. Both
/// constructors enforce one emptiness rule: a page without a
/// continuation is `Option::None` (`PageSpec::first`), never an empty
/// cursor, so an assembly mistake cannot pose as a first page.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PageCursor(Arc<[u8]>);

impl PageCursor {
  /// Wraps one non-empty continuation key.
  pub fn new(value: Arc<[u8]>) -> Result<Self> {
    if value.is_empty() {
      return Err(Error::invalid_input("page cursor"));
    }
    Ok(Self(value))
  }

  /// The opaque cursor bytes.
  pub fn as_bytes(&self) -> &[u8] {
    &self.0
  }
}

/// Collects up to `limit` items past `cursor` from one positioned
/// snapshot scan, decoding and filtering each raw entry through `select`
/// (`Ok(None)` skips the entry without counting it toward the page). The
/// scan starts at [`crate::provider::StoreSnapshot::scan_from`]'s
/// strictly-greater positioning, so a page never replays the namespace
/// head, and the end-of-stream probe is one further step on the
/// already-positioned scan.
pub(crate) async fn scan_paged<T>(
  snapshot: &(dyn crate::provider::StoreSnapshot + '_), namespace: &crate::StoreNamespace,
  prefix: &[u8], cursor: Option<&[u8]>, limit: usize,
  mut select: impl FnMut(&[u8], &[u8]) -> Result<Option<T>>,
) -> Result<Paged<T>> {
  let mut scan = snapshot.scan_from(namespace, prefix, cursor).await?;
  let mut items = Vec::new();
  while let Some(entry) = scan.next().await? {
    tokio::task::consume_budget().await;
    let key = entry.key().as_bytes();
    if let Some(item) = select(key, entry.value().as_bytes())? {
      items.push(item);
      if items.len() >= limit {
        // A page at capacity continues only when another raw entry
        // follows; peeking one entry keeps the stream honest about its
        // end. The peeked entry is re-read by the next page because the
        // cursor resumes strictly after the last *processed* key.
        let has_more = scan.next().await?.is_some();
        return Ok(Paged {
          items,
          next: has_more.then(|| key.to_vec()),
        });
      }
    }
  }
  Ok(Paged { items, next: None })
}

/// Seek to the ID prefix of an opaque cursor, including the origin for
/// compound edge keys. An arbitrary caller cursor need not be a valid ID:
/// fall back to the ordinary byte comparison in `page_keys` in that case.
pub(crate) fn id_range<'a, F: IdFamily, V>(
  table: &'a BTreeMap<Id<F>, V>, cursor: Option<&[u8]>,
) -> impl Iterator<Item = (&'a Id<F>, &'a V)> {
  let start = cursor.and_then(|bytes| {
    let width = table.first_key_value()?.0.as_str().len();
    Id::<F>::parse(std::str::from_utf8(bytes.get(..width)?).ok()?).ok()
  });
  table.range((start.map_or(Unbounded, Included), Unbounded))
}

/// The synchronous twin of `scan_paged`. Delay constructing output views
/// until after the cursor check, and do not project the lookahead item.
pub(crate) fn page_keys<K: AsRef<[u8]>, V, T>(
  entries: impl IntoIterator<Item = (K, V)>, cursor: Option<&[u8]>, limit: usize,
  mut view: impl FnMut(V) -> T,
) -> Paged<T> {
  let mut entries = entries
    .into_iter()
    .skip_while(|(key, _)| cursor.is_some_and(|after| key.as_ref() <= after));
  let mut items = Vec::new();
  for (key, entry) in entries.by_ref() {
    items.push(view(entry));
    if items.len() == limit {
      let next = entries.next().map(|_| key.as_ref().to_vec());
      return Paged { items, next };
    }
  }
  Paged { items, next: None }
}

/// The shared tail of every keyed page: wraps the page's next raw key
/// into the opaque continuation cursor and assembles the page through
/// the caller's page constructor. The cursor names the last *delivered*
/// key, never the boundary entry the continuation page must deliver,
/// and a page without a continuation passes `Option::None`, the one
/// emptiness rule [`PageCursor`] enforces.
pub(crate) fn finish_page<T, P>(
  paged: Paged<T>, page: impl FnOnce(Vec<T>, Option<PageCursor>) -> P,
) -> Result<P> {
  let next = paged
    .next
    .map(|key| PageCursor::new(Arc::from(key)))
    .transpose()?;
  Ok(page(paged.items, next))
}

/// The bound for public paged views (members, topology, trust) is the
/// shared page maximum: one value, so the facade's page clamps and the
/// wire receiver's over-capacity rejection cannot drift apart.
pub(crate) use self::PAGE_MAX_ITEMS as MAX_VIEW_PAGE_ITEMS;

#[cfg(test)]
mod tests {
  use std::{
    collections::VecDeque,
    sync::{
      Arc,
      atomic::{AtomicUsize, Ordering},
    },
  };

  use super::{Paged, scan_paged};

  fn page_keys<T>(entries: Vec<(Vec<u8>, T)>, cursor: Option<&[u8]>, limit: usize) -> Paged<T> {
    super::page_keys(entries, cursor, limit, std::convert::identity)
  }
  use crate::{
    BoxFuture, CommitOutcome, QualifiedTag, Result, StoreEntry, StoreExpectation, StoreKey,
    StoreNamespace, StoreOperation, StoreRequirements, StoreRevision, StoreTransaction, StoreValue,
    TransactionId,
    provider::{StorageFactory, StoreScan, StoreSnapshot},
  };

  fn paging_namespace() -> StoreNamespace {
    StoreNamespace::new(QualifiedTag::parse("radiata.woooo.tech/test/paging").unwrap())
  }

  #[derive(Debug)]
  struct VecScan {
    entries: VecDeque<StoreEntry>,
  }

  impl VecScan {
    fn new(count: usize) -> Self {
      let namespace = paging_namespace();
      let entries = (0..count)
        .map(|index| {
          StoreEntry::new(
            namespace.clone(),
            StoreKey::new(format!("{index:03}").into_bytes().into()),
            StoreValue::new(format!("value-{index:03}").into_bytes().into()),
          )
        })
        .collect();
      Self { entries }
    }
  }

  impl StoreScan for VecScan {
    fn next<'a>(&'a mut self) -> BoxFuture<'a, Result<Option<StoreEntry>>> {
      Box::pin(async move { Ok(self.entries.pop_front()) })
    }
  }

  /// The snapshot twin of [`VecScan`]: every scan replays the whole
  /// entry list, so cursor skipping happens in the SPI's default
  /// `scan_from` path exactly as it would for a non-positioning backend.
  #[derive(Debug)]
  struct VecSnapshot {
    revision: StoreRevision,
    entries: VecDeque<StoreEntry>,
  }

  impl VecSnapshot {
    fn new(count: usize) -> Self {
      let scan = VecScan::new(count);
      Self {
        revision: StoreRevision::new(Arc::from([1_u8])).unwrap(),
        entries: scan.entries,
      }
    }
  }

  impl StoreSnapshot for VecSnapshot {
    fn revision(&self) -> &StoreRevision {
      &self.revision
    }

    fn get<'a>(
      &'a self, _namespace: &'a StoreNamespace, _key: &'a StoreKey,
    ) -> BoxFuture<'a, Result<Option<StoreValue>>> {
      Box::pin(async move { Ok(None) })
    }

    fn scan<'a>(
      &'a self, _namespace: &'a StoreNamespace, _prefix: &'a [u8],
    ) -> BoxFuture<'a, Result<Box<dyn StoreScan + 'a>>> {
      Box::pin(async move {
        Ok(Box::new(VecScan {
          entries: self.entries.clone(),
        }) as Box<dyn StoreScan>)
      })
    }
  }

  fn bytes(paged: &Paged<Vec<u8>>) -> &[u8] {
    paged.items.first().map(Vec::as_slice).unwrap_or(&[])
  }

  /// The end-of-stream rule: a page that ends exactly at the store's last
  /// entry yields no continuation cursor, so no trailing empty page.
  #[tokio::test]
  async fn exact_end_page_yields_no_cursor() {
    let snapshot = VecSnapshot::new(4);
    let paged: Paged<Vec<u8>> = scan_paged(
      &snapshot,
      &paging_namespace(),
      &[],
      None,
      2,
      |_key, value| Ok(Some(value.to_vec())),
    )
    .await
    .unwrap();
    assert_eq!(paged.items.len(), 2);
    let cursor = paged.next.expect("two entries remain");
    // The second page consumes the final two entries exactly.
    let paged: Paged<Vec<u8>> = scan_paged(
      &snapshot,
      &paging_namespace(),
      &[],
      Some(&cursor),
      2,
      |_key, value| Ok(Some(value.to_vec())),
    )
    .await
    .unwrap();
    assert_eq!(paged.items.len(), 2);
    assert_eq!(bytes(&paged), b"value-002");
    assert!(paged.next.is_none(), "no trailing empty page");
  }

  /// Filtered entries never count toward the page and never leak into the
  /// continuation cursor's item set.
  #[tokio::test]
  async fn filtered_entries_do_not_fill_the_page() {
    let snapshot = VecSnapshot::new(5);
    let paged: Paged<Vec<u8>> = scan_paged(
      &snapshot,
      &paging_namespace(),
      &[],
      None,
      2,
      |_key, value| {
        if value == b"value-001" || value == b"value-003" {
          return Ok(None);
        }
        Ok(Some(value.to_vec()))
      },
    )
    .await
    .unwrap();
    assert_eq!(
      paged.items,
      vec![b"value-000".to_vec(), b"value-002".to_vec()]
    );
    assert!(paged.next.is_some(), "more raw entries follow the page");
  }

  /// The synchronous twin follows the identical end-of-stream rule.
  #[test]
  fn page_keys_matches_the_scan_rule() {
    let entries = || {
      (0..3)
        .map(|index| (format!("{index:03}").into_bytes(), index))
        .collect::<Vec<_>>()
    };
    let first = page_keys(entries(), None, 3);
    assert_eq!(first.items.len(), 3);
    assert!(
      first.next.is_none(),
      "exact-end in-memory page ends the stream"
    );
    let second = page_keys(entries(), None, 2);
    assert_eq!(second.items.len(), 2);
    let cursor = second.next.expect("one entry remains");
    let third = page_keys(entries(), Some(&cursor), 2);
    assert_eq!(third.items, vec![2]);
    assert!(third.next.is_none());
  }

  /// The shared page tail enforces the boundary rule every lane relies
  /// on: a full page with entries after it continues from the last
  /// *delivered* key, and a page that ends exactly at the limit with
  /// nothing after it carries no cursor.
  #[test]
  fn finish_page_continues_from_the_last_delivered_key() {
    let entries = || {
      (0..4)
        .map(|index| (format!("{index:03}").into_bytes(), index))
        .collect::<Vec<_>>()
    };
    let first =
      super::finish_page(page_keys(entries(), None, 2), |items, next| (items, next)).unwrap();
    assert_eq!(first.0, vec![0, 1]);
    let cursor = first.1.expect("two entries follow the page");
    assert_eq!(
      cursor.as_bytes(),
      b"001",
      "the cursor names the last delivered key, not the boundary entry"
    );
    let second = super::finish_page(
      page_keys(entries(), Some(cursor.as_bytes()), 2),
      |items, next| (items, next),
    )
    .unwrap();
    assert_eq!(
      second.0,
      vec![2, 3],
      "the continuation delivers the very next entry"
    );
    assert!(second.1.is_none(), "exact end yields no cursor");

    // Exactly the limit with nothing after it: no continuation, so no
    // trailing empty page.
    let exact = super::finish_page(page_keys(entries(), Some(b"001"), 3), |items, next| {
      (items, next)
    })
    .unwrap();
    assert_eq!(exact.0, vec![2, 3]);
    assert!(exact.1.is_none(), "no trailing empty page");
  }

  /// A paging snapshot that counts every `next()` step its scans take:
  /// the complexity harness for the positioned-paging contract.
  #[derive(Debug)]
  struct CountingSnapshot {
    inner: Box<dyn StoreSnapshot>,
    steps: Arc<AtomicUsize>,
  }

  #[derive(Debug)]
  struct CountingScan<'a> {
    inner: Box<dyn StoreScan + 'a>,
    steps: Arc<AtomicUsize>,
  }

  impl StoreScan for CountingScan<'_> {
    fn next<'a>(&'a mut self) -> BoxFuture<'a, Result<Option<StoreEntry>>> {
      Box::pin(async move {
        self.steps.fetch_add(1, Ordering::SeqCst);
        self.inner.next().await
      })
    }
  }

  impl StoreSnapshot for CountingSnapshot {
    fn revision(&self) -> &StoreRevision {
      self.inner.revision()
    }

    fn get<'a>(
      &'a self, namespace: &'a StoreNamespace, key: &'a StoreKey,
    ) -> BoxFuture<'a, Result<Option<StoreValue>>> {
      self.inner.get(namespace, key)
    }

    fn scan<'a>(
      &'a self, namespace: &'a StoreNamespace, prefix: &'a [u8],
    ) -> BoxFuture<'a, Result<Box<dyn StoreScan + 'a>>> {
      self.inner.scan(namespace, prefix)
    }

    fn scan_from<'a>(
      &'a self, namespace: &'a StoreNamespace, prefix: &'a [u8], from: Option<&'a [u8]>,
    ) -> BoxFuture<'a, Result<Box<dyn StoreScan + 'a>>> {
      Box::pin(async move {
        let inner = self.inner.scan_from(namespace, prefix, from).await?;
        Ok(Box::new(CountingScan {
          inner,
          steps: Arc::clone(&self.steps),
        }) as Box<dyn StoreScan + 'a>)
      })
    }
  }

  /// The positioned-paging complexity contract: paging N entries at page
  /// size L over the reference backend's native positioned scans performs
  /// ~N + pages `next()` steps. The replay-per-page loop this guards
  /// against re-reads the namespace head every page (~N^2/2L ~ 50_600
  /// steps for N = 1000, L = 10).
  #[tokio::test]
  async fn positioned_paging_steps_once_per_entry_plus_one_probe_per_page() {
    const ENTRY_COUNT: usize = 1000;
    const PAGE_LIMIT: usize = 10;

    let storage = crate::storage::contract::ReferenceFactory::new(
      crate::storage::contract::required_capabilities(),
    )
    .open(StoreRequirements::metadata())
    .await
    .unwrap();
    let namespace = paging_namespace();
    let initial = storage.snapshot().await.unwrap();
    let operations = (0..ENTRY_COUNT)
      .map(|index| StoreOperation::Put {
        namespace: namespace.clone(),
        key: StoreKey::new(format!("{index:020}").into_bytes().into()),
        expected: StoreExpectation::Absent,
        value: StoreValue::new(format!("value-{index:020}").into_bytes().into()),
      })
      .collect();
    let transaction = StoreTransaction::new(
      TransactionId::parse(&format!("txn-{:021}", 1)).unwrap(),
      initial.revision().clone(),
      operations,
    )
    .unwrap();
    assert!(matches!(
      storage.commit(transaction).await.unwrap(),
      CommitOutcome::Committed(_)
    ));

    let steps = Arc::new(AtomicUsize::new(0));
    let counting = CountingSnapshot {
      inner: storage.snapshot().await.unwrap(),
      steps: Arc::clone(&steps),
    };
    let mut cursor: Option<Vec<u8>> = None;
    let mut pages = 0_usize;
    let mut items = 0_usize;
    loop {
      let paged: Paged<Vec<u8>> = scan_paged(
        &counting,
        &namespace,
        &[],
        cursor.as_deref(),
        PAGE_LIMIT,
        |_key, value| Ok(Some(value.to_vec())),
      )
      .await
      .unwrap();
      items += paged.items.len();
      pages += 1;
      let Some(next) = paged.next else {
        break;
      };
      cursor = Some(next);
    }
    assert_eq!(items, ENTRY_COUNT);
    assert_eq!(pages, ENTRY_COUNT / PAGE_LIMIT);

    // Every entry is read once plus one probe (and one final terminator)
    // per page; the bound absorbs the O(1)-per-page overhead without
    // ever admitting a per-page replay of the namespace head.
    let bound = ENTRY_COUNT + pages * (PAGE_LIMIT + 2);
    let steps = steps.load(Ordering::SeqCst);
    assert!(
      steps <= bound,
      "positioned paging took {steps} steps, bound is {bound}"
    );
  }
}
