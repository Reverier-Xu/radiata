//! Selector-driven paged resource selection.
//!
//! Selection evaluates a bounded [`Selector`] against each winner's full
//! label space — the reserved type and URI labels plus the custom labels —
//! and streams the matching catalog in canonical name order through the
//! store's ordered scans. Pages are bounded and cursor-continued, so a
//! population-sized catalog never materializes as one allocation. A record
//! whose current winner is a removal reads as absent: removal evidence
//! stays internal.

use super::{RESERVED_TYPE_LABEL_KEY, RESERVED_URI_LABEL_KEY, ResourceRecordV1};
use crate::{
  LabelKey, PageCursor, QualifiedTag, ResourceLabels, ResourcePage, ResourceVersion, ResourceView,
  Result, Selector,
  paging::{MAX_VIEW_PAGE_ITEMS, finish_page, scan_paged},
  storage::MetadataStore,
};

/// The accessor resolving one reserved label to its record field.
type ReservedLabelAccessor = fn(&ResourceRecordV1) -> &str;

/// The reserved labels and the record field each resolves to. A reserved
/// label is data here, so adding one never touches the lookup.
const RESERVED_LABELS: [(&str, ReservedLabelAccessor); 2] = [
  (RESERVED_TYPE_LABEL_KEY, resource_type_label),
  (RESERVED_URI_LABEL_KEY, resource_uri_label),
];

fn resource_type_label(record: &ResourceRecordV1) -> &str {
  record.resource_type().as_str()
}

fn resource_uri_label(record: &ResourceRecordV1) -> &str {
  record.resource_uri().as_str()
}

/// Whether `record`'s full label space satisfies `selector`: the reserved
/// type/URI labels resolve to the record's reserved fields and every other
/// key resolves against the custom labels.
pub(crate) fn record_matches(record: &ResourceRecordV1, selector: &Selector) -> bool {
  fn lookup<'a>(record: &'a ResourceRecordV1) -> impl Fn(&QualifiedTag) -> Option<&'a str> {
    move |tag| {
      RESERVED_LABELS
        .iter()
        .find(|(key, _)| *key == tag.as_str())
        .map(|(_, accessor)| accessor(record))
        .or_else(|| {
          LabelKey::from_label_tag(tag)
            .and_then(|key| record.labels().get(&key))
            .map(|value| value.as_str())
        })
    }
  }
  selector.matches_with(lookup(record))
}

/// Whether one record's public label view satisfies `selector`: the
/// same reserved-aware resolution as [`record_matches`] — the reserved
/// type/URI labels resolve to their fields, every other key to the
/// custom labels — over a [`ResourceLabels`] projection already in hand
/// (the resource-change event's labels).
pub(crate) fn labels_match(labels: &ResourceLabels, selector: &Selector) -> bool {
  fn lookup<'a>(labels: &'a ResourceLabels) -> impl Fn(&QualifiedTag) -> Option<&'a str> {
    move |tag| {
      if tag.as_str() == RESERVED_TYPE_LABEL_KEY {
        Some(labels.resource_type().as_str())
      } else if tag.as_str() == RESERVED_URI_LABEL_KEY {
        Some(labels.uri().as_str())
      } else {
        LabelKey::from_label_tag(tag)
          .and_then(|key| labels.custom_labels().get(&key))
          .map(|value| value.as_str())
      }
    }
  }
  selector.matches_with(lookup(labels))
}

/// The public view of one live winner record.
pub(crate) fn resource_view(record: &ResourceRecordV1) -> ResourceView {
  ResourceView::new(
    record.name().clone(),
    ResourceLabels::from_record(record),
    ResourceVersion::from_record(record),
  )
}

/// Pages the live resource winners matching `selector` in canonical name
/// order: deterministic unsigned-byte key order, bounded
/// pages, cursor continuation, and no whole-population output.
pub(crate) async fn select_page_ctx(
  store: &MetadataStore, selector: &Selector, cursor: Option<&PageCursor>, limit: usize,
) -> Result<ResourcePage> {
  let limit = limit.clamp(1, MAX_VIEW_PAGE_ITEMS);
  let namespace = super::store::namespace()?;
  let snapshot = store.snapshot().await?;
  let paged = scan_paged(
    snapshot.as_ref(),
    &namespace,
    &[],
    cursor.map(|cursor| cursor.as_bytes()),
    limit,
    |_key, bytes| {
      let Ok(record) = super::store::decode_stored_row(bytes) else {
        return Ok(None);
      };
      if record.removed() || !record_matches(&record, selector) {
        return Ok(None);
      }
      Ok(Some(resource_view(&record)))
    },
  )
  .await?;
  finish_page(paged, ResourcePage::new)
}

#[cfg(test)]
mod tests {
  use std::{collections::BTreeSet, sync::Arc, time::Duration};

  use super::{super::store, select_page_ctx};
  use crate::{
    LabelKey, LabelSet, LabelValue, NodeId, ResourceName, ResourceUri, Selector,
    api::SystemEntropy, provider::StorageFactory, storage::MetadataStore,
  };

  fn writer() -> NodeId {
    NodeId::parse("node-000000000000000000041").unwrap()
  }

  fn other_writer() -> NodeId {
    NodeId::parse("node-000000000000000000042").unwrap()
  }

  fn name(seed: u8) -> ResourceName {
    ResourceName::parse(&format!("radiata.woooo.tech/resources/sel-{seed:03}")).unwrap()
  }

  /// One record with a distinguishable reserved type, URI, and
  /// custom label per seed.
  #[allow(clippy::too_many_arguments)]
  fn record(
    seed: u8, timestamp_millis: i64, writer: &NodeId, removal_rank: u64, removed: bool,
  ) -> super::ResourceRecordV1 {
    let labels = LabelSet::new()
      .insert(
        LabelKey::parse("example.org/labels/lane").unwrap(),
        LabelValue::parse(if seed.is_multiple_of(2) {
          "even"
        } else {
          "odd"
        })
        .unwrap(),
      )
      .unwrap();
    super::ResourceRecordV1::new(
      name(seed),
      LabelValue::parse(if seed.is_multiple_of(2) {
        "document"
      } else {
        "blob"
      })
      .unwrap(),
      ResourceUri::parse(&format!("file:///sel/{seed:03}")).unwrap(),
      labels,
      timestamp_millis,
      writer.clone(),
      removal_rank,
      removed,
    )
    .unwrap()
  }

  async fn open_store() -> MetadataStore {
    let factory: Arc<dyn StorageFactory> =
      Arc::new(crate::storage::contract::ReferenceFactory::new(
        crate::storage::contract::required_capabilities(),
      ));
    MetadataStore::open(&factory, Duration::from_secs(10))
      .await
      .unwrap()
  }

  async fn install(store: &MetadataStore, record: &super::ResourceRecordV1) {
    match store::commit_record_ctx(store, &SystemEntropy, record)
      .await
      .unwrap()
    {
      store::ResourceCommitOutcome::Installed(_) | store::ResourceCommitOutcome::Superseded(_) => {}
      other => panic!("seed record must commit deterministically, got {other:?}"),
    }
  }

  /// Every selected name across the full cursor walk.
  async fn select_all(store: &MetadataStore, selector: &Selector, limit: usize) -> Vec<String> {
    let mut names = Vec::new();
    let mut cursor = None;
    loop {
      let page = select_page_ctx(store, selector, cursor.as_ref(), limit)
        .await
        .unwrap();
      names.extend(
        page
          .items()
          .iter()
          .map(|view| view.name().as_str().to_owned()),
      );
      match page.next() {
        Some(next) => cursor = Some(next.clone()),
        None => break,
      }
    }
    names
  }

  /// Selection evaluates the reserved type/URI labels and the custom
  /// labels through every grammar operator against stored records.
  #[tokio::test]
  async fn selection_matches_reserved_and_custom_labels() {
    let store = open_store().await;
    for seed in 1..=4_u8 {
      install(&store, &record(seed, 1_000, &writer(), 0, false)).await;
    }

    let cases: [(&str, &[u8]); 7] = [
      // Reserved type equality / inequality / set / non-set.
      ("radiata.woooo.tech/resources/type=document", &[2, 4]),
      ("radiata.woooo.tech/resources/type!=document", &[1, 3]),
      (
        "radiata.woooo.tech/resources/type in (blob,document)",
        &[1, 2, 3, 4],
      ),
      ("radiata.woooo.tech/resources/type notin (blob)", &[2, 4]),
      // Reserved URI equality and non-existence of a custom key.
      ("radiata.woooo.tech/resources/uri=file:///sel/001", &[1]),
      // Custom label operators, including absence semantics.
      (
        "example.org/labels/lane=odd !radiata.woooo.tech/labels/zone",
        &[1, 3],
      ),
      ("example.org/labels/lane notin (odd)", &[2, 4]),
    ];
    for (selector_text, expected_seeds) in cases {
      let selector = Selector::parse(selector_text).unwrap();
      let selected = select_all(&store, &selector, 64).await;
      let expected: Vec<String> = expected_seeds
        .iter()
        .map(|seed| name(*seed).as_str().to_owned())
        .collect();
      assert_eq!(selected, expected, "selector {selector_text:?}");
    }
  }

  /// Pages are bounded and cursor-complete: no page exceeds the limit,
  /// the limit clamps to the public view bound, and the walk covers the
  /// catalog exactly once in canonical name order without a
  /// whole-population output.
  #[tokio::test]
  async fn selection_pages_are_bounded_and_cursor_complete() {
    let store = open_store().await;
    for seed in 1..=70_u8 {
      install(&store, &record(seed, 1_000, &writer(), 0, false)).await;
    }
    let all = Selector::parse("radiata.woooo.tech/resources/type").unwrap();

    // Requesting more than the view bound clamps to it: one 64-item page
    // plus one 6-item page.
    let first = select_page_ctx(&store, &all, None, 1_000).await.unwrap();
    assert_eq!(first.items().len(), crate::paging::MAX_VIEW_PAGE_ITEMS);
    let second = select_page_ctx(&store, &all, first.next(), 1_000)
      .await
      .unwrap();
    assert_eq!(second.items().len(), 6);
    assert!(second.next().is_none());

    // A limit-3 walk covers the catalog exactly once, in canonical order.
    let walked = select_all(&store, &all, 3).await;
    assert_eq!(walked.len(), 70);
    let unique: BTreeSet<&String> = walked.iter().collect();
    assert_eq!(unique.len(), 70, "no page repeats or skips an entry");
    let mut sorted = walked.clone();
    sorted.sort();
    assert_eq!(walked, sorted, "selection order is canonical name order");
  }

  /// A winner that is a removal reads as absent; a losing removal
  /// never hides the live winner.
  #[tokio::test]
  async fn removed_winners_read_as_absent() {
    let store = open_store().await;
    install(&store, &record(1, 1_000, &writer(), 0, false)).await;
    // A removal with a greater tuple wins and hides the resource.
    install(&store, &record(1, 2_000, &writer(), 1, true)).await;
    // A removal with a losing tuple leaves the live record observable.
    install(&store, &record(2, 1_000, &writer(), 0, false)).await;
    install(&store, &record(2, 500, &writer(), 1, true)).await;

    let all = Selector::parse("radiata.woooo.tech/resources/type").unwrap();
    let walked = select_all(&store, &all, 64).await;
    assert_eq!(walked, [name(2).as_str().to_owned()]);
  }

  /// After concurrent label writes converge through ordinary pages, both
  /// members return the same deterministically ordered names for every
  /// selector; neither side's stale local observation is authoritative.
  #[tokio::test]
  async fn converged_members_return_identical_ordered_selections() {
    let store_a = open_store().await;
    let store_b = open_store().await;

    // Concurrent writers publish overlapping names with competing tuples.
    for seed in 1..=6_u8 {
      install(&store_a, &record(seed, 1_000, &writer(), 0, false)).await;
      install(&store_b, &record(seed, 2_000, &other_writer(), 0, false)).await;
    }

    // Converge through the same emit/apply path the anti-entropy driver
    // uses, until neither side applies any change (shared test walk).
    let applied_total = super::super::test_support::converge_pair(&store_a, &store_b).await;
    assert!(
      applied_total > 0,
      "convergence must apply at least one page"
    );

    for (selector_text, expected_count) in [
      ("radiata.woooo.tech/resources/type", 6),
      ("radiata.woooo.tech/resources/type=document", 3),
      ("example.org/labels/lane in (even,odd)", 6),
      (
        "example.org/labels/lane=odd !radiata.woooo.tech/labels/zone",
        3,
      ),
      ("radiata.woooo.tech/resources/uri!=file:///sel/003", 5),
    ] {
      let selector = Selector::parse(selector_text).unwrap();
      let names_a = select_all(&store_a, &selector, 2).await;
      let names_b = select_all(&store_b, &selector, 3).await;
      assert_eq!(
        names_a, names_b,
        "selector {selector_text:?} must converge to one ordered answer"
      );
      assert_eq!(names_a.len(), expected_count, "selector {selector_text:?}");
      let mut sorted = names_a.clone();
      sorted.sort();
      assert_eq!(names_a, sorted, "selector {selector_text:?} order");
    }
  }
}
