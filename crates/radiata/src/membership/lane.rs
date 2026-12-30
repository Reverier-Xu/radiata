//! The descriptors lane's reconciliation policy: the member-descriptor
//! namespace, its row projection, and its page-batch apply.
//!
//! The lane carries one row per member descriptor, keyed by the node id.
//! Rows are trusted through the authenticated session that delivered them
//! (the register's own stance), so the apply is the register's page batch
//! with its page-order contest; every row it refuses is decided evidence
//! the receive boundary keeps out of the engines.

use crate::{
  NodeId, Result,
  api::BoxFuture,
  audit::{descriptor_installed, membership_page_emitted},
  identity::{cleanup::latest_checkpoint_millis_in, leave::left_nodes_through},
  membership::{NODE_DESCRIPTOR_NAMESPACE, page, store, sync},
  paging::PAGE_MAX_ITEMS,
  provider::StoreSnapshot,
  reconcile::{
    lane::{Lane, LaneContext, LaneOutcome, LaneRows, decode_identified, scan_namespaces},
    wire::{LaneId, MAX_ROWS_PER_MESSAGE},
  },
  runtime::RuntimeClient,
  session::stream::SessionTable,
  storage::RowEnvelope,
};

/// Bindings and descriptors have no removal timestamp of their own.
/// Scope their reconciliation keys to the checkpoint of the source
/// snapshot: node text followed, after the first checkpoint, by the
/// eight-byte big-endian watermark. Delayed replies retain their old
/// keys. A peer that has advanced but not yet swept must already omit
/// covered departures, or it would reintroduce them under the new keys.
pub(crate) async fn scan_members(
  snapshot: &dyn StoreSnapshot, namespaces: &'static [&'static str],
  owner: impl Fn(&[u8]) -> Option<NodeId>,
) -> Result<LaneRows> {
  let checkpoint = latest_checkpoint_millis_in(snapshot).await?;
  let covered = match checkpoint {
    Some(stamp) => left_nodes_through(snapshot, stamp).await?,
    None => Default::default(),
  };
  let mut rows = scan_namespaces(snapshot, namespaces, |key, value| {
    let payload = RowEnvelope::open(value).ok()?;
    let node = owner(&payload)?;
    (node.as_str().as_bytes() == key && !covered.contains(&node)).then_some(payload)
  })
  .await?;
  if let Some(stamp) = checkpoint {
    for (key, _) in &mut rows {
      key.extend_from_slice(&stamp.to_be_bytes());
    }
  }
  Ok(rows)
}

/// Compare against the receiving epoch under the install's writer permit.
/// Across epochs the independent checkpoint lane converges first, then
/// the next membership exchange supplies the current projection.
pub(crate) fn matches_member(key: &[u8], node: &NodeId, checkpoint: Option<i64>) -> bool {
  let Some(suffix) = key.strip_prefix(node.as_str().as_bytes()) else {
    return false;
  };
  match checkpoint {
    None => suffix.is_empty(),
    Some(stamp) => suffix == stamp.to_be_bytes(),
  }
}

/// The member-descriptor lane.
#[derive(Debug)]
pub(crate) struct DescriptorsLane;

impl DescriptorsLane {
  /// The lane's store namespaces: the lane<->namespace map (the lane
  /// registry projects it).
  pub(crate) const NAMESPACES: [&str; 1] = [NODE_DESCRIPTOR_NAMESPACE];

  /// The lane's immutable wire code: the frozen reconcile-wire v1 contract
  /// the registry's wire projections read.
  pub(crate) const CODE: u8 = 1;
}

impl Lane for DescriptorsLane {
  fn id(&self) -> LaneId {
    LaneId::Descriptors
  }

  // Checkpoint collection can retire the descriptor with its terminal
  // record. Never recreate it from a peer's cached fingerprint rows.
  fn store_authoritative(&self) -> bool {
    true
  }

  fn scan<'a>(&self, snapshot: &'a dyn StoreSnapshot) -> BoxFuture<'a, Result<LaneRows>> {
    Box::pin(async move {
      scan_members(snapshot, &Self::NAMESPACES, |payload| {
        Some(page::decode_descriptor(payload).ok()?.node().clone())
      })
      .await
    })
  }

  fn apply<'a>(
    &self, lane: &'a LaneContext<'a>, rows: &'a LaneRows, _source: Option<&'a NodeId>,
    _runtime: Option<&'a RuntimeClient>, _sessions: &'a SessionTable,
  ) -> BoxFuture<'a, Result<LaneOutcome>> {
    Box::pin(async move {
      let store = lane.identity.store();
      // Row-level fault tolerance, the scan side's corrupt-row policy:
      // one undecodable or misattributed row skips with a typed reason,
      // so a bad row cannot prevent good rows from landing. Store
      // failures propagate to keep uncommitted rows out of the engine
      // until a subsequent exchange. The refused list carries the original
      // wire shape, so the receive boundary can keep them out of the
      // engines.
      let permit = store.write_permit().await?;
      let checkpoint = crate::identity::cleanup::latest_checkpoint_millis(store).await?;
      let (decoded, mut refused) = decode_identified(
        rows,
        "descriptor",
        page::decode_descriptor,
        |descriptor, key| matches_member(key, descriptor.node(), checkpoint),
      );
      // A wire message fits one page. Keep competing keys together so
      // the write snapshot decides both the winner and its admission.
      const { assert!(MAX_ROWS_PER_MESSAGE <= PAGE_MAX_ITEMS) };
      if !decoded.is_empty() {
        let (positions, descriptors): (Vec<_>, Vec<_>) = decoded.into_iter().unzip();
        let (installed, skipped) =
          store::apply_descriptor_batch_under(&permit, store, lane.entropy.as_ref(), &descriptors)
            .await?;
        drop(permit);
        for index in skipped {
          refused.push(rows[positions[index]].clone());
        }
        for index in installed {
          let descriptor = &descriptors[index];
          descriptor_installed(descriptor.node().as_str(), descriptor.revision());
          sync::member_changed(lane.events, lane.revision, descriptor.node().clone());
        }
      }
      Ok(LaneOutcome { refused })
    })
  }

  fn rows_emitted(&self, rows: usize) {
    // The redundancy ledger's sent side: the audit stream's
    // rows-to-installed ratio is the reconcile plane's equivalent of the
    // page counter it replaces. The eager-delta piggyback is payload
    // crossing a session, so it counts exactly like a ROWS message.
    membership_page_emitted(rows);
  }
}
