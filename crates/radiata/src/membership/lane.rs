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
  membership::{NODE_DESCRIPTOR_NAMESPACE, page, store, sync},
  paging::PAGE_MAX_ITEMS,
  provider::StoreSnapshot,
  reconcile::{
    lane::{Lane, LaneContext, LaneOutcome, LaneRows, decode_identified, scan_namespaces},
    wire::LaneId,
  },
  runtime::RuntimeClient,
  session::stream::{AuthorizationBoundary, SessionTable},
  storage::RowEnvelope,
};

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

  fn scan<'a>(&self, snapshot: &'a dyn StoreSnapshot) -> BoxFuture<'a, Result<LaneRows>> {
    Box::pin(async move {
      scan_namespaces(snapshot, &Self::NAMESPACES, |_key, value| {
        // The descriptor family stores the row envelope; the lane carries
        // the envelope's payload element, the canonical descriptor record
        // bytes.
        RowEnvelope::open(value)
          .ok()
          .filter(|payload| page::decode_descriptor(payload).is_ok())
      })
      .await
    })
  }

  fn apply<'a>(
    &self, lane: &'a LaneContext<'a>, rows: &'a LaneRows, _source: Option<&'a NodeId>,
    _runtime: Option<&'a RuntimeClient>, _sessions: &'a SessionTable,
    _authorization: &'a AuthorizationBoundary,
  ) -> BoxFuture<'a, Result<LaneOutcome>> {
    Box::pin(async move {
      let store = lane.identity.store();
      // Row-level fault tolerance, the scan side's corrupt-row policy:
      // one undecodable or misattributed row skips with a typed reason,
      // because a whole-batch error would wedge the derived-view repair
      // on the same poison row forever (the engines hold it, so the
      // engines hold it, so the fingerprints look converged while the
      // store never receives the good rows behind it). Store failures
      // below still propagate: they are real write faults, not corrupt
      // input. The refused list carries the rows in their original
      // wire shape, so the receive boundary can keep them out of the
      // engines.
      let (decoded, mut refused) =
        decode_identified(rows, "descriptor", page::decode_descriptor, |descriptor| {
          descriptor.node().as_str().as_bytes()
        });
      // Decide repeated nodes before chunking, retaining first-seen node
      // order for the winners and original wire rows for refusals.
      let (winner_rows, loser_rows) =
        store::contest_descriptors(decoded.iter().map(|(_, descriptor)| descriptor));
      for index in loser_rows {
        refused.push(rows[decoded[index].0].clone());
      }
      for chunk in winner_rows.chunks(PAGE_MAX_ITEMS) {
        let page = page::MembershipPage::new(
          chunk
            .iter()
            .map(|index| decoded[*index].1.clone())
            .collect(),
        )?;
        let (installed, skipped) =
          store::apply_descriptor_batch(store, lane.entropy.as_ref(), &page).await?;
        for index in chunk {
          let (row, descriptor) = &decoded[*index];
          if skipped.contains(descriptor.node()) {
            refused.push(rows[*row].clone());
          } else if installed.contains(descriptor.node()) {
            // The audit event is the propagation path proof: a
            // descriptor exists on this peer only because these rows
            // carried it.
            descriptor_installed(descriptor.node().as_str(), descriptor.revision());
            sync::member_changed(lane.events, lane.revision, descriptor.node().clone());
          }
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
