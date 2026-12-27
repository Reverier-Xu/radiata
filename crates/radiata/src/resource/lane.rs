//! The resources lane's reconciliation policy: the resource-record
//! namespace, its row projection, its retention-reclaimed evidence, and
//! its page-batch apply.
//!
//! The lane carries one row per resource record, keyed by the resource
//! name. A row is trusted through the authenticated session that delivered
//! it (the register's own stance), so no writer descriptor is resolved and
//! no row is deferred behind one. The register decides before engine
//! admission: its scan reflects both age and capacity evictions. On the
//! wire, only expired deletions for absent keys are filtered, so a fresh
//! deletion stays legitimate evidence on a node that never held the key.

use std::sync::Arc;

use crate::{
  NodeId, ResourceChanged, ResourceLabels, ResourceOrigin, Result, StoreKey,
  api::BoxFuture,
  audit::resource_pass_settled,
  paging::PAGE_MAX_ITEMS,
  provider::StoreSnapshot,
  reconcile::{
    lane::{
      Lane, LaneContext, LaneOutcome, LaneRows, SweptBasis, decode_identified, scan_namespaces,
    },
    wire::LaneId,
  },
  resource::{ResourceRecord, page, retention::reclaimed, store},
  runtime::RuntimeClient,
  session::stream::{AuthorizationBoundary, SessionTable},
  storage::RowEnvelope,
};

/// The resource-metadata lane.
#[derive(Debug)]
pub(crate) struct ResourcesLane;

impl ResourcesLane {
  /// The lane's store namespaces: the lane<->namespace map (the lane
  /// registry projects it).
  pub(crate) const NAMESPACES: [&str; 1] = [store::RESOURCE_RECORD_NAMESPACE];

  /// The lane's immutable wire code: the frozen reconcile-wire v1 contract
  /// the registry's wire projections read.
  pub(crate) const CODE: u8 = 3;
}

impl Lane for ResourcesLane {
  fn id(&self) -> LaneId {
    LaneId::Resources
  }

  fn scan<'a>(&self, snapshot: &'a dyn StoreSnapshot) -> BoxFuture<'a, Result<LaneRows>> {
    Box::pin(async move {
      scan_namespaces(snapshot, &Self::NAMESPACES, |_key, value| {
        // The resource register stores the row envelope; the lane carries
        // the envelope's payload element, the canonical record bytes.
        RowEnvelope::open(value)
          .ok()
          .filter(|payload| ResourceRecord::decode(payload).is_ok())
      })
      .await
    })
  }

  fn store_authoritative(&self) -> bool {
    // A successful page commit decides every key. Even a live row can
    // be obsolete if a newer removal won and was then swept between scans.
    true
  }

  fn receive<'a>(
    &self, lane: &'a LaneContext<'a>, basis: &'a SweptBasis, rows: &'a mut LaneRows,
  ) -> BoxFuture<'a, Result<()>> {
    Box::pin(async move {
      // Unlike the local derived view, a peer may know a deletion we
      // have never seen. Key absence alone cannot reject it.
      let store = lane.identity.store();
      let namespace = store::namespace()?;
      let snapshot = store.snapshot().await?;
      let mut retained = LaneRows::with_capacity(rows.len());
      for (key, content) in rows.drain(..) {
        let key_present = snapshot
          .get(&namespace, &StoreKey::new(Arc::from(key.clone())))
          .await?
          .is_some();
        if !reclaimed(
          key_present,
          &content,
          basis.swept_at,
          basis.removal_retention,
        ) {
          retained.push((key, content));
        }
      }
      *rows = retained;
      Ok(())
    })
  }

  fn apply<'a>(
    &self, lane: &'a LaneContext<'a>, rows: &'a LaneRows, _source: Option<&'a NodeId>,
    _runtime: Option<&'a RuntimeClient>, _sessions: &'a SessionTable,
    _authorization: &'a AuthorizationBoundary,
  ) -> BoxFuture<'a, Result<LaneOutcome>> {
    Box::pin(async move {
      let store = lane.identity.store();
      // The same row-level policy as the descriptors lane: a corrupt or
      // misattributed record row skips, and the page apply's store
      // faults propagate.
      let (decoded, mut refused) =
        decode_identified(rows, "resource", ResourceRecord::decode, |record| {
          record.name().as_str().as_bytes()
        });
      for chunk in decoded.chunks(PAGE_MAX_ITEMS) {
        let records = chunk.iter().map(|(_, record)| record.clone()).collect();
        let page = page::ResourcePage::new(records, None)?;
        let outcome = page::sync::apply_page(store, lane.entropy.as_ref(), &page).await?;
        // Only installed winners are news. The store scan already owns
        // duplicates, and a losing tuple must not propagate as a winner.
        for (index, record) in chunk {
          if !outcome.installed.contains(record) {
            refused.push(rows[*index].clone());
          }
        }
        tracing::debug!(
          applied = outcome.installed.len(),
          "reconcile resource rows applied"
        );
        // Each committed record is a peer-converged resource change:
        // report it through the same event local writes emit, tagged
        // `Remote` so a hook can tell the two apart. The removal flag
        // follows the winning record.
        for record in &outcome.installed {
          lane.events.emit(ResourceChanged::new(
            record.name().clone(),
            ResourceLabels::from_record(record),
            ResourceOrigin::Remote,
            record.removed(),
          ));
        }
      }
      Ok(LaneOutcome { refused })
    })
  }

  fn pass_settled(&self, peer: &NodeId) {
    // The resources lane's quiet-pass audit event: the SLO harness
    // asserts its presence as the resource plane's settled-pass proof. It
    // fires only on observed agreement, so the event means a settled
    // whole lane, never a bare dispatch.
    resource_pass_settled(peer.as_str(), false);
  }
}
