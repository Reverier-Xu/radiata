//! The trust lane's reconciliation policy: the identity-binding
//! namespace, its row projection, and its per-record adoption apply.
//!
//! The lane carries one row per issuer binding, keyed by the node id. The
//! durable store is authoritative: a binding collected with a terminal
//! record must not be restored from an engine cache. Uncommitted rows stay
//! out of local fingerprints so a later exchange can deliver them again.

use crate::{
  ErrorKind, NodeId, Result,
  api::BoxFuture,
  identity::{
    records::{self, IDENTITY_BINDING_NAMESPACE},
    trust::store as trust_store,
  },
  provider::StoreSnapshot,
  reconcile::{
    lane::{Lane, LaneContext, LaneOutcome, LaneRows, decode_identified, scan_namespaces},
    wire::LaneId,
  },
  runtime::RuntimeClient,
  session::stream::{AuthorizationBoundary, SessionTable},
  storage::RowEnvelope,
};

/// The issuer-trust lane.
#[derive(Debug)]
pub(crate) struct TrustLane;

impl TrustLane {
  /// The lane's store namespaces: the lane<->namespace map (the lane
  /// registry projects it).
  pub(crate) const NAMESPACES: [&str; 1] = [IDENTITY_BINDING_NAMESPACE];

  /// The lane's immutable wire code: the frozen reconcile-wire v1 contract
  /// the registry's wire projections read.
  pub(crate) const CODE: u8 = 2;
}

impl Lane for TrustLane {
  fn id(&self) -> LaneId {
    LaneId::Trust
  }

  fn store_authoritative(&self) -> bool {
    true
  }

  fn scan<'a>(&self, snapshot: &'a dyn StoreSnapshot) -> BoxFuture<'a, Result<LaneRows>> {
    Box::pin(async move {
      scan_namespaces(snapshot, &Self::NAMESPACES, |_key, value| {
        // The binding family stores the row envelope; the lane carries the
        // envelope's payload element, the canonical binding record bytes.
        RowEnvelope::open(value)
          .ok()
          .filter(|payload| records::IdentityBinding::decode(payload).is_ok())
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
      let (decoded, mut refused) = decode_identified(
        rows,
        "binding",
        records::IdentityBinding::decode,
        |binding| binding.node().as_str().as_bytes(),
      );
      for (binding_row, binding) in &decoded {
        // Contention or refusal of one row must not block the rest of
        // the batch. A provider fault still propagates to the caller.
        if let Err(error) = trust_store::adopt_binding(
          store,
          lane.entropy.as_ref(),
          binding.node(),
          binding.public_key(),
        )
        .await
        {
          if matches!(
            error.kind(),
            ErrorKind::Conflict | ErrorKind::NotReady | ErrorKind::Revoked | ErrorKind::NotTrusted
          ) {
            tracing::warn!(
              node = %binding.node(),
              kind = ?error.kind(),
              "reconcile binding row refused by policy; skipping"
            );
            refused.push(rows[*binding_row].clone());
            continue;
          }
          return Err(error);
        }
      }
      Ok(LaneOutcome { refused })
    })
  }
}
