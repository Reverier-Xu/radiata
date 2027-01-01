//! Paged reads and point views on the node's observed state: members,
//! resources, listeners, sessions, topology, trust, and observability.
//! Pure observation over the signed descriptor stores and the session
//! table. One deliberate nuance: a member query SCHEDULES the local
//! descriptor's lazy publication (single flight, off the supervisor's
//! select loop) and does not await it, so a slow descriptor commit can
//! never park the control plane behind a member read. The query answers
//! from committed state only:
//! the single kicking read on a node that never bound a listener may
//! not yet include the local node, while the scheduled publication
//! lands with its paired [`crate::MemberChanged`] event and revision
//! bump (the one-to-one promise lives in the ensure itself). Listener
//! transitions publish synchronously in the listen effect, so a read
//! after a bound listener still observes the local node
//! deterministically.

mod identity;
mod membership;
mod observability;
mod resource;
mod session;

pub use observability::ObservabilitySnapshot;

use super::recovery::{ExclusionCache, departed_exclusions};
use crate::{
  ExtensionRegistry, NodeId, Result, membership::MemberProjection, packet::STREAM_PATH_MAX_HOPS,
  provider::StoreSnapshot, session::stream::SessionTable, sync_common::alive_peers,
};

/// The runtime-collected inputs of one observability snapshot: one named
/// field per well-known counter tag.
#[derive(Default)]
pub(crate) struct ObservabilityCounts {
  pub(crate) sessions: usize,
  pub(crate) listeners: usize,
  pub(crate) background_tasks: usize,
  pub(crate) queued_session_messages: usize,
  pub(crate) queued_session_bytes: u64,
  pub(crate) open_routes: usize,
  pub(crate) pending_transactions: usize,
  pub(crate) storage_available: bool,
}

/// Sample sessions before the graph so a just-retired first hop cannot
/// survive on the strength of a cached advertisement alone.
pub(super) async fn member_projection(
  snapshot: Box<dyn StoreSnapshot>, local: &NodeId, sessions: &SessionTable,
  extensions: &ExtensionRegistry, cache: &ExclusionCache,
) -> Result<MemberProjection> {
  let departed = departed_exclusions(cache, snapshot.as_ref()).await?;
  let peers = alive_peers(sessions)?;
  let reachable = extensions.routing().graph().reachable_from(
    local,
    &peers,
    STREAM_PATH_MAX_HOPS as u32,
    &departed,
  )?;
  Ok(MemberProjection {
    snapshot,
    departed,
    reachable,
  })
}
