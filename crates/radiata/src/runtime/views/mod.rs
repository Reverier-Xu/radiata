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

use std::collections::BTreeSet;

pub use observability::ObservabilitySnapshot;

use crate::{Error, NodeId, Result, session::stream::SessionTable};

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
  pub(crate) trace_records: usize,
  pub(crate) trace_records_dropped: usize,
  pub(crate) pending_transactions: usize,
  pub(crate) storage_available: bool,
}

/// The connected-peer set of one view read: a session whose reader loop
/// ended (`alive == false`, entry not yet removed) is not a connected
/// peer. The exact member lookup, the member page, and the session page
/// all read connectivity through this one filter so they cannot
/// disagree about the same session table.
fn connected_peers(sessions: &SessionTable) -> Result<BTreeSet<NodeId>> {
  Ok(
    sessions
      .lock()
      .map_err(|_| Error::poisoned("session table"))?
      .iter()
      .filter(|(_, entry)| entry.alive())
      .map(|(peer, _)| peer.clone())
      .collect(),
  )
}
