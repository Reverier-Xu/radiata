//! Authenticated session driver and keep-alive.
//!
//! Crate-private: the supervisor owns listener/session tasks and drives the
//! handshake state machine over the framed transport through this module.
//! Nothing here crosses the crate boundary.

mod driver;
mod inbound;
mod liveness;
pub(crate) mod pending;
mod queue;
pub(crate) mod stream;

use crate::{
  Digest, Endpoint, FeatureTag, NodeId, PageCursor, Result, TaskOutput,
  identity::id::{Id, IdFamily, IdGenerator, Sealed},
  task::output::{decode, decode_field, encode},
  view::page_view,
};

pub struct SessionFamily;
impl Sealed for SessionFamily {}
impl IdFamily for SessionFamily {
  const GENERATOR: IdGenerator = IdGenerator::new("SessionId", "session", "session id");
}
pub type SessionId = Id<SessionFamily>;

crate::task::declare_core_tasks! {
  CONNECT, TASK_CONNECT_TAG, "radiata.woooo.tech/tasks/connect", Network, false, Network, PeerDial;
  DISCONNECT, TASK_DISCONNECT_TAG, "radiata.woooo.tech/tasks/disconnect", Local, false, Once, Peer;
}

/// One session-scoped selected feature: the negotiated tag and its exact
/// definition digest from the authenticated intersection.
/// The pair is session metadata: it disappears with the session and never
/// becomes a node-wide authorization claim.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SessionFeatureView {
  feature: FeatureTag,
  definition_digest: Digest,
}

impl SessionFeatureView {
  pub fn feature(&self) -> &FeatureTag {
    &self.feature
  }

  pub fn definition_digest(&self) -> &Digest {
    &self.definition_digest
  }

  pub(crate) const fn new(feature: FeatureTag, definition_digest: Digest) -> Self {
    Self {
      feature,
      definition_digest,
    }
  }
}

/// One live authenticated session's public observation: its
/// server-allocated id, the per-peer replacement generation, the peer, the
/// attachment endpoint (the dial target for outbound sessions, the
/// accepting listener for inbound ones), and the session-scoped feature
/// intersection.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SessionView {
  id: SessionId,
  generation: u64,
  peer: NodeId,
  endpoint: Endpoint,
  selected_features: Vec<SessionFeatureView>,
}

impl SessionView {
  pub fn id(&self) -> &SessionId {
    &self.id
  }

  pub fn generation(&self) -> u64 {
    self.generation
  }

  pub fn peer(&self) -> &NodeId {
    &self.peer
  }

  pub fn endpoint(&self) -> &Endpoint {
    &self.endpoint
  }

  pub fn selected_features(&self) -> &[SessionFeatureView] {
    &self.selected_features
  }

  pub(crate) fn new(
    id: SessionId, generation: u64, peer: NodeId, endpoint: Endpoint,
    selected_features: Vec<SessionFeatureView>,
  ) -> Self {
    Self {
      id,
      generation,
      peer,
      endpoint,
      selected_features,
    }
  }
}

page_view!(
  /// One bounded page of session observations.
  SessionPage,
  SessionView
);

/// The connect result: the authenticated peer, as its canonical text.
pub(crate) fn encode_connect(peer: &NodeId) -> Result<TaskOutput> {
  let text = peer.as_str();
  encode(&text)
}

pub(crate) fn decode_connect(bytes: &[u8]) -> Result<NodeId> {
  let peer: String = decode(bytes)?;
  decode_field(NodeId::parse(&peer))
}

/// One authenticated session to the peer was established, replaced, or
/// retired. Transient: subscribers re-read the session page
/// for the current set.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SessionChanged {
  peer: crate::NodeId,
}

impl SessionChanged {
  pub fn peer(&self) -> &crate::NodeId {
    &self.peer
  }

  pub(crate) const fn new(peer: crate::NodeId) -> Self {
    Self { peer }
  }
}

impl crate::operation::private::Sealed for SessionChanged {}

impl crate::operation::Event for SessionChanged {}

pub(crate) use driver::{EstablishedSession, SessionDriver};
pub(crate) use inbound::{DeliveryLeg, LocalLeg};

// The connection frame rules live in the protocol domain; re-exported for
// the session test harness.
#[cfg(test)]
pub(crate) use crate::protocol::wire::connection_frame_rules;

#[cfg(test)]
mod tests;
