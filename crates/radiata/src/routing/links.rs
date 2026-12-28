//! Link-state advertisements travel only over negotiated direct sessions.
//! They never depend on finding a multi-hop route, reserve an admission
//! slot, enter the resource catalog or take part in durable reconciliation.

use minicbor::{Decode, Encode};

use super::graph::{Links, MAX_NEIGHBORS, TopologyGraph};
use crate::{
  Error, FeatureTag, NodeId, Result,
  packet::STREAM_PATH_MAX_HOPS,
  protocol::{
    CONTROL_CBOR_LIMITS, decode_canonical_strict, encode_canonical, feature::LINK_STATE,
    wire::PacketKind,
  },
  session::stream::{SessionFrame, SessionTable},
};

#[derive(Encode, Decode)]
#[cbor(array)]
struct Announcement {
  #[n(0)]
  owner: String,
  #[n(1)]
  revision: i64,
  #[n(2)]
  remaining: u8,
  #[n(3)]
  neighbors: Vec<(String, u16)>,
}

impl Links {
  fn encode(&self) -> Result<Vec<u8>> {
    encode_canonical(
      &Announcement {
        owner: self.owner.to_string(),
        revision: self.revision,
        remaining: self.remaining,
        neighbors: self
          .neighbors
          .iter()
          .map(|(id, cost)| (id.to_string(), *cost))
          .collect(),
      },
      CONTROL_CBOR_LIMITS,
    )
  }

  fn decode(bytes: &[u8]) -> Result<Self> {
    let wire: Announcement = decode_canonical_strict(bytes, CONTROL_CBOR_LIMITS, "link state")?;
    if wire.neighbors.len() > MAX_NEIGHBORS
      || !(1..=STREAM_PATH_MAX_HOPS).contains(&usize::from(wire.remaining))
    {
      return Err(Error::invalid_input("link state limits"));
    }
    let owner = NodeId::parse(&wire.owner)?;
    let mut neighbors = Vec::with_capacity(wire.neighbors.len());
    for (id, cost) in wire.neighbors {
      let id = NodeId::parse(&id)?;
      if id == owner || cost == 0 || neighbors.last().is_some_and(|(last, _)| last >= &id) {
        return Err(Error::invalid_input("link state neighbor"));
      }
      neighbors.push((id, cost));
    }
    Ok(Self {
      owner,
      revision: wire.revision,
      remaining: wire.remaining,
      neighbors: neighbors.into(),
    })
  }
}

pub(crate) fn negotiated(features: &[FeatureTag]) -> bool {
  features
    .iter()
    .any(|feature| feature.as_str() == LINK_STATE)
}

impl TopologyGraph {
  pub(crate) fn receive(&self, local: &NodeId, peer: &NodeId, bytes: &[u8]) -> Result<()> {
    let links = Links::decode(bytes)?;
    // Only the originating session can inject a fresh, full-radius report.
    if usize::from(links.remaining) == STREAM_PATH_MAX_HOPS && &links.owner != peer {
      return Err(Error::invalid_input("link state origin"));
    }
    self.learn(local, peer, links)
  }

  pub(crate) fn publish(&self, local: &NodeId, sessions: &SessionTable) -> Result<()> {
    // Snapshot only the required fields and release the session lock before
    // acquiring the graph lock, encoding or touching a peer's queue.
    let mut neighbors = Vec::new();
    let mut targets = Vec::new();
    {
      let sessions = sessions
        .lock()
        .map_err(|_| Error::poisoned("session table"))?;
      for (peer, entry) in sessions.iter().filter(|(_, entry)| entry.alive()) {
        if neighbors.len() < MAX_NEIGHBORS {
          neighbors.push((peer.clone(), entry.link_cost()));
        }
        if negotiated(&entry.meta.features) {
          targets.push((peer.clone(), entry.frames.clone()));
        }
      }
    }
    for (links, via) in self.updates(local, neighbors)? {
      let body = links.encode()?;
      for (peer, frames) in &targets {
        if via.as_ref() == Some(peer) || peer == &links.owner {
          continue;
        }
        if !frames.try_send(SessionFrame::new(PacketKind::Topology, body.clone())) {
          tracing::debug!(%peer, owner = %links.owner, "skipped link state on busy session");
        }
      }
    }
    Ok(())
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  fn node(n: usize) -> NodeId {
    NodeId::parse(&format!("node-{n:021}")).unwrap()
  }

  #[test]
  fn one_renewal_is_relayed_once_and_an_empty_list_withdraws_the_edges() {
    let (a, b, c) = (
      TopologyGraph::new(),
      TopologyGraph::new(),
      TopologyGraph::new(),
    );
    for links in [vec![(node(2), 25), (node(4), 40)], vec![]] {
      let frame = a
        .updates(&node(1), links.clone())
        .unwrap()
        .remove(0)
        .0
        .encode()
        .unwrap();
      assert!(b.receive(&node(2), &node(3), &frame).is_err());
      b.receive(&node(2), &node(1), &frame).unwrap();
      let relay = b
        .updates(&node(2), vec![])
        .unwrap()
        .pop()
        .unwrap()
        .0
        .encode()
        .unwrap();
      c.receive(&node(3), &node(2), &relay).unwrap();
      assert_eq!(c.edges().unwrap().len(), links.len());
      b.receive(&node(2), &node(1), &frame).unwrap();
      assert!(b.updates(&node(2), vec![]).unwrap().is_empty());
    }
  }

  #[test]
  fn malformed_adjacencies_never_enter_the_graph() {
    let graph = TopologyGraph::new();
    for (remaining, neighbors) in [
      (0, vec![]),
      (65, vec![]),
      (1, vec![(node(2), 0)]),
      (1, vec![(node(1), 10)]),
      (1, vec![(node(2), 10), (node(2), 15)]),
      (1, vec![(node(3), 10), (node(2), 15)]),
      (1, (2..=MAX_NEIGHBORS + 2).map(|n| (node(n), 10)).collect()),
    ] {
      let frame = Links {
        owner: node(1),
        revision: 1,
        remaining,
        neighbors: neighbors.into(),
      }
      .encode()
      .unwrap();
      assert!(graph.receive(&node(9), &node(1), &frame).is_err());
    }
    assert!(graph.edges().unwrap().is_empty());
  }
}
