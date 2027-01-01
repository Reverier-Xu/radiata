//! A bounded, volatile link-state database. Each origin replaces its own
//! adjacency as a unit. A peer's report is a planning hint, never membership,
//! a session, or a reason to skip an otherwise eligible branch.

use std::{
  collections::{BTreeMap, BTreeSet, VecDeque},
  sync::{Arc, Mutex},
  time::{Duration, Instant, SystemTime},
};

use crate::{
  Error, NodeId, Result, TopologyEdgeView,
  packet::STREAM_PATH_MAX_HOPS,
  paging::{Paged, id_range, page_keys},
  time::{now, now_millis},
};

// Bound memory and per-round work independently. A partial graph affects
// preference only. Renewals repair skipped updates without a retry queue.
const MAX_ORIGINS: usize = 512;
pub(super) const MAX_NEIGHBORS: usize = 128;
const RENEW: Duration = Duration::from_secs(30);
const EXPIRE: Duration = Duration::from_secs(120);
const MAX_FEEDBACK: usize = 1024;
const MAX_RELAY_ROWS: usize = 16;
pub(crate) const HOP_COST: u16 = 10;
const FIRST_HOP_PENALTY: u16 = 10 * HOP_COST;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum RouteOutcome {
  Delivered,
  Failed,
}

#[derive(Clone, Debug)]
pub(super) struct Links {
  pub owner: NodeId,
  pub revision: i64,
  pub neighbors: Arc<[(NodeId, u16)]>,
  pub remaining: u8,
}

#[derive(Debug)]
struct Row {
  links: Links,
  observed: SystemTime,
  received: Instant,
  via: Option<NodeId>,
}

impl Row {
  fn new(links: Links, via: Option<NodeId>) -> Self {
    Self {
      links,
      observed: now(),
      received: Instant::now(),
      via,
    }
  }
}

type Adjacency = BTreeMap<NodeId, Arc<[(NodeId, u16)]>>;

/// A read-local index of the rows reached within the budget. Keep the
/// shared, sorted neighbour slices rather than cloning up to 65k leaf IDs.
#[derive(Debug)]
pub(crate) struct Reachability(Adjacency);

impl Reachability {
  /// The directory has already excluded departed destinations. A member
  /// without its own report can still be reached as a final hop.
  pub(crate) fn contains(&self, node: &NodeId) -> bool {
    self.0.contains_key(node)
      || self
        .0
        .values()
        .any(|edges| edges.binary_search_by_key(&node, |(id, _)| id).is_ok())
  }
}

#[derive(Debug, Default)]
struct State {
  rows: BTreeMap<NodeId, Row>,
  pending: VecDeque<NodeId>,
  // A local observation cannot identify which downstream link failed.
  // Keep it scoped to this destination and the first hop we actually used.
  feedback: BTreeMap<(NodeId, NodeId), (RouteOutcome, Instant)>,
}

#[derive(Debug, Default)]
pub(crate) struct TopologyGraph {
  state: Mutex<State>,
}

impl TopologyGraph {
  pub(crate) fn new() -> Self {
    Self::default()
  }

  fn lock(&self) -> Result<std::sync::MutexGuard<'_, State>> {
    self.state.lock().map_err(|_| Error::poisoned("topology"))
  }

  /// Compare revisions only within one origin. Duplicate reports never
  /// extend a lease. An origin whose clock rolled back can recover when
  /// the previous report expires, independently of receiver wall clocks.
  pub(super) fn learn(&self, local: &NodeId, peer: &NodeId, mut links: Links) -> Result<()> {
    if &links.owner == local {
      return Ok(());
    }
    let mut state = self.lock()?;
    if let Some(current) = state.rows.get(&links.owner) {
      if current.received.elapsed() < EXPIRE && current.links.revision >= links.revision {
        return Ok(());
      }
    } else if state.rows.len() >= MAX_ORIGINS - usize::from(!state.rows.contains_key(local)) {
      return Ok(());
    }
    links.remaining = links.remaining.saturating_sub(1);
    if links.remaining > 0 && !state.pending.contains(&links.owner) {
      state.pending.push_back(links.owner.clone());
    }
    state
      .rows
      .insert(links.owner.clone(), Row::new(links, Some(peer.clone())));
    Ok(())
  }

  /// Called on the existing sync cadence, not once per message. A full
  /// replacement withdraws vanished links, including the last one.
  pub(super) fn updates(
    &self, local: &NodeId, neighbors: Vec<(NodeId, u16)>,
  ) -> Result<Vec<(Links, Option<NodeId>)>> {
    let mut state = self.lock()?;
    // Discard queued origins together with their expired rows. Otherwise
    // churn faster than forwarding could grow this queue without bound.
    let State { rows, pending, .. } = &mut *state;
    rows.retain(|owner, row| owner == local || row.received.elapsed() < EXPIRE);
    pending.retain(|owner| rows.contains_key(owner));
    let mut updates = Vec::new();
    let previous = state.rows.get(local);
    if previous.is_none_or(|row| {
      row.links.neighbors.as_ref() != neighbors || row.received.elapsed() >= RENEW
    }) {
      let revision = previous.map_or_else(now_millis, |row| {
        now_millis().max(row.links.revision.saturating_add(1))
      });
      let links = Links {
        owner: local.clone(),
        revision,
        neighbors: neighbors.into(),
        remaining: STREAM_PATH_MAX_HOPS as u8,
      };
      state
        .rows
        .insert(local.clone(), Row::new(links.clone(), None));
      updates.push((links, None));
    }
    for _ in 0..MAX_RELAY_ROWS {
      let Some(owner) = state.pending.pop_front() else {
        break;
      };
      if let Some(row) = state.rows.get(&owner)
        && row.links.remaining > 0
      {
        updates.push((row.links.clone(), row.via.clone()));
      }
    }
    Ok(updates)
  }

  pub(crate) fn page_edges(
    &self, cursor: Option<&[u8]>, limit: usize,
  ) -> Result<Paged<TopologyEdgeView>> {
    let state = self.lock()?;
    let rows = id_range(&state.rows, cursor).filter(|(_, row)| row.received.elapsed() < EXPIRE);
    let edges = rows.flat_map(|(from, row)| {
      // Fixed-width IDs preserve tuple order. Seek within the cursor's
      // origin as well as across origins; never clone the full graph.
      let neighbors = &row.links.neighbors;
      let start = cursor
        .and_then(|key| key.strip_prefix(from.as_str().as_bytes()))
        .map_or(0, |dest| {
          neighbors.partition_point(|(to, _)| to.as_str().as_bytes() <= dest)
        });
      neighbors[start..].iter().map(move |(to, cost)| {
        (
          [from.as_str(), to.as_str()].concat(),
          (from, to, *cost, row.observed),
        )
      })
    });
    Ok(page_keys(
      edges,
      cursor,
      limit,
      |(from, to, cost, observed)| {
        TopologyEdgeView::new(from.clone(), to.clone(), true, cost, observed)
      },
    ))
  }

  #[cfg(test)]
  pub(crate) fn edges(&self) -> Result<Vec<TopologyEdgeView>> {
    Ok(self.page_edges(None, usize::MAX)?.items)
  }

  pub(crate) fn record(&self, destination: &NodeId, first: &NodeId, outcome: RouteOutcome) {
    let Ok(mut state) = self.lock() else {
      return;
    };
    let key = (destination.clone(), first.clone());
    if state.feedback.len() >= MAX_FEEDBACK
      && !state.feedback.contains_key(&key)
      && let Some(oldest) = state
        .feedback
        .iter()
        .min_by_key(|(_, (_, at))| *at)
        .map(|(key, _)| key.clone())
    {
      state.feedback.remove(&oldest);
    }
    state.feedback.insert(key, (outcome, Instant::now()));
  }

  /// Snapshot shared rows for traversal outside the lock. Only a route to
  /// a specific destination considers feedback and its fallback first hop.
  fn adjacency(
    &self, origin: &NodeId, peers: &[NodeId], destination: Option<&NodeId>,
  ) -> Result<(Adjacency, Option<NodeId>)> {
    let state = self.lock()?;
    let mut adjacency: Adjacency = state
      .rows
      .iter()
      .filter(|(_, row)| row.received.elapsed() < EXPIRE)
      .map(|(id, row)| (id.clone(), Arc::clone(&row.links.neighbors)))
      .collect();
    // Never route through a stale first edge. A newly live session need
    // not wait for the next publication to be considered.
    let local = adjacency.remove(origin).unwrap_or_default();
    let mut proven = None;
    let mut live = Vec::with_capacity(peers.len());
    for peer in peers {
      let mut cost = local
        .binary_search_by_key(&peer, |(id, _)| id)
        .map(|i| local[i].1)
        .unwrap_or(HOP_COST);
      if let Some(destination) = destination
        && let Some((outcome, at)) = state.feedback.get(&(destination.clone(), peer.clone()))
        && at.elapsed() < RENEW
      {
        match outcome {
          RouteOutcome::Failed => cost = cost.saturating_add(FIRST_HOP_PENALTY),
          RouteOutcome::Delivered => {
            if proven.is_none_or(|(_, latest)| *at > latest) {
              proven = Some((peer, *at));
            }
          }
        }
      }
      live.push((peer.clone(), cost));
    }
    drop(state);
    adjacency.insert(origin.clone(), live.into());
    Ok((adjacency, proven.map(|(peer, _)| peer.clone())))
  }

  /// A collected identity must not regain its old transit links when the
  /// corresponding departure ceases to exclude it from traversal.
  pub(crate) fn forget_origin(&self, origin: &NodeId) {
    if let Ok(mut state) = self.lock() {
      // Preserve the revision and the original lease: neither a delayed
      // duplicate nor a reordered withdrawal can repopulate the old links.
      if let Some(row) = state.rows.get_mut(origin) {
        row.links.neighbors = Arc::default();
      }
      state.pending.retain(|node| node != origin);
    }
  }

  /// Count physical edges, including the live first hop. Breadth-first
  /// discovery reaches each node with the largest possible budget left.
  pub(crate) fn reachable_from(
    &self, origin: &NodeId, peers: &[NodeId], max_hops: u32, departed: &BTreeSet<NodeId>,
  ) -> Result<Reachability> {
    if max_hops == 0 || peers.is_empty() {
      return Ok(Reachability(Adjacency::from([(
        origin.clone(),
        Arc::default(),
      )])));
    }
    let (mut unseen, _) = self.adjacency(origin, peers, None)?;
    let bound = max_hops.min(STREAM_PATH_MAX_HOPS as u32);
    let mut reached = Adjacency::new();
    let mut queue = VecDeque::new();
    if let Some(row) = unseen.remove_entry(origin) {
      queue.push_back((row, 0));
    }
    while let Some(((from, edges), depth)) = queue.pop_front() {
      if depth + 1 < bound {
        for (to, _) in edges.iter() {
          if !departed.contains(to)
            && let Some(row) = unseen.remove_entry(to)
          {
            queue.push_back((row, depth + 1));
          }
        }
      }
      reached.insert(from, edges);
    }
    Ok(Reachability(reached))
  }

  /// Minimize additive link cost subject to the relay budget. Relaxing
  /// layer by layer preserves a dearer short prefix when the cheaper
  /// detour cannot finish within budget. Only the first hop is binding.
  pub(crate) fn path(
    &self, origin: &NodeId, destination: &NodeId, peers: &[NodeId], remaining_hops: u32,
  ) -> Option<Vec<NodeId>> {
    if remaining_hops == 0 || peers.is_empty() {
      return None;
    }
    let (adjacency, proven) = self.adjacency(origin, peers, Some(destination)).ok()?;
    let bound = super::path_entry_bound(remaining_hops)
      .min(adjacency.len())
      .min(STREAM_PATH_MAX_HOPS);
    let mut best = BTreeMap::from([(origin, 0_u32)]);
    let mut frontier = best.clone();
    let mut layers = Vec::new();
    for _ in 0..bound {
      let mut next = BTreeMap::new();
      let mut previous = BTreeMap::new();
      for (from, cost) in frontier {
        let Some(edges) = adjacency.get(from) else {
          continue;
        };
        for (to, weight) in edges.iter() {
          let candidate = cost + u32::from(*weight);
          // A peer without an advertisement can be a destination, but
          // there is no evidence for extending a path through it.
          if (to != destination && !adjacency.contains_key(to))
            || best.get(to).is_some_and(|known| *known <= candidate)
          {
            continue;
          }
          best.insert(to, candidate);
          previous.insert(to, from);
          if to != destination {
            next.insert(to, candidate);
          }
        }
      }
      layers.push(previous);
      if next.is_empty() {
        break;
      }
      frontier = next;
    }
    let Some(last) = layers
      .iter()
      .rposition(|layer| layer.contains_key(destination))
    else {
      return proven.map(|peer| vec![peer]);
    };
    let mut path = Vec::with_capacity(last + 1);
    let mut cursor = destination;
    for layer in layers[..=last].iter().rev() {
      path.push(cursor.clone());
      cursor = layer.get(cursor)?;
    }
    path.reverse();
    Some(path)
  }

  #[cfg(test)]
  pub(crate) fn report(&self, local: &NodeId, owner: &NodeId, neighbors: &[(NodeId, u16)]) {
    self
      .learn(
        local,
        owner,
        Links {
          owner: owner.clone(),
          revision: 1,
          neighbors: neighbors.into(),
          remaining: 4,
        },
      )
      .unwrap();
  }

  #[cfg(test)]
  pub(crate) fn observed(&self, destination: &NodeId, first: &NodeId) -> Option<RouteOutcome> {
    self
      .lock()
      .ok()?
      .feedback
      .get(&(destination.clone(), first.clone()))
      .map(|(outcome, _)| *outcome)
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  fn node(value: usize) -> NodeId {
    NodeId::parse(&format!("node-{value:021}")).unwrap()
  }

  #[test]
  fn learned_pages_continue_within_and_across_origins() {
    let graph = TopologyGraph::new();
    for owner in [2, 4] {
      graph.report(&node(1), &node(owner), &[(node(6), 8), (node(7), 9)]);
    }
    let mut cursor = None;
    for (from, to) in [(2, 6), (2, 7), (4, 6), (4, 7)] {
      let page = graph.page_edges(cursor.as_deref(), 1).unwrap();
      assert_eq!(page.items.len(), 1);
      assert_eq!(page.items[0].source(), &node(from));
      assert_eq!(page.items[0].destination(), &node(to));
      cursor = page.next;
      assert_eq!(cursor.is_none(), (from, to) == (4, 7));
    }
  }

  fn path(values: &[usize]) -> Vec<NodeId> {
    values.iter().copied().map(node).collect()
  }

  #[test]
  fn reachable_from_follows_only_live_first_hops_and_fresh_directed_edges() {
    let graph = TopologyGraph::new();
    let local = node(1);
    graph.updates(&local, vec![(node(2), 10)]).unwrap();
    graph.report(&local, &node(2), &[(node(3), 10)]);
    graph.report(&local, &node(4), &[(node(5), 10)]);
    graph.report(&local, &node(5), &[(node(4), 10), (node(6), 10)]);
    graph.report(&local, &node(7), &[(node(5), 10)]);
    graph.record(&node(9), &node(4), RouteOutcome::Delivered);
    let reachable = |peers: &[usize], hops| {
      let paths = graph
        .reachable_from(&local, &path(peers), hops, &BTreeSet::new())
        .unwrap();
      (1..=9)
        .map(node)
        .filter(|id| paths.contains(id))
        .collect::<BTreeSet<_>>()
    };
    let without_relay = graph
      .reachable_from(&local, &path(&[4]), 4, &BTreeSet::from([node(5)]))
      .unwrap();
    assert!(!without_relay.contains(&node(6)));
    assert_eq!(reachable(&[], 4), BTreeSet::from([node(1)]));
    assert_eq!(reachable(&[4], 0), BTreeSet::from([node(1)]));
    assert_eq!(
      reachable(&[4, 8], 1),
      BTreeSet::from([node(1), node(4), node(8)])
    );
    assert_eq!(
      reachable(&[4], 2),
      BTreeSet::from([node(1), node(4), node(5)])
    );
    assert_eq!(
      reachable(&[4], 4),
      BTreeSet::from([node(1), node(4), node(5), node(6)])
    );
    graph.forget_origin(&node(5));
    assert!(!reachable(&[4], 4).contains(&node(6)));
    graph.report(&local, &node(5), &[(node(6), 10)]);
    assert!(
      !reachable(&[4], 4).contains(&node(6)),
      "a delayed duplicate must not restore the collected relay"
    );
    graph
      .learn(
        &local,
        &node(4),
        Links {
          owner: node(5),
          revision: 2,
          neighbors: vec![(node(6), 10)].into(),
          remaining: 4,
        },
      )
      .unwrap();
    assert!(reachable(&[4], 4).contains(&node(6)));
    graph
      .lock()
      .unwrap()
      .rows
      .get_mut(&node(5))
      .unwrap()
      .received -= EXPIRE;
    assert_eq!(
      reachable(&[4], 4),
      BTreeSet::from([node(1), node(4), node(5)])
    );
  }

  #[test]
  fn reachable_from_caps_physical_edges_at_the_stream_limit() {
    let graph = TopologyGraph::new();
    let local = node(0);
    for i in 1..=STREAM_PATH_MAX_HOPS {
      graph.report(&local, &node(i), &[(node(i + 1), 1)]);
    }
    let paths = graph
      .reachable_from(&local, &[node(1)], u32::MAX, &BTreeSet::new())
      .unwrap();
    assert!((0..=STREAM_PATH_MAX_HOPS).all(|i| paths.contains(&node(i))));
    assert!(!paths.contains(&node(STREAM_PATH_MAX_HOPS + 1)));
  }

  #[test]
  fn reachable_from_includes_unadvertised_leaves_at_capacity() {
    let graph = TopologyGraph::new();
    let local = node(0);
    let fanout = (MAX_ORIGINS - 1).div_ceil(MAX_NEIGHBORS);
    let peers: Vec<_> = (1..=fanout).map(node).collect();
    for i in 1..=MAX_ORIGINS {
      let start = (i - 1) * MAX_NEIGHBORS + 2;
      let neighbors: Vec<_> = (start..start + MAX_NEIGHBORS)
        .map(|n| (node(n), 1))
        .collect();
      graph.report(&local, &node(i), &neighbors);
    }
    // The last origin is visible as a leaf, but its report did not fit.
    let reached = graph
      .reachable_from(&local, &peers, 3, &BTreeSet::new())
      .unwrap();
    assert_eq!(reached.0.len(), MAX_ORIGINS);
    let outside = 2 + (MAX_ORIGINS - 1) * MAX_NEIGHBORS;
    assert!(reached.contains(&node(MAX_ORIGINS)));
    assert!(reached.contains(&node(outside - 1)));
    assert!(!reached.contains(&node(outside)));
  }

  #[test]
  fn additive_cost_respects_the_budget_even_when_prefixes_share_a_relay() {
    let graph = TopologyGraph::new();
    let local = node(1);
    graph
      .updates(&local, vec![(node(2), 10), (node(5), 50)])
      .unwrap();
    graph.report(&local, &node(2), &[(node(3), 10)]);
    graph.report(&local, &node(3), &[(node(4), 10)]);
    graph.report(&local, &node(5), &[(node(4), 10)]);
    graph.report(&local, &node(4), &[(node(9), 10)]);
    let peers = path(&[2, 5]);
    let route = |hops| graph.path(&local, &node(9), &peers, hops);
    assert_eq!(route(3), Some(path(&[2, 3, 4, 9])));
    assert_eq!(route(2), Some(path(&[5, 4, 9])));
    assert_eq!(route(1), None);
    assert_eq!(route(0), None);
    assert_eq!(
      graph.path(&local, &node(9), &[node(5)], 4),
      Some(path(&[5, 4, 9]))
    );
    assert_eq!(graph.path(&local, &node(9), &[], 4), None);
    graph.record(&node(9), &node(2), RouteOutcome::Failed);
    assert_eq!(route(3), Some(path(&[5, 4, 9])));
    graph.record(&node(9), &node(2), RouteOutcome::Delivered);
    assert_eq!(route(3), Some(path(&[2, 3, 4, 9])));
  }

  #[test]
  fn cycles_and_a_large_budget_do_not_change_canonical_tie_breaking() {
    let graph = TopologyGraph::new();
    graph.report(&node(1), &node(2), &[(node(3), 1), (node(9), 8)]);
    graph.report(&node(1), &node(3), &[(node(2), 1), (node(9), 8)]);
    for peers in [path(&[3, 2]), path(&[2, 3])] {
      assert_eq!(
        graph.path(&node(1), &node(9), &peers, u32::MAX),
        Some(path(&[2, 9]))
      );
    }
  }

  #[test]
  fn a_cold_destination_learns_one_choice_without_inventing_edges() {
    let graph = TopologyGraph::new();
    let route = |destination| graph.path(&node(1), &node(destination), &path(&[2, 3]), 4);
    assert_eq!(route(9), None);
    graph.record(&node(9), &node(3), RouteOutcome::Delivered);
    assert_eq!(route(9), Some(path(&[3])));
    assert_eq!(route(8), None);
    assert_eq!(graph.path(&node(1), &node(9), &[node(2)], 4), None);
    assert!(graph.edges().unwrap().is_empty());
    for i in 0..MAX_FEEDBACK + 1 {
      graph.record(&node(i), &node(2), RouteOutcome::Delivered);
    }
    assert_eq!(graph.lock().unwrap().feedback.len(), MAX_FEEDBACK);
  }

  #[test]
  fn expiry_reclaims_unsent_reports_as_well_as_edges() {
    let graph = TopologyGraph::new();
    let local = node(0);
    for i in 1..=MAX_ORIGINS + 2 {
      graph.report(&local, &node(i), &[(node(999), 10)]);
    }
    {
      let mut state = graph.lock().unwrap();
      assert_eq!(state.pending.len(), MAX_ORIGINS - 1);
      for row in state.rows.values_mut() {
        row.received -= EXPIRE;
      }
    }
    assert_eq!(graph.updates(&local, vec![]).unwrap().len(), 1);
    assert!(graph.lock().unwrap().pending.is_empty());
    assert!(graph.edges().unwrap().is_empty());
  }

  #[test]
  fn reports_replace_whole_adjacencies_and_replays_do_not_renew_them() {
    let graph = TopologyGraph::new();
    let local = node(1);
    graph.report(&local, &node(2), &[(node(9), 10)]);
    graph.report(&local, &node(2), &[]);
    assert_eq!(graph.edges().unwrap().len(), 1);
    let mut update = graph.updates(&local, vec![]).unwrap();
    assert_eq!(update.len(), 2);
    let (mut next, via) = update.pop().unwrap();
    assert_eq!(via, Some(node(2)));
    assert_eq!(next.remaining, 3);
    assert!(graph.updates(&local, vec![]).unwrap().is_empty());
    next.revision += 1;
    next.neighbors = Arc::default();
    graph.learn(&local, &node(3), next).unwrap();
    graph.report(&local, &node(2), &[(node(9), 10)]);
    assert!(graph.edges().unwrap().is_empty());
    graph.report(&local, &local, &[(node(9), 10)]);
    assert!(graph.edges().unwrap().is_empty());
    graph.report(&local, &node(3), &[(node(9), 10)]);
    graph
      .lock()
      .unwrap()
      .rows
      .get_mut(&node(3))
      .unwrap()
      .received -= EXPIRE;
    assert!(graph.edges().unwrap().is_empty());
    assert_eq!(graph.path(&local, &node(9), &[node(3)], 2), None);
  }
}
