//! Routed-frame forwarding at intermediate nodes.
//!
//! A forwarding node holds one [`ForwardingHop`] per in-flight routed
//! trace: the frame senders toward the upstream holder (for acknowledgement
//! relay) and toward the validated next hop (for payload relay). Frames
//! pass through exactly once: chunks keep their wire sequence, memory
//! stays bounded by the two session queues, and every interruption is
//! reported upstream with an explicit typed acknowledgement.
//!
//! Hop ownership binds to exact session incarnations ([`SessionIdentity`],
//! never a peer alone): the upstream identity decides which session may
//! feed or close the hop, and the downstream identity decides which
//! session's acknowledgements may steer it. Ownership lives on the hop's
//! lifecycle phase and outlives the one-shot admission waiter an attempt
//! registers in its session's pending map, so a legitimately late
//! terminal acknowledgement is still attributed to the hop that owns the
//! stream.
//!
//! Module boundary: the forwarding domain owns its own types (forwarding
//! hops, pending acknowledgement entries) and may depend on session
//! infrastructure (bounded frame senders and the session table), while
//! forwarding-domain concepts are never defined in the session module.

use std::{
  collections::HashMap,
  mem,
  sync::{Arc, Mutex, MutexGuard},
  time::Duration,
};

use futures_util::{StreamExt as _, stream};
use tokio::sync::oneshot;
use tracing::{info, warn};

use super::{
  RouteContext, RoutingRegistry, resolve_plan,
  table::{RouteTable, update_route},
};
use crate::{
  Error, ErrorKind, NodeId, QualifiedTag, Result, RouteChanged, RouteHandle, SessionId, TraceId,
  node::EventHub,
  packet::{
    AckOutcome, RouteState,
    observe::{Point, TARGET},
    wire::{self, AckFrame, AckStatus, ChunkFrame, EndFrame, EndReason, OpenFrame},
  },
  protocol::wire::PacketKind,
  session::{
    pending::{PendingAdmissions, RelayReservation},
    stream::{BoundedSender, PreparedFrame, SessionFrame, SessionTable},
  },
  sync_common::alive_peers,
  time::checked_from_millis,
};

/// One pending outbound admission on a session: a synchronous waiter at
/// the origin, or a forwarding hop whose acknowledgement must be relayed
/// upstream. The map holding these is bounded per session by
/// `SessionPolicy::pending_admissions`: a peer that accepts opens
/// without acknowledging them cannot grow origin memory without limit.
pub(crate) enum PendingAck {
  Wait {
    notify: oneshot::Sender<AckOutcome>,
    /// Host wall-clock seconds at insertion; the liveness policy lets the
    /// idle deadline close a session whose oldest waiting admission has
    /// been outstanding for a full idle deadline, so a silent peer cannot
    /// hold a session open forever through the owned-work exemption.
    queued_at: u64,
  },
  Relay {
    upstream: BoundedSender,
  },
}

/// The untried candidates of a discovering hop: the open frame is
/// re-encoded per attempt with the same envelope state and an emptied
/// path, so the attempt adds no depth and the branch plans its own
/// remainder; a failed subtree costs one re-dispatch here.
#[derive(Clone)]
pub(crate) struct RetryState {
  /// Planning, queueing and all branch attempts share the original hop budget.
  pub(crate) started: tokio::time::Instant,
  pub(crate) open: OpenFrame,
  pub(crate) context: RouteContext,
  pub(crate) candidates: Vec<NodeId>,
}

/// The exact session incarnation one forwarded hop attaches to: the
/// authenticated peer plus that session's server-allocated id. A
/// replacement session for the same peer is therefore a different
/// identity, so a retired generation can neither close nor steer the
/// replacement's hops.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct SessionIdentity {
  peer: NodeId,
  id: SessionId,
}

/// The lifecycle phase of one forwarded hop: which downstream session owns
/// the stream's flow-control events, deliberately separated from the
/// one-shot admission waiter an attempt registers in its session's
/// pending map. That waiter is consumed exactly once when admission
/// resolves, and the hop itself keeps carrying the attribution afterwards,
/// so a post-admission acknowledgement from the same downstream session
/// (a mid-stream failure) is still steered.
#[derive(Clone)]
pub(crate) enum HopPhase {
  /// Discovering a live downstream branch (pre-admission DFS): the retry
  /// arm carries the untried candidates, and only the live attempt's
  /// standing waiter may steer the search. Boxed so an admitted hop (the
  /// stream's steady state for its whole life) stays small.
  Discovering(Box<RetryState>),
  /// The destination admitted the stream: a pure relay bound to the
  /// downstream session that acknowledged, whose later flow-control
  /// events still steer the hop for the stream's whole life.
  Admitted,
  /// A failed attempt's branch search is re-dispatching: the previous
  /// attempt is consumed and the downstream binding is about to move, so
  /// an acknowledgement from the superseded branch in this window is
  /// dropped: fail-closed, and the re-armed hop deadline self-heals.
  Redispatching,
}

impl HopPhase {
  /// Takes the discovering retry arm out, transitioning the hop to the
  /// re-dispatch window. An admitted or already retrying hop stays put.
  fn take_retry(&mut self) -> Option<Box<RetryState>> {
    match mem::replace(self, HopPhase::Redispatching) {
      HopPhase::Discovering(retry) => Some(retry),
      other => {
        *self = other;
        None
      }
    }
  }
}

impl SessionIdentity {
  pub(crate) const fn new(peer: NodeId, id: SessionId) -> Self {
    Self { peer, id }
  }

  pub(crate) const fn peer(&self) -> &NodeId {
    &self.peer
  }
}

/// Each registration allocates a fresh lock. Its identity distinguishes
/// successive hops even if both trace and upstream session are reused.
type RelayLock = Arc<tokio::sync::Mutex<()>>;

#[derive(Clone)]
pub(crate) struct ForwardingHop {
  /// Frames toward the upstream holder: acknowledgement relays.
  pub(crate) upstream: BoundedSender,
  /// Frames toward the validated next hop: payload relay.
  pub(crate) downstream: BoundedSender,
  /// The current attempt's downstream session's pending-admission map: the
  /// one-shot admission waiter the hop deadline removes when the attempt
  /// expires, and the entry a failure acknowledgement consumes so it cannot
  /// relay the failure upstream past this hop's own retry.
  pub(crate) downstream_acks: PendingAdmissions,
  /// The exact upstream session that feeds this hop: teardown cleanup binds
  /// to this identity, never to the peer alone.
  pub(crate) upstream_session: SessionIdentity,
  /// Test peer for simulated ACKs. Attribution uses `downstream_acks`.
  #[cfg(test)]
  pub(crate) downstream_session: SessionIdentity,
  /// Serializes an in-flight chunk relay against [`close_for_session`]: the
  /// relay holds this lock across its unbounded backpressure await so a
  /// closing session either queues its end after the queued chunk (strict
  /// chunk-then-end order) or observes the entry already gone. The entry
  /// stays in the table throughout, so cancellation or session death can
  /// never orphan a downstream leg without an explicit end.
  pub(crate) relay_lock: RelayLock,
  /// The hop's lifecycle phase (see [`HopPhase`]): discovering,
  /// admitted, or mid re-dispatch. The phase decides which
  /// acknowledgements may steer the hop; the one-shot admission waiter in
  /// the downstream session's pending map does not.
  pub(crate) phase: HopPhase,
  /// The armed hop-deadline timer of the current attempt. The hop owns
  /// it: whichever path resolves the attempt (the admission
  /// acknowledgement, a typed failure, or the expiry itself) takes the
  /// handle off the hop, and the first two abort it, so a resolved
  /// attempt leaves no sleeping timer task behind for the rest of the
  /// budget. The expiry path detaches the handle, because it
  /// drives the re-dispatch inside the timer's own task.
  pub(crate) deadline: Option<tokio::task::AbortHandle>,
}

/// The node-local table of in-flight forwarded routes.
pub(crate) type ForwardingTable = Arc<Mutex<HashMap<TraceId, ForwardingHop>>>;

pub(crate) fn new_table() -> ForwardingTable {
  Arc::new(Mutex::new(HashMap::new()))
}

fn locked(table: &ForwardingTable) -> MutexGuard<'_, HashMap<TraceId, ForwardingHop>> {
  table
    .lock()
    .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Whether one trace is currently being forwarded through this node.
#[cfg(test)]
pub(crate) fn contains(table: &ForwardingTable, trace_id: &TraceId) -> bool {
  locked(table).contains_key(trace_id)
}

/// Validates and relays one routed open whose destination is another node:
/// the envelope is re-checked against the session-authenticated holder,
/// the next hop is the head of the carried path (or, when the path is
/// exhausted, the head of the plan this hop computes), and a relay entry
/// is registered so the destination's acknowledgement travels back
/// upstream. Returns `true` when the frame was fully handled (including
/// any typed rejection relayed upstream). The argument list mirrors the
/// hop's collaborators; no subset forms a meaningful grouping.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn open(
  local: &NodeId, peer: &NodeId, source: &SessionIdentity, open: OpenFrame,
  upstream: &BoundedSender, sessions: &SessionTable, forwarding: &ForwardingTable,
  registry: &RoutingRegistry, route_policy: &QualifiedTag, forwarding_capacity: usize,
  relay_hop_deadline: Duration,
) -> bool {
  let mut envelope = RouteContext::from_frame(
    open.trace_id.clone(),
    open.source.clone(),
    open.destination.clone(),
    open.route.clone(),
  );
  // Never replace a carried path or a plugin's choice with local branches.
  let explore = envelope.path().is_empty() && route_policy.as_str() == super::DefaultNextHop::TAG;
  match envelope.begin_forwarding(local, peer) {
    Ok(true) => {}
    Err(error) if error.kind() == ErrorKind::ResourceExhausted => {
      // A valid holder with no relay budget cannot dispatch this open,
      // independent of whether its policy allows other branches.
      info!(target: TARGET, trace_id = %open.trace_id, node = %local, role = "relay", %peer,
        stage = "exhausted", reason = "hop_budget", "no route within the remaining hop budget");
      upstream.try_send_status(&open.trace_id, AckStatus::NoBranch);
      return true;
    }
    other => {
      // Arrival belongs to local admission, never to the forwarder.
      info!(target: TARGET, trace_id = %open.trace_id, node = %local, role = "relay", %peer,
        stage = "rejected", reason = "envelope", error = ?other, "routed open failed envelope validation");
      reject_open(upstream, &open.trace_id);
      return true;
    }
  }
  let started = tokio::time::Instant::now();
  let Ok(peers) = alive_peers(sessions) else {
    fail_upstream(upstream, &open.trace_id);
    return true;
  };
  // The branch candidates of this hop: the alive peers minus the visited
  // chain, the source, and the current holder. They are the fallback
  // plan's eligible first hops and the alternative branches of a failed
  // attempt, so strictly forward progress stays structural: the candidate
  // set shrinks with every hop.
  let mut candidates = loop_free_candidates(
    envelope.source(),
    envelope.current(),
    envelope.visited(),
    &peers,
  );
  // At the last relay neither the first attempt nor a re-dispatch can
  // use a non-destination peer, even when the topology is unknown.
  if envelope.remaining_hops() == 0 {
    candidates.retain(|peer| peer == &open.destination);
  }
  // The plan runs only when the carried path is exhausted: the unlearned
  // fallback, and the alternative branch of a re-dispatch. A carried path
  // is followed without consulting any policy.
  let planned = if envelope.path().is_empty() {
    let plan = plan_path(
      registry,
      route_policy,
      &open.trace_id,
      &open.destination,
      local,
      &candidates,
      envelope.remaining_hops(),
    );
    // The session reader awaits this policy inline. A timeout is not
    // evidence of an empty branch and must not trigger another attempt.
    let remaining = relay_hop_deadline.saturating_sub(started.elapsed());
    let result = match tokio::time::timeout(remaining, plan).await {
      // Tokio polls the plan first when both it and the timer are ready.
      Ok(result) if started.elapsed() < relay_hop_deadline => result,
      _ => {
        fail_upstream(upstream, &open.trace_id);
        return true;
      }
    };
    result.map(|mut path| {
      // A learned suffix is evidence for this choice, not a constraint
      // on the next relay, whose live neighbours may have changed.
      if explore {
        path.truncate(1);
      }
      Some(path)
    })
  } else {
    Ok(None)
  };
  match planned.and_then(|path| envelope.forward(local, path)) {
    Ok((next_hop, context)) => {
      relay_open(
        &context,
        &next_hop,
        source,
        &open,
        upstream,
        sessions,
        forwarding,
        forwarding_capacity,
        if explore { &candidates } else { &[] },
        started,
        relay_hop_deadline,
      )
      .await;
    }
    Err(error) => {
      info!(target: TARGET, trace_id = %open.trace_id, node = %local, role = "relay", %peer,
        stage = "rejected", reason = "path", error = ?error.kind(), "routed open failed path validation");
      if error.kind() == ErrorKind::RouteUnavailable {
        upstream.try_send_status(&open.trace_id, AckStatus::NoBranch);
      } else {
        reject_open(upstream, &open.trace_id);
      }
    }
  }
  true
}

/// A trace alone cannot route a body frame: a different session can have
/// a local stream with the same trace. Pin this registration across awaits.
fn upstream_relay(
  table: &ForwardingTable, source: &SessionIdentity, trace_id: &TraceId,
) -> Option<(RelayLock, BoundedSender)> {
  locked(table)
    .get(trace_id)
    .filter(|hop| hop.upstream_session == *source)
    .map(|hop| (Arc::clone(&hop.relay_lock), hop.upstream.clone()))
}

/// Relays one chunk in strict wire order. `false` leaves the frame to the
/// receiving session's local stream table.
pub(crate) async fn relay_chunk(
  table: &ForwardingTable, source: &SessionIdentity, frame: &ChunkFrame,
) -> bool {
  // Snapshot the authenticated ingress together with its owner. The relay
  // may be cancelled while waiting for either serialization or capacity.
  let Some((owner, upstream)) = upstream_relay(table, source, &frame.trace_id) else {
    return false;
  };
  if let Some(point) = upstream.point("relay", "in") {
    point.chunk(&frame.trace_id, frame.sequence, &frame.bytes, "received");
  }
  drop(upstream);
  // Hold the relay lock across the unbounded backpressure await: the entry
  // stays visible to close_for_session, and a concurrent close either queues
  // its end after this chunk or removes the entry before this relay starts.
  // Dropping the guard before `send_waiting` would let a closing session
  // enqueue its end while this chunk is still waiting, breaking the strict
  // chunk-then-end order downstream.
  // The reader polls each new relay once in wire order. Enter the FIFO
  // before yielding to the cooperative budget; the send itself still yields.
  let relay = tokio::task::unconstrained(owner.lock()).await;
  let Some(downstream) = locked(table)
    .get(&frame.trace_id)
    .filter(|hop| Arc::ptr_eq(&hop.relay_lock, &owner))
    .map(|hop| hop.downstream.clone())
  else {
    return true;
  };
  let result = match wire::encode_chunk(frame) {
    Ok(body) => downstream
      .send_waiting(SessionFrame::new(PacketKind::Chunk, body))
      .await
      .map_err(|_| ErrorKind::StreamInterrupted),
    Err(error) => Err(error.kind()),
  };
  if let Some(point) = downstream.point("relay", "out") {
    point.chunk(
      &frame.trace_id,
      frame.sequence,
      &frame.bytes,
      if result.is_ok() {
        "forwarded"
      } else {
        "failed"
      },
    );
  }
  if let Err(kind) = result {
    // Even when a chunk is too large for this writer, its End can fit.
    // Keep the relay registered and ordered while waiting for that slot.
    let end = EndFrame {
      trace_id: frame.trace_id.clone(),
      reason: EndReason::Interrupted,
    };
    let finished = finish_relay(table, &owner, &downstream, &end, "synthesized").await;
    drop(relay);
    if let Some((upstream, _)) = finished {
      warn!(?kind, trace_id = %frame.trace_id, "forwarded route interrupted");
      upstream.try_send_status(&frame.trace_id, AckStatus::from_kind(kind));
    }
  }
  true
}

/// Relays the end frame downstream and closes the hop: the terminal
/// direction completed either way. Returns `false` when no hop existed.
pub(crate) async fn relay_end(
  table: &ForwardingTable, source: &SessionIdentity, frame: &EndFrame,
) -> bool {
  let Some((owner, upstream)) = upstream_relay(table, source, &frame.trace_id) else {
    return false;
  };
  if let Some(point) = upstream.point("relay", "in") {
    point.end(&frame.trace_id, frame.reason, "received");
  }
  if !send_end(table, &owner, frame, "forwarded").await {
    fail_upstream(&upstream, &frame.trace_id);
  }
  true
}

/// A forwarded Open may own a remote consumer even before admission.
/// Cancel it without waiting for capacity. If this queue cannot carry the
/// interruption, only teardown can reliably release the remote slot.
pub(super) fn interrupt_open(
  downstream: &BoundedSender, pending: &PendingAdmissions, trace_id: &TraceId, role: &'static str,
) {
  let frame = EndFrame {
    trace_id: trace_id.clone(),
    reason: EndReason::Interrupted,
  };
  let sent = wire::encode_end(&frame)
    .is_ok_and(|body| downstream.try_send(SessionFrame::new(PacketKind::End, body)));
  if !sent {
    pending.request_retirement();
  }
  if let Some(point) = downstream.point(role, "out") {
    point.end(
      trace_id,
      frame.reason,
      if sent { "queued" } else { "failed" },
    );
  }
}

/// Keep the registration visible through every cancellation point. A
/// competing teardown or deadline that already took it owns the outcome.
async fn send_end(
  table: &ForwardingTable, owner: &RelayLock, frame: &EndFrame, stage: &str,
) -> bool {
  // As with chunks, enter the per-hop FIFO on the first poll.
  let _relay = tokio::task::unconstrained(owner.lock()).await;
  let Some(downstream) = locked(table)
    .get(&frame.trace_id)
    .filter(|hop| Arc::ptr_eq(&hop.relay_lock, owner))
    .map(|hop| hop.downstream.clone())
  else {
    return true;
  };
  finish_relay(table, owner, &downstream, frame, stage)
    .await
    .is_none_or(|(_, queued)| queued)
}

/// Caller holds the per-hop relay lock. Only the owner that removes the
/// registration may publish the terminal frame or report a failure.
async fn finish_relay(
  table: &ForwardingTable, owner: &RelayLock, downstream: &BoundedSender, frame: &EndFrame,
  stage: &str,
) -> Option<(BoundedSender, bool)> {
  let prepared = match wire::encode_end(frame) {
    Ok(body) => {
      downstream
        .prepare_send(SessionFrame::new(PacketKind::End, body))
        .await
    }
    Err(error) => Err(error),
  };
  let hop = take(table, &frame.trace_id, owner)?;
  let result = prepared.and_then(PreparedFrame::enqueue);
  let queued = result.is_ok();
  if let Err(error) = result {
    warn!(kind = ?error.kind(), trace_id = %frame.trace_id, "end frame relay failed");
  }
  if let Some(point) = downstream.point("relay", "out") {
    point.end(
      &frame.trace_id,
      frame.reason,
      if queued { stage } else { "failed" },
    );
  }
  Some((hop.upstream, queued))
}

/// The drained admission entries already own discovering hops' failure
/// reports. Admitted hops have no waiter and may never receive another
/// chunk, so teardown itself must interrupt them. Removing under the table
/// lock wins the same ownership race as `fail_hop` and `relay_end` without
/// waiting for a relay stalled on the dead downstream.
pub(crate) fn close_drained_attempts(table: &ForwardingTable, acks: &PendingAdmissions) {
  let mut admitted = Vec::new();
  locked(table).retain(|trace_id, hop| {
    if !hop.downstream_acks.is_same_map(acks) {
      return true;
    }
    match hop.phase {
      HopPhase::Redispatching => return true,
      HopPhase::Discovering(_) => {
        if let Some(timer) = hop.deadline.take() {
          timer.abort();
        }
      }
      HopPhase::Admitted => admitted.push((trace_id.clone(), hop.upstream.clone())),
    }
    false
  });
  for (trace_id, upstream) in admitted {
    fail_upstream(&upstream, &trace_id);
  }
}

/// Terminates every hop fed by exactly this session: their downstream legs
/// receive an explicit typed end (the interruption discriminant) so no
/// destination consumer waits forever and none can mistake the truncated
/// body for a complete one, and no reopen path ever continues a body.
///
/// The binding is the exact upstream session identity, never the peer: a
/// replacement session for the same peer owns its own hops, so the retired
/// generation's teardown cannot interrupt the routes the winner just
/// registered.
pub(crate) async fn close_for_session(table: &ForwardingTable, upstream: &SessionIdentity) {
  let candidates: Vec<_> = locked(table)
    .iter()
    .filter(|(_, hop)| hop.upstream_session == *upstream)
    .map(|(trace, hop)| (trace.clone(), Arc::clone(&hop.relay_lock)))
    .collect();
  // The snapshot is bounded by forwarding capacity. Drive every leg
  // here: one full queue must not delay unrelated consumers' terminals.
  stream::iter(candidates)
    .for_each_concurrent(None, |(trace_id, owner)| async move {
      let end = EndFrame {
        trace_id,
        reason: EndReason::Interrupted,
      };
      send_end(table, &owner, &end, "synthesized").await;
    })
    .await;
}

/// A full forwarding table is load, not a protocol violation. A duplicate
/// trace must never displace the route already carrying it.
fn registration_rejection(
  table: &HashMap<TraceId, ForwardingHop>, capacity: usize, trace_id: &TraceId,
) -> Option<AckStatus> {
  if table.len() >= capacity {
    Some(AckStatus::Overloaded)
  } else if table.contains_key(trace_id) {
    Some(AckStatus::Unsupported)
  } else {
    None
  }
}

/// Queues one routed open on its validated downstream session and
/// registers the relay hop (with its untried branches for the failure-
/// driven branch search). The argument list mirrors the hop's
/// collaborators; no subset forms a meaningful grouping.
#[allow(clippy::too_many_arguments)]
async fn relay_open(
  context: &RouteContext, next_hop: &NodeId, source: &SessionIdentity, open: &OpenFrame,
  upstream: &BoundedSender, sessions: &SessionTable, forwarding: &ForwardingTable,
  forwarding_capacity: usize, candidates: &[NodeId], started: tokio::time::Instant,
  relay_hop_deadline: Duration,
) {
  info!(target: TARGET, trace_id = %open.trace_id, node = %context.current(), role = "relay", %next_hop,
    stage = "selected", attempt = %next_hop, reason = if open.route.as_ref().is_some_and(|route| !route.path.is_empty()) { "carried" } else { "planned" },
    ?candidates, "relay leg selected");
  // Refuse known overload before waiting for a saturated queue. Only
  // the check under the publication lock below can admit the route.
  let rejection = registration_rejection(&locked(forwarding), forwarding_capacity, &open.trace_id);
  if let Some(status) = rejection {
    return upstream.try_send_status(&open.trace_id, status);
  }
  // The selected leg goes first. A carried path or plugin supplies no
  // alternatives, even when this leg disappears before publication.
  let retry = Box::new(RetryState {
    started,
    open: open.clone(),
    context: context.clone(),
    candidates: candidates
      .iter()
      .filter(|candidate| *candidate != next_hop)
      .chain([next_hop])
      .cloned()
      .collect(),
  });
  dispatch_open(
    forwarding,
    &open.trace_id,
    sessions,
    relay_hop_deadline,
    (RelayLock::default(), retry),
    Some(NewHop {
      source,
      upstream,
      capacity: forwarding_capacity,
    }),
  )
  .await;
}

/// Whether this node's forwarding table owns `trace_id` in its
/// discovering (pre-admission) state: a failure acknowledgement for such
/// a trace belongs to this hop's retry, not to a plain upstream relay.
#[cfg(test)]
pub(crate) fn owns_discovering(table: &ForwardingTable, trace_id: &TraceId) -> bool {
  locked(table)
    .get(trace_id)
    .is_some_and(|hop| matches!(hop.phase, HopPhase::Discovering(_)))
}

/// Marks a discovering hop admitted: the destination acknowledged the
/// current branch, so the hop becomes a pure relay bound to that
/// downstream session and later failures travel upstream exactly as
/// before (never retried mid-stream).
fn mark_admitted(hop: &mut ForwardingHop) {
  hop.phase = HopPhase::Admitted;
  if let Some(deadline) = hop.deadline.take() {
    deadline.abort();
  }
}

/// Claim a confirmed empty branch under the same guard as attribution.
fn begin_retry(
  hop: &mut ForwardingHop, trace_id: &TraceId,
) -> Option<(RelayLock, Box<RetryState>)> {
  if !matches!(hop.phase, HopPhase::Discovering(_))
    || !hop.downstream_acks.resolve_failed_relay(trace_id)
  {
    return None;
  }
  if let Some(deadline) = hop.deadline.take() {
    deadline.abort();
  }
  Some((hop.relay_lock.clone(), hop.phase.take_retry()?))
}

/// The session reader can be cancelled while waiting for the relay lock
/// or downstream capacity. Until ownership passes to the next attempt,
/// cancellation must fail this hop.
struct RedispatchGuard<'a> {
  table: &'a ForwardingTable,
  trace_id: &'a TraceId,
  owner: Option<&'a RelayLock>,
}

impl Drop for RedispatchGuard<'_> {
  fn drop(&mut self) {
    if let Some(owner) = self.owner
      && let Some(hop) = take(self.table, self.trace_id, owner)
    {
      fail_upstream(&hop.upstream, self.trace_id);
    }
  }
}

struct NewHop<'a> {
  source: &'a SessionIdentity,
  upstream: &'a BoundedSender,
  capacity: usize,
}

/// A candidate may be skipped only before publication. After publication
/// only an attributed NoBranch can bring this hop back here.
async fn dispatch_open(
  forwarding: &ForwardingTable, trace_id: &TraceId, sessions: &SessionTable,
  relay_hop_deadline: Duration, (owner, mut retry): (RelayLock, Box<RetryState>),
  initial: Option<NewHop<'_>>,
) {
  let mut guard = RedispatchGuard {
    table: forwarding,
    trace_id,
    owner: initial.is_none().then_some(&owner),
  };
  let local = retry.context.current().clone();
  let started = retry.started;
  let mut exhausted = AckStatus::NoBranch;
  let status = loop {
    // Between candidates a queued close can retire this registration.
    let relay = if initial.is_none() {
      let remaining = relay_hop_deadline.saturating_sub(started.elapsed());
      let Ok(lock) = tokio::time::timeout(remaining, owner.lock()).await else {
        break AckStatus::Failed;
      };
      if !locked(forwarding)
        .get(trace_id)
        .is_some_and(|hop| Arc::ptr_eq(&hop.relay_lock, &owner))
      {
        return;
      }
      Some(lock)
    } else {
      None
    };
    if started.elapsed() >= relay_hop_deadline {
      break AckStatus::Failed;
    }
    let Some(candidate) = retry.candidates.pop() else {
      drop(relay);
      info!(target: TARGET, %trace_id, node = %local, role = "relay", stage = "exhausted",
        status = ?exhausted, "forwarded route exhausted its branches; failing upstream");
      break exhausted;
    };
    let entry = match sessions.lock() {
      Ok(guard) => guard.get(&candidate).filter(|entry| entry.alive()).cloned(),
      Err(_) => break AckStatus::Failed,
    };
    let Some(entry) = entry else {
      drop(relay);
      info!(target: TARGET, %trace_id, node = %local, role = "relay", stage = "skipped",
        reason = "no_session", next_hop = %candidate, "relay candidate has no live session");
      continue;
    };
    let point = Point::new(&local, &candidate, "relay", "out");
    let outgoing = OpenFrame {
      route: Some(retry.context.hop.clone()),
      ..retry.open.clone()
    };
    // Alternatives plan their own remainder without charging another hop.
    retry.context = retry.context.replanned();
    let prepared = prepare_open(&entry, &outgoing, started, relay_hop_deadline).await;
    let (reservation, frame) = match prepared {
      Ok(pair) => pair,
      Err(kind) => {
        drop(relay);
        point.open(&outgoing, "failed");
        match kind {
          ErrorKind::StreamInterrupted | ErrorKind::ShuttingDown => {
            exhausted = AckStatus::Failed;
            continue;
          }
          ErrorKind::Conflict if initial.is_some() => break AckStatus::Unsupported,
          _ => break AckStatus::from_kind(kind),
        }
      }
    };
    {
      // Enqueue and bind the ACK owner under the same attribution lock.
      let mut table = locked(forwarding);
      let (upstream, source) = if let Some(new) = &initial {
        if let Some(status) = registration_rejection(&table, new.capacity, trace_id) {
          drop(table);
          drop(relay);
          point.open(&outgoing, "failed");
          break status;
        }
        (new.upstream, new.source)
      } else {
        let Some(hop) = table
          .get(trace_id)
          .filter(|hop| Arc::ptr_eq(&hop.relay_lock, &owner))
        else {
          return;
        };
        (&hop.upstream, &hop.upstream_session)
      };
      if started.elapsed() >= relay_hop_deadline
        || !entry.alive()
        || !reservation.publish(upstream.clone(), frame)
      {
        drop(table);
        drop(relay);
        point.open(&outgoing, "failed");
        exhausted = AckStatus::Failed;
        continue;
      }
      let hop = ForwardingHop {
        upstream: upstream.clone(),
        downstream: entry.frames.clone(),
        downstream_acks: entry.pending_acks.clone(),
        upstream_session: source.clone(),
        #[cfg(test)]
        downstream_session: SessionIdentity::new(candidate.clone(), entry.session_id().clone()),
        relay_lock: owner.clone(),
        deadline: None,
        phase: HopPhase::Discovering(retry),
      };
      table.insert(trace_id.clone(), hop);
      guard.owner = None;
    }
    arm_hop_deadline(
      forwarding,
      &owner,
      &entry.pending_acks,
      trace_id,
      relay_hop_deadline.saturating_sub(started.elapsed()),
    );
    drop(relay);
    point.open(
      &outgoing,
      if initial.is_some() {
        "forwarded"
      } else {
        "redispatched"
      },
    );
    return;
  };
  guard.owner = None;
  if let Some(new) = initial {
    new.upstream.try_send_status(trace_id, status);
  } else if let Some(hop) = take(forwarding, trace_id, &owner) {
    hop.upstream.try_send_status(trace_id, status);
  }
}

/// Plans this hop's route when the carried path is exhausted: a connected
/// destination is one hop, otherwise the registered route policy plans the
/// path (the built-in policy answers from the learned topology, or with
/// one trace-keyed relay hop while nothing has been learned). Check the
/// first hop's liveness here; `plan_of` checks shape and `forward` checks
/// the proposed suffix against the route so far.
async fn plan_path(
  registry: &RoutingRegistry, route_policy: &QualifiedTag, trace: &TraceId, destination: &NodeId,
  local: &NodeId, peers: &[NodeId], remaining_hops: u32,
) -> Result<Vec<NodeId>> {
  if peers.contains(destination) {
    return Ok(vec![destination.clone()]);
  }
  // A policy that offers no plan leaves this hop without a route.
  let path = resolve_plan(
    registry,
    route_policy,
    trace,
    destination,
    local,
    peers,
    remaining_hops,
  )
  .await?
  .ok_or_else(|| Error::route_unavailable("route policy"))?;
  if path.first().is_some_and(|first| !peers.contains(first)) {
    // A plan that leaves along a node without a live session cannot carry
    // the frame; policies returning such paths fail closed here.
    return Err(Error::route_unavailable("route hop"));
  }
  Ok(path)
}

/// Whether an acknowledgement arriving on the session that owns `acks`
/// may steer the hop registered for `trace_id`. With no forwarding hop
/// at this node the acknowledgement resolves that session's own pending
/// admission (the origin's synchronous waiter). With
/// one, the receiving session must be the hop's current downstream
/// (the same pending-admission map), and the hop's phase decides what
/// else the acknowledgement must prove: a discovering hop answers only
/// its live attempt's standing waiter, so a latecomer from a branch the
/// hop already abandoned (a failed or deadline-expired attempt) cannot
/// consume the live attempt's entry, clear its retry arm, or flip its
/// route record. An admitted hop needs
/// nothing further: its one-shot admission waiter was consumed when
/// admission resolved, and the downstream session it certified owns
/// the stream's flow-control events for the stream's whole life, so a
/// legitimate late failure from it still steers. The acks lock nests
/// inside the forwarding table guard.
fn ack_from_current_downstream(
  table: &HashMap<TraceId, ForwardingHop>, acks: &PendingAdmissions, trace_id: &TraceId,
) -> bool {
  let Some(hop) = table.get(trace_id) else {
    // No forwarding hop at this node: the origin-side (or terminal)
    // acknowledgement path stays attribution-free by construction.
    return true;
  };
  if !acks.is_same_map(&hop.downstream_acks) {
    return false;
  }
  match hop.phase {
    HopPhase::Discovering(_) => acks.holds_relay(trace_id),
    HopPhase::Admitted => true,
    HopPhase::Redispatching => false,
  }
}

/// Relays one acknowledgement from an admitted hop's bound downstream
/// session upstream with its status preserved: the one-shot admission
/// waiter was consumed when admission resolved, so the hop itself (the
/// stream's owner for its whole life) carries the later flow-control
/// events (a mid-stream failure).
fn relay_admitted_ack(upstream: &BoundedSender, ack: &AckFrame) {
  if matches!(ack.status, AckStatus::Admitted | AckStatus::NoBranch) {
    // Admission is final. Never contradict it with a late NoBranch:
    // the upstream might not have received the original ACK.
    return;
  }
  let queued = upstream.try_ack(ack);
  if let Some(point) = upstream.point("relay", "out") {
    point.ack(ack, if queued { "forwarded" } else { "failed" });
  }
}

/// The routing-plane handles one session read loop hands to the
/// acknowledgement decision: the forwarding table, the session table, the
/// origin's route records, the typed event hub, and the session endpoints.
/// The read loop builds the bundle from its session context.
pub(crate) struct SessionAckContext<'a> {
  pub(crate) forwarding: &'a ForwardingTable,
  pub(crate) sessions: &'a SessionTable,
  pub(crate) routes: &'a RouteTable,
  pub(crate) events: &'a EventHub,
  pub(crate) local: &'a NodeId,
  pub(crate) peer: &'a NodeId,
  pub(crate) relay_hop_deadline: Duration,
}

/// The read loop's acknowledgement decision, one home for the whole
/// routing-plane policy an inbound acknowledgement drives:
/// attribution (late acknowledgements from superseded branches are
/// dropped), discovering-hop branch re-dispatch, admitted marking,
/// pending-admission resolution, and the terminal-failure flip of the
/// route record plus its event.
pub(crate) async fn on_session_ack(
  context: &SessionAckContext<'_>, ack: AckFrame, acks: &PendingAdmissions,
) {
  let incoming =
    |role, stage: &str| Point::new(context.local, context.peer, role, "in").ack(&ack, stage);
  // Attribution and phase transition must see the same registration.
  // Retain the send result, never call the subscriber under this lock.
  let mut relayed = None;
  let retry = {
    let mut table = locked(context.forwarding);
    if acks.discard_ack(&ack.trace_id) || !ack_from_current_downstream(&table, acks, &ack.trace_id)
    {
      drop(table);
      incoming("relay", "discarded");
      return;
    }
    match table.get_mut(&ack.trace_id) {
      Some(hop) if matches!(hop.phase, HopPhase::Admitted) => {
        // A local reply may reuse this trace after relay admission. Its
        // standing waiter owns the ACK before the admitted-hop fallback.
        if !resolve_ack(&ack, acks, context.routes, &mut relayed) {
          let upstream = hop.upstream.clone();
          // Failure ends this relay, not a local route sharing its trace.
          // The origin cancels its body and will not send another End.
          if ack.status == AckStatus::Failed {
            table.remove(&ack.trace_id);
          }
          drop(table);
          incoming("relay", "received");
          return relay_admitted_ack(&upstream, &ack);
        }
        None
      }
      Some(hop) if ack.status == AckStatus::NoBranch => begin_retry(hop, &ack.trace_id),
      Some(hop) if ack.status != AckStatus::Admitted => {
        // Refusals and unknown admission outcomes are final. Keep their
        // wire status, and don't flip an unrelated local route on Failed.
        if resolve_ack(&ack, acks, context.routes, &mut relayed) {
          if let Some(timer) = hop.deadline.take() {
            timer.abort();
          }
          table.remove(&ack.trace_id);
        }
        None
      }
      hop => {
        if resolve_ack(&ack, acks, context.routes, &mut relayed)
          && let Some(hop) = hop
        {
          mark_admitted(hop);
        }
        None
      }
    }
  };
  incoming(
    if retry.is_some() || relayed.is_some() {
      "relay"
    } else {
      "source"
    },
    "received",
  );
  if let Some((upstream, queued)) = relayed {
    if let Some(point) = upstream.point("relay", "out") {
      point.ack(&ack, if queued { "forwarded" } else { "failed" });
    }
    return;
  }
  if let Some(retry) = retry {
    info!(target: TARGET, trace_id = %ack.trace_id, node = %context.local, role = "relay", stage = "retry",
      reason = "ack", peer = %context.peer, status = ?ack.status, "retrying failed branch");
    dispatch_open(
      context.forwarding,
      &ack.trace_id,
      context.sessions,
      context.relay_hop_deadline,
      retry,
      None,
    )
    .await;
  } else if ack.status == AckStatus::Failed {
    flip_terminal_route(context, &ack, acks);
  }
}

/// A late failure for an admitted stream (a downstream hop died mid-flight)
/// still terminates the origin's route observation. This writer races the
/// origin pump's end-of-stream `Delivered`, and the route table's monotonic
/// terminal machine converges them deterministically: the failure overrides
/// a recorded `Delivered`, and once recorded it refuses every later update,
/// so when the report reaches this node the origin's record ends
/// `Failed(StreamInterrupted)` under either ordering.
fn flip_terminal_route(context: &SessionAckContext<'_>, ack: &AckFrame, acks: &PendingAdmissions) {
  let Some(Some(bytes)) = update_route(context.routes, &ack.trace_id, |record| {
    if !record.admitted_by.matches(acks) {
      return None;
    }
    record.update(RouteState::Failed(ErrorKind::StreamInterrupted));
    Some(record.bytes_forwarded)
  }) else {
    return;
  };
  info!(target: TARGET, trace_id = %ack.trace_id, node = %context.local, role = "source", peer = %context.peer,
    stage = "terminal", phase = "downstream", result = "failed", error = ?ErrorKind::StreamInterrupted, bytes,
    "downstream failure reported");
  context
    .events
    .emit(RouteChanged::new(RouteHandle::from_trace_id(
      ack.trace_id.clone(),
    )));
}

/// Resolves one pending outbound admission. The admitting node is this
/// session's authenticated peer, so the acknowledgement can name it for
/// the synchronous sender's `DeliveryAck`.
fn resolve_ack(
  ack: &AckFrame, acks: &PendingAdmissions, routes: &RouteTable,
  relayed: &mut Option<(BoundedSender, bool)>,
) -> bool {
  let Some(entry) = acks.take(&ack.trace_id) else {
    return false;
  };
  match entry {
    PendingAck::Wait { notify, .. } => {
      // The single AckStatus->kind mapping lives on the wire type; `Admitted`
      // carries the admission time and every rejection its typed kind.
      let outcome = match ack.status.to_kind() {
        None => checked_from_millis(ack.admitted_at_millis).ok_or(ErrorKind::InvalidInput),
        Some(kind) => Err(kind),
      };
      // Bind before waking the pump: the next frame may be Failed while
      // the route is still Routing. NoBranch never grants this authority.
      if outcome.is_ok() {
        update_route(routes, &ack.trace_id, |record| {
          record.admitted_by = acks.source();
        });
      }
      let _ = notify.send(outcome);
    }
    PendingAck::Relay { upstream } => {
      // Relay the destination's acknowledgement to the previous hop with
      // its status preserved.
      let queued = upstream.try_ack(ack);
      *relayed = Some((upstream, queued));
    }
  }
  true
}

/// A waiter on a retired relay lock cannot close a replacement hop.
fn take(table: &ForwardingTable, trace_id: &TraceId, owner: &RelayLock) -> Option<ForwardingHop> {
  let mut guard = locked(table);
  if !Arc::ptr_eq(&guard.get(trace_id)?.relay_lock, owner) {
    return None;
  }
  let mut hop = guard.remove(trace_id)?;
  if let Some(deadline) = hop.deadline.take() {
    deadline.abort();
  }
  if matches!(hop.phase, HopPhase::Discovering(_)) {
    hop.downstream_acks.retire_relay(trace_id);
  }
  Some(hop)
}

#[cfg(test)]
pub(crate) fn register(
  table: &ForwardingTable, trace_id: TraceId, hop: ForwardingHop,
) -> Result<(), Error> {
  let mut guard = locked(table);
  if guard.contains_key(&trace_id) {
    return Err(Error::conflict("forwarded route"));
  }
  guard.insert(trace_id, hop);
  Ok(())
}

/// Reserve capacity without exposing a frame to the downstream writer.
async fn prepare_open<'a>(
  entry: &'a crate::session::stream::SessionEntry, open: &'a OpenFrame,
  started: tokio::time::Instant, budget: Duration,
) -> Result<(RelayReservation<'a>, PreparedFrame<'a>), ErrorKind> {
  let reservation = entry.pending_acks.reserve_relay(&open.trace_id)?;
  let frame = entry.open_frame(open).map_err(|error| error.kind())?;
  let send = entry.frames.prepare_send(frame);
  let frame = tokio::time::timeout(budget.saturating_sub(started.elapsed()), send)
    .await
    .map_err(|_| ErrorKind::StreamInterrupted)?
    .map_err(|error| error.kind())?;
  Ok((reservation, frame))
}

/// Arms the explicit per-hop budget for one forwarded open: after
/// `relay_hop_deadline` a still-pending relay entry expires. Silence
/// cannot rule out admission, so it ends discovery without replay. A
/// faster outcome (acknowledged, failed, or session teardown) removes
/// the entry first, so the task's removal finds nothing and exits. The
/// timer is OWNED, not fire-and-forget: its abort handle is registered
/// on the hop, and whichever path resolves the attempt takes the handle
/// and aborts the sleeping task, so a resolved attempt leaks no
/// short-lived timer for the rest of the budget.
fn arm_hop_deadline(
  forwarding: &ForwardingTable, owner: &RelayLock, downstream_acks: &PendingAdmissions,
  trace_id: &TraceId, relay_hop_deadline: Duration,
) {
  let mut guard = locked(forwarding);
  let Some(hop) = guard.get_mut(trace_id) else {
    return;
  };
  if !Arc::ptr_eq(&hop.relay_lock, owner)
    || !hop.downstream_acks.is_same_map(downstream_acks)
    || !matches!(hop.phase, HopPhase::Discovering(_))
  {
    return;
  }
  let table = Arc::clone(forwarding);
  let owner = owner.clone();
  let downstream_acks = downstream_acks.clone();
  let trace_id = trace_id.clone();
  let timeout = tokio::time::sleep(relay_hop_deadline);
  let timer = tokio::spawn(async move {
    timeout.await;
    let expired = {
      let mut guard = locked(&table);
      let Some(hop) = guard.get_mut(&trace_id) else {
        return;
      };
      if !Arc::ptr_eq(&hop.relay_lock, &owner) || !hop.downstream_acks.is_same_map(&downstream_acks)
      {
        return;
      }
      if !matches!(hop.phase, HopPhase::Discovering(_)) || !downstream_acks.retire_relay(&trace_id)
      {
        return;
      }
      guard.remove(&trace_id)
    };
    if let Some(hop) = expired
      && let HopPhase::Discovering(retry) = hop.phase
    {
      info!(target: TARGET, %trace_id, node = %retry.context.current(), role = "relay", stage = "terminal",
        reason = "deadline", deadline = ?relay_hop_deadline, "relay hop deadline expired");
      interrupt_open(&hop.downstream, &downstream_acks, &trace_id, "relay");
      fail_upstream(&hop.upstream, &trace_id);
    }
  });
  hop.deadline = Some(timer.abort_handle());
}

/// The loop-free next-hop candidates for one forwarded open: the alive
/// peers minus the visited chain, the source, and the current holder. They
/// are the eligible first hops of a fallback plan and the alternative
/// branches of a failed attempt, so strictly forward progress stays
/// structural: the candidate set shrinks with every hop.
fn loop_free_candidates(
  source: &NodeId, current: &NodeId, visited: &[NodeId], peers: &[NodeId],
) -> Vec<NodeId> {
  peers
    .iter()
    .filter(|peer| *peer != current && *peer != source && !visited.contains(peer))
    .cloned()
    .collect()
}

fn reject_open(upstream: &BoundedSender, trace_id: &TraceId) {
  upstream.try_send_status(trace_id, AckStatus::Unsupported);
}

fn fail_upstream(upstream: &BoundedSender, trace_id: &TraceId) {
  upstream.try_send_status(trace_id, AckStatus::Failed);
}

#[cfg(test)]
mod tests {
  use super::loop_free_candidates;

  /// The loop-free candidate set excludes the visited chain, the source,
  /// and the current holder: a minimum-id policy then walks the ring in
  /// strictly forward progress, never cycling between two mutual
  /// minima until the hop budget dies.
  #[test]
  fn loop_free_candidates_exclude_the_whole_chain() {
    let peers: Vec<crate::NodeId> = (1_u8..=9).map(node).collect();
    // Mid-route state on the n2-originated ring walk: current holder n1,
    // chain n2->n3->n4->n5 behind it.
    let candidates = loop_free_candidates(
      &node(2),
      &node(1),
      &[node(2), node(3), node(4), node(5)],
      &peers,
    );
    assert_eq!(
      candidates,
      vec![node(6), node(7), node(8), node(9)],
      "only unvisited forward candidates remain"
    );
  }

  use minicbor::bytes::ByteVec;

  use super::{EndReason, ForwardingHop, new_table, relay_chunk, relay_end};
  use crate::{
    NodeId, TraceId,
    packet::wire::{AckStatus, ChunkFrame, EndFrame},
    protocol::wire::PacketKind,
  };

  fn node(value: u8) -> NodeId {
    NodeId::parse(&format!("node-{value:021}")).unwrap()
  }

  fn trace(seed: u32) -> TraceId {
    TraceId::parse(&format!("trace-{seed:021}")).unwrap()
  }

  /// The exact session identity one test hop binds to: a peer plus one
  /// session incarnation of it (a second incarnation of the same peer is a
  /// different identity).
  fn identity(peer: u8, incarnation: u32) -> super::SessionIdentity {
    super::SessionIdentity::new(
      node(peer),
      crate::SessionId::parse(&format!("session-{incarnation:021}")).unwrap(),
    )
  }

  #[tokio::test]
  async fn open_checks_holder_and_budget_before_calling_route_policy() {
    use std::sync::{
      Arc,
      atomic::{AtomicUsize, Ordering},
    };

    #[derive(Debug, Default)]
    struct CountingPolicy(AtomicUsize);

    impl crate::RouteNextHop for CountingPolicy {
      fn plan<'a>(
        &'a self, view: crate::NextHopView<'a>,
      ) -> crate::BoxFuture<'a, crate::Result<Option<Vec<NodeId>>>> {
        assert_eq!(view.remaining_hops(), 0);
        self.0.fetch_add(1, Ordering::Relaxed);
        Box::pin(async { Ok(None) })
      }
    }

    let policy = Arc::new(CountingPolicy::default());
    let tag = crate::QualifiedTag::parse("example.com/route-policies/count").unwrap();
    let mut registry = super::RoutingRegistry::new();
    registry
      .register_next_hop(tag.clone(), policy.clone())
      .unwrap();
    let source = identity(1, 1);
    let forwarding = new_table();
    // Only the final, valid envelope may reach the policy, which defers.
    for (holder, budget, calls, status) in [
      (3, 1, 0, AckStatus::Unsupported),
      (1, 0, 0, AckStatus::NoBranch),
      (1, 1, 1, AckStatus::NoBranch),
    ] {
      let (upstream, mut replies) = crate::session::stream::test_queue(1, usize::MAX);
      let open = super::OpenFrame {
        replyable: false,
        trace_id: trace(1),
        source: node(1),
        destination: node(9),
        protocol: crate::ProtocolTag::parse("radiata.woooo.tech/protocols/test-echo").unwrap(),
        metadata: crate::StreamMetadata::new(),
        route: Some(crate::routing::HopState {
          current: node(holder),
          visited: Vec::new(),
          remaining_hops: budget,
          path: Vec::new(),
        }),
      };
      assert!(
        super::open(
          &node(2),
          source.peer(),
          &source,
          open,
          &upstream,
          &super::SessionTable::default(),
          &forwarding,
          &registry,
          &tag,
          1,
          std::time::Duration::from_secs(1),
        )
        .await
      );
      assert_eq!(policy.0.load(Ordering::Relaxed), calls);
      assert!(!super::contains(&forwarding, &trace(1)));
      drop(upstream);
      let frame = replies.recv().await.unwrap();
      let ack = super::wire::decode_ack(&frame.body, crate::protocol::CONTROL_CBOR_LIMITS).unwrap();
      assert_eq!(ack.status, status);
      assert_eq!(ack.trace_id, trace(1));
    }
  }

  /// One plain (pure relay) hop between the given frame senders, owned by
  /// `upstream_peer`'s first incarnation and forwarding to
  /// `downstream_peer`'s first incarnation.
  fn hop(
    upstream: crate::session::stream::BoundedSender,
    downstream: crate::session::stream::BoundedSender,
  ) -> ForwardingHop {
    hop_between(upstream, downstream, 9, 7)
  }

  fn hop_between(
    upstream: crate::session::stream::BoundedSender,
    downstream: crate::session::stream::BoundedSender, upstream_peer: u8, downstream_peer: u8,
  ) -> ForwardingHop {
    ForwardingHop {
      upstream,
      downstream,
      downstream_acks: super::PendingAdmissions::new(
        crate::session::stream::MAX_PENDING_ADMISSIONS,
      ),
      upstream_session: identity(upstream_peer, 1),
      downstream_session: identity(downstream_peer, 2),
      relay_lock: std::sync::Arc::new(tokio::sync::Mutex::new(())),
      phase: super::HopPhase::Admitted,
      deadline: None,
    }
  }

  fn chunk(seed: u32, sequence: u64, payload: u8) -> ChunkFrame {
    ChunkFrame {
      trace_id: trace(seed),
      sequence,
      bytes: ByteVec::from(vec![payload; 16]),
    }
  }

  // ---- Frames pass once, in strict prefix order ----

  /// Chunks relay in their wire sequence and the end frame terminates the
  /// hop; nothing is duplicated, reordered, or echoed upstream.
  #[tokio::test]
  async fn frames_relay_once_in_prefix_order() {
    let table = new_table();
    let (upstream_tx, mut upstream_rx) = crate::session::stream::test_queue(16, usize::MAX);
    let upstream_keep = upstream_tx.clone();
    let (downstream_tx, mut downstream_drain) = crate::session::stream::test_queue(16, usize::MAX);
    super::register(&table, trace(1), hop(upstream_tx, downstream_tx)).unwrap();

    for sequence in 0..5_u64 {
      let frame = chunk(1, sequence, payload_byte(sequence));
      assert!(relay_chunk(&table, &identity(9, 1), &frame).await);
    }
    assert!(
      relay_end(
        &table,
        &identity(9, 1),
        &EndFrame {
          trace_id: trace(1),
          reason: EndReason::Completed,
        }
      )
      .await
    );
    // The terminal direction closed the hop.
    assert!(!super::contains(&table, &trace(1)));

    // Downstream sees exactly five ordered chunks then the end frame.
    let mut seen = Vec::new();
    for _ in 0..6 {
      let frame = downstream_drain.recv().await.unwrap();
      match frame.kind {
        PacketKind::Chunk => {
          let decoded =
            crate::packet::wire::decode_chunk(&frame.body, crate::protocol::CONTROL_CBOR_LIMITS)
              .unwrap();
          assert_eq!(decoded.sequence, seen.len() as u64);
          assert_eq!(decoded.bytes[0], payload_byte(decoded.sequence));
          seen.push(decoded.sequence);
        }
        PacketKind::End => break,
        other => panic!("unexpected forwarded frame kind {other:?}"),
      }
    }
    assert_eq!(seen.len(), 5);
    // No failure was reported upstream (an empty open queue, or one that
    // already closed after the keep clone dropped, both prove it).
    drop(upstream_keep);
    assert!(matches!(
      upstream_rx.recv().now_or_never(),
      None | Some(None)
    ));
  }

  fn payload_byte(sequence: u64) -> u8 {
    u8::try_from(sequence * 7 % 251).unwrap_or(1)
  }

  use futures_util::FutureExt;

  // ---- Backpressure crosses hops ----

  /// A saturated downstream queue stalls the relay, so nothing buffers
  /// without bound; draining resumes it exactly where it stopped.
  #[tokio::test]
  async fn slow_downstream_stalls_the_relay_until_it_progresses() {
    let table = new_table();
    let (upstream_tx, mut upstream_rx) = crate::session::stream::test_queue(16, usize::MAX);
    let upstream_keep = upstream_tx.clone();
    // One-message downstream queue: the second chunk must stall.
    let (downstream_tx, mut downstream_drain) = crate::session::stream::test_queue(1, usize::MAX);
    super::register(&table, trace(2), hop(upstream_tx, downstream_tx)).unwrap();

    let feeder = identity(9, 1);
    assert!(relay_chunk(&table, &feeder, &chunk(2, 0, 1)).await);
    // The first frame occupies the only slot: this relay cannot finish yet.
    let second = chunk(2, 1, 2);
    let stalled = relay_chunk(&table, &feeder, &second);
    let mut stalled = Box::pin(stalled);
    for _ in 0..20 {
      if stalled.as_mut().now_or_never().is_some() {
        panic!("the relay ignored downstream backpressure");
      }
      tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }

    // Draining one frame lets the stalled relay proceed.
    let _ = downstream_drain.recv().await.unwrap();
    assert!(stalled.await);
    let _ = downstream_drain.recv().await.unwrap();
    // Both chunks arrived in order, and nothing failed upstream.
    drop(upstream_keep);
    assert!(upstream_rx.recv().now_or_never().is_none());
  }

  // ---- Explicit typed interruption, never a replay ----

  /// A dead downstream session reports one failed acknowledgement upstream
  /// and removes the hop; later frames for that trace are dropped silently.
  #[tokio::test]
  async fn dead_downstream_fails_the_route_upstream_exactly_once() {
    let table = new_table();
    let (upstream_tx, mut upstream_rx) = crate::session::stream::test_queue(16, usize::MAX);
    let upstream_keep = upstream_tx.clone();
    let (downstream_tx, downstream_rx) = crate::session::stream::test_queue(16, usize::MAX);
    super::register(&table, trace(3), hop(upstream_tx, downstream_tx)).unwrap();
    drop((downstream_rx,));

    assert!(relay_chunk(&table, &identity(9, 1), &chunk(3, 0, 1)).await);
    // The hop is gone; further traffic for the trace is dropped silently.
    assert!(!relay_chunk(&table, &identity(9, 1), &chunk(3, 1, 2)).await);
    assert!(!super::contains(&table, &trace(3)));

    // Exactly one typed failure reached the upstream holder.
    let frame = upstream_rx.recv().await.unwrap();
    assert_eq!(frame.kind, PacketKind::Ack);
    let ack =
      crate::packet::wire::decode_ack(&frame.body, crate::protocol::CONTROL_CBOR_LIMITS).unwrap();
    assert_eq!(ack.trace_id, trace(3));
    assert_eq!(ack.status, AckStatus::Failed);
    drop(upstream_keep);
    assert!(matches!(
      upstream_rx.recv().now_or_never(),
      None | Some(None)
    ));
  }

  /// When the feeding session ends, every hop it feeds receives an
  /// explicit typed end downstream and leaves the table; no reopen path
  /// continues a body, and the synthesized end carries the interruption
  /// discriminant so the destination cannot mistake a truncated body for
  /// a complete one.
  #[tokio::test]
  async fn feeding_session_end_terminates_every_downstream_leg() {
    let table = new_table();
    let feeder = identity(9, 1);
    let mut downstreams = Vec::new();
    for seed in [4_u32, 5] {
      let (upstream_tx, _) = crate::session::stream::test_queue(16, usize::MAX);
      let (downstream_tx, downstream_drain) = crate::session::stream::test_queue(1, usize::MAX);
      super::register(
        &table,
        trace(seed),
        hop_between(upstream_tx, downstream_tx, 9, seed as u8),
      )
      .unwrap();
      downstreams.push(downstream_drain);
    }
    // Saturate whichever leg the table visits first. Its interruption
    // must wait behind the chunk without delaying the other consumer.
    let slow = if super::locked(&table).keys().next() == Some(&trace(4)) {
      4
    } else {
      5
    };
    assert!(relay_chunk(&table, &feeder, &chunk(slow, 0, 1)).await);
    let mut close = Box::pin(super::close_for_session(&table, &feeder));
    assert!(futures_util::poll!(&mut close).is_pending());
    assert!(
      !super::contains(&table, &trace(9 - slow)),
      "a full leg held up an unrelated interruption"
    );
    let queued = downstreams[(slow - 4) as usize].recv().await.unwrap();
    assert_eq!(queued.kind, PacketKind::Chunk);
    close.await;
    assert!(!super::contains(&table, &trace(4)));
    assert!(!super::contains(&table, &trace(5)));
    // Both downstream legs received the typed interruption end (never a
    // normal completion), so the destination surfaces a truncated body.
    for mut drain in downstreams {
      let frame = drain.recv().await.unwrap();
      assert_eq!(frame.kind, PacketKind::End);
      let end =
        crate::packet::wire::decode_end(&frame.body, crate::protocol::CONTROL_CBOR_LIMITS).unwrap();
      assert_eq!(end.reason, crate::packet::wire::EndReason::Interrupted);
    }
    // An unrelated feeder's hops are untouched.
    let (upstream_tx, _) = crate::session::stream::test_queue(16, usize::MAX);
    let (downstream_tx, _) = crate::session::stream::test_queue(16, usize::MAX);
    super::register(
      &table,
      trace(6),
      hop_between(upstream_tx, downstream_tx, 8, 7),
    )
    .unwrap();
    super::close_for_session(&table, &identity(9, 1)).await;
    assert!(super::contains(&table, &trace(6)));
  }

  /// Regression: a retired session generation's teardown must
  /// not close the routes a replacement session for the same peer just
  /// registered. The winner's hop is registered first (the barrier), and
  /// only then is the old generation's cleanup released; the winner's route
  /// survives untouched while the old generation's own hop still receives
  /// the explicit interrupted end downstream.
  #[tokio::test]
  async fn retired_generation_cleanup_leaves_the_replacement_sessions_routes() {
    let table = new_table();
    // Two incarnations of the same peer: the old session and its
    // replacement (the winner).
    let old = identity(9, 1);
    let winner = identity(9, 2);
    assert_eq!(old.peer(), winner.peer());
    assert_ne!(old, winner, "a replacement is a different identity");

    // The winner's route: registered before the old generation's cleanup
    // is released.
    let (winner_upstream, _winner_upstream_rx) = crate::session::stream::test_queue(16, usize::MAX);
    let (winner_downstream, mut winner_drain) = crate::session::stream::test_queue(16, usize::MAX);
    super::register(
      &table,
      trace(11),
      super::ForwardingHop {
        upstream: winner_upstream,
        downstream: winner_downstream,
        downstream_acks: super::PendingAdmissions::new(
          crate::session::stream::MAX_PENDING_ADMISSIONS,
        ),
        upstream_session: winner.clone(),
        downstream_session: identity(7, 3),
        relay_lock: std::sync::Arc::new(tokio::sync::Mutex::new(())),
        phase: super::HopPhase::Admitted,
        deadline: None,
      },
    )
    .unwrap();
    // The same peer's old generation still owns one hop of its own.
    let (old_upstream, _old_upstream_rx) = crate::session::stream::test_queue(16, usize::MAX);
    let (old_downstream, mut old_drain) = crate::session::stream::test_queue(16, usize::MAX);
    super::register(
      &table,
      trace(12),
      super::ForwardingHop {
        upstream: old_upstream,
        downstream: old_downstream,
        downstream_acks: super::PendingAdmissions::new(
          crate::session::stream::MAX_PENDING_ADMISSIONS,
        ),
        upstream_session: old.clone(),
        downstream_session: identity(7, 3),
        relay_lock: std::sync::Arc::new(tokio::sync::Mutex::new(())),
        phase: super::HopPhase::Admitted,
        deadline: None,
      },
    )
    .unwrap();

    // Barrier: the old generation's cleanup runs only after the winner's
    // route is installed.
    let (release, released) = tokio::sync::oneshot::channel::<()>();
    let closer_table = table.clone();
    let closer_identity = old.clone();
    let closer = tokio::spawn(async move {
      let _ = released.await;
      super::close_for_session(&closer_table, &closer_identity).await;
    });
    release.send(()).unwrap();
    closer.await.unwrap();

    // The winner's route survived; the old generation's hop was terminated
    // with an explicit interrupted end.
    assert!(
      super::contains(&table, &trace(11)),
      "the replacement session's route must survive the retired generation's cleanup"
    );
    assert!(!super::contains(&table, &trace(12)));
    let frame = old_drain.recv().await.unwrap();
    assert_eq!(frame.kind, PacketKind::End);
    let end =
      crate::packet::wire::decode_end(&frame.body, crate::protocol::CONTROL_CBOR_LIMITS).unwrap();
    assert_eq!(end.reason, crate::packet::wire::EndReason::Interrupted);
    // The winner's downstream leg never saw a spurious end.
    use futures_util::FutureExt;
    assert!(winner_drain.recv().now_or_never().is_none());
  }

  /// A teardown may have to wait while an old hop finishes. Even the
  /// same session can subsequently use the trace for a fresh registration.
  #[tokio::test]
  async fn queued_relays_and_cleanup_cannot_follow_a_reused_trace() {
    let table = new_table();
    let feeder = identity(9, 1);
    let (upstream, _acks) = crate::session::stream::test_queue(8, usize::MAX);
    let (downstream, mut drain) = crate::session::stream::test_queue(8, usize::MAX);
    let old = hop(upstream.clone(), downstream.clone());
    let old_acks = old.downstream_acks.clone();
    let owner = old.relay_lock.clone();
    let guard = owner.lock().await;
    super::register(&table, trace(8), old).unwrap();

    let body = chunk(8, 0, 1);
    let end = EndFrame {
      trace_id: trace(8),
      reason: EndReason::Completed,
    };
    let mut send = Box::pin(relay_chunk(&table, &feeder, &body));
    let mut finish = Box::pin(relay_end(&table, &feeder, &end));
    let mut close = Box::pin(super::close_for_session(&table, &feeder));
    assert!(send.as_mut().now_or_never().is_none());
    assert!(finish.as_mut().now_or_never().is_none());
    assert!(close.as_mut().now_or_never().is_none());

    assert!(old_acks.drain().is_empty());
    super::close_drained_attempts(&table, &old_acks);
    super::register(&table, trace(8), hop(upstream, downstream)).unwrap();
    drop(guard);
    assert!(send.await);
    assert!(finish.await);
    close.await;
    assert!(super::contains(&table, &trace(8)));
    assert!(drain.recv().now_or_never().is_none());
  }

  #[tokio::test]
  async fn cancelled_end_and_cleanup_leave_one_interruption_for_teardown() {
    let table = new_table();
    let feeder = identity(9, 1);
    let (upstream, _acks) = crate::session::stream::test_queue(8, usize::MAX);
    let (downstream, mut writer) = crate::session::stream::test_queue(1, usize::MAX);
    super::register(&table, trace(8), hop(upstream, downstream.clone())).unwrap();
    assert!(relay_chunk(&table, &feeder, &chunk(8, 0, 1)).await);
    let end = EndFrame {
      trace_id: trace(8),
      reason: EndReason::Completed,
    };
    assert!(relay_end(&table, &feeder, &end).now_or_never().is_none());
    assert!(
      super::close_for_session(&table, &feeder)
        .now_or_never()
        .is_none()
    );
    assert_eq!(writer.recv().await.unwrap().kind, PacketKind::Chunk);
    super::close_for_session(&table, &feeder).await;
    let frame = writer.recv().now_or_never().flatten().unwrap();
    let end = super::wire::decode_end(&frame.body, crate::protocol::CONTROL_CBOR_LIMITS).unwrap();
    assert_eq!(end.reason, EndReason::Interrupted);
    assert_eq!(end.trace_id, trace(8));
    assert!(!super::contains(&table, &trace(8)));
    assert!(writer.recv().now_or_never().is_none());
  }

  #[tokio::test(start_paused = true)]
  async fn downstream_teardown_wins_once_against_a_stalled_chunk_and_queued_end() {
    let table = new_table();
    let feeder = identity(9, 1);
    let (upstream, mut replies) = crate::session::stream::test_queue(8, usize::MAX);
    let (downstream, writer) = crate::session::stream::test_queue(1, usize::MAX);
    let paused = hop(upstream.clone(), downstream);
    let pending = paused.downstream_acks.clone();
    super::register(&table, trace(8), paused).unwrap();
    assert!(relay_chunk(&table, &feeder, &chunk(8, 0, 1)).await);
    let body = chunk(8, 1, 2);
    let end = EndFrame {
      trace_id: trace(8),
      reason: EndReason::Completed,
    };
    let mut stalled = Box::pin(relay_chunk(&table, &feeder, &body));
    let mut finish = Box::pin(relay_end(&table, &feeder, &end));
    assert!(stalled.as_mut().now_or_never().is_none());
    assert!(finish.as_mut().now_or_never().is_none());

    assert!(pending.drain().is_empty());
    super::close_drained_attempts(&table, &pending);
    assert!(!super::contains(&table, &trace(8)));
    assert!(replies.recv().now_or_never().flatten().is_some());
    drop(writer);
    assert!(stalled.await);
    assert!(finish.await);
    assert!(replies.recv().now_or_never().is_none());
  }

  #[tokio::test]
  async fn saturated_upstream_does_not_block_other_failure_reports_or_hold_hops() {
    let table = new_table();
    let (blocked, mut full) = crate::session::stream::test_queue(1, usize::MAX);
    let (ready, mut replies) = crate::session::stream::test_queue(1, usize::MAX);
    let (downstream, _writer) = crate::session::stream::test_queue(1, usize::MAX);
    blocked.try_send_status(&trace(1), super::AckStatus::Admitted);
    let first = hop(blocked.clone(), downstream.clone());
    let pending = first.downstream_acks.clone();
    let mut second = hop_between(ready, downstream, 8, 7);
    second.downstream_acks = pending.clone();
    super::register(&table, trace(2), first).unwrap();
    super::register(&table, trace(3), second).unwrap();
    assert!(pending.drain().is_empty());
    super::close_drained_attempts(&table, &pending);
    assert!(super::locked(&table).is_empty());
    let queued = full.recv().now_or_never().flatten().unwrap();
    let failure = replies.recv().now_or_never().flatten().unwrap();
    let decode = |frame: &crate::session::stream::SessionFrame| {
      crate::packet::wire::decode_ack(&frame.body, crate::protocol::CONTROL_CBOR_LIMITS).unwrap()
    };
    assert_eq!(decode(&queued).trace_id, trace(1));
    let ack = decode(&failure);
    assert_eq!(ack.trace_id, trace(3));
    assert_eq!(ack.status, super::AckStatus::Failed);
    assert!(full.recv().now_or_never().is_none());
  }

  /// A closing session's end never passes a still-in-flight chunk: the
  /// relay lock spans the backpressure await, so the downstream leg keeps
  /// the strict chunk-then-end prefix even when a session close races a
  /// stalled relay.
  #[tokio::test]
  async fn closing_session_end_queues_after_the_last_in_flight_chunk() {
    let table = new_table();
    let feeder = identity(9, 1);
    let (upstream_tx, _) = crate::session::stream::test_queue(16, usize::MAX);
    let (downstream_tx, mut downstream_drain) = crate::session::stream::test_queue(1, usize::MAX);
    super::register(
      &table,
      trace(7),
      super::ForwardingHop {
        upstream: upstream_tx,
        downstream: downstream_tx,
        downstream_acks: super::PendingAdmissions::new(
          crate::session::stream::MAX_PENDING_ADMISSIONS,
        ),
        upstream_session: feeder.clone(),
        downstream_session: identity(7, 1),
        relay_lock: std::sync::Arc::new(tokio::sync::Mutex::new(())),
        phase: super::HopPhase::Admitted,
        deadline: None,
      },
    )
    .unwrap();

    // Occupy the single downstream slot.
    assert!(relay_chunk(&table, &feeder, &chunk(7, 0, payload_byte(0))).await);
    // This relay stalls on backpressure while holding the hop's relay lock.
    let second = chunk(7, 1, payload_byte(1));
    let mut stalled = Box::pin(relay_chunk(&table, &feeder, &second));
    for _ in 0..20 {
      if stalled.as_mut().now_or_never().is_some() {
        panic!("the relay ignored downstream backpressure");
      }
      tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }

    // A concurrent session close must wait out the in-flight chunk relay,
    // so its end queues behind the queued chunk.
    let closer_table = std::sync::Arc::clone(&table);
    let closer_identity = feeder.clone();
    let closer = tokio::spawn(async move {
      super::close_for_session(&closer_table, &closer_identity).await;
    });

    // Release the stalled relay; the chunk must leave before the end.
    let released = downstream_drain.recv().await.unwrap();
    assert_eq!(released.kind, PacketKind::Chunk);
    assert!(stalled.await);
    let frame = downstream_drain.recv().await.unwrap();
    assert_eq!(frame.kind, PacketKind::Chunk);
    let decoded =
      crate::packet::wire::decode_chunk(&frame.body, crate::protocol::CONTROL_CBOR_LIMITS).unwrap();
    assert_eq!(decoded.sequence, 1);
    let frame = downstream_drain.recv().await.unwrap();
    assert_eq!(frame.kind, PacketKind::End);
    closer.await.unwrap();
    assert!(!super::contains(&table, &trace(7)));
  }
}

// ---- failure-driven branch search (pre-admission DFS) ----

#[cfg(test)]
mod retry_tests {
  use std::{sync::Arc, time::Duration};

  use futures_util::FutureExt as _;

  use super::{ForwardingHop, RetryState, new_table, owns_discovering, register};
  use crate::{
    api::Entropy,
    session::stream::{SessionTable, test_entry, test_queue},
  };

  fn node(value: u8) -> crate::NodeId {
    crate::NodeId::parse(&format!("node-{value:021}")).unwrap()
  }

  fn trace(seed: u32) -> crate::TraceId {
    crate::TraceId::parse(&format!("trace-{seed:021}")).unwrap()
  }

  fn entropy() -> Arc<dyn Entropy> {
    Arc::new(crate::identity::testing::SequenceEntropy::default())
  }

  /// The exact session identity one test hop binds to.
  fn identity(peer: u8, incarnation: u32) -> super::SessionIdentity {
    super::SessionIdentity::new(
      node(peer),
      crate::SessionId::parse(&format!("session-{incarnation:021}")).unwrap(),
    )
  }

  fn hop_with_retry(
    upstream: crate::session::stream::BoundedSender,
    downstream: crate::session::stream::BoundedSender, downstream_acks: super::PendingAdmissions,
    candidates: Vec<crate::NodeId>,
  ) -> ForwardingHop {
    let trace_id = trace(99);
    ForwardingHop {
      upstream,
      downstream,
      downstream_acks,
      upstream_session: identity(1, 1),
      downstream_session: identity(7, 1),
      relay_lock: Arc::new(tokio::sync::Mutex::new(())),
      phase: super::HopPhase::Discovering(Box::new(RetryState {
        started: tokio::time::Instant::now(),
        open: crate::packet::wire::OpenFrame {
          replyable: false,
          trace_id: trace_id.clone(),
          source: node(1),
          destination: node(9),
          protocol: crate::ProtocolTag::parse("radiata.woooo.tech/protocols/test-echo").unwrap(),
          metadata: crate::StreamMetadata::new(),
          route: None,
        },
        context: crate::routing::RouteContext::new(trace_id, node(1), node(9), Vec::new(), 8),
        candidates,
      })),
      deadline: None,
    }
  }

  async fn answer_attempt(
    table: &super::ForwardingTable, sessions: &SessionTable, budget: Duration,
    status: super::AckStatus,
  ) {
    let hop = super::locked(table).get(&trace(99)).unwrap().clone();
    let context = super::SessionAckContext {
      forwarding: table,
      sessions,
      routes: &Default::default(),
      events: &Default::default(),
      local: &node(2),
      peer: hop.downstream_session.peer(),
      relay_hop_deadline: budget,
    };
    let ack = super::AckFrame {
      trace_id: trace(99),
      status,
      admitted_at_millis: 0,
    };
    super::on_session_ack(&context, ack, &hop.downstream_acks).await;
  }

  async fn fail_attempt(table: &super::ForwardingTable, sessions: &SessionTable, budget: Duration) {
    answer_attempt(table, sessions, budget, super::AckStatus::NoBranch).await;
  }

  #[tokio::test]
  async fn relay_chunk_over_queue_byte_limit_interrupts_the_admitted_stream_once() {
    use crate::protocol::CONTROL_CBOR_LIMITS;

    let sessions = SessionTable::default();
    let table = new_table();
    let (mut destination, _) = test_entry(entropy().as_ref());
    // Open and End fit this live session, but a legal body chunk need not.
    let (frames, mut writer) = test_queue(1, 512);
    destination.frames = frames.clone();
    sessions.lock().unwrap().insert(node(9), destination);
    let (upstream, mut replies) = test_queue(2, usize::MAX);
    let feeder = identity(1, 1);
    let budget = Duration::from_secs(5);
    let open = super::OpenFrame {
      replyable: false,
      trace_id: trace(99),
      source: node(1),
      destination: node(9),
      protocol: crate::ProtocolTag::parse("radiata.woooo.tech/protocols/test-echo").unwrap(),
      metadata: crate::StreamMetadata::new(),
      route: Some(crate::routing::HopState {
        current: node(1),
        visited: Vec::new(),
        remaining_hops: 1,
        path: vec![node(9)],
      }),
    };
    assert!(
      super::open(
        &node(2),
        feeder.peer(),
        &feeder,
        open,
        &upstream,
        &sessions,
        &table,
        &super::RoutingRegistry::new(),
        &crate::routing::DefaultNextHop::tag().unwrap(),
        1,
        budget,
      )
      .await
    );
    let frame = writer.recv().now_or_never().flatten().unwrap();
    assert_eq!(frame.kind, super::PacketKind::Open);
    answer_attempt(&table, &sessions, budget, super::AckStatus::Admitted).await;
    let frame = replies.recv().now_or_never().flatten().unwrap();
    let ack = super::wire::decode_ack(&frame.body, CONTROL_CBOR_LIMITS).unwrap();
    assert_eq!(ack.status, super::AckStatus::Admitted);

    let chunk = super::ChunkFrame {
      trace_id: trace(99),
      sequence: 0,
      bytes: vec![1; 1024].into(),
    };
    let body = super::wire::encode_chunk(&chunk).unwrap();
    let chunk = super::wire::decode_chunk(&body, CONTROL_CBOR_LIMITS).unwrap();
    // A temporary shortage of End capacity must not cost the whole session.
    assert!(frames.try_send(super::SessionFrame::new(super::PacketKind::Ack, frame.body)));
    let mut relay = std::pin::pin!(super::relay_chunk(&table, &feeder, &chunk));
    assert!(futures_util::poll!(&mut relay).is_pending());
    assert!(super::contains(&table, &trace(99)));
    assert_eq!(writer.recv().await.unwrap().kind, super::PacketKind::Ack);
    assert_eq!(relay.now_or_never(), Some(true));
    drop(frames);
    assert!(!super::contains(&table, &trace(99)));
    super::close_for_session(&table, &feeder).await;
    let frame = replies.recv().now_or_never().flatten().unwrap();
    let ack = super::wire::decode_ack(&frame.body, CONTROL_CBOR_LIMITS).unwrap();
    assert_eq!(ack.trace_id, trace(99));
    assert_eq!(ack.status, super::AckStatus::Failed);
    assert!(replies.recv().now_or_never().is_none());
    let frame = writer
      .recv()
      .now_or_never()
      .flatten()
      .expect("missing downstream interruption");
    assert_eq!(frame.kind, super::PacketKind::End);
    let end = super::wire::decode_end(&frame.body, CONTROL_CBOR_LIMITS).unwrap();
    assert_eq!(end.trace_id, trace(99));
    assert_eq!(end.reason, super::EndReason::Interrupted);
    assert!(writer.recv().now_or_never().is_none());
  }

  #[tokio::test]
  async fn only_the_admitting_first_hop_can_fail_an_origin_route_after_no_branch() {
    use super::{AckFrame, AckStatus, PendingAck, PendingAdmissions, RouteState};

    for state in [
      RouteState::Routing,
      RouteState::Streaming,
      RouteState::Delivered,
    ] {
      let id = trace(99);
      let routes = super::RouteTable::default();
      crate::routing::insert_route(
        &routes,
        1,
        crate::packet::RouteRecord::new(id.clone(), node(9)),
      )
      .unwrap();
      let context = super::SessionAckContext {
        forwarding: &new_table(),
        sessions: &SessionTable::default(),
        routes: &routes,
        events: &Default::default(),
        local: &node(1),
        peer: &node(2),
        relay_hop_deadline: Duration::from_secs(5),
      };
      let reserve = |acks: &PendingAdmissions| {
        let (notify, result) = tokio::sync::oneshot::channel();
        acks
          .try_reserve_admission(
            &id,
            PendingAck::Wait {
              notify,
              queued_at: 0,
            },
          )
          .unwrap();
        result
      };
      let ack = |status| AckFrame {
        trace_id: id.clone(),
        status,
        admitted_at_millis: 0,
      };
      let old = PendingAdmissions::new(1);
      let first = reserve(&old);
      super::on_session_ack(&context, ack(AckStatus::NoBranch), &old).await;
      assert_eq!(
        first.await.unwrap(),
        Err(crate::ErrorKind::RouteUnavailable)
      );

      let live = PendingAdmissions::new(1);
      let second = reserve(&live);
      super::on_session_ack(&context, ack(AckStatus::Failed), &old).await;
      assert_eq!(routes.lock().unwrap()[&id].state, RouteState::Routing);
      let current = super::SessionAckContext {
        peer: &node(3),
        ..context
      };
      super::on_session_ack(&current, ack(AckStatus::Admitted), &live).await;
      // Routing models a failure immediately after admission, before the pump
      // wakes.
      if state != RouteState::Routing {
        super::update_route(&routes, &id, |record| record.update(state.clone()));
      }
      super::on_session_ack(&context, ack(AckStatus::Admitted), &old).await;
      super::on_session_ack(&context, ack(AckStatus::Failed), &old).await;
      let replacement = PendingAdmissions::new(1);
      super::on_session_ack(&current, ack(AckStatus::Failed), &replacement).await;
      assert_eq!(routes.lock().unwrap()[&id].state, state);
      super::on_session_ack(&current, ack(AckStatus::Failed), &live).await;
      assert!(second.await.unwrap().is_ok());
      assert_eq!(
        routes.lock().unwrap()[&id].state,
        RouteState::Failed(crate::ErrorKind::StreamInterrupted)
      );
    }
  }

  #[tokio::test]
  async fn refusal_and_uncertain_failure_pass_upstream_without_branch_search() {
    use super::AckStatus;
    for status in [
      AckStatus::Unsupported,
      AckStatus::Overloaded,
      AckStatus::Failed,
    ] {
      let table = new_table();
      let sessions = SessionTable::default();
      let (alternative, mut alt_rx) = test_entry(entropy().as_ref());
      sessions.lock().unwrap().insert(node(8), alternative);
      let (upstream, mut replies) = test_queue(4, usize::MAX);
      let pending = super::PendingAdmissions::new(1);
      pending
        .try_reserve_admission(
          &trace(99),
          super::PendingAck::Relay {
            upstream: upstream.clone(),
          },
        )
        .unwrap();
      let hop = hop_with_retry(
        upstream,
        test_queue(4, usize::MAX).0,
        pending.clone(),
        vec![node(8)],
      );
      register(&table, trace(99), hop).unwrap();
      arm_attempt(&table);
      answer_attempt(&table, &sessions, Duration::from_secs(5), status).await;
      assert!(pending.is_empty());
      assert!(!super::contains(&table, &trace(99)));
      assert!(alt_rx.recv().now_or_never().is_none());
      let frame = replies.recv().now_or_never().flatten().unwrap();
      let ack = super::wire::decode_ack(&frame.body, crate::protocol::CONTROL_CBOR_LIMITS).unwrap();
      assert_eq!(ack.status, status);
    }
  }

  fn arm_attempt(table: &super::ForwardingTable) {
    let hop = super::locked(table).get(&trace(99)).unwrap().clone();
    super::arm_hop_deadline(
      table,
      &hop.relay_lock,
      &hop.downstream_acks,
      &trace(99),
      Duration::from_secs(5),
    );
  }

  /// A lost ACK on unrelated traffic retires the downstream while the
  /// admitted stream is paused: no subsequent body frame can clean it up.
  #[tokio::test]
  async fn downstream_retirement_fails_only_its_paused_admitted_hop_once() {
    let table = new_table();
    let pending = super::PendingAdmissions::new(2);
    let (upstream, mut replies) = test_queue(8, usize::MAX);
    let (downstream, _writer) = test_queue(8, usize::MAX);
    let make_hop = |acks| hop_with_retry(upstream.clone(), downstream.clone(), acks, vec![]);
    let mut paused = make_hop(pending.clone());
    super::mark_admitted(&mut paused);
    register(&table, trace(1), paused).unwrap();
    let mut replacement = make_hop(super::PendingAdmissions::new(2));
    replacement.downstream_session = identity(7, 2);
    super::mark_admitted(&mut replacement);
    register(&table, trace(2), replacement).unwrap();
    let mut retrying = make_hop(pending.clone());
    retrying.phase = super::HopPhase::Redispatching;
    register(&table, trace(3), retrying).unwrap();

    // One discovering hop still has its own drain-time failure report.
    let reserve = |seed| {
      pending
        .try_reserve_admission(
          &trace(seed),
          super::PendingAck::Relay {
            upstream: upstream.clone(),
          },
        )
        .unwrap()
    };
    reserve(99);
    register(&table, trace(99), make_hop(pending.clone())).unwrap();
    arm_attempt(&table);
    for seed in [4, 5] {
      reserve(seed);
      assert!(pending.retire_relay(&trace(seed)));
    }
    let drained = pending.drain();
    assert_eq!(drained.len(), 1);
    assert_eq!(drained[0].0, trace(99));
    super::close_drained_attempts(&table, &pending);
    super::close_drained_attempts(&table, &pending);
    assert!(!super::contains(&table, &trace(1)));
    assert!(!super::contains(&table, &trace(99)));
    assert!(super::contains(&table, &trace(2)));
    assert!(super::contains(&table, &trace(3)));
    let failure = replies.recv().now_or_never().flatten().unwrap();
    let ack =
      crate::packet::wire::decode_ack(&failure.body, crate::protocol::CONTROL_CBOR_LIMITS).unwrap();
    assert_eq!(ack.trace_id, trace(1));
    assert_eq!(ack.status, super::AckStatus::Failed);
    assert!(replies.recv().now_or_never().is_none());
  }

  #[tokio::test]
  async fn relay_planning_charges_once_before_selecting_and_redispatching() {
    let mut registry = super::RoutingRegistry::new();
    registry.register_default().unwrap();
    let tag = crate::DefaultNextHop::tag().unwrap();
    // From 2, the cheaper 3 -> 4 -> 9 needs two more relays. Only
    // 7 -> 9 fits after 2 has spent one of the two incoming hops.
    let graph = registry.graph();
    graph.report(&node(2), &node(3), &[(node(4), 10)]);
    graph.report(&node(2), &node(4), &[(node(9), 10)]);
    graph.report(&node(2), &node(7), &[(node(9), 50)]);
    let source = identity(1, 1);
    let deadline = Duration::from_secs(5);
    let entropy = entropy();
    for (remaining_hops, direct, attempts) in
      [(2, false, &[7, 3][..]), (1, false, &[]), (1, true, &[9])]
    {
      let sessions = SessionTable::default();
      let mut writers = std::collections::HashMap::new();
      for peer in [3, 7, 9] {
        if peer == 9 && !direct {
          continue;
        }
        let (entry, writer) = test_entry(entropy.as_ref());
        sessions.lock().unwrap().insert(node(peer), entry);
        writers.insert(peer, writer);
      }
      let table = new_table();
      let (upstream, mut replies) = test_queue(1, usize::MAX);
      let open = super::OpenFrame {
        replyable: false,
        trace_id: trace(99),
        source: node(1),
        destination: node(9),
        protocol: crate::ProtocolTag::parse("radiata.woooo.tech/protocols/test-echo").unwrap(),
        metadata: crate::StreamMetadata::new(),
        route: Some(crate::routing::HopState {
          current: node(1),
          visited: Vec::new(),
          remaining_hops,
          path: Vec::new(),
        }),
      };
      super::open(
        &node(2),
        source.peer(),
        &source,
        open,
        &upstream,
        &sessions,
        &table,
        &registry,
        &tag,
        1,
        deadline,
      )
      .await;
      for &peer in attempts {
        let next = super::locked(&table)[&trace(99)].downstream_session.clone();
        assert_eq!(next.peer(), &node(peer));
        let writer = writers.get_mut(&peer).unwrap();
        let frame = writer.recv().now_or_never().flatten().unwrap();
        let route = super::wire::decode_open(&frame.body, crate::protocol::CONTROL_CBOR_LIMITS)
          .unwrap()
          .route
          .unwrap();
        assert_eq!(route.remaining_hops, remaining_hops - 1);
        assert_eq!(route.current, node(2));
        assert_eq!(route.visited, [node(1)]);
        assert!(route.path.is_empty());
        fail_attempt(&table, &sessions, deadline).await;
      }
      assert!(!super::contains(&table, &trace(99)));
      let failure = replies.recv().now_or_never().flatten().unwrap();
      let ack =
        super::wire::decode_ack(&failure.body, crate::protocol::CONTROL_CBOR_LIMITS).unwrap();
      assert_eq!(ack.status, super::AckStatus::NoBranch);
    }
  }

  /// A confirmed empty downstream branch re-dispatches the open to the hop's
  /// next untried candidate: the new session receives the open, the hop
  /// switches its downstream leg, and the failed session's pending entry
  /// is consumed.
  #[tokio::test]
  async fn a_failed_branch_redispatches_on_the_next_candidate() {
    let table = new_table();
    let sessions: SessionTable = Arc::new(std::sync::Mutex::new(Default::default()));
    let entropy = entropy();

    // The next candidate holds a live session.
    let (good_entry, mut good_rx) = test_entry(entropy.as_ref());
    let good_id = node(7);
    let good_acks = good_entry.pending_acks.clone();
    sessions.lock().unwrap().insert(good_id.clone(), good_entry);

    // The hop: currently on a failed branch whose pending map holds the
    // trace, with one untried candidate (the live session above).
    let (upstream_tx, mut upstream_rx) = test_queue(16, usize::MAX);
    let _upstream_keep = upstream_tx.clone();
    let (downstream_tx, _downstream_rx) = test_queue(16, usize::MAX);
    let failed_acks: super::PendingAdmissions =
      super::PendingAdmissions::new(crate::session::stream::MAX_PENDING_ADMISSIONS);
    failed_acks
      .try_reserve_admission(
        &trace(99),
        super::PendingAck::Relay {
          upstream: upstream_tx.clone(),
        },
      )
      .unwrap();
    let candidates = vec![good_id.clone()];
    register(
      &table,
      trace(99),
      hop_with_retry(upstream_tx, downstream_tx, failed_acks.clone(), candidates),
    )
    .unwrap();
    assert!(owns_discovering(&table, &trace(99)));

    fail_attempt(&table, &sessions, Duration::from_secs(5)).await;

    // The open was re-dispatched to the live candidate.
    let frame = good_rx.recv().await.expect("redispatched open");
    assert_eq!(frame.kind, crate::protocol::wire::PacketKind::Open);
    // The failed branch's pending entry was consumed...
    assert!(!failed_acks.contains(&trace(99)));
    // ...the hop switched legs and stays discovering...
    let live_entry;
    {
      let guard = super::locked(&table);
      let hop = guard.get(&trace(99)).expect("hop stays registered");
      assert!(matches!(hop.phase, super::HopPhase::Discovering(_)));
      assert!(hop.downstream_acks.is_same_map(&good_acks));
      live_entry = hop.downstream_acks.contains(&trace(99));
    }
    assert!(
      live_entry,
      "the redispatched attempt registered a live relay entry"
    );
    // ...and nothing failed upstream (the search continues silently).
    assert!(upstream_rx.recv().now_or_never().is_none());
  }

  /// An exhausted branch list fails the route upstream exactly once and
  /// removes the hop: the upstream holder runs its own branch search.
  #[tokio::test]
  async fn an_exhausted_branch_list_fails_upstream_once() {
    let table = new_table();
    let sessions: SessionTable = Arc::new(std::sync::Mutex::new(Default::default()));

    let (upstream_tx, mut upstream_rx) = test_queue(16, usize::MAX);
    let (downstream_tx, _downstream_rx) = test_queue(16, usize::MAX);
    let failed_acks: super::PendingAdmissions =
      super::PendingAdmissions::new(crate::session::stream::MAX_PENDING_ADMISSIONS);
    failed_acks
      .try_reserve_admission(
        &trace(99),
        super::PendingAck::Relay {
          upstream: upstream_tx.clone(),
        },
      )
      .unwrap();
    register(
      &table,
      trace(99),
      hop_with_retry(upstream_tx, downstream_tx, failed_acks.clone(), Vec::new()),
    )
    .unwrap();

    fail_attempt(&table, &sessions, Duration::from_secs(5)).await;

    let frame = upstream_rx.recv().await.expect("typed failure upstream");
    assert_eq!(frame.kind, crate::protocol::wire::PacketKind::Ack);
    let ack =
      crate::packet::wire::decode_ack(&frame.body, crate::protocol::CONTROL_CBOR_LIMITS).unwrap();
    assert_eq!(ack.status, crate::packet::wire::AckStatus::NoBranch);
    assert!(!super::contains(&table, &trace(99)));
    // The failed attempt's pending entry was consumed on the way out.
    assert!(failed_acks.is_empty());
  }

  #[tokio::test]
  async fn retired_retry_cannot_exhaust_a_replacement_hop() {
    let table = new_table();
    let sessions = SessionTable::default();
    let (upstream, mut acks) = test_queue(8, usize::MAX);
    let (downstream, _drain) = test_queue(8, usize::MAX);
    let pending = super::PendingAdmissions::new(8);
    let register_attempt = || {
      pending
        .try_reserve_admission(
          &trace(99),
          super::PendingAck::Relay {
            upstream: upstream.clone(),
          },
        )
        .unwrap();
      let hop = hop_with_retry(
        upstream.clone(),
        downstream.clone(),
        pending.clone(),
        vec![],
      );
      register(&table, trace(99), hop).unwrap();
    };
    register_attempt();
    let owner = super::locked(&table)
      .get(&trace(99))
      .unwrap()
      .relay_lock
      .clone();
    let guard = owner.lock().await;
    let mut retry = Box::pin(fail_attempt(&table, &sessions, Duration::from_secs(5)));
    assert!(retry.as_mut().now_or_never().is_none());
    super::take(&table, &trace(99), &owner).unwrap();
    register_attempt();
    drop(guard);
    retry.await;
    assert!(owns_discovering(&table, &trace(99)));
    assert!(pending.holds_relay(&trace(99)));
    assert!(acks.recv().now_or_never().is_none());
  }

  /// An ACK can be lost after admission. Expiry must retire the wire
  /// slot and fail upstream, never try another live candidate.
  #[tokio::test(start_paused = true)]
  async fn a_silent_downstream_expires_at_the_hop_budget() {
    let table = new_table();
    let sessions: SessionTable = Arc::new(std::sync::Mutex::new(Default::default()));

    // The next candidate holds a live session.
    let entropy = entropy();
    let (good_entry, mut good_rx) = test_entry(entropy.as_ref());
    sessions.lock().unwrap().insert(node(7), good_entry);

    let (upstream_tx, mut upstream_rx) = test_queue(16, usize::MAX);
    let (downstream_tx, mut downstream_rx) = test_queue(16, usize::MAX);
    let acks: super::PendingAdmissions =
      super::PendingAdmissions::new(crate::session::stream::MAX_PENDING_ADMISSIONS);
    acks
      .try_reserve_admission(
        &trace(99),
        super::PendingAck::Relay {
          upstream: upstream_tx.clone(),
        },
      )
      .unwrap();
    register(
      &table,
      trace(99),
      hop_with_retry(upstream_tx, downstream_tx, acks.clone(), vec![node(7)]),
    )
    .unwrap();

    arm_attempt(&table);
    tokio::time::advance(Duration::from_secs(5)).await;
    let frame = upstream_rx.recv().await.unwrap();
    let ack = super::wire::decode_ack(&frame.body, crate::protocol::CONTROL_CBOR_LIMITS).unwrap();
    assert_eq!(ack.status, super::AckStatus::Failed);
    let frame = downstream_rx
      .recv()
      .now_or_never()
      .flatten()
      .expect("expire the silent leg");
    let end = super::wire::decode_end(&frame.body, crate::protocol::CONTROL_CBOR_LIMITS).unwrap();
    assert_eq!(end.reason, super::EndReason::Interrupted);
    assert_eq!(end.trace_id, trace(99));
    assert!(good_rx.recv().now_or_never().is_none());
    assert!(!super::contains(&table, &trace(99)));
    assert!(acks.is_empty());
    assert!(acks.discard_ack(&trace(99)));
  }

  /// A minimal filler frame for saturating a downstream test queue.
  fn filler() -> crate::session::stream::SessionFrame {
    crate::session::stream::SessionFrame::new(crate::protocol::wire::PacketKind::Chunk, Vec::new())
  }

  #[tokio::test(start_paused = true)]
  async fn initial_dispatch_skips_only_unpublished_legs_within_one_budget() {
    let sessions = SessionTable::default();
    let table = new_table();
    let (mut parked, _) = test_entry(entropy().as_ref());
    let (frames, mut blocked) = test_queue(1, usize::MAX);
    frames.send(filler()).await.unwrap();
    parked.frames = frames;
    let pending = parked.pending_acks.clone();
    let (live, mut writer) = test_entry(entropy().as_ref());
    let live_acks = live.pending_acks.clone();
    sessions.lock().unwrap().insert(node(7), parked);
    sessions.lock().unwrap().insert(node(8), live);
    let (upstream, mut replies) = test_queue(8, usize::MAX);
    let hop = hop_with_retry(upstream.clone(), upstream.clone(), pending.clone(), vec![]);
    let super::HopPhase::Discovering(retry) = hop.phase else {
      unreachable!()
    };
    let missing = node(6);
    let candidates = [node(8), node(7), missing.clone()];
    let started = tokio::time::Instant::now();
    let mut dispatch = Box::pin(super::relay_open(
      &retry.context,
      &missing,
      &hop.upstream_session,
      &retry.open,
      &upstream,
      &sessions,
      &table,
      1,
      &candidates,
      started,
      Duration::from_secs(5),
    ));
    assert!(dispatch.as_mut().now_or_never().is_none());
    assert!(pending.contains(&trace(99)));
    tokio::time::advance(Duration::from_secs(3)).await;
    assert!(pending.drain().is_empty());
    blocked.recv().await.unwrap();
    dispatch.await;
    assert!(blocked.recv().now_or_never().is_none());
    let frame = writer.recv().now_or_never().flatten().unwrap();
    assert_eq!(frame.kind, super::PacketKind::Open);
    assert!(live_acks.holds_relay(&trace(99)));
    assert!(replies.recv().now_or_never().is_none());
    let frame = replies.recv().await.unwrap();
    assert!((Duration::from_secs(5)..Duration::from_millis(5100)).contains(&started.elapsed()));
    let ack = super::wire::decode_ack(&frame.body, crate::protocol::CONTROL_CBOR_LIMITS).unwrap();
    assert_eq!(ack.status, super::AckStatus::Failed);
    assert!(!live_acks.contains(&trace(99)));
  }

  #[tokio::test]
  async fn a_parked_open_losing_registration_never_reaches_the_wire() {
    for (winner_id, capacity, status) in [
      (trace(99), 2, super::AckStatus::Unsupported),
      (trace(98), 1, super::AckStatus::Overloaded),
    ] {
      let sessions = SessionTable::default();
      let table = new_table();
      let (mut entry, _) = test_entry(entropy().as_ref());
      let (frames, mut rx) = test_queue(1, usize::MAX);
      entry.frames = frames.clone();
      frames.send(filler()).await.unwrap();
      let pending = entry.pending_acks.clone();
      let peer = node(7);
      sessions.lock().unwrap().insert(peer.clone(), entry);
      let (upstream, mut replies) = test_queue(8, usize::MAX);
      let winner = hop_with_retry(
        test_queue(8, usize::MAX).0,
        test_queue(8, usize::MAX).0,
        super::PendingAdmissions::new(1),
        vec![],
      );
      let super::HopPhase::Discovering(retry) = winner.phase.clone() else {
        unreachable!()
      };
      let source = identity(1, 1);
      let mut parked = Box::pin(super::relay_open(
        &retry.context,
        &peer,
        &source,
        &retry.open,
        &upstream,
        &sessions,
        &table,
        capacity,
        &[],
        tokio::time::Instant::now(),
        Duration::from_secs(5),
      ));
      assert!(parked.as_mut().now_or_never().is_none());
      assert!(pending.contains(&trace(99)));
      register(&table, winner_id.clone(), winner).unwrap();
      rx.recv().await.unwrap();
      parked.await;
      assert!(rx.recv().now_or_never().is_none());
      assert_eq!(frames.audit_delta(), 0);
      assert!(pending.reserve_relay(&trace(99)).is_ok());
      let rejection = replies.recv().now_or_never().flatten().unwrap();
      let ack =
        crate::packet::wire::decode_ack(&rejection.body, crate::protocol::CONTROL_CBOR_LIMITS)
          .unwrap();
      assert_eq!(ack.status, status);
      assert_eq!(super::locked(&table).len(), 1);
      assert!(owns_discovering(&table, &winner_id));
    }
  }

  #[tokio::test]
  async fn drained_retry_candidate_cannot_publish_or_double_fail_upstream() {
    let sessions = SessionTable::default();
    let table = new_table();
    let (mut entry, _) = test_entry(entropy().as_ref());
    let (frames, mut rx) = test_queue(1, usize::MAX);
    entry.frames = frames;
    entry.frames.send(filler()).await.unwrap();
    let pending = entry.pending_acks.clone();
    sessions.lock().unwrap().insert(node(7), entry);
    let (upstream, mut replies) = test_queue(8, usize::MAX);
    let first = super::PendingAdmissions::new(1);
    first
      .try_reserve_admission(
        &trace(99),
        super::PendingAck::Relay {
          upstream: upstream.clone(),
        },
      )
      .unwrap();
    let hop = hop_with_retry(
      upstream.clone(),
      test_queue(8, usize::MAX).0,
      first,
      vec![node(7)],
    );
    register(&table, trace(99), hop).unwrap();
    let mut parked = Box::pin(fail_attempt(&table, &sessions, Duration::from_secs(5)));
    assert!(parked.as_mut().now_or_never().is_none());
    assert!(pending.contains(&trace(99)));
    assert!(
      pending.drain().is_empty(),
      "the parked owner still handles failure"
    );
    super::close_drained_attempts(&table, &pending);
    rx.recv().await.unwrap();
    parked.await;
    assert!(rx.recv().now_or_never().is_none());
    assert!(!super::contains(&table, &trace(99)));
    let failure = replies.recv().now_or_never().flatten().unwrap();
    let ack =
      crate::packet::wire::decode_ack(&failure.body, crate::protocol::CONTROL_CBOR_LIMITS).unwrap();
    assert_eq!(ack.status, super::AckStatus::Failed);
    assert!(replies.recv().now_or_never().is_none());
  }

  /// The relayed open's pending entry and frame share one lifetime under
  /// the hop's own budget: a downstream whose queue stays saturated past
  /// the budget fails the dispatch cleanly (the entry is consumed and
  /// the typed failure reaches the upstream holder), and the parked open
  /// can never land on the abandoned branch afterwards, even after the
  /// queue drains (a late admission cannot land after abandonment).
  #[tokio::test(start_paused = true)]
  async fn a_saturated_downstream_expires_the_open_dispatch_at_the_hop_budget() {
    let sessions: SessionTable = Arc::new(std::sync::Mutex::new(Default::default()));
    let entropy = entropy();
    let (entry, mut downstream_rx) = test_entry(entropy.as_ref());
    let downstream_acks = entry.pending_acks.clone();
    let next_hop = node(7);
    // Saturate the downstream queue: the open's waiting send parks. The
    // filler count is remembered so the drain below removes exactly what
    // was admitted (an awaited drain settles the channel at depth; a
    // now_or_never sweep alone can observe a briefly pending non-empty
    // channel).
    let mut saturated = 0;
    while entry.frames.send(filler()).await.is_ok() {
      saturated += 1;
    }
    sessions.lock().unwrap().insert(next_hop.clone(), entry);

    let (upstream_tx, mut upstream_rx) = test_queue(16, usize::MAX);
    let forwarding = new_table();
    let budget = Duration::from_millis(500);
    let trace_id = trace(99);
    let context =
      crate::routing::RouteContext::new(trace_id.clone(), node(1), node(9), Vec::new(), 8);
    let open = crate::packet::wire::OpenFrame {
      replyable: false,
      trace_id: trace_id.clone(),
      source: node(1),
      destination: node(9),
      protocol: crate::ProtocolTag::parse("radiata.woooo.tech/protocols/test-echo").unwrap(),
      metadata: crate::StreamMetadata::new(),
      route: None,
    };

    let started = tokio::time::Instant::now();
    super::relay_open(
      &context,
      &next_hop,
      &identity(1, 1),
      &open,
      &upstream_tx,
      &sessions,
      &forwarding,
      1,
      &[node(8)],
      started,
      budget,
    )
    .await;
    let elapsed = started.elapsed();

    // The dispatch resolved AT the budget, so it never parks forever.
    assert!(
      elapsed >= budget,
      "the dispatch must use its hop budget ({elapsed:?})"
    );
    assert!(
      elapsed < budget + Duration::from_millis(100),
      "the dispatch must stay inside one hop budget ({elapsed:?})"
    );
    // The typed failure reached the upstream holder: its own branch
    // search runs there.
    let frame = upstream_rx.recv().await.unwrap();
    let ack =
      crate::packet::wire::decode_ack(&frame.body, crate::protocol::CONTROL_CBOR_LIMITS).unwrap();
    assert_eq!(ack.trace_id, trace_id);
    assert_eq!(ack.status, crate::packet::wire::AckStatus::Failed);
    // The pending entry is consumed and no hop was registered for the
    // abandoned dispatch.
    assert!(!downstream_acks.contains(&trace_id));
    assert!(!super::contains(&forwarding, &trace_id));
    // The abandoned branch never receives the open: drain every filler
    // that saturated the queue, wait past several wake backstops, and
    // nothing arrives: a late admission cannot land after abandonment.
    for _ in 0..saturated {
      let _ = downstream_rx.recv().await;
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    let late = downstream_rx.recv().now_or_never();
    assert!(
      late.is_none(),
      "late admission of kind {:?}",
      late.flatten().map(|frame| frame.kind)
    );
  }

  #[tokio::test(start_paused = true)]
  async fn cancelled_redispatch_releases_the_hop_and_any_unsent_candidate() {
    for wait_on_lock in [true, false] {
      let table = new_table();
      let sessions = SessionTable::default();
      let (entry, _drain) = test_entry(entropy().as_ref());
      let candidate = entry.pending_acks.clone();
      while entry.frames.send(filler()).await.is_ok() {}
      // Replenish Tokio's cooperative budget before polling the retry once.
      tokio::task::yield_now().await;
      sessions.lock().unwrap().insert(node(7), entry);
      let (upstream, mut acks) = test_queue(8, usize::MAX);
      let first = super::PendingAdmissions::new(8);
      first
        .try_reserve_admission(
          &trace(99),
          super::PendingAck::Relay {
            upstream: upstream.clone(),
          },
        )
        .unwrap();
      let hop = hop_with_retry(upstream, test_queue(8, usize::MAX).0, first, vec![node(7)]);
      let owner = hop.relay_lock.clone();
      register(&table, trace(99), hop).unwrap();
      let _lock = wait_on_lock.then(|| owner.try_lock().unwrap());
      let mut retry = Box::pin(fail_attempt(&table, &sessions, Duration::from_secs(5)));
      assert!(retry.as_mut().now_or_never().is_none());
      assert_eq!(candidate.contains(&trace(99)), !wait_on_lock);
      drop(retry);
      assert!(!candidate.contains(&trace(99)));
      assert!(!super::contains(&table, &trace(99)));
      let frame = acks.recv().await.unwrap();
      let ack =
        crate::packet::wire::decode_ack(&frame.body, crate::protocol::CONTROL_CBOR_LIMITS).unwrap();
      assert_eq!(ack.status, crate::packet::wire::AckStatus::Failed);
    }
  }

  /// A re-dispatch parked on a saturated candidate expires at the same
  /// hop budget: search stops, exactly one typed failure goes upstream,
  /// and the abandoned candidate's queue never receives the open even
  /// after it drains.
  #[tokio::test(start_paused = true)]
  async fn a_redispatch_parked_on_a_saturated_candidate_expires_and_fails_upstream() {
    let sessions: SessionTable = Arc::new(std::sync::Mutex::new(Default::default()));
    let entropy = entropy();
    let (entry, mut downstream_rx) = test_entry(entropy.as_ref());
    let downstream_acks = entry.pending_acks.clone();
    // Saturate the candidate's queue: the re-dispatched open parks.
    let mut saturated = 0;
    while entry.frames.send(filler()).await.is_ok() {
      saturated += 1;
    }
    sessions.lock().unwrap().insert(node(7), entry);

    let (upstream_tx, mut upstream_rx) = test_queue(16, usize::MAX);
    let failed_acks: super::PendingAdmissions =
      super::PendingAdmissions::new(crate::session::stream::MAX_PENDING_ADMISSIONS);
    failed_acks
      .try_reserve_admission(
        &trace(99),
        super::PendingAck::Relay {
          upstream: upstream_tx.clone(),
        },
      )
      .unwrap();
    let table = new_table();
    register(
      &table,
      trace(99),
      hop_with_retry(
        upstream_tx.clone(),
        test_queue(16, usize::MAX).0,
        failed_acks.clone(),
        vec![node(7)],
      ),
    )
    .unwrap();

    fail_attempt(&table, &sessions, Duration::from_millis(500)).await;

    // The parked candidate expired, the search exhausted, and exactly
    // one typed failure went upstream.
    let frame = upstream_rx.recv().await.unwrap();
    let ack =
      crate::packet::wire::decode_ack(&frame.body, crate::protocol::CONTROL_CBOR_LIMITS).unwrap();
    assert_eq!(ack.trace_id, trace(99));
    assert_eq!(ack.status, crate::packet::wire::AckStatus::Failed);
    assert!(!super::contains(&table, &trace(99)));
    // Both the failed attempt's entry and the expired candidate's entry
    // were consumed...
    assert!(failed_acks.is_empty());
    assert!(!downstream_acks.contains(&trace(99)));
    // ...and the abandoned candidate never receives the open, even after
    // its queue drains.
    for _ in 0..saturated {
      let _ = downstream_rx.recv().await;
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    let late = downstream_rx.recv().now_or_never();
    assert!(
      late.is_none(),
      "late admission of kind {:?}",
      late.flatten().map(|frame| frame.kind)
    );
  }

  /// The hop-deadline timer is owned, not leaked: arming registers the
  /// attempt's timer on the hop, and resolving the attempt (an admission
  /// acknowledgement or a typed failure) takes the handle off the hop
  /// and aborts the sleeping task long before its budget would elapse.
  /// Only the expiry path finishes its own task to report the failure.
  #[tokio::test(start_paused = true)]
  async fn the_hop_deadline_timer_is_owned_and_cancelled_on_resolution() {
    let table = new_table();
    assert!(!owns_discovering(&table, &trace(99)));
    let sessions: SessionTable = Arc::new(std::sync::Mutex::new(Default::default()));
    let (upstream_tx, mut upstream_rx) = test_queue(16, usize::MAX);
    let acks: super::PendingAdmissions =
      super::PendingAdmissions::new(crate::session::stream::MAX_PENDING_ADMISSIONS);
    acks
      .try_reserve_admission(
        &trace(99),
        super::PendingAck::Relay {
          upstream: upstream_tx.clone(),
        },
      )
      .unwrap();
    register(
      &table,
      trace(99),
      hop_with_retry(
        upstream_tx.clone(),
        test_queue(16, usize::MAX).0,
        acks.clone(),
        Vec::new(),
      ),
    )
    .unwrap();
    assert!(owns_discovering(&table, &trace(99)));

    // Arming registers the attempt's timer on the hop.
    arm_attempt(&table);
    let armed = super::locked(&table)
      .get(&trace(99))
      .unwrap()
      .deadline
      .clone();
    assert!(armed.is_some(), "arming must register the timer on the hop");

    // Admission ends discovery: the handle comes off the hop and the
    // sleeping task is aborted, not left to linger.
    super::mark_admitted(super::locked(&table).get_mut(&trace(99)).unwrap());
    assert!(!owns_discovering(&table, &trace(99)));
    assert!(
      super::locked(&table)
        .get(&trace(99))
        .unwrap()
        .deadline
        .is_none()
    );
    let timer = armed.unwrap();
    for _ in 0..10 {
      if timer.is_finished() {
        break;
      }
      tokio::task::yield_now().await;
    }
    assert!(
      timer.is_finished(),
      "the resolved attempt's timer must be aborted, not leaked"
    );
    // Nothing expired afterwards: far past the budget the entry survives
    // and no failure went upstream.
    tokio::time::advance(Duration::from_secs(10)).await;
    assert!(acks.contains(&trace(99)));
    assert!(upstream_rx.recv().now_or_never().is_none());

    // The typed-failure resolution owns its timer the same way: the
    // failure path takes the handle (aborting the sleeping task) before
    // its branch search runs. The admitted hop from the first half is
    // taken out first so the fresh registration cannot conflict.
    super::locked(&table).remove(&trace(99));
    let (upstream_tx, mut upstream_rx) = test_queue(16, usize::MAX);
    let acks: super::PendingAdmissions =
      super::PendingAdmissions::new(crate::session::stream::MAX_PENDING_ADMISSIONS);
    acks
      .try_reserve_admission(
        &trace(99),
        super::PendingAck::Relay {
          upstream: upstream_tx.clone(),
        },
      )
      .unwrap();
    register(
      &table,
      trace(99),
      hop_with_retry(
        upstream_tx.clone(),
        test_queue(16, usize::MAX).0,
        acks.clone(),
        Vec::new(),
      ),
    )
    .unwrap();
    arm_attempt(&table);
    let armed = super::locked(&table)
      .get(&trace(99))
      .unwrap()
      .deadline
      .clone()
      .unwrap();
    fail_attempt(&table, &sessions, Duration::from_secs(5)).await;
    for _ in 0..10 {
      if armed.is_finished() {
        break;
      }
      tokio::task::yield_now().await;
    }
    assert!(
      armed.is_finished(),
      "the failed attempt's timer must be aborted, not leaked"
    );
    // The exhausted search removed the hop and failed upstream exactly once.
    assert!(!super::contains(&table, &trace(99)));
    let frame = upstream_rx.recv().await.unwrap();
    let ack =
      crate::packet::wire::decode_ack(&frame.body, crate::protocol::CONTROL_CBOR_LIMITS).unwrap();
    assert_eq!(ack.status, crate::packet::wire::AckStatus::NoBranch);
  }

  /// Acknowledgement attribution: only the
  /// hop's current downstream attempt (the same pending map, still
  /// holding the trace's live relay entry) may steer the hop. A late
  /// acknowledgement from the abandoned branch (a different map, or the
  /// same map after its entry was consumed by the failure or deadline
  /// path) fails the attribution check, and a node without a forwarding
  /// hop keeps resolving its own admissions.
  #[test]
  fn ack_attribution_requires_the_current_downstreams_live_entry() {
    let table = new_table();
    let live_acks: super::PendingAdmissions =
      super::PendingAdmissions::new(crate::session::stream::MAX_PENDING_ADMISSIONS);
    let (upstream_tx, _upstream_rx) = test_queue(16, usize::MAX);
    live_acks
      .try_reserve_admission(
        &trace(99),
        super::PendingAck::Relay {
          upstream: upstream_tx,
        },
      )
      .unwrap();
    let (downstream_tx, _downstream_rx) = test_queue(16, usize::MAX);
    let stale_acks: super::PendingAdmissions =
      super::PendingAdmissions::new(crate::session::stream::MAX_PENDING_ADMISSIONS);
    register(
      &table,
      trace(99),
      hop_with_retry(
        test_queue(16, usize::MAX).0,
        downstream_tx,
        live_acks.clone(),
        Vec::new(),
      ),
    )
    .unwrap();

    let table = super::locked(&table);
    // The current downstream's live relay entry is attributed.
    assert!(super::ack_from_current_downstream(
      &table,
      &live_acks,
      &trace(99)
    ));
    // A superseded branch's map fails the check, even if it once held the
    // entry.
    assert!(!super::ack_from_current_downstream(
      &table,
      &stale_acks,
      &trace(99)
    ));
    // The current map after its entry was consumed (the attempt was
    // already abandoned) fails it too: the re-dispatch owns the next entry.
    assert!(live_acks.resolve_failed_relay(&trace(99)));
    assert!(!super::ack_from_current_downstream(
      &table,
      &live_acks,
      &trace(99)
    ));
    // No forwarding hop at this node: the origin-side acknowledgement
    // path stays attribution-free.
    assert!(super::ack_from_current_downstream(
      &table,
      &live_acks,
      &trace(98)
    ));
  }

  async fn check_planning_budget(delay: Duration, path: Option<Vec<crate::NodeId>>) {
    #[derive(Debug)]
    struct SlowPolicy(Duration, Option<Vec<crate::NodeId>>);

    impl crate::RouteNextHop for SlowPolicy {
      fn plan<'a>(
        &'a self, _: crate::NextHopView<'a>,
      ) -> crate::BoxFuture<'a, crate::Result<Option<Vec<crate::NodeId>>>> {
        Box::pin(async move {
          tokio::time::sleep(self.0).await;
          Ok(self.1.clone())
        })
      }
    }

    let tag = crate::QualifiedTag::parse("example.com/route-policies/slow").unwrap();
    let mut registry = super::RoutingRegistry::new();
    registry
      .register_next_hop(tag.clone(), Arc::new(SlowPolicy(delay, path)))
      .unwrap();
    let sessions = SessionTable::default();
    let (entry, mut writer) = test_entry(entropy().as_ref());
    let pending = entry.pending_acks.clone();
    sessions.lock().unwrap().insert(node(7), entry);
    let table = new_table();
    let (upstream, mut replies) = test_queue(8, usize::MAX);
    let source = identity(1, 1);
    let open = super::OpenFrame {
      replyable: false,
      trace_id: trace(99),
      source: node(1),
      destination: node(9),
      protocol: crate::ProtocolTag::parse("radiata.woooo.tech/protocols/test-echo").unwrap(),
      metadata: crate::StreamMetadata::new(),
      route: Some(crate::routing::HopState {
        current: node(1),
        visited: Vec::new(),
        remaining_hops: 8,
        path: Vec::new(),
      }),
    };
    let budget = Duration::from_secs(5);
    let started = tokio::time::Instant::now();
    assert!(
      super::open(
        &node(2),
        source.peer(),
        &source,
        open,
        &upstream,
        &sessions,
        &table,
        &registry,
        &tag,
        1,
        budget,
      )
      .await
    );
    if delay < budget {
      let frame = writer.recv().now_or_never().flatten().unwrap();
      assert_eq!(frame.kind, super::PacketKind::Open);
      assert!(pending.holds_relay(&trace(99)));
    } else {
      assert!(writer.recv().now_or_never().is_none());
    }
    let failure = replies.recv().await.unwrap();
    let elapsed = started.elapsed();
    assert!(
      (budget..Duration::from_millis(5100)).contains(&elapsed),
      "{elapsed:?}"
    );
    let ack = super::wire::decode_ack(&failure.body, crate::protocol::CONTROL_CBOR_LIMITS).unwrap();
    assert_eq!(ack.status, super::AckStatus::Failed);
    assert_eq!(ack.trace_id, trace(99));
    assert!(!super::contains(&table, &trace(99)));
    assert!(pending.is_empty());
    assert!(replies.recv().now_or_never().is_none());
  }

  #[tokio::test(start_paused = true)]
  async fn open_planning_expires_before_publishing_a_late_plan() {
    check_planning_budget(Duration::from_secs(30), Some(vec![node(7)])).await;
  }

  #[tokio::test(start_paused = true)]
  async fn an_empty_plan_at_the_deadline_is_not_a_retryable_no_branch() {
    check_planning_budget(Duration::from_secs(5), None).await;
  }

  #[tokio::test(start_paused = true)]
  async fn open_planning_leaves_only_the_remaining_budget_for_admission() {
    check_planning_budget(Duration::from_secs(3), Some(vec![node(7)])).await;
  }
}
