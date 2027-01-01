//! The origin-side outbound packet pump: one admitted request carried
//! over its session as an open frame, an admission wait, ordered body
//! chunks, and an end frame.
//!
//! Module boundary: the pump owns routing-domain sequencing (the route
//! envelope and the in-memory route record) and
//! attaches to the delivery leg it pumps through (see
//! `crate::session::inbound::DeliveryLeg`), the leg's bounded frame queue
//! and its pending-admission map, the outbound counterpart of the relay
//! path in `crate::routing::forward`.
//!
//! Route-record terminal contract: the record is shared between this pump
//! and the session read loop's late failure reports, and the two writers
//! converge through the route table's monotonic terminal machine
//! (`update_route`): a recorded
//! `Failed` is final and refuses every later update, while a failure
//! reported after a recorded `Delivered` still overrides it. `Delivered`
//! therefore means exactly "the origin enqueued the full body and the
//! end frame onto its session", never "the peer consumed the stream".
//! A downstream death, when its report reaches this node,
//! deterministically ends the record `Failed(StreamInterrupted)` under
//! either ordering. Only an applied transition publishes an event.
//! Either a late failure or the first session's own teardown releases the
//! streaming pump, even when its caller never produces another chunk.

use std::{future, sync::Arc};

use futures_util::StreamExt;
use minicbor::bytes::ByteVec;
use tokio::{sync::oneshot, time::Instant};
use tracing::{debug, info, instrument};

use super::{
  PlannedRoute, RouteContext, RouteOutcome,
  forward::PendingAck,
  table::{RouteTable, update_route},
};
use crate::{
  ErrorKind, NodeId, Result, RouteChanged, RouteHandle, TraceId,
  node::EventHub,
  packet::{
    AckOutcome, BodyStream, MAX_CHUNK_BYTES, OutboundRequest, RouteRecord, RouteState, RoutedAck,
    RoutedAckOutcome, StreamTarget,
    observe::{Point, TARGET},
    wire::{ChunkFrame, EndReason, OpenFrame},
  },
  session::{DeliveryLeg, stream::clock_seconds},
};

/// Present only for dispatches admitted through the route table.
pub(crate) struct PumpTracking {
  pub(crate) routes: RouteTable,
  pub(crate) events: Arc<EventHub>,
}

/// Registers one outbound open's admission slot in the leg's pending
/// map: typed backpressure beyond the leg's bound, internal failure if
/// the lock is poisoned. The named seam of the outbound pump's
/// admission phase.
fn register_admission(
  leg: &DeliveryLeg, trace_id: &TraceId, ack_tx: tokio::sync::oneshot::Sender<AckOutcome>,
) -> Result<(), ErrorKind> {
  let queued_at = clock_seconds(leg.clock().as_ref());
  leg.pending_acks().try_reserve_admission(
    trace_id,
    PendingAck::Wait {
      notify: ack_tx,
      queued_at,
    },
  )
}

/// Cancellation, including a timeout while queueing, must release the
/// current attempt's waiter before the pump can leave the leg.
struct AdmissionWait<'a> {
  leg: &'a mut DeliveryLeg,
  trace_id: &'a TraceId,
  ack: oneshot::Receiver<AckOutcome>,
  queued: bool,
}

impl Drop for AdmissionWait<'_> {
  fn drop(&mut self) {
    if !self.ack.is_terminated()
      && self
        .leg
        .withdraw_pending(self.trace_id, &mut self.ack, self.queued)
      && self.queued
      && let DeliveryLeg::Session(entry) = self.leg
    {
      super::forward::interrupt_open(&entry.frames, &entry.pending_acks, self.trace_id, "source");
    }
  }
}

/// Keep failures before enqueue separate from the ACK result. The same
/// interruption after enqueue is ambiguous and must never lead to replay.
async fn open_once(
  leg: &mut DeliveryLeg, trace_id: &TraceId, open: OpenFrame,
) -> Result<AckOutcome, (ErrorKind, &'static str)> {
  if !leg.alive() {
    return Err((ErrorKind::StreamInterrupted, "session"));
  }
  let (tx, ack) = oneshot::channel();
  register_admission(leg, trace_id, tx).map_err(|kind| (kind, "register"))?;
  let mut wait = AdmissionWait {
    leg,
    trace_id,
    ack,
    queued: false,
  };
  wait
    .leg
    .deliver_open(open)
    .await
    .map_err(|kind| (kind, "open"))?;
  wait.queued = true;
  Ok(
    (&mut wait.ack)
      .await
      .unwrap_or(Err(ErrorKind::StreamInterrupted)),
  )
}

/// Streams one admitted body as ordered bounded chunks through the
/// delivery leg, advancing the route record's forwarded-bytes counter.
/// Caller chunks larger than the wire's chunk bound are re-chunked into
/// wire-legal slices here: chunk boundaries are transport-internal (the
/// receiver reassembles the body), so one choke point keeps every
/// caller's body deliverable. Returns the wire failure if the leg's queue dies
/// mid-stream.
async fn pump_chunks(
  leg: &DeliveryLeg, tracking: Option<&PumpTracking>, trace_id: &TraceId, mut body: BodyStream,
  point: Point<'_>, queued: &mut u64,
) -> Result<(), ErrorKind> {
  let mut sequence = 0_u64;
  loop {
    // A ready input may yield no wire chunks and thus never touch the
    // queue. Bound both source polling and sending by Tokio's budget.
    match tokio::task::coop::cooperative(body.next()).await {
      Some(Ok(bytes)) => {
        for slice in bytes.chunks(MAX_CHUNK_BYTES) {
          let chunk = ChunkFrame {
            trace_id: trace_id.clone(),
            sequence,
            bytes: ByteVec::from(slice.to_vec()),
          };
          if let Err(kind) = leg.deliver_chunk(chunk).await {
            point.chunk(trace_id, sequence, slice, "failed");
            return Err(kind);
          }
          // Publish progress before a subscriber can stall this pump while
          // a downstream failure freezes the route's byte count.
          *queued = queued.saturating_add(slice.len() as u64);
          if let Some(tracking) = tracking {
            update_route(&tracking.routes, trace_id, |record| {
              record.forward(slice.len() as u64);
            });
          }
          point.chunk(trace_id, sequence, slice, "queued");
          sequence = sequence.saturating_add(1);
        }
      }
      None => return Ok(()),
      Some(Err(error)) => return Err(error.kind()),
    }
  }
}

/// Pumps one outbound packet over its delivery leg: open, admission wait,
/// ordered chunks, end. Updates the in-memory route record and notifies
/// the synchronous waiter of the admission outcome (the ack
/// proves current-process admission only).
///
/// `route` is the origin's decided route: the planned path carried in the
/// envelope and the topology graph that observes the attempt's terminal
/// outcome. `None` is a direct delivery: no envelope, and nothing for the
/// graph to learn.
///
/// Every post-admission exit is one terminal decision: a completed body ends
/// the stream `Completed`, and every failure (a body read error, a failed
/// or cancelled chunk pump, or a completion that cannot be delivered) ends
/// it `Interrupted`, so the destination's consumer never waits forever on a
/// stream this node already gave up on. The delivery is
/// best-effort by construction: when the session queue is already closed the
/// connection is gone, the peer observes that teardown itself, and the local
/// terminal record below is the definitive evidence.
#[instrument(name = "packet", skip_all, fields(
  trace_id = %request.trace_id,
  target = ?request.target,
  local = %local,
))]
pub(crate) async fn run_outbound(
  mut leg: DeliveryLeg, local: NodeId, request: OutboundRequest, tracking: Option<PumpTracking>,
  mut route: Option<PlannedRoute>,
) {
  // The supervisor resolves selector targets before spawning the pump; a
  // matching-node request that reaches this point is an internal error.
  let destination = match request.target.clone() {
    StreamTarget::Exact(destination) => destination,
    // The admission plane rewrote a path target to its exact destination
    // and carries the path in `route`.
    StreamTarget::Path { destination, .. } => destination,
    StreamTarget::MatchingNodes(_) => {
      request.reject(ErrorKind::Internal);
      return;
    }
  };
  let trace_id = request.trace_id.clone();
  let source = local;
  let started = Instant::now();
  let budget = leg.admission_deadline();
  let mut next_hop = route
    .as_ref()
    .and_then(|plan| plan.path.first())
    .unwrap_or(&destination)
    .clone();
  let mut queued = 0_u64;
  // Local feedback is scoped to the first hop for this destination. A
  // pre-queue error or a caller body error says nothing about that hop.
  macro_rules! terminal {
    ($kind:expr, $phase:expr) => {{
      let applied = record_route_terminal(tracking.as_ref(), &trace_id, RouteState::Failed($kind));
      if applied || tracking.is_none() {
        info!(target: TARGET, %trace_id, node = %source, role = "source", %destination, %next_hop,
          attempt = %next_hop, stage = "terminal", phase = $phase, result = "failed", error = ?$kind,
          bytes = queued, elapsed_ms = started.elapsed().as_millis() as u64, "outbound failed");
      }
      applied
    }};
  }
  let outcome = {
    // One timer covers queueing and waiting across all first hops. Check
    // it before polling another Open, including when both are ready.
    let deadline = tokio::time::sleep(budget);
    tokio::pin!(deadline);
    // The graph ranks the first hop. Leave the suffix to the next relay,
    // and charge only the edge we actually chose, not a guessed remainder.
    let mut fallback = route.as_mut().and_then(|plan| {
      let sessions = plan.fallback.take()?;
      plan.path.truncate(1);
      Some(sessions)
    });
    let explore = fallback.is_some();
    let mut alternatives = Vec::new();
    loop {
      let planned = route.as_ref().filter(|plan| !plan.path.is_empty());
      let reason = match &leg {
        DeliveryLeg::Local(_) => "local",
        DeliveryLeg::Session(_) if planned.is_some() => "planned",
        DeliveryLeg::Session(_) => "direct",
      };
      info!(target: TARGET, %trace_id, node = %source, role = "source", %source, %destination,
      protocol = %request.protocol, %next_hop, attempt = %next_hop, stage = "selected", reason,
      planned_path = ?planned.map(|plan| &plan.path), "outbound leg selected");
      let route_state = match planned {
        Some(planned) => {
          let envelope = RouteContext::new(
            trace_id.clone(),
            source.clone(),
            destination.clone(),
            planned.path.clone(),
            request.max_hops,
          );
          match envelope.dispatch() {
            Ok((_, dispatched)) => Some(dispatched.into_hop_state()),
            Err(error) => {
              request.reject(error.kind());
              terminal!(error.kind(), "dispatch");
              return;
            }
          }
        }
        None => None,
      };
      let open = OpenFrame {
        replyable: request.replyable,
        trace_id: trace_id.clone(),
        source: source.clone(),
        destination: destination.clone(),
        protocol: request.protocol.clone(),
        metadata: request.metadata.clone(),
        route: route_state,
      };
      let attempt = tokio::select! {
        biased;
        _ = &mut deadline => {
          request.reject(ErrorKind::StreamInterrupted);
          terminal!(ErrorKind::StreamInterrupted, "admission_timeout");
          return;
        }
        attempt = open_once(&mut leg, &trace_id, open) => attempt,
      };
      let reason = match attempt {
        Err((ErrorKind::StreamInterrupted, _)) if explore => "not_queued",
        Err((kind, phase)) => {
          request.reject(kind);
          terminal!(kind, phase);
          return;
        }
        // Only NoBranch maps to RouteUnavailable on a session's ACK channel.
        Ok(Err(ErrorKind::RouteUnavailable)) if explore && next_hop != destination => {
          record_route_outcome(&route, &destination, RouteOutcome::Failed);
          "no_branch"
        }
        Ok(ack) => break ack,
      };
      // Snapshot the ordered session table only once. Each remaining peer
      // gets one attempt, with the original trace, destination and depth.
      if let Some(sessions) = fallback.take() {
        let Ok(entries) = sessions.lock() else {
          request.reject(ErrorKind::Internal);
          terminal!(ErrorKind::Internal, "fallback");
          return;
        };
        alternatives = entries
          .iter()
          .rev()
          .filter(|(peer, entry)| **peer != next_hop && entry.alive())
          .map(|(peer, entry)| (peer.clone(), entry.clone()))
          .collect();
      }
      let (Some((peer, entry)), Some(plan)) = (alternatives.pop(), route.as_mut()) else {
        request.reject(ErrorKind::RouteUnavailable);
        terminal!(ErrorKind::RouteUnavailable, "exhausted");
        return;
      };
      info!(target: TARGET, %trace_id, node = %source, role = "source", %destination,
      stage = "retry", reason, previous_hop = %next_hop, next_hop = %peer, attempt = %peer,
      elapsed_ms = started.elapsed().as_millis() as u64, "changing first hop before admission");
      plan.path.clear();
      if peer != destination {
        plan.path.push(peer.clone());
      }
      next_hop = peer;
      leg = DeliveryLeg::Session(entry);
    }
  };
  let failure = outcome.as_ref().err().copied();
  let routed_ack: RoutedAckOutcome = outcome.map(|admitted_at| RoutedAck {
    by: destination.clone(),
    admitted_at,
  });
  let _ = request.ack_notify.send(routed_ack);
  info!(target: TARGET, %trace_id, node = %source, role = "source", %destination, %next_hop,
    attempt = %next_hop, stage = "admission", admitted = failure.is_none(), error = ?failure,
    elapsed_ms = started.elapsed().as_millis() as u64, "admission resolved");
  if let Some(kind) = failure {
    terminal!(kind, "admission");
    // An unsupported protocol or a full destination is not a bad path.
    if matches!(
      kind,
      ErrorKind::StreamInterrupted | ErrorKind::RouteUnavailable
    ) {
      record_route_outcome(&route, &destination, RouteOutcome::Failed);
    }
    return;
  }
  // Arm only after admission has released its pending slot. A failure
  // that already landed refuses the transition; a later one closes the
  // channel even if the caller never wakes its body stream again.
  let point = match &leg {
    DeliveryLeg::Local(_) => Point::local(&source),
    DeliveryLeg::Session(_) => Point::new(&source, &next_hop, "source", "out"),
  };
  let stream = async {
    let chunks = pump_chunks(
      &leg,
      tracking.as_ref(),
      &trace_id,
      request.body,
      point,
      &mut queued,
    );
    // Wake a parked local producer on receiver loss. Stop watching before
    // End: it releases the admission and must not mask an earlier body error
    // if the receiver disappears while the terminal waits for capacity.
    let result = match &leg {
      DeliveryLeg::Local(local) => tokio::select! {
        biased;
        kind = local.receiver_closed() => Err(kind),
        result = chunks => result,
      },
      DeliveryLeg::Session(_) => chunks.await,
    };
    let reason = match result {
      Ok(()) => EndReason::Completed,
      Err(_) => EndReason::Interrupted,
    };
    let ended = leg.deliver_end(&trace_id, reason).await;
    point.end(&trace_id, reason, if ended { "queued" } else { "failed" });
    (result, ended)
  };
  let stopped = match &tracking {
    Some(tracking) => {
      let Some(stopped) = update_route(&tracking.routes, &trace_id, RouteRecord::start_streaming)
      else {
        return;
      };
      tracking
        .events
        .emit(RouteChanged::new(RouteHandle::from_trace_id(
          trace_id.clone(),
        )));
      Some(stopped)
    }
    None => None,
  };
  let route_stopped = async {
    match stopped {
      Some(stopped) => stopped.await,
      None => future::pending().await,
    }
  };
  // A dead first hop cannot report a late failure. Watch it until the
  // terminal frame is queued, never after a completed enqueue.
  let (result, ended) = tokio::select! {
    biased;
    _ = route_stopped => return,
    () = leg.session_ended() => {
      if terminal!(ErrorKind::StreamInterrupted, "session") {
        record_route_outcome(&route, &destination, RouteOutcome::Failed);
      }
      return;
    }
    result = stream => result,
  };
  if let Err(kind) = result {
    debug!(?kind, ended, "outbound body failed");
    terminal!(kind, "body");
    return;
  }
  if !ended {
    // The completed end never reached the queue, so the destination cannot
    // observe a clean completion: the local terminal answer is the typed
    // interruption of this stream, and the route failed after its open was
    // queued.
    terminal!(ErrorKind::StreamInterrupted, "end");
    record_route_outcome(&route, &destination, RouteOutcome::Failed);
    return;
  }
  let applied = record_route_terminal(tracking.as_ref(), &trace_id, RouteState::Delivered);
  if applied {
    record_route_outcome(&route, &destination, RouteOutcome::Delivered);
  }
  if applied || tracking.is_none() {
    info!(target: TARGET, %trace_id, node = %source, role = "source", %destination, %next_hop,
      attempt = %next_hop, stage = "terminal", result = "queued", bytes = queued,
      elapsed_ms = started.elapsed().as_millis() as u64, "outbound enqueued");
  }
}

/// Only the chosen first hop is observed here. Downstream adjacency
/// comes from link-state reports, not from a guessed suffix.
fn record_route_outcome(route: &Option<PlannedRoute>, destination: &NodeId, outcome: RouteOutcome) {
  if let Some(planned) = route
    && let Some(first) = planned.path.first()
  {
    planned.graph.record(destination, first, outcome);
  }
}

/// Publish a pump terminal only if the table accepted it. A stale pump
/// owns no side effects, even if its failed record has since been evicted.
fn record_route_terminal(
  tracking: Option<&PumpTracking>, trace_id: &TraceId, state: RouteState,
) -> bool {
  let Some(tracking) = tracking else {
    return false;
  };
  if update_route(&tracking.routes, trace_id, |record| record.update(state)).is_none() {
    return false;
  }
  tracking
    .events
    .emit(RouteChanged::new(RouteHandle::from_trace_id(
      trace_id.clone(),
    )));
  true
}

/// Resolves the pump's admission wait with an explicit outcome: the
/// destination's typed refusal is a route failure that happens after the
/// open frame was queued. The pending entry is taken out of the session
/// map and answered (bounded by a wall-clock deadline, since the pump
/// registers asynchronously after the open frame queues). Shared test
/// helper for every outbound test module's admission arming.
#[cfg(test)]
async fn arm_admission_with(
  entry: &crate::session::stream::SessionEntry, trace_id: &TraceId,
  outcome: crate::packet::AckOutcome,
) {
  let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
  loop {
    let resolved = entry.pending_acks.take(trace_id).map(|entry| match entry {
      PendingAck::Wait { notify, .. } => {
        let _ = notify.send(outcome);
        true
      }
      PendingAck::Relay { .. } => false,
    });
    if resolved == Some(true) {
      return;
    }
    assert!(
      std::time::Instant::now() < deadline,
      "the pump's admission wait never registered"
    );
    tokio::time::sleep(std::time::Duration::from_millis(1)).await;
  }
}

/// Resolves the pump's admission wait the moment it registers with a
/// successful admission.
#[cfg(test)]
async fn arm_admission(entry: &crate::session::stream::SessionEntry, trace_id: &TraceId) {
  arm_admission_with(entry, trace_id, Ok(std::time::UNIX_EPOCH)).await;
}

#[cfg(test)]
mod pump_tail_tests {
  use std::{collections::BTreeMap, sync::Arc, time::Duration};

  use super::*;
  use crate::packet::{RouteRecord, StaticBody};

  fn node(value: u8) -> NodeId {
    NodeId::parse(&format!("node-{value:021}")).unwrap()
  }

  fn trace(seed: u32) -> TraceId {
    TraceId::parse(&format!("trace-{seed:021}")).unwrap()
  }

  fn state_of(routes: &RouteTable, trace_id: &TraceId) -> RouteState {
    routes
      .lock()
      .unwrap()
      .get(trace_id)
      .map(|record| record.state.clone())
      .unwrap()
  }

  /// A tail already running when failure wins can still reach its
  /// terminal decision, even after capacity pressure evicts the record.
  #[test]
  fn failed_and_evicted_routes_refuse_both_pump_terminals_without_side_effects() {
    let events = Arc::new(EventHub::new());
    let mut changes = events.subscribe::<RouteChanged>(crate::EventOptions::new());
    let routes = RouteTable::default();
    let trace_id = trace(30);
    crate::routing::insert_route(&routes, 1, RouteRecord::new(trace_id.clone(), node(2))).unwrap();
    update_route(&routes, &trace_id, |record| {
      record.update(RouteState::Failed(ErrorKind::StreamInterrupted));
    });

    let tracking = PumpTracking {
      routes: routes.clone(),
      events,
    };
    let finish = |state| {
      record_route_terminal(Some(&tracking), &trace_id, state);
    };
    finish(RouteState::Failed(ErrorKind::InvalidInput));
    finish(RouteState::Delivered);
    crate::routing::insert_route(&routes, 1, RouteRecord::new(trace(33), node(2))).unwrap();
    finish(RouteState::Failed(ErrorKind::InvalidInput));
    finish(RouteState::Delivered);

    assert!(matches!(
      changes.try_recv().unwrap(),
      crate::EventReceive::Empty
    ));
  }

  /// The failure report can beat the pump out of the admission wait.
  #[tokio::test]
  async fn failure_before_streaming_prevents_body_delivery() {
    let trace_id = trace(31);
    let routes: RouteTable = Arc::new(std::sync::Mutex::new(BTreeMap::new()));
    crate::routing::insert_route(&routes, 8, RouteRecord::new(trace_id.clone(), node(2))).unwrap();
    // The late failure is recorded first: the record is already terminal.
    update_route(&routes, &trace_id, |record| {
      record.update(RouteState::Failed(ErrorKind::StreamInterrupted));
    });

    let (entry, mut frames) =
      crate::session::stream::test_entry(&crate::identity::testing::SequenceEntropy::default());
    let (ack_tx, _ack_rx) = oneshot::channel();
    let request = crate::packet::OutboundRequest {
      trace_id: trace_id.clone(),
      target: crate::packet::StreamTarget::Exact(node(2)),
      routing_policy: crate::RoutingPolicy::DIRECT,
      load_balancer: None,
      max_hops: 1,
      protocol: crate::ProtocolTag::parse("radiata.woooo.tech/protocols/test-echo").unwrap(),
      metadata: crate::StreamMetadata::new(),
      replyable: true,
      body: Box::pin(StaticBody::new(Arc::from(&b"tail"[..]))),
      ack_notify: ack_tx,
    };
    let events = Arc::new(crate::node::EventHub::new());
    let arm_entry = entry.clone();
    let arm_trace = trace_id.clone();
    let armed = tokio::spawn(async move { arm_admission(&arm_entry, &arm_trace).await });

    tokio::time::timeout(
      Duration::from_secs(30),
      run_outbound(
        DeliveryLeg::Session(entry),
        node(1),
        request,
        Some(PumpTracking { routes, events }),
        None,
      ),
    )
    .await
    .expect("the pump finishes its tail within the deadline");
    armed.await.unwrap();

    let _open = frames.recv().await.expect("open frame");
    assert!(frames.recv().await.is_none(), "no body after failure");
  }

  #[tokio::test]
  async fn unrefused_tail_records_delivered() {
    let trace_id = trace(32);
    let routes: RouteTable = Arc::new(std::sync::Mutex::new(BTreeMap::new()));
    crate::routing::insert_route(&routes, 8, RouteRecord::new(trace_id.clone(), node(2))).unwrap();

    let (entry, _receiver) =
      crate::session::stream::test_entry(&crate::identity::testing::SequenceEntropy::default());
    let (ack_tx, _ack_rx) = oneshot::channel();
    let request = crate::packet::OutboundRequest {
      trace_id: trace_id.clone(),
      target: crate::packet::StreamTarget::Exact(node(2)),
      routing_policy: crate::RoutingPolicy::DIRECT,
      load_balancer: None,
      max_hops: 1,
      protocol: crate::ProtocolTag::parse("radiata.woooo.tech/protocols/test-echo").unwrap(),
      metadata: crate::StreamMetadata::new(),
      replyable: true,
      body: Box::pin(StaticBody::new(Arc::from(&b"ok"[..]))),
      ack_notify: ack_tx,
    };
    let events = Arc::new(crate::node::EventHub::new());
    let arm_entry = entry.clone();
    let arm_trace = trace_id.clone();
    let armed = tokio::spawn(async move { arm_admission(&arm_entry, &arm_trace).await });

    tokio::time::timeout(
      Duration::from_secs(30),
      run_outbound(
        DeliveryLeg::Session(entry),
        node(1),
        request,
        Some(PumpTracking {
          routes: routes.clone(),
          events,
        }),
        None,
      ),
    )
    .await
    .expect("the pump finishes its tail within the deadline");
    armed.await.unwrap();

    assert_eq!(state_of(&routes, &trace_id), RouteState::Delivered);
  }
}

#[cfg(test)]
mod body_failure_tests {
  use std::{collections::BTreeMap, sync::Arc, time::Duration};

  use futures_util::{FutureExt, stream};

  use super::*;
  use crate::{packet::RouteRecord, protocol::wire::PacketKind};

  fn node(value: u8) -> NodeId {
    NodeId::parse(&format!("node-{value:021}")).unwrap()
  }

  fn trace(seed: u32) -> TraceId {
    TraceId::parse(&format!("trace-{seed:021}")).unwrap()
  }

  /// Regression: a body that fails after admission must end the
  /// destination's stream explicitly. The session queue sees the open, the
  /// chunks produced before the failure, and then an INTERRUPTED end, so the
  /// remote consumer never waits on a body that will never continue. The
  /// origin's route record still ends with the typed failure.
  #[tokio::test]
  async fn body_failure_ends_the_remote_stream_with_an_interrupted_end() {
    let trace_id = trace(51);
    let routes: RouteTable = Arc::new(std::sync::Mutex::new(BTreeMap::new()));
    crate::routing::insert_route(&routes, 8, RouteRecord::new(trace_id.clone(), node(2))).unwrap();

    let (entry, mut frames) =
      crate::session::stream::test_entry(&crate::identity::testing::SequenceEntropy::default());
    let (ack_tx, _ack_rx) = oneshot::channel();
    let body = stream::iter(vec![
      Ok(Arc::from(&b"before"[..])),
      Err(crate::Error::internal("body source")),
      Ok(Arc::from(&b"after"[..])),
    ]);
    let request = crate::packet::OutboundRequest {
      trace_id: trace_id.clone(),
      target: crate::packet::StreamTarget::Exact(node(2)),
      routing_policy: crate::RoutingPolicy::DIRECT,
      load_balancer: None,
      max_hops: 1,
      protocol: crate::ProtocolTag::parse("radiata.woooo.tech/protocols/test-echo").unwrap(),
      metadata: crate::StreamMetadata::new(),
      replyable: true,
      body: Box::pin(body),
      ack_notify: ack_tx,
    };
    let arm_entry = entry.clone();
    let arm_trace = trace_id.clone();
    let armed = tokio::spawn(async move { arm_admission(&arm_entry, &arm_trace).await });

    tokio::time::timeout(
      Duration::from_secs(30),
      run_outbound(
        DeliveryLeg::Session(entry),
        node(1),
        request,
        Some(PumpTracking {
          routes: routes.clone(),
          events: Arc::default(),
        }),
        None,
      ),
    )
    .await
    .expect("the pump finishes within the deadline");
    armed.await.unwrap();

    // The wire carries: open, the chunk before the failure, then the typed
    // interrupted end (nothing after the failure).
    let open = frames.recv().await.expect("open frame");
    assert_eq!(open.kind, PacketKind::Open);
    let chunk = frames.recv().await.expect("pre-failure chunk");
    assert_eq!(chunk.kind, PacketKind::Chunk);
    let end = frames.recv().await.expect("interrupted end");
    assert_eq!(end.kind, PacketKind::End);
    let end =
      crate::packet::wire::decode_end(&end.body, crate::protocol::CONTROL_CBOR_LIMITS).unwrap();
    assert_eq!(end.trace_id, trace_id);
    assert_eq!(end.reason, EndReason::Interrupted);
    assert!(
      frames.recv().await.is_none(),
      "no completion frame follows the interruption"
    );

    // The origin's terminal answer is the body's typed failure.
    let state = routes
      .lock()
      .unwrap()
      .get(&trace_id)
      .map(|record| record.state.clone())
      .unwrap();
    assert!(
      matches!(state, RouteState::Failed(_)),
      "the origin records the body failure: {state:?}"
    );
  }

  async fn static_pump(
    entry: crate::session::stream::SessionEntry, trace_id: &TraceId, routes: &RouteTable,
    bytes: Arc<[u8]>,
  ) {
    crate::routing::insert_route(routes, 8, RouteRecord::new(trace_id.clone(), node(2))).unwrap();
    let (ack_notify, _ack_rx) = oneshot::channel();
    let request = OutboundRequest {
      replyable: true,
      trace_id: trace_id.clone(),
      target: StreamTarget::Exact(node(2)),
      routing_policy: crate::RoutingPolicy::DIRECT,
      load_balancer: None,
      max_hops: 1,
      protocol: crate::ProtocolTag::parse("radiata.woooo.tech/protocols/test-echo").unwrap(),
      metadata: crate::StreamMetadata::new(),
      body: Box::pin(crate::packet::StaticBody::new(bytes)),
      ack_notify,
    };
    run_outbound(
      DeliveryLeg::Session(entry),
      node(1),
      request,
      Some(PumpTracking {
        routes: routes.clone(),
        events: Arc::default(),
      }),
      None,
    )
    .await;
  }

  #[tokio::test]
  async fn source_chunks_wait_for_session_capacity_in_order() {
    // Exhaust the frame count and byte budget independently. Either queue
    // can hold one full chunk, but never both before the writer drains it.
    for (count, bytes) in [(1, 4 * MAX_CHUNK_BYTES), (4, MAX_CHUNK_BYTES + 1024)] {
      let trace_id = trace(53);
      let routes = RouteTable::default();
      let (mut entry, _) =
        crate::session::stream::test_entry(&crate::identity::testing::SequenceEntropy::default());
      let (sender, mut frames) = crate::session::stream::test_queue(count, bytes);
      entry.frames = sender;
      let mut body = vec![7; 2 * MAX_CHUNK_BYTES];
      body[MAX_CHUNK_BYTES..].fill(8);
      let body: Arc<[u8]> = body.into();
      let pump = static_pump(entry.clone(), &trace_id, &routes, body.clone());
      let writer = async {
        assert_eq!(frames.recv().await.unwrap().kind, PacketKind::Open);
        arm_admission(&entry, &trace_id).await;
        drop(entry);
        for (sequence, expected) in body.chunks(MAX_CHUNK_BYTES).enumerate() {
          let frame = frames.recv().await.unwrap();
          assert_eq!(frame.kind, PacketKind::Chunk);
          let chunk =
            crate::packet::wire::decode_chunk(&frame.body, crate::protocol::CONTROL_CBOR_LIMITS)
              .unwrap();
          assert_eq!(chunk.trace_id, trace_id);
          assert_eq!(chunk.sequence, sequence as u64);
          assert_eq!(chunk.bytes.as_slice(), expected);
          assert_eq!(
            routes.lock().unwrap()[&trace_id].bytes_forwarded,
            ((sequence + 1) * MAX_CHUNK_BYTES) as u64
          );
        }
        let end = frames.recv().await.unwrap();
        assert_eq!(end.kind, PacketKind::End);
        let end =
          crate::packet::wire::decode_end(&end.body, crate::protocol::CONTROL_CBOR_LIMITS).unwrap();
        assert_eq!(end.reason, EndReason::Completed);
        assert!(frames.recv().await.is_none());
      };
      tokio::time::timeout(Duration::from_secs(10), async {
        tokio::join!(pump, writer)
      })
      .await
      .expect("draining the queue must wake the source");
      assert_eq!(
        routes.lock().unwrap()[&trace_id].state,
        RouteState::Delivered
      );
    }
  }

  #[tokio::test]
  async fn route_failure_cancels_a_waiting_source_chunk_before_drain() {
    let trace_id = trace(55);
    let routes = RouteTable::default();
    let (mut entry, _) =
      crate::session::stream::test_entry(&crate::identity::testing::SequenceEntropy::default());
    let (sender, mut frames) = crate::session::stream::test_queue(1, 4 * MAX_CHUNK_BYTES);
    entry.frames = sender;
    let body = Arc::from(vec![7; 2 * MAX_CHUNK_BYTES]);
    let mut pump = std::pin::pin!(static_pump(entry.clone(), &trace_id, &routes, body));
    assert!(futures_util::poll!(&mut pump).is_pending());
    assert_eq!(frames.recv().await.unwrap().kind, PacketKind::Open);
    arm_admission(&entry, &trace_id).await;
    drop(entry);
    assert!(futures_util::poll!(&mut pump).is_pending());
    update_route(&routes, &trace_id, |record| {
      record.update(RouteState::Failed(ErrorKind::StreamInterrupted));
    });
    assert!(futures_util::poll!(&mut pump).is_ready());
    assert_eq!(frames.recv().await.unwrap().kind, PacketKind::Chunk);
    assert!(frames.recv().await.is_none());
    assert_eq!(
      routes.lock().unwrap()[&trace_id].bytes_forwarded,
      MAX_CHUNK_BYTES as u64
    );
  }

  #[tokio::test]
  async fn source_chunk_distinguishes_oversize_from_writer_closure() {
    let (mut entry, _) =
      crate::session::stream::test_entry(&crate::identity::testing::SequenceEntropy::default());
    let (sender, frames) = crate::session::stream::test_queue(1, 1024);
    entry.frames = sender;
    let leg = DeliveryLeg::Session(entry);
    let chunk = |size| ChunkFrame {
      trace_id: trace(54),
      sequence: 0,
      bytes: ByteVec::from(vec![7; size]),
    };
    assert_eq!(
      leg.deliver_chunk(chunk(MAX_CHUNK_BYTES)).now_or_never(),
      Some(Err(ErrorKind::FrameTooLarge))
    );
    leg.deliver_chunk(chunk(1)).await.unwrap();
    let mut waiting = std::pin::pin!(leg.deliver_chunk(chunk(1)));
    assert!(futures_util::poll!(&mut waiting).is_pending());
    drop(frames);
    assert_eq!(
      waiting.now_or_never(),
      Some(Err(ErrorKind::StreamInterrupted))
    );
  }

  /// The completed path is untouched: a body that ends normally still
  /// delivers the completed end and records `Delivered`.
  #[tokio::test]
  async fn completed_body_still_ends_the_remote_stream_normally() {
    let trace_id = trace(52);
    let routes = RouteTable::default();
    let (entry, mut frames) =
      crate::session::stream::test_entry(&crate::identity::testing::SequenceEntropy::default());
    let arm_entry = entry.clone();
    let arm_trace = trace_id.clone();
    let armed = tokio::spawn(async move { arm_admission(&arm_entry, &arm_trace).await });

    tokio::time::timeout(
      Duration::from_secs(30),
      static_pump(entry, &trace_id, &routes, Arc::from(&b"ok"[..])),
    )
    .await
    .expect("the pump finishes within the deadline");
    armed.await.unwrap();

    assert_eq!(
      frames.recv().await.expect("open frame").kind,
      PacketKind::Open
    );
    assert_eq!(frames.recv().await.expect("chunk").kind, PacketKind::Chunk);
    let end = frames.recv().await.expect("completed end");
    assert_eq!(end.kind, PacketKind::End);
    let end =
      crate::packet::wire::decode_end(&end.body, crate::protocol::CONTROL_CBOR_LIMITS).unwrap();
    assert_eq!(end.reason, EndReason::Completed);
    assert_eq!(
      routes
        .lock()
        .unwrap()
        .get(&trace_id)
        .map(|record| record.state.clone()),
      Some(RouteState::Delivered)
    );
  }
}

#[cfg(test)]
mod learned_topology_tests {
  use std::{collections::BTreeMap, sync::Arc, time::Duration};

  use tokio::sync::oneshot;

  use super::*;
  use crate::packet::{RouteRecord, StaticBody};

  fn node(value: u8) -> NodeId {
    NodeId::parse(&format!("node-{value:021}")).unwrap()
  }

  fn trace(seed: u32) -> TraceId {
    TraceId::parse(&format!("trace-{seed:021}")).unwrap()
  }

  fn request(trace_id: TraceId, destination: &NodeId) -> OutboundRequest {
    let (ack_notify, _ack_rx) = oneshot::channel();
    OutboundRequest {
      replyable: true,
      trace_id,
      target: crate::packet::StreamTarget::Exact(destination.clone()),
      routing_policy: crate::RoutingPolicy::DIRECT,
      load_balancer: None,
      max_hops: 4,
      protocol: crate::ProtocolTag::parse("radiata.woooo.tech/protocols/test-echo").unwrap(),
      metadata: crate::StreamMetadata::new(),
      body: Box::pin(StaticBody::new(Arc::from(&b"learn"[..]))),
      ack_notify,
    }
  }

  #[tokio::test]
  async fn a_ready_source_still_observes_route_failure_before_exhausting_the_body() {
    for bytes in [Arc::<[u8]>::from([7]), Arc::from([])] {
      cancel_ready_source(bytes).await;
    }
  }

  async fn cancel_ready_source(bytes: Arc<[u8]>) {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let (mut entry, _) = crate::session::stream::test_entry(&crate::api::SystemEntropy);
    let (sender, mut frames) = crate::session::stream::test_queue(1024, usize::MAX);
    entry.frames = sender;
    let routes = RouteTable::default();
    let id = trace(66);
    crate::routing::insert_route(&routes, 1, RouteRecord::new(id.clone(), node(9))).unwrap();
    let mut req = request(id.clone(), &node(9));
    let failure = routes.clone();
    let trace = id.clone();
    let pulls = Arc::new(AtomicUsize::new(0));
    let count = pulls.clone();
    req.body = Box::pin(futures_util::stream::iter((0..512).map(move |index| {
      count.fetch_add(1, Ordering::Relaxed);
      if index == 1 {
        update_route(&failure, &trace, |record| {
          record.update(RouteState::Failed(ErrorKind::StreamInterrupted))
        })
        .unwrap();
      }
      Ok(if index == 0 {
        Arc::<[u8]>::from([7])
      } else {
        bytes.clone()
      })
    })));
    let tracking = PumpTracking {
      routes,
      events: Arc::default(),
    };
    let pump = tokio::spawn(run_outbound(
      DeliveryLeg::Session(entry.clone()),
      node(1),
      req,
      Some(tracking),
      None,
    ));
    frames.recv().await.unwrap();
    arm_admission(&entry, &id).await;
    pump.await.unwrap();
    let polled = pulls.load(Ordering::Relaxed);
    assert!(
      (2..512).contains(&polled),
      "polled {polled} items despite cancellation"
    );
    let queued = entry.frames.queued_messages();
    assert!(
      (1..512).contains(&queued),
      "queued {queued} frames despite cancellation"
    );
  }

  #[tokio::test(start_paused = true)]
  async fn only_a_confirmed_dead_end_can_change_first_hop_within_one_budget() {
    use futures_util::FutureExt as _;

    use crate::{
      identity::testing::SequenceEntropy,
      packet::wire::decode_open,
      protocol::CONTROL_CBOR_LIMITS,
      session::stream::{test_admission_deadline, test_entry},
    };

    for first_ack in [
      None,
      Some(ErrorKind::StreamInterrupted),
      Some(ErrorKind::Overloaded),
      Some(ErrorKind::Unsupported),
      Some(ErrorKind::RouteUnavailable),
    ] {
      let entropy = SequenceEntropy::default();
      let (first, mut first_rx) = test_entry(&entropy);
      let (second, mut second_rx) = test_entry(&entropy);
      let (last, mut last_rx) = test_entry(&entropy);
      let id = trace(67);
      let destination = node(9);
      let graph = Arc::new(crate::routing::TopologyGraph::new());
      let planned = PlannedRoute {
        path: vec![node(2), destination.clone()],
        graph: graph.clone(),
        fallback: Some(Arc::new(std::sync::Mutex::new(BTreeMap::from([
          (node(2), first.clone()),
          (node(3), second.clone()),
          (node(4), last.clone()),
        ])))),
      };
      let (notify, mut result) = oneshot::channel();
      let mut req = request(id.clone(), &destination);
      req.ack_notify = notify;
      req.body = Box::pin(futures_util::stream::poll_fn(|_| {
        panic!("body polled before admission")
      }));
      let started = Instant::now();
      let mut pump = Box::pin(run_outbound(
        DeliveryLeg::Session(first.clone()),
        node(1),
        req,
        None,
        Some(planned),
      ));
      assert!(futures_util::poll!(&mut pump).is_pending());
      let frame = first_rx.recv().now_or_never().flatten().unwrap();
      let open = decode_open(&frame.body, CONTROL_CBOR_LIMITS).unwrap();
      assert_eq!(open.trace_id, id);
      // A learned A-B-D path must not pin B to a stale suffix: B can
      // now reach D only through another relay.
      assert!(open.route.unwrap().path.is_empty());
      if let Some(kind) = first_ack {
        tokio::time::advance(test_admission_deadline() - Duration::from_secs(1)).await;
        arm_admission_with(&first, &id, Err(kind)).await;
      }
      if first_ack == Some(ErrorKind::RouteUnavailable) {
        assert!(futures_util::poll!(&mut pump).is_pending());
        assert!(result.try_recv().is_err());
        let frame = second_rx.recv().now_or_never().flatten().unwrap();
        let open = decode_open(&frame.body, CONTROL_CBOR_LIMITS).unwrap();
        assert_eq!(open.trace_id, id);
        assert_eq!(open.destination, destination);
        let route = open.route.unwrap();
        assert!(route.path.is_empty());
        assert_eq!(route.remaining_hops, 4);
        assert_eq!(
          graph.observed(&destination, &node(2)),
          Some(RouteOutcome::Failed)
        );
      }
      pump.await;
      let expected = match first_ack {
        None | Some(ErrorKind::RouteUnavailable) => {
          assert_eq!(started.elapsed(), test_admission_deadline());
          ErrorKind::StreamInterrupted
        }
        Some(kind) => kind,
      };
      assert_eq!(result.try_recv().unwrap().err(), Some(expected));
      assert!(first.pending_acks.is_empty() && second.pending_acks.is_empty());
      // An open without an ACK can already have an admitted consumer.
      // Release it within the same budget, on the outstanding leg only.
      let expired = match first_ack {
        None => Some((&first, &mut first_rx)),
        Some(ErrorKind::RouteUnavailable) => Some((&second, &mut second_rx)),
        _ => None,
      };
      if let Some((entry, rx)) = expired {
        let frame = rx
          .recv()
          .now_or_never()
          .flatten()
          .expect("interrupt the unacknowledged consumer");
        let end = crate::packet::wire::decode_end(&frame.body, CONTROL_CBOR_LIMITS).unwrap();
        assert_eq!(end.trace_id, id);
        assert_eq!(end.reason, EndReason::Interrupted);

        // A delayed NoBranch must not reach a new same-trace waiter.
        let leg = DeliveryLeg::Session(entry.clone());
        let (tx, _) = oneshot::channel();
        assert_eq!(register_admission(&leg, &id, tx), Err(ErrorKind::Conflict));
        assert!(entry.pending_acks.discard_ack(&id));
        assert!(entry.pending_acks.reserve_relay(&id).is_ok());
      }
      assert!(first.pending_acks.reserve_relay(&id).is_ok());
      assert!(first_rx.recv().now_or_never().is_none());
      assert!(second_rx.recv().now_or_never().is_none());
      assert!(last_rx.recv().now_or_never().is_none());
    }
  }

  #[tokio::test(start_paused = true)]
  async fn oversized_open_fails_before_enqueue_without_retrying_or_leaking_a_waiter() {
    use crate::session::stream::{test_entry, test_queue};

    let (mut entry, _) = test_entry(&crate::api::SystemEntropy);
    let (sender, _receiver) = test_queue(1, 64);
    entry.frames = sender;
    let id = trace(71);
    let routes = RouteTable::default();
    crate::routing::insert_route(&routes, 8, RouteRecord::new(id.clone(), node(9))).unwrap();
    let (notify, result) = oneshot::channel();
    let mut req = request(id.clone(), &node(9));
    req.ack_notify = notify;
    run_outbound(
      DeliveryLeg::Session(entry.clone()),
      node(1),
      req,
      Some(PumpTracking {
        routes: routes.clone(),
        events: Arc::default(),
      }),
      Some(PlannedRoute {
        path: Vec::new(),
        graph: Arc::new(crate::routing::TopologyGraph::new()),
        fallback: Some(Default::default()),
      }),
    )
    .await;
    assert_eq!(result.await.unwrap().err(), Some(ErrorKind::FrameTooLarge));
    assert_eq!(
      routes.lock().unwrap()[&id].state,
      RouteState::Failed(ErrorKind::FrameTooLarge)
    );
    assert_eq!(entry.frames.audit_delta(), 0);
    assert!(entry.pending_acks.reserve_relay(&id).is_ok());
  }

  #[tokio::test(start_paused = true)]
  async fn a_dead_direct_queue_can_reroute_before_enqueue_without_charging_the_graph() {
    use futures_util::FutureExt as _;

    use crate::{identity::testing::SequenceEntropy, session::stream::test_entry};
    let entropy = SequenceEntropy::default();
    let (direct, closed) = test_entry(&entropy);
    drop(closed);
    let (relay, mut wire) = test_entry(&entropy);
    let id = trace(69);
    let graph = Arc::new(crate::routing::TopologyGraph::new());
    let planned = PlannedRoute {
      path: Vec::new(),
      graph: graph.clone(),
      fallback: Some(Arc::new(std::sync::Mutex::new(BTreeMap::from([(
        node(2),
        relay.clone(),
      )])))),
    };
    let routes = RouteTable::default();
    crate::routing::insert_route(&routes, 8, RouteRecord::new(id.clone(), node(9))).unwrap();
    let mut pump = Box::pin(run_outbound(
      DeliveryLeg::Session(direct.clone()),
      node(1),
      request(id.clone(), &node(9)),
      Some(PumpTracking {
        routes,
        events: Arc::default(),
      }),
      Some(planned),
    ));
    assert!(futures_util::poll!(&mut pump).is_pending());
    assert!(direct.pending_acks.is_empty());
    assert!(direct.pending_acks.reserve_relay(&id).is_ok());
    let frame = wire.recv().now_or_never().flatten().unwrap();
    let open =
      crate::packet::wire::decode_open(&frame.body, crate::protocol::CONTROL_CBOR_LIMITS).unwrap();
    assert_eq!(open.trace_id, id);
    assert!(open.route.is_some());
    arm_admission(&relay, &id).await;
    pump.await;
    assert_eq!(graph.observed(&node(9), &node(9)), None);
    assert_eq!(
      graph.observed(&node(9), &node(2)),
      Some(RouteOutcome::Delivered)
    );
  }

  #[tokio::test(start_paused = true)]
  async fn direct_open_has_no_envelope_and_cancellation_releases_only_its_waiter() {
    use futures_util::FutureExt as _;

    use crate::{identity::testing::SequenceEntropy, session::stream::test_entry};
    let entropy = SequenceEntropy::default();
    let (entry, mut rx) = test_entry(&entropy);
    let id = trace(68);
    let graph = Arc::new(crate::routing::TopologyGraph::new());
    let planned = PlannedRoute {
      path: vec![],
      graph: graph.clone(),
      fallback: Some(Default::default()),
    };
    let mut pump = Box::pin(run_outbound(
      DeliveryLeg::Session(entry.clone()),
      node(1),
      request(id.clone(), &node(9)),
      None,
      Some(planned),
    ));
    assert!(futures_util::poll!(&mut pump).is_pending());
    let frame = rx.recv().now_or_never().flatten().unwrap();
    let open =
      crate::packet::wire::decode_open(&frame.body, crate::protocol::CONTROL_CBOR_LIMITS).unwrap();
    assert!(open.route.is_none());
    assert!(entry.pending_acks.contains(&id));
    drop(pump);
    let frame = rx
      .recv()
      .now_or_never()
      .flatten()
      .expect("cancel the open on drop");
    let end =
      crate::packet::wire::decode_end(&frame.body, crate::protocol::CONTROL_CBOR_LIMITS).unwrap();
    assert_eq!(end.reason, EndReason::Interrupted);
    assert!(entry.pending_acks.is_empty());
    assert!(entry.pending_acks.discard_ack(&id));
    assert_eq!(graph.observed(&node(9), &node(9)), None);
  }

  #[tokio::test(start_paused = true)]
  async fn dropping_a_resolved_open_does_not_interrupt_a_replacement_waiter() {
    use futures_util::FutureExt as _;

    use crate::{identity::testing::SequenceEntropy, session::stream::test_entry};
    let (entry, mut rx) = test_entry(&SequenceEntropy::default());
    let id = trace(70);
    let leg = DeliveryLeg::Session(entry.clone());
    let mut pump = Box::pin(run_outbound(
      DeliveryLeg::Session(entry.clone()),
      node(1),
      request(id.clone(), &node(9)),
      None,
      None,
    ));
    assert!(futures_util::poll!(&mut pump).is_pending());
    rx.recv().now_or_never().flatten().expect("queued Open");
    arm_admission_with(&entry, &id, Err(ErrorKind::RouteUnavailable)).await;
    let (tx, ack) = oneshot::channel();
    register_admission(&leg, &id, tx).unwrap();
    drop(pump);
    assert!(rx.recv().now_or_never().is_none());
    assert!(!entry.pending_acks.discard_ack(&id));
    arm_admission(&entry, &id).await;
    assert!(ack.await.unwrap().is_ok());
  }

  /// A peer that accepts the open but never acknowledges it must not park
  /// the origin pump forever: the admission wait is bounded by the
  /// session's admission deadline, after which the stream fails typed and
  /// the pending entry leaves the map. This is the only bound left when
  /// session liveness is disabled, so it must hold on its own.
  #[tokio::test]
  async fn an_unacknowledged_open_fails_typed_at_the_admission_deadline() {
    let destination = node(3);
    let trace_id = trace(60);
    let routes: RouteTable = Arc::new(std::sync::Mutex::new(BTreeMap::new()));
    crate::routing::insert_route(
      &routes,
      8,
      RouteRecord::new(trace_id.clone(), destination.clone()),
    )
    .unwrap();
    let (entry, _receiver) =
      crate::session::stream::test_entry(&crate::identity::testing::SequenceEntropy::default());
    let pending = entry.pending_acks.clone();
    let (ack_notify, mut ack_rx) = oneshot::channel();
    let mut req = request(trace_id.clone(), &destination);
    req.ack_notify = ack_notify;

    // No `arm_admission`: the peer never acknowledges.
    tokio::time::pause();
    let started = tokio::time::Instant::now();
    run_outbound(
      DeliveryLeg::Session(entry),
      node(1),
      req,
      Some(PumpTracking {
        routes: routes.clone(),
        events: Arc::default(),
      }),
      None,
    )
    .await;
    let elapsed = started.elapsed();

    let deadline = crate::session::stream::test_admission_deadline();
    assert!(
      elapsed >= deadline,
      "the pump must wait the full admission deadline, gave up after {elapsed:?}"
    );
    let state = routes
      .lock()
      .unwrap()
      .get(&trace_id)
      .map(|record| record.state.clone())
      .unwrap();
    assert_eq!(
      state,
      RouteState::Failed(ErrorKind::StreamInterrupted),
      "an unacknowledged open ends as a typed interruption"
    );
    assert!(
      matches!(ack_rx.try_recv(), Ok(Err(ErrorKind::StreamInterrupted))),
      "the caller receives the typed interruption, never an admission"
    );
    assert!(
      !pending.contains(&trace_id),
      "the expired admission leaves the pending map"
    );
  }

  /// A local outcome changes first-hop preference, never remote edges.
  #[tokio::test]
  async fn the_pump_records_the_attempt_outcome_in_the_learned_topology() {
    let graph = Arc::new(crate::routing::TopologyGraph::new());
    let destination = node(3);
    let path = vec![node(2), destination.clone()];

    // A delivered attempt: the origin's session admits the stream.
    let trace_id = trace(61);
    let routes: RouteTable = Arc::new(std::sync::Mutex::new(BTreeMap::new()));
    crate::routing::insert_route(
      &routes,
      8,
      RouteRecord::new(trace_id.clone(), destination.clone()),
    )
    .unwrap();
    let (entry, _receiver) =
      crate::session::stream::test_entry(&crate::identity::testing::SequenceEntropy::default());
    let arm_entry = entry.clone();
    let arm_trace = trace_id.clone();
    let armed = tokio::spawn(async move { arm_admission(&arm_entry, &arm_trace).await });
    let planned = crate::routing::PlannedRoute {
      fallback: None,
      path: path.clone(),
      graph: Arc::clone(&graph),
    };
    tokio::time::timeout(
      Duration::from_secs(30),
      run_outbound(
        DeliveryLeg::Session(entry),
        node(1),
        request(trace_id, &destination),
        Some(PumpTracking {
          routes,
          events: Arc::default(),
        }),
        Some(planned),
      ),
    )
    .await
    .expect("the pump finishes within the deadline");
    armed.await.unwrap();
    assert_eq!(
      graph.observed(&destination, &node(2)),
      Some(RouteOutcome::Delivered)
    );
    assert!(graph.edges().unwrap().is_empty(), "no invented links");

    // Losing the session after dispatch penalizes this choice.
    let trace_id = trace(62);
    let routes: RouteTable = Arc::new(std::sync::Mutex::new(BTreeMap::new()));
    crate::routing::insert_route(
      &routes,
      8,
      RouteRecord::new(trace_id.clone(), destination.clone()),
    )
    .unwrap();
    let (entry, _receiver) =
      crate::session::stream::test_entry(&crate::identity::testing::SequenceEntropy::default());
    let arm_entry = entry.clone();
    let arm_trace = trace_id.clone();
    let armed = tokio::spawn(async move {
      arm_admission_with(&arm_entry, &arm_trace, Err(ErrorKind::StreamInterrupted)).await
    });
    let planned = crate::routing::PlannedRoute {
      fallback: None,
      path: path.clone(),
      graph: Arc::clone(&graph),
    };
    tokio::time::timeout(
      Duration::from_secs(30),
      run_outbound(
        DeliveryLeg::Session(entry),
        node(1),
        request(trace_id, &destination),
        Some(PumpTracking {
          routes,
          events: Arc::default(),
        }),
        Some(planned),
      ),
    )
    .await
    .expect("the pump finishes within the deadline");
    armed.await.unwrap();
    assert_eq!(
      graph.observed(&destination, &node(2)),
      Some(RouteOutcome::Failed)
    );
  }

  /// The learned topology observes the route: a caller body-stream error
  /// and a pre-queue exit (a dead first-hop session) both leave the planned
  /// path's edges uncharged.
  #[tokio::test]
  async fn payload_and_pre_queue_failures_do_not_charge_the_planned_edges() {
    let graph = Arc::new(crate::routing::TopologyGraph::new());
    let destination = node(3);
    let path = vec![node(2), destination.clone()];

    // A caller body-stream error after admission: the route carried the
    // open, so the failure is the payload's.
    let trace_id = trace(63);
    let routes: RouteTable = Arc::new(std::sync::Mutex::new(BTreeMap::new()));
    crate::routing::insert_route(
      &routes,
      8,
      RouteRecord::new(trace_id.clone(), destination.clone()),
    )
    .unwrap();
    let (entry, _receiver) =
      crate::session::stream::test_entry(&crate::identity::testing::SequenceEntropy::default());
    let arm_entry = entry.clone();
    let arm_trace = trace_id.clone();
    let armed = tokio::spawn(async move { arm_admission(&arm_entry, &arm_trace).await });
    let mut failing = request(trace_id, &destination);
    failing.body = Box::pin(futures_util::stream::iter(vec![
      Ok(Arc::from(&b"before"[..])),
      Err(crate::Error::internal("body source")),
    ]));
    let planned = crate::routing::PlannedRoute {
      fallback: None,
      path: path.clone(),
      graph: Arc::clone(&graph),
    };
    tokio::time::timeout(
      Duration::from_secs(30),
      run_outbound(
        DeliveryLeg::Session(entry),
        node(1),
        failing,
        Some(PumpTracking {
          routes,
          events: Arc::default(),
        }),
        Some(planned),
      ),
    )
    .await
    .expect("the pump finishes within the deadline");
    armed.await.unwrap();
    assert_eq!(
      graph.observed(&destination, &node(2)),
      None,
      "a caller body error must not charge the first edge"
    );
    assert!(graph.edges().unwrap().is_empty());

    // A dead first-hop session: the open frame never left this node, so
    // the planned path was never attempted.
    let trace_id = trace(64);
    let routes: RouteTable = Arc::new(std::sync::Mutex::new(BTreeMap::new()));
    crate::routing::insert_route(
      &routes,
      8,
      RouteRecord::new(trace_id.clone(), destination.clone()),
    )
    .unwrap();
    let (entry, receiver) =
      crate::session::stream::test_entry(&crate::identity::testing::SequenceEntropy::default());
    drop(receiver);
    let planned = crate::routing::PlannedRoute {
      fallback: None,
      path,
      graph: Arc::clone(&graph),
    };
    tokio::time::timeout(
      Duration::from_secs(30),
      run_outbound(
        DeliveryLeg::Session(entry),
        node(1),
        request(trace_id, &destination),
        Some(PumpTracking {
          routes,
          events: Arc::default(),
        }),
        Some(planned),
      ),
    )
    .await
    .expect("the pump finishes within the deadline");
    assert_eq!(
      graph.observed(&destination, &node(2)),
      None,
      "a pre-queue exit must not charge the planned path"
    );
  }
}
