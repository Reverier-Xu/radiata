//! The origin-side outbound packet pump: one admitted request carried
//! over its session as an open frame, an admission wait, ordered body
//! chunks, and an end frame.
//!
//! Module boundary: the pump owns routing-domain sequencing (the route
//! envelope, the in-memory route record, the durable terminal trace) and
//! attaches to the delivery leg it pumps through (see
//! `crate::session::inbound::DeliveryLeg`) — the leg's bounded frame queue
//! and its pending-admission map — the outbound counterpart of the relay
//! path in `crate::routing::forward`.
//!
//! Route-record terminal contract: the record is shared between this pump
//! and the session read loop's late failure reports, and the two writers
//! converge through the route table's monotonic terminal machine
//! (`update_route`): a recorded
//! `Failed` is final and refuses every later update, while a failure
//! reported after a recorded `Delivered` still overrides it. `Delivered`
//! therefore means exactly "the origin enqueued the full body and the
//! end frame onto its session" — never "the peer consumed the stream" —
//! and a downstream death — when its report reaches this node —
//! deterministically ends the record `Failed(StreamInterrupted)` under
//! either ordering. The durable route-trace twin mirrors that contract:
//! a refused end-of-stream update
//! skips the durable `Delivered` write here, and the read loop's late
//! failure handler revises the same trace id's durable terminal to
//! `Failed(StreamInterrupted)` — so the durable evidence converges with
//! the in-memory record under either writer ordering. The pump
//! deliberately does not poll the record mid-flight (at-most-once data
//! plane; the consumer-facing interruption is the typed end reason), so
//! finishing the tail into a route already known dead is accepted here.

use std::{future, sync::Arc};

use minicbor::bytes::ByteVec;
use tokio::sync::oneshot;
use tracing::{debug, instrument, trace};

use super::{
  PlannedRoute, RouteContext, RouteOutcome,
  forward::PendingAck,
  table::{RouteTable, update_route},
};
use crate::{
  ErrorKind, NodeId, Result, RouteChanged, RouteHandle, TraceId,
  node::EventHub,
  packet::{
    AckOutcome, BodyStream, MAX_CHUNK_BYTES, OutboundRequest, RouteState, RoutedAck,
    RoutedAckOutcome, StreamTarget,
    wire::{ChunkFrame, EndReason, OpenFrame},
  },
  routing::trace::{TraceRecord, TraceSink},
  session::{DeliveryLeg, stream::clock_seconds},
};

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

/// Streams one admitted body as ordered bounded chunks through the
/// delivery leg, advancing the route record's forwarded-bytes counter.
/// Caller chunks larger than the wire's chunk bound are re-chunked into
/// wire-legal slices here — chunk boundaries are transport-internal (the
/// receiver reassembles the body), so one choke point keeps every
/// caller's body deliverable instead of failing it after the open was
/// already admitted. Returns the wire failure if the leg's queue dies
/// mid-stream.
async fn pump_chunks(
  leg: &DeliveryLeg, routes: &RouteTable, trace_id: &TraceId, mut body: BodyStream,
) -> Result<(), ErrorKind> {
  let mut sequence = 0_u64;
  loop {
    match future::poll_fn(|cx| body.as_mut().poll_next(cx)).await {
      Some(Ok(bytes)) => {
        for slice in bytes.chunks(MAX_CHUNK_BYTES) {
          let chunk = ChunkFrame {
            trace_id: trace_id.clone(),
            sequence,
            bytes: ByteVec::from(slice.to_vec()),
          };
          sequence = sequence.saturating_add(1);
          leg.deliver_chunk(chunk).await?;
          update_route(routes, trace_id, |record| {
            record.forward(slice.len() as u64);
          });
        }
        trace!(sequence, bytes = bytes.len(), "packet chunk queued");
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
/// outcome. `None` is a direct delivery — no envelope, and nothing for the
/// graph to learn.
///
/// Every post-admission exit is one terminal decision: a completed body ends
/// the stream `Completed`, and every failure — a body read error, a failed
/// or cancelled chunk pump, or a completion that cannot be delivered — ends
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
  mut leg: DeliveryLeg, local: NodeId, request: OutboundRequest, routes: RouteTable,
  route: Option<PlannedRoute>, trace: Option<TraceSink>, events: Arc<EventHub>,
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
  let source = local.clone();
  // Fire-and-forget persistence of one durable terminal fact per packet;
  // the data plane never waits on metadata storage and intermediate
  // progress stays an in-memory observation.
  //
  // The learned topology is a separate observation: it weighs the planned
  // path by whether the route carried the stream, so only a failure that
  // happened after this node handed the open frame to its first hop
  // charges the path's edges. A pre-queue exit (a dead session, a
  // saturated pending map, an envelope or encode error, a closed frame
  // queue) never left this node, and a caller body-stream error is the
  // caller's payload failing rather than the route: neither says anything
  // about the path, so neither records a graph outcome.
  macro_rules! terminal {
    ($kind:expr) => {{
      record_route_terminal(
        &routes,
        &events,
        &trace,
        &trace_id,
        &source,
        &destination,
        RouteState::Failed($kind),
      );
    }};
  }
  // The routed failure: the open frame was queued and the route itself
  // failed, so the planned path's edges carry the failure.
  macro_rules! terminal_routed {
    ($kind:expr) => {{
      terminal!($kind);
      record_route_outcome(&route, &destination, &source, RouteOutcome::Failed);
    }};
  }
  trace!(routed = route.is_some(), "pumping outbound packet");
  let (ack_tx, ack_rx) = oneshot::channel();
  if !leg.alive() {
    debug!("packet rejected: session not alive");
    request.reject(ErrorKind::StreamInterrupted);
    terminal!(ErrorKind::StreamInterrupted);
    return;
  }
  match register_admission(&leg, &trace_id, ack_tx) {
    Ok(()) => {}
    Err(ErrorKind::Overloaded) => {
      request.reject(ErrorKind::Overloaded);
      terminal!(ErrorKind::Overloaded);
      return;
    }
    Err(kind) => {
      request.reject(kind);
      terminal!(kind);
      return;
    }
  }

  // A routed delivery carries the route envelope: the origin's planned
  // path, which every hop follows. A direct delivery carries no envelope.
  let route_state = match route.as_ref() {
    Some(planned) => {
      let envelope = RouteContext::new(
        trace_id.clone(),
        local.clone(),
        destination.clone(),
        planned.path.clone(),
        request.max_hops,
      );
      match envelope.dispatch() {
        Ok((_, dispatched)) => Some(dispatched.into_hop_state()),
        Err(error) => {
          leg.withdraw_pending(&trace_id);
          request.reject(error.kind());
          terminal!(error.kind());
          return;
        }
      }
    }
    None => None,
  };
  let open = OpenFrame {
    trace_id: trace_id.clone(),
    source: local,
    destination: destination.clone(),
    protocol: request.protocol.clone(),
    metadata: request.metadata.clone(),
    route: route_state,
  };
  if let Err(kind) = leg.deliver_open(open).await {
    leg.withdraw_pending(&trace_id);
    request.reject(kind);
    terminal!(kind);
    return;
  }
  trace!("packet open queued");

  // Wait for the destination's current-process admission before streaming
  // body chunks; a dead session resolves the wait with StreamInterrupted.
  // The wait is bounded by the admission deadline: a peer that accepts
  // the open but never acknowledges it fails the stream typed instead of
  // parking the pump, which is the only bound left when session liveness
  // is disabled.
  let deadline = leg.admission_deadline();
  let outcome: AckOutcome = match tokio::time::timeout(deadline, ack_rx).await {
    Ok(outcome) => outcome.unwrap_or(Err(ErrorKind::StreamInterrupted)),
    Err(_elapsed) => {
      leg.withdraw_pending(&trace_id);
      request.reject(ErrorKind::StreamInterrupted);
      terminal!(ErrorKind::StreamInterrupted);
      return;
    }
  };
  let failure = outcome.as_ref().err().copied();
  let routed_ack: RoutedAckOutcome = outcome.map(|admitted_at| RoutedAck {
    by: destination.clone(),
    admitted_at,
  });
  let _ = request.ack_notify.send(routed_ack);
  debug!(
    admitted = failure.is_none(),
    "packet admission acknowledged"
  );
  if let Some(kind) = failure {
    terminal_routed!(kind);
    return;
  }
  update_route(&routes, &trace_id, |record| {
    record.update(RouteState::Streaming);
  });
  events.emit(RouteChanged::new(RouteHandle::from_trace_id(
    trace_id.clone(),
  )));

  if let Err(kind) = pump_chunks(&leg, &routes, &trace_id, request.body).await {
    // The destination already runs a consumer for this stream: the failure
    // must terminate it explicitly on the wire rather than leaving it
    // waiting on a body that will never continue. The route carried the
    // open, so the failure is the caller's payload and records no graph
    // outcome.
    debug!(
      trace_id = %trace_id,
      kind = ?kind,
      "outbound body failed; interrupting the remote stream"
    );
    if !leg.deliver_end(&trace_id, EndReason::Interrupted).await {
      trace!(
        trace_id = %trace_id,
        "interrupted end could not be queued; the session teardown carries the interruption"
      );
    }
    terminal!(kind);
    return;
  }

  // The authenticated sender completed the body: the normal completed
  // terminal.
  if !leg.deliver_end(&trace_id, EndReason::Completed).await {
    // The completed end never reached the queue, so the destination cannot
    // observe a clean completion: the local terminal answer is the typed
    // interruption of this stream, and the route failed after its open was
    // queued.
    terminal_routed!(ErrorKind::StreamInterrupted);
    return;
  }
  // End-of-stream terminal: enqueue completion records `Delivered`
  // through the route table's monotonic terminal machine. When a late
  // mid-flight failure already terminalised the record, the machine
  // refuses this update and keeps `Failed(StreamInterrupted)` final —
  // that refusal is the contract, not a lost update: `Delivered`
  // states that the full body and end left this node, never that the
  // peer consumed them. The refused tail also skips the `RouteChanged`
  // emit and the durable `Delivered` twin: the read loop's late-failure
  // flip emits the nudge and persists the durable revision instead (the
  // other half of the durable twin's mirror), so the durable trace ends
  // `Failed(StreamInterrupted)` under either writer ordering instead of
  // keeping a contradicted `Delivered` for the whole retention window. A
  // poisoned table lock keeps the legacy behavior (emit plus persist)
  // rather than guessing.
  record_route_terminal(
    &routes,
    &events,
    &trace,
    &trace_id,
    &source,
    &destination,
    RouteState::Delivered,
  );
  record_route_outcome(&route, &destination, &source, RouteOutcome::Delivered);
  debug!(trace_id = %trace_id, "packet stream finished");
}

/// Records one attempt's terminal outcome in the learned topology: the
/// planned path either carried the stream or it did not, and the graph
/// weighs the next plan by that evidence. A direct delivery (no route)
/// teaches nothing, and the caller records nothing for a failure that
/// never reached the path (see the `terminal!` macro).
fn record_route_outcome(
  route: &Option<PlannedRoute>, destination: &NodeId, origin: &NodeId, outcome: RouteOutcome,
) {
  if let Some(planned) = route {
    planned
      .graph
      .record(destination, origin, &planned.path, outcome);
  }
}

/// Records one terminal route fact for an origin-side pump: the in-memory
/// record, the change event, and the durable trace twin. A recorded
/// `Failed` is final and refuses a later `Delivered`, and a refused
/// `Delivered` skips the event and the durable twin so the record keeps
/// the failure's answer. Every origin-side delivery leg shares this body,
/// so their terminal paths cannot drift.
pub(crate) fn record_route_terminal(
  routes: &RouteTable, events: &EventHub, trace: &Option<TraceSink>, trace_id: &TraceId,
  source: &NodeId, destination: &NodeId, state: RouteState,
) {
  update_route(routes, trace_id, |record| {
    record.update(state.clone());
  });
  if matches!(state, RouteState::Delivered) {
    let refused = routes
      .lock()
      .map(|table| {
        table
          .get(trace_id)
          .is_some_and(|record| matches!(record.state, RouteState::Failed(_)))
      })
      .unwrap_or(false);
    if refused {
      return;
    }
  }
  events.emit(RouteChanged::new(RouteHandle::from_trace_id(
    trace_id.clone(),
  )));
  record_terminal_trace(trace, trace_id, source, destination, state);
}

/// Fire-and-forget persistence of one durable terminal fact per packet:
/// the data plane never waits on metadata storage and intermediate
/// progress stays an in-memory observation. The sink admits the
/// persistence task only while its queue bound has room; a full queue
/// drops the record and counts the drop.
fn record_terminal_trace(
  trace: &Option<TraceSink>, trace_id: &TraceId, source: &NodeId, destination: &NodeId,
  state: RouteState,
) {
  if let Some(trace) = trace {
    let updated = TraceRecord::new(
      trace_id.clone(),
      source.clone(),
      destination.clone(),
      trace.clock_now(),
    )
    .with_transition(state, trace.clock_now());
    trace.record_terminal(updated);
  }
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
mod route_terminal_contract_tests {
  use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
  };

  use super::*;
  use crate::packet::RouteRecord;

  fn node(value: u8) -> NodeId {
    NodeId::parse(&format!("node-{value:021}")).unwrap()
  }

  fn trace(seed: u32) -> TraceId {
    TraceId::parse(&format!("trace-{seed:021}")).unwrap()
  }

  fn tracked_table(trace_id: &TraceId) -> RouteTable {
    let routes: RouteTable = Arc::new(Mutex::new(BTreeMap::new()));
    crate::routing::insert_route(&routes, 8, RouteRecord::new(trace_id.clone(), node(7))).unwrap();
    routes
  }

  fn state_of(routes: &RouteTable, trace_id: &TraceId) -> RouteState {
    routes
      .lock()
      .unwrap()
      .get(trace_id)
      .map(|record| record.state.clone())
      .unwrap()
  }

  /// Pump-side half of the terminal contract: once a mid-flight failure is
  /// recorded, the end-of-stream `Delivered` must not overwrite it — the
  /// route table's monotonic terminal machine refuses the update, so the
  /// origin's final answer stays `Failed` when the failure lands before the
  /// pump's tail.
  #[test]
  fn recorded_failure_refuses_the_pump_tail_delivered() {
    let trace_id = trace(1);
    let routes = tracked_table(&trace_id);
    update_route(&routes, &trace_id, |record| {
      record.update(RouteState::Failed(ErrorKind::StreamInterrupted));
    });

    update_route(&routes, &trace_id, |record| {
      record.update(RouteState::Delivered);
    });

    assert_eq!(
      state_of(&routes, &trace_id),
      RouteState::Failed(ErrorKind::StreamInterrupted)
    );
  }

  /// The other half: a failure reported after the pump's `Delivered` —
  /// the realistic ordering, since the post-admission failure report
  /// trails the tail — still overrides the recorded success.
  #[test]
  fn late_failure_overrides_a_recorded_delivered() {
    let trace_id = trace(2);
    let routes = tracked_table(&trace_id);
    update_route(&routes, &trace_id, |record| {
      record.update(RouteState::Delivered);
    });

    update_route(&routes, &trace_id, |record| {
      record.update(RouteState::Failed(ErrorKind::StreamInterrupted));
    });

    assert_eq!(
      state_of(&routes, &trace_id),
      RouteState::Failed(ErrorKind::StreamInterrupted)
    );
  }
}

#[cfg(test)]
mod pump_tail_durable_tests {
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

  /// Waits until the sink's bounded persistence queue drains, then
  /// returns the durable rows (wall-clock deadline bounded).
  async fn drained_records(
    sink: &crate::routing::trace::TraceSink,
  ) -> Vec<crate::routing::trace::TraceRecord> {
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    while sink.queued() != 0 {
      assert!(
        std::time::Instant::now() < deadline,
        "the admitted queue never drained"
      );
      tokio::time::sleep(Duration::from_millis(10)).await;
    }
    sink.persisted_records().await
  }

  /// The refused tail must not persist a durable `Delivered`: when a late
  /// mid-flight failure already terminalises the route record `Failed`, the
  /// pump's end-of-stream `Delivered` is refused by the monotonic terminal
  /// machine — and the refused tail skips the durable `Delivered` twin too,
  /// so the durable trace keeps the read loop's revised
  /// `Failed(StreamInterrupted)`
  /// instead of contradicting it for the whole retention window.
  #[tokio::test]
  async fn refused_tail_skips_the_durable_delivered_twin() {
    let sink = crate::routing::trace::TraceSink::test_sink().await;
    let trace_id = trace(31);
    let routes: RouteTable = Arc::new(std::sync::Mutex::new(BTreeMap::new()));
    crate::routing::insert_route(&routes, 8, RouteRecord::new(trace_id.clone(), node(2))).unwrap();
    // The late failure landed first: the record is already terminal.
    update_route(&routes, &trace_id, |record| {
      record.update(RouteState::Failed(ErrorKind::StreamInterrupted));
    });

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
      body: Box::pin(StaticBody::new(Arc::from(&b"tail"[..]))),
      internal: false,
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
        routes.clone(),
        None,
        Some(sink.clone()),
        events,
      ),
    )
    .await
    .expect("the pump finishes its tail within the deadline");
    armed.await.unwrap();

    // The in-memory terminal stays the late failure's answer ...
    assert_eq!(
      state_of(&routes, &trace_id),
      RouteState::Failed(ErrorKind::StreamInterrupted)
    );
    // ... and the durable twin never received the contradicted
    // `Delivered`: without the skip, this pump persisted exactly one
    // durable `Delivered` terminal on the refused tail.
    assert!(
      drained_records(&sink).await.is_empty(),
      "a refused tail must not persist a durable Delivered"
    );
  }

  /// The normal tail is untouched: an admitted, unfailed route still
  /// records its durable `Delivered` terminal (enqueue evidence).
  #[tokio::test]
  async fn unrefused_tail_still_persists_the_durable_delivered() {
    let sink = crate::routing::trace::TraceSink::test_sink().await;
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
      body: Box::pin(StaticBody::new(Arc::from(&b"ok"[..]))),
      internal: false,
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
        routes.clone(),
        None,
        Some(sink.clone()),
        events,
      ),
    )
    .await
    .expect("the pump finishes its tail within the deadline");
    armed.await.unwrap();

    assert_eq!(state_of(&routes, &trace_id), RouteState::Delivered);
    let records = drained_records(&sink).await;
    assert_eq!(records.len(), 1, "the durable Delivered twin persists");
    assert_eq!(records[0].trace_id(), &trace_id);
  }
}

#[cfg(test)]
mod body_failure_tests {
  use std::{collections::BTreeMap, sync::Arc, time::Duration};

  use futures_util::stream;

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
  /// chunks produced before the failure, and then an INTERRUPTED end — never
  /// a bare return that leaves the remote consumer waiting on a body that
  /// will never continue — and the origin's route record still ends with the
  /// typed failure.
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
      body: Box::pin(body),
      internal: false,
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
        routes.clone(),
        None,
        None,
        Arc::new(crate::node::EventHub::new()),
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

  /// The completed path is untouched: a body that ends normally still
  /// delivers the completed end and records `Delivered`.
  #[tokio::test]
  async fn completed_body_still_ends_the_remote_stream_normally() {
    let trace_id = trace(52);
    let routes: RouteTable = Arc::new(std::sync::Mutex::new(BTreeMap::new()));
    crate::routing::insert_route(&routes, 8, RouteRecord::new(trace_id.clone(), node(2))).unwrap();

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
      body: Box::pin(crate::packet::StaticBody::new(Arc::from(&b"ok"[..]))),
      internal: false,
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
        routes.clone(),
        None,
        None,
        Arc::new(crate::node::EventHub::new()),
      ),
    )
    .await
    .expect("the pump finishes within the deadline");
    armed.await.unwrap();

    let _open = frames.recv().await.expect("open frame");
    let _chunk = frames.recv().await.expect("chunk");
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
      trace_id,
      target: crate::packet::StreamTarget::Exact(destination.clone()),
      routing_policy: crate::RoutingPolicy::DIRECT,
      load_balancer: None,
      max_hops: 4,
      protocol: crate::ProtocolTag::parse("radiata.woooo.tech/protocols/test-echo").unwrap(),
      metadata: crate::StreamMetadata::new(),
      body: Box::pin(StaticBody::new(Arc::from(&b"learn"[..]))),
      internal: false,
      ack_notify,
    }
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
      Arc::clone(&routes),
      None,
      None,
      Arc::new(crate::node::EventHub::new()),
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
      matches!(
        ack_rx.try_recv(),
        Ok(Err(ErrorKind::StreamInterrupted))
      ),
      "the caller receives the typed interruption, never an admission"
    );
    assert!(
      !pending.contains(&trace_id),
      "the expired admission leaves the pending map"
    );
  }

  /// The pump feeds the learned topology: a delivered attempt lowers the
  /// cost of every edge of the path it walked, and a failed attempt raises
  /// it, so the default policy plans over what actually happened.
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
      path: path.clone(),
      graph: Arc::clone(&graph),
    };
    tokio::time::timeout(
      Duration::from_secs(30),
      run_outbound(
        DeliveryLeg::Session(entry),
        node(1),
        request(trace_id, &destination),
        routes,
        Some(planned),
        None,
        Arc::new(crate::node::EventHub::new()),
      ),
    )
    .await
    .expect("the pump finishes within the deadline");
    armed.await.unwrap();
    assert_eq!(
      graph.edge_weight(&destination, &node(1), &node(2)),
      Some(0.5),
      "one success halves the first edge's cost"
    );
    assert_eq!(
      graph.edge_weight(&destination, &node(2), &destination),
      Some(0.5),
      "the path's last edge is observed too"
    );

    // A failed attempt (the destination refused admission after the open
    // frame was queued): the same edges grow more expensive.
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
      path: path.clone(),
      graph: Arc::clone(&graph),
    };
    tokio::time::timeout(
      Duration::from_secs(30),
      run_outbound(
        DeliveryLeg::Session(entry),
        node(1),
        request(trace_id, &destination),
        routes,
        Some(planned),
        None,
        Arc::new(crate::node::EventHub::new()),
      ),
    )
    .await
    .expect("the pump finishes within the deadline");
    armed.await.unwrap();
    assert_eq!(
      graph.edge_weight(&destination, &node(1), &node(2)),
      Some(1.0),
      "the failure raises the first edge's cost from 0.5 back to 1.0"
    );
  }

  /// The learned topology observes the route, not the caller's payload and
  /// not a delivery this node never attempted: a caller body-stream error
  /// and a pre-queue exit (a dead first-hop session) both leave the planned
  /// path's edges uncharged.
  #[tokio::test]
  async fn payload_and_pre_queue_failures_do_not_charge_the_planned_edges() {
    let graph = Arc::new(crate::routing::TopologyGraph::new());
    let destination = node(3);
    let path = vec![node(2), destination.clone()];

    // A caller body-stream error after admission: the route carried the
    // open, so the failure is the payload's, not the path's.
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
      path: path.clone(),
      graph: Arc::clone(&graph),
    };
    tokio::time::timeout(
      Duration::from_secs(30),
      run_outbound(
        DeliveryLeg::Session(entry),
        node(1),
        failing,
        routes,
        Some(planned),
        None,
        Arc::new(crate::node::EventHub::new()),
      ),
    )
    .await
    .expect("the pump finishes within the deadline");
    armed.await.unwrap();
    assert_eq!(
      graph.edge_weight(&destination, &node(1), &node(2)),
      None,
      "a caller body error must not charge the first edge"
    );
    assert_eq!(
      graph.edge_weight(&destination, &node(2), &destination),
      None,
      "a caller body error must not charge the last edge"
    );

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
      path,
      graph: Arc::clone(&graph),
    };
    tokio::time::timeout(
      Duration::from_secs(30),
      run_outbound(
        DeliveryLeg::Session(entry),
        node(1),
        request(trace_id, &destination),
        routes,
        Some(planned),
        None,
        Arc::new(crate::node::EventHub::new()),
      ),
    )
    .await
    .expect("the pump finishes within the deadline");
    assert_eq!(
      graph.edge_weight(&destination, &node(1), &node(2)),
      None,
      "a pre-queue exit must not charge the planned path"
    );
  }
}
