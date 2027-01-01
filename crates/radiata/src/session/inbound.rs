//! The session read loop: inbound frame demultiplexing and local
//! admission. Opens are re-validated against the session-authenticated
//! peer before entering the bounded incoming stream table; chunks flow
//! in strict sequence into the admitted stream's bounded body channel;
//! ends terminate streams; acks resolve pending outbound admissions
//! (the origin-side counterpart lives in `crate::routing::outbound`).
//! The origin-side delivery legs live here too: [`DeliveryLeg`] is the
//! outbound pump's next hop (a live session's frame queue, or the node
//! itself admitting and consuming the stream in-process), so local
//! self-delivery is one hop of the same pump, sharing the admission body
//! and the pending-admission model, with only the `deliver_*` trio
//! diverging.

use std::{
  collections::HashMap,
  sync::{
    Arc, Mutex,
    atomic::{AtomicBool, AtomicU64, Ordering},
  },
  time::Duration,
};

use futures_util::{FutureExt as _, StreamExt as _, future::BoxFuture, stream::FuturesUnordered};
use tokio::sync::{mpsc, watch};
use tracing::{debug, info, trace, warn};

use super::{
  driver::EstablishedSession,
  stream::{BoundedSender, SessionEntry, SessionFrame, SessionPacketContext, clock_seconds},
};
use crate::{
  Digest, Error, ErrorKind, FeatureTag, NodeId, ProtocolTag, Result, StreamMetadata, TraceId,
  identity::signature::body_digest,
  packet::{
    IncomingStream, PacketReplyContext, StreamItem, channel_body,
    observe::{Point, TARGET},
    wire::{self, AckFrame, AckStatus, ChunkFrame, EndFrame, EndReason, OpenFrame},
  },
  protocol::wire::{self as protocol_wire, PacketKind},
  routing::{
    RouteProgress,
    forward::{self, PendingAck, SessionIdentity},
    receive_open_envelope,
    table::record_unsupported_open,
  },
  session::pending::PendingAdmissions,
  time::{WallClock, from_millis, to_millis},
  transport::{
    Received,
    connection::{ConnectionReader, Message},
  },
};

/// The number of body chunks buffered per admitted incoming stream: the
/// stream's whole flow-control window. A consumer that lets it fill stalls
/// nothing but its own stream; the session reader applies the explicit
/// overload policy in [`deliver_chunk_local`].
const INCOMING_STREAM_CHUNKS: usize = 8;

/// The terminal slot reserved on top of the chunk window: a completed or
/// interrupted end always queues without waiting for the consumer, so a
/// body that fits its window always surfaces its exact terminal; the
/// bounded channel still never grows beyond window plus terminal.
const INCOMING_STREAM_TERMINAL_SLOTS: usize = 1;

/// The authenticated grant one established session confers on its read
/// loop: the exact session incarnation (the identity forwarded hops bind
/// their ownership to), the peer, and the negotiated feature set that gates
/// packet-protocol admission.
pub(super) struct SessionGrant {
  identity: SessionIdentity,
  selected_features: Vec<FeatureTag>,
  pub(super) alive: Arc<AtomicBool>,
  pub(super) retire: watch::Sender<()>,
  pub(super) retirement: watch::Receiver<()>,
}

impl SessionGrant {
  pub(super) fn new(identity: SessionIdentity, selected_features: Vec<FeatureTag>) -> Self {
    let (retire, retirement) = watch::channel(());
    Self {
      identity,
      selected_features,
      alive: Arc::new(AtomicBool::new(true)),
      retire,
      retirement,
    }
  }

  /// The grant one authenticated session confers on its read loop: the
  /// peer identity, the negotiated feature selection, and the exact
  /// incarnation the session table registered.
  pub(super) fn for_session(session: &EstablishedSession, identity: SessionIdentity) -> Self {
    Self::new(identity, session.selected_features().to_vec())
  }

  pub(super) const fn identity(&self) -> &SessionIdentity {
    &self.identity
  }

  pub(super) const fn peer(&self) -> &NodeId {
    self.identity.peer()
  }

  pub(super) fn selected_features(&self) -> &[FeatureTag] {
    &self.selected_features
  }
}

/// One admitted incoming stream: its bounded body channel, the next
/// expected chunk sequence, the immutable opening-context digest that
/// decides duplicate handling, and the admission wall-clock time reported
/// by identical retransmissions. The entry deliberately holds no consumer
/// budget: the consumer task owns its reserved slot for its whole life,
/// which outlives this table entry's wire stream.
struct AdmittedStream {
  stream: mpsc::Sender<StreamItem>,
  next_sequence: u64,
  queued_bytes: u64,
  context: (Digest, bool),
  admitted_at_millis: i64,
}

/// UNIX-milliseconds from the injected wall clock, used for the admission
/// timestamps reported in acknowledgements so simulation controls them too.
fn clock_millis(clock: &dyn WallClock) -> i64 {
  to_millis(clock.now())
}

/// The read loop's frame source: one receive wake. Abstracted so
/// liveness tests can feed synthetic wakes without a TLS connection.
pub(super) trait FrameSource {
  fn receive_event(&mut self) -> futures_util::future::BoxFuture<'_, Result<Option<Received>>>;
}

impl FrameSource for ConnectionReader {
  fn receive_event(&mut self) -> futures_util::future::BoxFuture<'_, Result<Option<Received>>> {
    Box::pin(ConnectionReader::receive_event(self))
  }
}

/// The session driver can cancel the reader at any await. Only streams
/// still in this bounded table have not already reported their terminal.
struct IncomingStreams<'a> {
  node: &'a NodeId,
  peer: &'a NodeId,
  streams: HashMap<TraceId, AdmittedStream>,
}

impl Drop for IncomingStreams<'_> {
  fn drop(&mut self) {
    for (trace_id, stream) in self.streams.drain() {
      let bytes = stream.queued_bytes;
      drop(stream);
      info!(target: TARGET, %trace_id, node = %self.node, role = "destination", peer = %self.peer,
        stage = "terminal", phase = "session", result = "failed", bytes,
        error = ?ErrorKind::StreamInterrupted, "incoming session closed before end");
    }
  }
}

/// Only relays waiting for downstream capacity or an earlier frame stay
/// here. This is a read-ahead window, not an independent flow-control
/// protocol: exhausting either session budget backpressures the reader.
#[derive(Default)]
pub(super) struct PendingRelays<'a> {
  waiting: FuturesUnordered<BoxFuture<'a, usize>>,
  bytes: usize,
}

impl<'a> PendingRelays<'a> {
  // The first poll identifies the exact owner and enters its FIFO lock
  // before we read another frame. A non-relay returns its frame immediately
  // to the local stream table. No task or worker outlives the session.
  async fn dispatch<T: Send + 'a>(
    &mut self, bytes: usize, limit: usize, relay: impl Future<Output = Option<T>> + Send + 'a,
  ) -> Option<T> {
    // The current frame is already in hand. If it cannot fit in the
    // remaining window, handle it inline and don't read another.
    if bytes > limit - self.bytes {
      return self.drive(relay).await;
    }
    let mut relay = Box::pin(relay);
    if let std::task::Poll::Ready(local) = futures_util::poll!(&mut relay) {
      return local;
    }
    self.bytes += bytes;
    self.waiting.push(relay.map(move |_| bytes).boxed());
    None
  }

  /// A later Open, consumer stall or partial transport read must not
  /// strand ready relays. Never cancel the operation on a relay wake.
  async fn drive<F: Future>(&mut self, operation: F) -> F::Output {
    tokio::pin!(operation);
    while !self.waiting.is_empty() {
      tokio::select! {
        biased;
        Some(sent) = self.waiting.next() => self.bytes -= sent,
        result = &mut operation => return result,
      }
    }
    operation.await
  }

  async fn receive(
    &mut self, source: &mut impl FrameSource, policy: &super::stream::SessionPolicy,
  ) -> Result<Option<Received>> {
    while self.waiting.len() >= policy.queue_messages || self.bytes >= policy.queue_bytes {
      let Some(sent) = self.waiting.next().await else {
        break;
      };
      self.bytes -= sent;
    }
    self.drive(source.receive_event()).await
  }

  pub(super) async fn drain(mut self) {
    while self.waiting.next().await.is_some() {}
  }
}

/// Serves incoming packet frames until the connection closes or a frame
/// violates the wire contract. Admitted consumers belong to the node,
/// so cancelling this loop only closes their remaining body senders.
pub(super) async fn read_loop<'a>(
  source: &mut impl FrameSource, grant: &'a SessionGrant, context: &'a SessionPacketContext,
  frames: &BoundedSender, pending_acks: &PendingAdmissions, last_activity: &AtomicU64,
) -> PendingRelays<'a> {
  let mut relays = PendingRelays::default();
  let mut incoming = IncomingStreams {
    node: context.local(),
    peer: grant.peer(),
    streams: HashMap::new(),
  };
  loop {
    let message = match relays.receive(source, &context.policy).await {
      Ok(Some(Received::Message(message))) => message,
      Ok(Some(Received::Pong)) => {
        frames.rtt().on_pong();
        // A peer pong is a keepalive response: stamp the session's
        // activity mark from the injected clock so the liveness observer
        // sees one time source. This wake is what lets a frame-silent but
        // responsive peer survive the idle deadline.
        last_activity.store(clock_seconds(context.clock.as_ref()), Ordering::Relaxed);
        continue;
      }
      Ok(None) => {
        trace!("session read ended orderly");
        break;
      }
      Err(error) => {
        warn!(kind = ?error.kind(), "session receive failed");
        break;
      }
    };
    last_activity.store(clock_seconds(context.clock.as_ref()), Ordering::Relaxed);
    let Some(kind) = protocol_wire::lookup_packet(message.schema_id, message.kind_id) else {
      // An established session carries packet kinds only.
      warn!(
        schema_id = message.schema_id,
        kind_id = message.kind_id,
        "unknown packet kind on session"
      );
      break;
    };
    trace!(kind = ?kind, "session frame received");
    let open_session = match kind {
      PacketKind::Open | PacketKind::RequestOpen => {
        relays
          .drive(handle_open(
            &message,
            grant,
            context,
            frames,
            &mut incoming.streams,
          ))
          .await
      }
      PacketKind::Chunk => {
        handle_chunk(
          &message.body,
          grant.identity(),
          context,
          &mut incoming.streams,
          frames,
          &mut relays,
        )
        .await
      }
      PacketKind::End => {
        handle_end(
          &message.body,
          grant.identity(),
          context,
          &mut incoming.streams,
          &mut relays,
        )
        .await
      }
      PacketKind::Ack => {
        relays
          .drive(handle_ack(
            &message.body,
            context,
            grant.peer(),
            pending_acks,
          ))
          .await
      }
      PacketKind::Topology => {
        crate::routing::links::negotiated(grant.selected_features())
          && context
            .registry
            .routing()
            .graph()
            .receive(context.local(), grant.peer(), &message.body)
            .is_ok()
      }
    };
    if !open_session {
      break;
    }
  }
  // Even a later malformed frame or reset cannot revoke a previously
  // received prefix or completed End. Teardown owns their final drain.
  relays
}

/// One frame-kind handler's verdict for the session: `true` keeps the
/// read loop open, `false` closes it (a malformed frame, or an admission
/// or sequence violation).
type FrameVerdict = bool;

/// The `Open` handler: a routed frame addressed elsewhere is forwarded;
/// everything else goes through the local admission path. A malformed
/// open closes the session.
async fn handle_open(
  message: &Message, grant: &SessionGrant, context: &SessionPacketContext, frames: &BoundedSender,
  incoming: &mut HashMap<TraceId, AdmittedStream>,
) -> FrameVerdict {
  let replyable = message.kind_id == PacketKind::RequestOpen.kind_id();
  if replyable && !wire::returns_negotiated(grant.selected_features()) {
    warn!("unnegotiated request open");
    return false;
  }
  let Ok(mut open) = wire::decode_open(&message.body, context.parser_limits()) else {
    warn!("malformed packet open frame");
    return false;
  };
  open.replyable = replyable;
  let routed = open.destination != *context.local() && open.route.is_some();
  Point::new(
    context.local(),
    grant.peer(),
    if routed { "relay" } else { "destination" },
    "in",
  )
  .open(&open, "received");
  // Buffered frames can keep this reader ready across retirement without
  // yielding to the session's select. Replacement marks the entry dead
  // before draining it; pending-ACK exhaustion signals retirement directly.
  if !grant.alive.load(Ordering::SeqCst) || grant.retirement.has_changed().unwrap_or(true) {
    return false;
  }
  if routed {
    forward::open(
      &context.local().clone(),
      grant.peer(),
      grant.identity(),
      open,
      frames,
      &context.sessions,
      &context.routing.forwarding,
      context.registry.routing(),
      context.routing.route_policy(),
      context.routing.forwarding_capacity(),
      context.routing.relay_hop_deadline(),
    )
    .await;
  } else if admit_open(open, grant, context, frames, incoming)
    .await
    .is_err()
  {
    return false;
  }
  true
}

/// The `Chunk` handler: a chunk for a trace this node forwards is
/// relayed downstream; otherwise it flows in sequence into the admitted
/// incoming stream. A malformed chunk, or a sequence violation, closes
/// the session.
async fn handle_chunk<'a>(
  body: &[u8], source: &'a SessionIdentity, context: &'a SessionPacketContext,
  incoming: &mut HashMap<TraceId, AdmittedStream>, frames: &BoundedSender,
  relays: &mut PendingRelays<'a>,
) -> FrameVerdict {
  let Ok(chunk) = wire::decode_chunk(body, context.parser_limits()) else {
    warn!("malformed packet chunk frame");
    return false;
  };
  // A stalled send can hold both the decoded payload (for tracing) and
  // its encoded outbound frame. Charge both even while waiting for FIFO.
  let bytes = SessionFrame::encoded_bytes(body.len()).saturating_add(chunk.bytes.len());
  let Some(chunk) = relays
    .dispatch(bytes, context.policy.queue_bytes, async move {
      (!forward::relay_chunk(&context.routing.forwarding, source, &chunk).await).then_some(chunk)
    })
    .await
  else {
    return true;
  };
  let trace = chunk.trace_id.clone();
  if !relays
    .drive(deliver_chunk_local(
      chunk,
      incoming,
      frames,
      context.policy.stream_drain_patience,
    ))
    .await
  {
    warn!(trace_id = %trace, "incoming chunk sequence violation; closing session");
    return false;
  }
  true
}

/// The `End` handler: an end for a forwarded trace is relayed
/// downstream; otherwise it terminates the admitted incoming stream with
/// its typed terminal. A malformed end closes the session.
async fn handle_end<'a>(
  body: &[u8], source: &'a SessionIdentity, context: &'a SessionPacketContext,
  incoming: &mut HashMap<TraceId, AdmittedStream>, relays: &mut PendingRelays<'a>,
) -> FrameVerdict {
  let Ok(end) = wire::decode_end(body, context.parser_limits()) else {
    warn!("malformed packet end frame");
    return false;
  };
  let Some(end) = relays
    .dispatch(
      SessionFrame::encoded_bytes(body.len()),
      context.policy.queue_bytes,
      async move {
        (!forward::relay_end(&context.routing.forwarding, source, &end).await).then_some(end)
      },
    )
    .await
  else {
    return true;
  };
  let point = Point::new(context.local(), source.peer(), "destination", "in");
  if let Some(admitted) = incoming.remove(&end.trace_id) {
    let terminal = terminal_item(end.reason);
    // The terminal is queued without waiting for the consumer: a
    // consumer that never drains its window is the stream's own
    // overload condition, and every other frame of the session (acks,
    // pongs, other streams) keeps moving. The reserved
    // terminal slot guarantees the queue succeeds for a live
    // consumer; a failure means the consumer is gone, and dropping
    // the sender still ends the body prefix with exactly one typed
    // `StreamInterrupted`.
    let queued = admitted.stream.try_send(terminal).is_ok();
    point.end(
      &end.trace_id,
      end.reason,
      if queued { "queued" } else { "failed" },
    );
    let complete = queued && end.reason == EndReason::Completed;
    info!(target: TARGET, trace_id = %end.trace_id, node = %context.local(), role = "destination",
      peer = %source.peer(), stage = "terminal", bytes = admitted.queued_bytes,
      result = if complete { "queued" } else { "failed" }, error = ?(!complete).then_some(ErrorKind::StreamInterrupted), "consumer queue ended");
    if !queued {
      warn!(
        trace_id = %end.trace_id,
        "incoming consumer did not drain its terminal; stream interrupted"
      );
    }
  } else {
    // A lost consumer means its session task aborted mid-stream:
    // surface it loudly, because silence here looks like a lost
    // packet downstream.
    point.end(&end.trace_id, end.reason, "unknown");
    warn!(trace_id = %end.trace_id, "end frame for unknown incoming stream");
  }
  true
}

/// The `Ack` handler: the whole routing-plane acknowledgement decision
/// lives in [`forward::on_session_ack`]; this shell decodes the frame and
/// closes the session on a malformed one.
async fn handle_ack(
  body: &[u8], context: &SessionPacketContext, peer: &NodeId, pending_acks: &PendingAdmissions,
) -> FrameVerdict {
  let Ok(ack) = wire::decode_ack(body, context.parser_limits()) else {
    warn!("malformed packet ack frame");
    return false;
  };
  forward::on_session_ack(
    &forward::SessionAckContext {
      forwarding: &context.routing.forwarding,
      sessions: &context.sessions,
      routes: &context.routing.routes,
      events: &context.events,
      local: &context.local,
      peer,
      relay_hop_deadline: context.routing.relay_hop_deadline(),
    },
    ack,
    pending_acks,
  )
  .await;
  true
}

/// The typed terminal one wire end reason surfaces to a consumer (the
/// single mapping both delivery paths, the session read loop and the
/// local delivery leg, share): a completed end closes the body normally;
/// an interrupted end (the sending leg died mid-stream) surfaces exactly
/// one typed `StreamInterrupted`.
fn terminal_item(reason: EndReason) -> StreamItem {
  match reason {
    EndReason::Completed => StreamItem::End,
    EndReason::Interrupted => StreamItem::Interrupted,
  }
}

/// The admission decision one open resolves to: the wire status and the
/// admission wall-clock time reported for it (the original admission time
/// for an identical retransmission).
struct StreamAdmission {
  status: AckStatus,
  admitted_at_millis: i64,
}

/// Validates one open frame against the authenticated session and the
/// local registry, admits it into the bounded incoming stream table, and
/// acknowledges current-process admission (or the typed rejection).
///
/// Routed frames carry a route envelope that is re-validated against the
/// session-authenticated peer before admission; any mutation, loop, or
/// exhausted budget fails closed before a consumer runs. Frames addressed
/// to another node belong to the route forwarder; an open that reaches
/// this admission boundary addressed elsewhere is rejected as unsupported:
/// fail-closed, with no consumer invocation.
async fn admit_open(
  open: OpenFrame, grant: &SessionGrant, context: &SessionPacketContext, frames: &BoundedSender,
  incoming: &mut HashMap<TraceId, AdmittedStream>,
) -> Result<()> {
  let trace_id = open.trace_id.clone();
  let ack_protocol = open.protocol.clone();
  let local = context.local().clone();
  // The routing envelope re-validates against the session-authenticated
  // holder before anything else (the chain itself then authenticates the
  // original source; a direct frame authenticates only through the exact
  // source-peer match). Forwarding work belongs to the route forwarder;
  // this admission boundary never branches a body, so any frame that does
  // not arrive exactly here fails closed without a consumer.
  let admission = if matches!(
    receive_open_envelope(
      trace_id.clone(),
      open.source.clone(),
      open.destination.clone(),
      open.route.clone(),
      &local,
      grant.peer(),
    ),
    Ok(RouteProgress::Arrive)
  ) {
    admit_stream(
      open,
      |feature| grant.selected_features().contains(feature),
      context,
      incoming,
    )?
  } else {
    StreamAdmission {
      status: AckStatus::Unsupported,
      admitted_at_millis: clock_millis(context.clock.as_ref()),
    }
  };
  let ack = AckFrame {
    trace_id: trace_id.clone(),
    status: admission.status,
    admitted_at_millis: admission.admitted_at_millis,
  };
  debug!(
    trace_id = %ack.trace_id,
    protocol = %ack_protocol,
    consumer_budget = context.live_consumers.limit(),
    ?ack.status,
    "packet admission outcome"
  );
  let sent = async {
    let body = wire::encode_ack(&ack)?;
    // The writer drains independently. A burst of opens can fill its
    // queue even when the peer is reading. Preserve the admission verdict
    // (especially Overloaded) without parking the reader indefinitely.
    tokio::time::timeout(
      context.routing.relay_hop_deadline(),
      frames.send_waiting(SessionFrame::new(PacketKind::Ack, body)),
    )
    .await
    .map_err(|_| Error::stream_interrupted("admission ack deadline"))?
    .map_err(|_| Error::stream_interrupted("packet session"))
  }
  .await;
  Point::new(&local, grant.peer(), "destination", "out")
    .ack(&ack, if sent.is_ok() { "queued" } else { "failed" });
  sent
}

/// The one admission body shared by the inbound open path and local
/// self-delivery: the immutable opening context's duplicate handling, the
/// protocol registration and owning-feature gate, the bounded incoming
/// stream table, the consumer lifecycle permit, and the consumer spawn.
/// `owns_feature` is the caller's gate (the negotiated session selection
/// for an inbound open, the node's own implemented features for a local
/// stream), so the two admission paths cannot drift. The body awaits
/// nothing: the table lock the local delivery leg holds across it is
/// never held across a suspension.
fn admit_stream(
  open: OpenFrame, owns_feature: impl Fn(&FeatureTag) -> bool, context: &SessionPacketContext,
  incoming: &mut HashMap<TraceId, AdmittedStream>,
) -> Result<StreamAdmission> {
  let trace_id = open.trace_id.clone();
  let status = 'rejected: {
    // The immutable opening context decides duplicate handling: an
    // identical retransmission reports the current admission status
    // without invoking the consumer twice; a conflicting one fails closed.
    let opening = (
      opening_context_digest(
        &open.source,
        &open.destination,
        &open.protocol,
        &open.metadata,
      ),
      open.replyable,
    );
    match incoming.get(&trace_id) {
      Some(admitted) if admitted.context == opening => {
        return Ok(StreamAdmission {
          status: AckStatus::Admitted,
          admitted_at_millis: admitted.admitted_at_millis,
        });
      }
      Some(_) => break 'rejected AckStatus::Unsupported,
      None => {}
    }
    match context.registry.protocol(&open.protocol)? {
      Some(registration) if owns_feature(registration.definition.owning_feature()) => {
        // Saturation prioritises conflicts over genuinely new streams:
        // identical duplicates were already answered above, conflicting
        // ones failed closed above, and only a new stream receives the
        // typed backpressure. The inbound admitted stream table
        // deliberately shares the caller-selected session queue message
        // budget: every admitted stream occupies queue capacity, so one
        // knob bounds both.
        if incoming.len() >= context.policy.queue_messages {
          break 'rejected AckStatus::Overloaded;
        }
        // The consumer's lifecycle slot is reserved BEFORE admission and
        // handed to the consumer task: a stream whose wire stream ends still
        // holds its slot until the accept future finishes, so the node-wide
        // budget bounds the running consumer population, which the
        // per-session table cannot see.
        let Some(permit) = context.live_consumers.reserve() else {
          break 'rejected AckStatus::Overloaded;
        };
        let admitted_at_millis = clock_millis(context.clock.as_ref());
        let (stream, body) = mpsc::channel(INCOMING_STREAM_CHUNKS + INCOMING_STREAM_TERMINAL_SLOTS);
        incoming.insert(
          open.trace_id.clone(),
          AdmittedStream {
            stream,
            next_sequence: 0,
            queued_bytes: 0,
            context: opening,
            admitted_at_millis,
          },
        );
        let packet = IncomingStream::new(
          open.source,
          open.destination,
          open.trace_id,
          open.protocol,
          open.metadata,
          channel_body(body),
          PacketReplyContext::new(
            context.registry.clone(),
            context.runtime.clone(),
            open.replyable,
          ),
        );
        let consumer = Arc::clone(&registration.consumer);
        let consumer_trace = trace_id.clone();
        // Reap at admission, not on every body frame. The same set owns
        // local and remote consumers, even after their producers exit.
        let mut consumers = context
          .consumers
          .lock()
          .unwrap_or_else(std::sync::PoisonError::into_inner);
        while consumers.try_join_next().is_some() {}
        consumers.spawn(async move {
          // Hold the admission slot through any post-wire-EOF work.
          let _permit = permit;
          let result = consumer.accept(packet).await;
          if let Err(error) = &result {
            // An admitted stream whose consumer failed is an operational
            // anomaly (decode failure, store fault): surfaced at warn so
            // it is visible above the protocol's trace/debug traffic.
            warn!(
              trace_id = %consumer_trace,
              kind = ?error.kind(),
              "packet consumer failed"
            );
          }
          debug!(
            trace_id = %consumer_trace,
            ok = result.is_ok(),
            "packet consumer finished"
          );
        });
        return Ok(StreamAdmission {
          status: AckStatus::Admitted,
          admitted_at_millis,
        });
      }
      // Unknown protocol tag or owning feature not selected on this
      // session: rejected before admission, never reaching a consumer.
      // The rejection is recorded as bounded terminal route metadata
      // within the node's configured route-record capacity.
      _ => {
        record_unsupported_open(
          &context.routing.routes,
          context.routing.route_capacity(),
          &trace_id,
        );
        AckStatus::Unsupported
      }
    }
  };
  Ok(StreamAdmission {
    status,
    admitted_at_millis: clock_millis(context.clock.as_ref()),
  })
}

/// The node-level local-delivery plane: the admitted-stream table and the
/// pending-admission map every local delivery leg of this node shares,
/// the local counterpart of one session's read loop (one table, one queue
/// bound, one duplicate detector, one pending map). Because one table is
/// shared across pumps, duplicate detection and the session queue's
/// message budget bound the local path exactly like the session path.
pub(crate) struct LocalDelivery {
  incoming: Mutex<HashMap<TraceId, AdmittedStream>>,
  pending_acks: PendingAdmissions,
}

impl LocalDelivery {
  /// One plane per node incarnation; `bound` mirrors the per-session
  /// pending-admission bound the wire path uses.
  pub(crate) fn new(bound: usize) -> Self {
    Self {
      incoming: Mutex::new(HashMap::new()),
      pending_acks: PendingAdmissions::new(bound),
    }
  }
}

/// The local node as one delivery leg of the outbound pump: the stream is
/// admitted through the node-level [`LocalDelivery`] table (the same
/// admission body an inbound open runs) and consumed in-process. The leg
/// removes its entry on drop, so an interrupted pump cannot strand
/// its admission in the shared table.
pub(crate) struct LocalLeg {
  plane: Arc<LocalDelivery>,
  packet: Arc<SessionPacketContext>,
  trace_id: TraceId,
  owns_entry: AtomicBool,
}

impl LocalLeg {
  /// Builds one leg for one locally addressed stream.
  pub(crate) fn new(packet: &Arc<SessionPacketContext>, trace_id: TraceId) -> Self {
    Self {
      plane: Arc::clone(&packet.local_delivery),
      packet: Arc::clone(packet),
      trace_id,
      owns_entry: AtomicBool::new(false),
    }
  }

  /// The local leg's open: the same admission body an inbound open runs,
  /// with the node's own registry as the owning-feature gate (the node
  /// offer supports exactly its registry's features: the same gate the
  /// negotiated session selection applies to an inbound open). The pump's
  /// pending waiter resolves on the spot with the admission outcome, the
  /// local counterpart of a destination's acknowledgement frame.
  async fn deliver_open(&mut self, open: OpenFrame) -> Result<(), ErrorKind> {
    let point = Point::local(self.packet.local());
    point.open(&open, "received");
    let admission = {
      let mut incoming = self
        .plane
        .incoming
        .lock()
        .map_err(|_| ErrorKind::Internal)?;
      let vacant = !incoming.contains_key(&self.trace_id);
      let admission = admit_stream(
        open,
        |feature| self.packet.registry.feature_digest(feature).is_some(),
        &self.packet,
        &mut incoming,
      )
      .map_err(|error| error.kind())?;
      if vacant && admission.status == AckStatus::Admitted {
        *self.owns_entry.get_mut() = true;
      }
      admission
    };
    let sent =
      if let Some(PendingAck::Wait { notify, .. }) = self.plane.pending_acks.take(&self.trace_id) {
        notify
          .send(match admission.status.to_kind() {
            Some(kind) => Err(kind),
            None => Ok(from_millis(admission.admitted_at_millis)),
          })
          .is_ok()
      } else {
        false
      };
    point.ack(
      &AckFrame {
        trace_id: self.trace_id.clone(),
        status: admission.status,
        admitted_at_millis: admission.admitted_at_millis,
      },
      if sent { "resolved" } else { "failed" },
    );
    Ok(())
  }

  /// Bind to this admission's actual channel, releasing the table lock
  /// before either waiting for capacity or watching the receiver close.
  fn body_sender(&self) -> Result<mpsc::Sender<StreamItem>, ErrorKind> {
    self
      .plane
      .incoming
      .lock()
      .map_err(|_| ErrorKind::Internal)?
      .get(&self.trace_id)
      .map(|admitted| admitted.stream.clone())
      .ok_or(ErrorKind::StreamInterrupted)
  }

  /// A consumer may hand the packet off, so watch its receiver, not `accept`.
  pub(crate) async fn receiver_closed(&self) -> ErrorKind {
    match self.body_sender() {
      Ok(stream) => {
        stream.closed().await;
        ErrorKind::StreamInterrupted
      }
      Err(kind) => kind,
    }
  }

  /// The local leg's chunk: one `StreamItem` into the admitted stream's
  /// bounded body channel. This pump feeds one stream, so the consumer's
  /// window is plain backpressure: the session reader's bounded overload
  /// policy exists to keep a shared connection responsive, and that does
  /// not apply here. A closed channel means the consumer is gone. The wait is
  /// still bounded by the drain patience: a consumer that never drains
  /// its window must not park the pump forever.
  async fn deliver_chunk(&self, chunk: ChunkFrame) -> Result<(), ErrorKind> {
    let stream = self.body_sender()?;
    let patience = self.packet.policy.stream_drain_patience;
    let mut pending = PendingChunk {
      point: Some(Point::local(self.packet.local())),
      chunk: &chunk,
    };
    let sent = tokio::time::timeout(
      patience,
      stream.send(StreamItem::Chunk(Arc::from(chunk.bytes.as_slice()))),
    )
    .await;
    pending.point = None;
    match sent {
      Ok(Ok(())) => Ok(()),
      Ok(Err(_)) => Err(ErrorKind::StreamInterrupted),
      Err(_elapsed) => Err(ErrorKind::Overloaded),
    }
  }

  /// End and Drop share one removal. The trace can be admitted again
  /// before the completed pump drops its leg.
  fn take_entry(&self) -> Option<AdmittedStream> {
    if !self.owns_entry.swap(false, Ordering::Relaxed) {
      return None;
    }
    self.plane.incoming.lock().ok()?.remove(&self.trace_id)
  }

  /// The local leg's typed terminal: awaits the consumer's window like a
  /// chunk (the pump feeds one stream, so the window is plain
  /// backpressure) and removes the table entry. `false` means the
  /// terminal did not reach a consumer: the consumer is gone.
  ///
  /// The terminal cannot rely on the reserved terminal slot the session
  /// read loop keeps: the session reader bounds its own chunk sends to
  /// the window, while this pump's chunk sends only respect the channel's
  /// full capacity, so every slot can be holding a chunk when the end
  /// arrives. The wait is bounded by the drain patience like a chunk.
  async fn deliver_end(&self, reason: EndReason) -> bool {
    let terminal = terminal_item(reason);
    match self.take_entry() {
      Some(admitted) => {
        let patience = self.packet.policy.stream_drain_patience;
        matches!(
          tokio::time::timeout(patience, admitted.stream.send(terminal)).await,
          Ok(Ok(()))
        )
      }
      None => false,
    }
  }
}

impl Drop for LocalLeg {
  fn drop(&mut self) {
    // Release the admission if the pump was aborted before its terminal.
    self.take_entry();
  }
}

/// Normal completion reports the queue outcome at the caller. Cancellation
/// while waiting for the consumer must still report the chunk exactly once.
struct PendingChunk<'a> {
  point: Option<Point<'a>>,
  chunk: &'a ChunkFrame,
}

impl Drop for PendingChunk<'_> {
  fn drop(&mut self) {
    if let Some(point) = self.point {
      point.chunk(
        &self.chunk.trace_id,
        self.chunk.sequence,
        &self.chunk.bytes,
        "cancelled",
      );
    }
  }
}

/// Delivers one chunk to its admitted stream in strict sequence order.
/// Returns `false` on a sequence violation (fail closed).
///
/// Delivery never awaits the consumer's window unboundedly: the shared
/// session reader must stay responsive to the pongs, acknowledgements, and
/// other streams of the same session, so one stalled consumer cannot park
/// the whole connection. The per-stream window is the
/// flow-control bound. A full window first spends a bounded `patience`
/// grace: a burst whose frames were already buffered by the transport
/// can reach the reader before the consumer task is first scheduled, and a
/// live consumer frees a slot well inside that patience. A window still
/// full on expiry is the stream's own overload: the stream is terminated
/// (its consumer observes exactly one typed `StreamInterrupted` through
/// the closed body channel) and the origin learns the interruption
/// through a best-effort failed acknowledgement, exactly the status a
/// destination-side mid-stream failure reports. The terminal slot stays
/// reserved for the typed end, so a body that fits its window still
/// completes cleanly.
///
/// The grace is per stall: every chunk queued after a stall re-arms it,
/// so a consumer that pauses briefly many times across a long body is
/// never terminated. Only a consumer that stays stalled past the patience
/// is.
async fn deliver_chunk_local(
  chunk: ChunkFrame, incoming: &mut HashMap<TraceId, AdmittedStream>, frames: &BoundedSender,
  patience: Duration,
) -> bool {
  let observe = |stage: &str| {
    if let Some(point) = frames.point("destination", "in") {
      point.chunk(&chunk.trace_id, chunk.sequence, &chunk.bytes, stage);
    }
  };
  let Some(admitted) = incoming.get_mut(&chunk.trace_id) else {
    observe("unknown");
    return true;
  };
  if admitted.next_sequence != chunk.sequence {
    observe("invalid_sequence");
    return false;
  }
  admitted.next_sequence = admitted.next_sequence.saturating_add(1);
  let bytes: Arc<[u8]> = Arc::from(chunk.bytes.as_slice());
  // The chunk window is the flow-control bound: a chunk never takes the
  // reserved terminal slot. The read loop is the channel's only sender, so
  // the check and the send are one decision: no racing sender can steal
  // the slot between them.
  let window_full = admitted.stream.capacity() <= INCOMING_STREAM_TERMINAL_SLOTS;
  let chunk_item = StreamItem::Chunk(bytes);
  let delivered = if !window_full {
    admitted.stream.try_send(chunk_item)
  } else {
    // Spend the grace on this stall: wait, bounded by the patience, until
    // the consumer frees a chunk slot *and* the terminal slot the window
    // keeps in reserve. Reserving both is what keeps the policy honest:
    // waiting for one slot alone would spend the terminal reservation and
    // turn a live consumer's burst into a false overload.
    let mut pending = PendingChunk {
      point: frames.point("destination", "in"),
      chunk: &chunk,
    };
    let reserved = tokio::time::timeout(
      patience,
      admitted
        .stream
        .reserve_many(INCOMING_STREAM_TERMINAL_SLOTS + 1),
    )
    .await;
    pending.point = None;
    match reserved {
      Ok(Ok(mut permits)) => {
        // The iterator holds the reserved slots; the chunk takes one and
        // dropping the iterator returns the terminal reservation.
        if let Some(permit) = permits.next() {
          permit.send(chunk_item);
          Ok(())
        } else {
          Err(mpsc::error::TrySendError::Full(chunk_item))
        }
      }
      Ok(Err(_)) => Err(mpsc::error::TrySendError::Closed(chunk_item)),
      Err(_elapsed) => Err(mpsc::error::TrySendError::Full(chunk_item)),
    }
  };
  match delivered {
    Ok(()) => {
      admitted.queued_bytes = admitted
        .queued_bytes
        .saturating_add(chunk.bytes.len() as u64);
      observe("queued");
      true
    }
    Err(error) => {
      // The consumer is gone (closed) or stayed stalled through its grace
      // (full). Either way this stream ends here, explicitly: dropping the
      // sender closes the body channel, which the consumer surfaces as one
      // typed `StreamInterrupted`. Reporting upstream is best-effort.
      let full = matches!(error, mpsc::error::TrySendError::Full(_));
      warn!(
        trace_id = %chunk.trace_id,
        overloaded = full,
        "incoming stream terminated instead of stalling the session reader"
      );
      observe("failed");
      if let Some((node, peer)) = frames.endpoints() {
        info!(target: TARGET, trace_id = %chunk.trace_id, %node, role = "destination", %peer,
          stage = "terminal", phase = "consumer_queue", result = "failed", bytes = admitted.queued_bytes,
          error = ?if full { ErrorKind::Overloaded } else { ErrorKind::StreamInterrupted }, "chunk rejected");
      }
      incoming.remove(&chunk.trace_id);
      frames.send_status_for(&chunk.trace_id, AckStatus::Failed, "destination");
      true
    }
  }
}

/// Digests the immutable opening context of one open frame (endpoints,
/// protocol, canonical metadata): identical retransmissions produce the
/// same digest; any mutation produces a different one. Metadata values
/// are arbitrary wire bytes that may contain any separator byte, so the
/// entry preimage is length-prefixed (the entry count, then a `u32`
/// big-endian length before every key and value, the style of the
/// receipt reference domain), making the encoding injective: a
/// crafted value can never impersonate an entry boundary. The digest is
/// process-local (never serialized), so the preimage carries no
/// compatibility weight.
fn opening_context_digest(
  source: &NodeId, destination: &NodeId, protocol: &ProtocolTag, metadata: &StreamMetadata,
) -> Digest {
  let mut bytes = Vec::with_capacity(128);
  bytes.extend_from_slice(source.as_str().as_bytes());
  bytes.push(0);
  bytes.extend_from_slice(destination.as_str().as_bytes());
  bytes.push(0);
  bytes.extend_from_slice(protocol.as_str().as_bytes());
  let entries = metadata.entries();
  bytes.extend_from_slice(&(entries.len() as u32).to_be_bytes());
  for (key, value) in entries {
    bytes.extend_from_slice(&(key.as_str().len() as u32).to_be_bytes());
    bytes.extend_from_slice(key.as_str().as_bytes());
    bytes.extend_from_slice(&(value.len() as u32).to_be_bytes());
    bytes.extend_from_slice(value);
  }
  body_digest(&bytes)
}

/// One delivery leg of the origin-side outbound pump: the stream's next
/// hop. The session leg carries the wire frames over a live session's
/// bounded frame queue; the local leg admits and consumes the stream
/// in-process. The legs share the pending-admission map, the clock, and
/// aliveness (the pump registers its admission wait and withdraws a
/// never-queued open through either one) and only the `deliver_*` trio
/// diverges: where the open, the chunks, and the typed terminal go.
pub(crate) enum DeliveryLeg {
  Session(SessionEntry),
  Local(LocalLeg),
}

impl DeliveryLeg {
  /// The leg's pending-admission map: the origin's one-shot admission
  /// waiters (and, on a forwarded session, the hops' relays) register
  /// here.
  pub(crate) fn pending_acks(&self) -> &PendingAdmissions {
    match self {
      Self::Session(entry) => &entry.pending_acks,
      Self::Local(leg) => &leg.plane.pending_acks,
    }
  }

  /// The leg's wall clock: the pending waiters' queue stamps come from
  /// the same clock the liveness observer reads.
  pub(crate) fn clock(&self) -> &Arc<dyn WallClock> {
    match self {
      Self::Session(entry) => &entry.clock,
      Self::Local(leg) => &leg.packet.clock,
    }
  }

  /// Whether the leg can carry the stream's open: a session whose reader
  /// loop is gone cannot; the local node always can.
  pub(crate) fn alive(&self) -> bool {
    match self {
      Self::Session(entry) => entry.alive(),
      Self::Local(_) => true,
    }
  }

  /// Only the session that admitted this stream can carry its body. Local
  /// delivery has no transport lifetime to observe.
  pub(crate) async fn session_ended(&self) {
    match self {
      Self::Session(entry) => entry.ended().await,
      Self::Local(_) => std::future::pending().await,
    }
  }

  /// How long the pump waits for the open's admission before failing the
  /// stream typed. The session leg carries the configured budget; the
  /// local leg resolves admission synchronously, so the value is never
  /// reached there.
  pub(crate) fn admission_deadline(&self) -> Duration {
    match self {
      Self::Session(entry) => entry.admission_deadline,
      Self::Local(_) => Duration::MAX,
    }
  }

  /// Delivers the open frame: the session leg encodes it and queues it on
  /// the session's bounded frame queue; the local leg admits the stream
  /// and resolves the pump's pending waiter on the spot. The pump awaits
  /// the leg's pending-admission resolution before streaming any body
  /// chunk.
  pub(crate) async fn deliver_open(&mut self, open: OpenFrame) -> Result<(), ErrorKind> {
    match self {
      Self::Session(entry) => {
        let sent = async {
          let frame = entry.open_frame(&open).map_err(|error| error.kind())?;
          entry
            .frames
            .send(frame)
            .await
            .map_err(|error| match error.kind() {
              // A closed queue proves the Open was never enqueued. Do not
              // conflate local capacity or internal errors with a dead leg.
              ErrorKind::ShuttingDown => ErrorKind::StreamInterrupted,
              kind => kind,
            })
        }
        .await;
        if let Some(point) = entry.frames.point("source", "out") {
          point.open(&open, if sent.is_ok() { "queued" } else { "failed" });
        }
        sent
      }
      Self::Local(leg) => leg.deliver_open(open).await,
    }
  }

  /// Delivers one ordered body chunk (already re-chunked to the wire
  /// bound by the pump): the session leg waits for queue capacity while
  /// the pump watches for route failure or session teardown. The local
  /// leg feeds the admitted stream's body channel.
  pub(crate) async fn deliver_chunk(&self, chunk: ChunkFrame) -> Result<(), ErrorKind> {
    match self {
      Self::Session(entry) => {
        let body = wire::encode_chunk(&chunk).map_err(|error| error.kind())?;
        let mut pending = PendingChunk {
          point: entry.frames.point("source", "out"),
          chunk: &chunk,
        };
        let sent = entry
          .frames
          .send_waiting(SessionFrame::new(PacketKind::Chunk, body))
          .await;
        pending.point = None;
        sent.map_err(|error| match error.kind() {
          ErrorKind::ShuttingDown => ErrorKind::StreamInterrupted,
          kind => kind,
        })
      }
      Self::Local(leg) => leg.deliver_chunk(chunk).await,
    }
  }

  /// Delivers the stream's typed terminal. Returns whether the terminal
  /// reached the leg: the session leg encodes it and waits for queue
  /// capacity (the terminal is the last frame the stream contributes, so
  /// the writer either drains it or the connection dies and the queue
  /// closes); the local leg likewise awaits the consumer's window, because
  /// its pump's chunk sends fill the channel's full capacity and no
  /// terminal slot stays reserved.
  pub(crate) async fn deliver_end(&self, trace_id: &TraceId, reason: EndReason) -> bool {
    match self {
      Self::Session(entry) => {
        let Ok(body) = wire::encode_end(&EndFrame {
          trace_id: trace_id.clone(),
          reason,
        }) else {
          return false;
        };
        entry
          .frames
          .send_waiting(SessionFrame::new(PacketKind::End, body))
          .await
          .is_ok()
      }
      Self::Local(leg) => leg.deliver_end(reason).await,
    }
  }

  /// Only a queued session Open can leave a wire ACK outstanding.
  /// Returns false if another attempt already owns the trace.
  pub(crate) fn withdraw_pending(
    &self, trace_id: &TraceId, ack: &mut tokio::sync::oneshot::Receiver<crate::packet::AckOutcome>,
    queued: bool,
  ) -> bool {
    self
      .pending_acks()
      .withdraw(trace_id, ack, queued && matches!(self, Self::Session(_)))
  }
}

#[cfg(test)]
mod tests;
