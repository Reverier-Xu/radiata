//! Established-session keep-alive and packet-stream multiplexing.
//!
//! After the authentication exchange completes, the connection splits into
//! a writer half driven by a bounded frame channel (the session queue) and
//! a reader loop that demultiplexes the four packet kinds: opens are
//! validated and admitted into the bounded incoming stream table before
//! the current-process acknowledgement is returned; chunks flow in order
//! into the admitted stream's bounded body channel; ends terminate
//! streams; acks resolve pending outbound admissions.
//!
//! Interruption is explicit everywhere: a closed session fails pending
//! admissions and in-flight bodies with `StreamInterrupted`, and core
//! never persists or replays payload bytes.
//!
//! Module boundary: routing-domain concepts (the forwarding table,
//! relayed acknowledgements, envelope validation) live in
//! `crate::routing`; this module owns only the session infrastructure
//! they attach to.

use std::{
  collections::{BTreeMap, BTreeSet},
  sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
  },
  time::Duration,
};

use tokio::sync::{MutexGuard, oneshot, watch};
use tracing::{debug, instrument, trace, warn};

#[cfg(test)]
pub(crate) use super::queue::test_queue;
pub(crate) use super::queue::{BoundedReceiver, BoundedSender, PreparedFrame, SessionFrame};
use super::{
  driver::EstablishedSession,
  inbound::{SessionGrant, read_loop},
  liveness::liveness_observer,
};
use crate::{
  Error, ErrorKind, NodeId, QualifiedTag, Result, TraceId,
  extension_registry::ExtensionRegistry,
  packet::{
    observe::Point,
    wire::{self, AckFrame, AckStatus},
  },
  protocol::wire::PacketKind,
  routing::{
    forward::{self, PendingAck},
    table::RouteTable,
  },
  session::pending::PendingAdmissions,
  transport::connection::{Connection, ConnectionWriter},
};

impl BoundedSender {
  pub(crate) fn point(&self, role: &'static str, direction: &'static str) -> Option<Point<'_>> {
    self
      .endpoints()
      .map(|(local, peer)| Point::new(local, peer, role, direction))
  }

  /// Best-effort control frames must never wait for queue capacity.
  pub(crate) fn try_ack(&self, ack: &AckFrame) -> bool {
    wire::encode_ack(ack).is_ok_and(|body| self.try_send(SessionFrame::new(PacketKind::Ack, body)))
  }

  pub(crate) fn try_send_status(&self, trace_id: &TraceId, status: AckStatus) {
    self.send_status_for(trace_id, status, "relay");
  }

  pub(super) fn send_status_for(&self, trace_id: &TraceId, status: AckStatus, role: &'static str) {
    let ack = AckFrame {
      trace_id: trace_id.clone(),
      status,
      admitted_at_millis: 0,
    };
    let sent = self.try_ack(&ack);
    if let Some(point) = self.point(role, "out") {
      point.ack(&ack, if sent { "queued" } else { "failed" });
    }
  }
}

/// The shared node-local session table: authenticated peer to live (or
/// dead, pending replacement) session entry.
pub(crate) type SessionTable = Arc<Mutex<BTreeMap<NodeId, SessionEntry>>>;

/// The packet-handling context shared by every session of one node.
/// The caller-selected session bounds: outbound queue count and
/// encoded-byte budgets, plus the wall-clock liveness deadlines.
#[derive(Clone, Debug)]
pub(crate) struct SessionPolicy {
  pub(crate) queue_messages: usize,
  pub(crate) queue_bytes: usize,
  /// Concurrent outbound admissions awaiting their peer's ack per
  /// session (the pending-acknowledgement map). This internal bound
  /// caps origin-side memory against a peer that accepts opens without
  /// acknowledging them. The inbound admitted-stream table instead shares
  /// the caller-selected `queue_messages` budget (see `admit_open`).
  pub(crate) pending_admissions: usize,
  pub(crate) idle_timeout: Duration,
  pub(crate) keepalive_schedule: Option<Arc<sched::BoundSchedule>>,
  pub(crate) keepalive_timeout: Duration,
  /// How long the session reader waits, per consumer stall, for a live
  /// consumer to free a slot in a full chunk window before the stream
  /// is terminated as overloaded (see
  /// `NodeConfig::with_session_stream_drain_patience`).
  pub(crate) stream_drain_patience: Duration,
}

/// The fixed per-session bound on concurrent admissions awaiting their
/// peer: beyond it, new opens fail closed with typed `Overloaded`
/// backpressure and memory stays bounded.
pub(crate) const MAX_PENDING_ADMISSIONS: usize = 256;

impl SessionPolicy {
  pub(crate) fn new(
    queue_messages: usize, queue_bytes: usize, idle_timeout: Duration,
    keepalive_schedule: Option<Arc<sched::BoundSchedule>>, keepalive_timeout: Duration,
    stream_drain_patience: Duration,
  ) -> Self {
    Self {
      queue_messages,
      queue_bytes,
      pending_admissions: MAX_PENDING_ADMISSIONS,
      idle_timeout,
      keepalive_schedule,
      keepalive_timeout,
      stream_drain_patience,
    }
  }

  /// Builds the session bounds from the node configuration, so a session
  /// knob is declared once in `NodeConfig` and not copied field-by-field.
  pub(crate) fn from_config(config: &crate::NodeConfig) -> Self {
    Self::new(
      config.session_queue_messages(),
      config.session_queue_bytes(),
      config.session_idle_timeout(),
      config.keepalive_schedule(),
      config.keepalive_timeout(),
      config.stream_drain_patience(),
    )
  }
}

/// The node-wide budget on live admitted-stream consumer tasks.
///
/// A stream leaves the per-session admitted-stream table when its wire stream
/// ends, but its consumer keeps running until the accept future finishes
/// (post-receive work is legitimate and must never be cancelled at the wire
/// EOF). The per-session `queue_messages` bound cannot see those tasks, so a
/// node-level lifecycle budget carries them: a slot is reserved before
/// admission and released when the consumer terminates (including after
/// the wire EOF, across session replacement, and through the consumer
/// drain). Past the budget, new opens fail closed with typed
/// `Overloaded` backpressure and the node's running task population stays
/// bounded.
pub(crate) const MAX_LIVE_CONSUMERS: usize = 1_024;

/// One reserved live-consumer slot: held by the consumer task for its whole
/// life and released on drop (normal completion, error, abort, or the
/// node-scoped drain joining it).
pub(crate) struct ConsumerPermit {
  _permit: tokio::sync::OwnedSemaphorePermit,
}

/// The node-wide admission counter behind [`ConsumerPermit`].
#[derive(Clone)]
pub(crate) struct ConsumerBudget {
  slots: Arc<tokio::sync::Semaphore>,
  limit: usize,
}

impl ConsumerBudget {
  pub(crate) fn new(limit: usize) -> Self {
    Self {
      slots: Arc::new(tokio::sync::Semaphore::new(limit)),
      limit,
    }
  }

  /// Reserves one live-consumer slot for an admission: `None` means the
  /// node's consumer lifecycle budget is exhausted, which the caller reports
  /// as typed `Overloaded` backpressure.
  pub(crate) fn reserve(&self) -> Option<ConsumerPermit> {
    self
      .slots
      .clone()
      .try_acquire_owned()
      .ok()
      .map(|permit| ConsumerPermit { _permit: permit })
  }

  /// The node-wide bound on live consumers.
  pub(crate) const fn limit(&self) -> usize {
    self.limit
  }

  /// The number of slots currently held by live consumers, excluding
  /// completed tasks that have not yet been reaped.
  pub(crate) fn in_use(&self) -> usize {
    self.limit.saturating_sub(self.slots.available_permits())
  }
}

/// The in-incarnation ledger of durably revoked subjects: the state the
/// [`AuthorizationBoundary`] sequences revocation against publication
/// over. NodeId-keyed by construction: a revocation only commits against
/// the exact current trusted binding (`revoke_trusted_binding`), so the
/// subject names the revoked identity; a stale-key revoke fails before it
/// reaches this ledger.
#[derive(Default)]
pub(crate) struct RevokedSubjects(BTreeSet<NodeId>);

impl RevokedSubjects {
  /// Whether `subject` carries a locally committed revocation: the
  /// final session-publication gate.
  pub(crate) fn contains(&self, subject: &NodeId) -> bool {
    self.0.contains(subject)
  }

  /// Records one locally committed revocation (a fresh commit and an
  /// already-revoked replay alike: both leave the subject durably
  /// revoked).
  pub(crate) fn record(&mut self, subject: &NodeId) {
    self.0.insert(subject.clone());
  }

  /// Forgets one purged revocation: the operator's escape hatch must
  /// keep working inside the incarnation as well as after a restart.
  pub(crate) fn forget(&mut self, subject: &NodeId) {
    self.0.remove(subject);
  }
}

/// The node-local authorization boundary between durable revocation and
/// final session publication.
///
/// A handshake authorizes its peer against the durable trusted binding at
/// admission and then spends network round trips completing. A revocation
/// that commits inside that window would otherwise retire only the sessions
/// that existed when it ran, and the finishing handshake would publish a fresh
/// session for the revoked identity with no further check. This boundary
/// closes the window with one short exclusive section on each side of it:
///
/// - the revocation effect holds its section across the durable commit, the
///   ledger record, and the subject's session retirement
///   (`crate::runtime::task_effects`);
/// - a sync-delivered revocation tombstone (`apply_revocation_record` in
///   `crate::membership::tombstone`) persists its durable install first and
///   then holds the same section across the ledger record and the retirement,
///   so a remote revocation closes the in-flight window exactly like a local
///   one while the fsync-bound commit stays outside the section;
/// - session publication (`run_session`) holds its section across the
///   authorization re-check and the session-table insertion.
///
/// Either boundary order is then safe: a publication that wins the section
/// inserts before the retirement runs (and the retirement removes it), and
/// one that loses observes the revoked subject and refuses to publish. The
/// section is short by construction and never spans network negotiation:
/// only the in-memory ledger and the session table sit inside it.
///
/// The ledger is per-incarnation only: revocations from earlier
/// incarnations are durable and fail handshake admission on their own
/// (`trusted_binding`'s revocation gate), so the ledger exists solely to
/// sequence the in-flight window above, which no single durable read on
/// one side of it can close.
#[derive(Clone, Default)]
pub(crate) struct AuthorizationBoundary {
  revoked: Arc<tokio::sync::Mutex<RevokedSubjects>>,
}

impl AuthorizationBoundary {
  /// Acquires the boundary's one exclusive section. Hold it only across
  /// the short authorization/publication steps the type documents, and
  /// never across network negotiation (handshake rounds, dials).
  pub(crate) async fn section(&self) -> MutexGuard<'_, RevokedSubjects> {
    self.revoked.lock().await
  }
}

/// The routing-plane collaborators of one node's packet context: the
/// forwarding table, the next-hop policy, the terminal route records and
/// their budgets, and the relay hop deadline.
/// Held as one field of [`SessionPacketContext`] so the session plane
/// carries the routing plane without fusing their fields.
pub(crate) struct RoutingPlaneContext {
  pub(super) forwarding: crate::routing::forward::ForwardingTable,
  pub(super) route_policy: QualifiedTag,
  pub(super) routes: RouteTable,
  /// The node's configured bound on concurrently forwarded routes.
  pub(super) forwarding_capacity: usize,
  /// The node's configured bound on in-memory terminal route records;
  /// admission rejections must respect it like every other writer.
  pub(super) route_capacity: usize,
  /// The acknowledgment budget one forwarded-open hop gets (see
  /// `NodeConfig::with_relay_hop_deadline`).
  pub(super) relay_hop_deadline: Duration,
}

impl RoutingPlaneContext {
  pub(crate) fn new(
    route_policy: QualifiedTag, routes: RouteTable, forwarding_capacity: usize,
    route_capacity: usize, relay_hop_deadline: Duration,
  ) -> Self {
    Self {
      forwarding: crate::routing::forward::new_table(),
      route_policy,
      routes,
      forwarding_capacity,
      route_capacity,
      relay_hop_deadline,
    }
  }

  /// The node's effective next-hop routing policy tag (the caller
  /// selection, or the built-in default policy's tag).
  pub(crate) const fn route_policy(&self) -> &QualifiedTag {
    &self.route_policy
  }

  /// The node's configured bound on concurrently forwarded routes.
  pub(crate) const fn forwarding_capacity(&self) -> usize {
    self.forwarding_capacity
  }

  /// The caller-selected bound on in-memory terminal route records.
  pub(crate) const fn route_capacity(&self) -> usize {
    self.route_capacity
  }

  /// The acknowledgment budget one forwarded-open hop gets.
  pub(crate) const fn relay_hop_deadline(&self) -> Duration {
    self.relay_hop_deadline
  }
}

pub(crate) struct SessionPacketContext {
  pub(super) local: NodeId,
  pub(super) registry: Arc<ExtensionRegistry>,
  pub(super) policy: SessionPolicy,
  pub(super) runtime: crate::runtime::RuntimeClient,
  pub(super) clock: Arc<dyn crate::time::WallClock>,
  /// Injected entropy for per-session identifiers.
  pub(super) entropy: Arc<dyn crate::api::Entropy>,
  /// The typed event hub: session and route transitions emit through it.
  pub(super) events: Arc<crate::node::EventHub>,
  pub(super) sessions: SessionTable,
  /// The node's routing plane (see [`RoutingPlaneContext`]): the
  /// forwarding table, route records, and relay budget the
  /// read loop's routing calls attach to.
  pub(super) routing: RoutingPlaneContext,
  /// The node owns admitted consumers from spawn through shutdown. A
  /// session or local pump can disappear without aborting its applies.
  pub(crate) consumers: Mutex<tokio::task::JoinSet<()>>,
  /// The node-wide budget on live admitted-stream consumer tasks (see
  /// [`MAX_LIVE_CONSUMERS`]): shared by every session of this node, so a
  /// consumer that outlives its wire stream (including across session
  /// replacement) still occupies its slot.
  pub(crate) live_consumers: ConsumerBudget,
  pub(super) parser_limits: crate::protocol::CborLimits,
  /// The node-level local-delivery plane (see [`LocalDelivery`]): the
  /// shared admitted-stream table and pending-admission map every local
  /// delivery leg of this node pumps through: the local counterpart of
  /// one session's read loop, born with this context.
  pub(super) local_delivery: Arc<super::inbound::LocalDelivery>,
  /// The node's authorization boundary between durable revocation and
  /// final session publication: born with this
  /// context, so every session publication, the revocation effect, and
  /// the sync-delivered tombstone lane serialize on the same section
  /// through the one shared instance.
  authorization: AuthorizationBoundary,
}

impl SessionPacketContext {
  pub(crate) fn publish_links(&self) -> Result<()> {
    self
      .registry
      .routing()
      .graph()
      .publish(self.local(), &self.sessions)
  }

  /// The argument list mirrors the context's session-plane collaborators
  /// plus the routing plane as one struct; no finer subset forms a
  /// meaningful grouping.
  #[allow(clippy::too_many_arguments)]
  pub(crate) fn new(
    local: NodeId, registry: Arc<ExtensionRegistry>, policy: SessionPolicy,
    runtime: crate::runtime::RuntimeClient, clock: Arc<dyn crate::time::WallClock>,
    entropy: Arc<dyn crate::api::Entropy>, events: Arc<crate::node::EventHub>,
    sessions: SessionTable, routing: RoutingPlaneContext,
    parser_limits: crate::protocol::CborLimits, authorization: AuthorizationBoundary,
  ) -> Self {
    let pending_admissions = policy.pending_admissions;
    Self {
      local,
      registry,
      policy,
      runtime,
      clock,
      entropy,
      events,
      sessions,
      routing,
      consumers: Mutex::default(),
      live_consumers: ConsumerBudget::new(MAX_LIVE_CONSUMERS),
      parser_limits,
      local_delivery: Arc::new(super::inbound::LocalDelivery::new(pending_admissions)),
      authorization,
    }
  }

  /// The node's authorization boundary (see [`AuthorizationBoundary`]):
  /// the revocation effect's section, the sync-delivered tombstone lane,
  /// and every session publication serialize on this one instance.
  pub(crate) fn authorization_boundary(&self) -> &AuthorizationBoundary {
    &self.authorization
  }

  /// Replaces the node-wide live-consumer budget: regression tests shrink
  /// it so the lifecycle reservation is observable without spawning the
  /// production-scale population. Call before the context is shared.
  #[cfg(test)]
  pub(crate) fn with_live_consumer_budget(mut self, limit: usize) -> Self {
    self.live_consumers = ConsumerBudget::new(limit);
    self
  }

  pub(crate) const fn local(&self) -> &NodeId {
    &self.local
  }

  /// The caller-selected packet parser limits.
  pub(crate) const fn parser_limits(&self) -> crate::protocol::CborLimits {
    self.parser_limits
  }

  /// How long a bounded internal wait on a stalled consumer or queue
  /// tolerates before it fails typed (see
  /// `NodeConfig::with_session_stream_drain_patience`).
  pub(crate) const fn stream_drain_patience(&self) -> Duration {
    self.policy.stream_drain_patience
  }
}

/// Which side initiated an established session.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum DialDirection {
  /// This node dialed the peer.
  Outgoing,
  /// The peer dialed this node.
  Incoming,
}

/// Which plane initiated an established session, carried on the entry so
/// the recovery plane's redundancy pruning can tell a reclaimable edge
/// from one that must stay.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum DialClass {
  /// A caller-configured, application, or accepted inbound session: the
  /// node's own topology, never reclaimed by pruning.
  Caller,
  /// An isolated node's recovery dial: reclaimed once a caller edge
  /// keeps the node connected (the star-preservation rule).
  Recovery,
  /// A locally initiated bridge probe. The degree plane allows at most
  /// two live probes and neither plane prunes them: even a successful
  /// second probe may be on the same side of a partition.
  Probe,
}

/// The deterministic crossed-dial ownership rule: the
/// connection initiated by the smaller node id wins, so both sides of a
/// simultaneous dial converge to the same authenticated session. Each side
/// keeps the entry whose direction matches the rule and drops the other.
pub(crate) fn keep_connection(local: &NodeId, peer: &NodeId, direction: DialDirection) -> bool {
  match direction {
    DialDirection::Outgoing => local < peer,
    DialDirection::Incoming => local > peer,
  }
}

/// Both outcomes leave a usable session in the table. Only the newly
/// published connection should start a pump.
#[derive(Debug, Eq, PartialEq)]
pub(crate) enum SessionPublication {
  Published,
  KeptExisting,
}

fn publish_session(
  table: &SessionTable, revoked: &RevokedSubjects, local: &NodeId, peer: &NodeId,
  mut entry: SessionEntry, shutdown: &watch::Receiver<()>,
) -> Result<(SessionPublication, Option<RetiredAcks>)> {
  if revoked.contains(peer) {
    return Err(Error::revoked("session publication"));
  }
  let mut sessions = table.lock().map_err(|_| Error::poisoned("session table"))?;
  // Leave and explicit shutdown signal before draining this same table.
  // A handshake finishing after the drain must not repopulate it.
  if shutdown.has_changed().unwrap_or(true) {
    return Err(Error::shutting_down("session publication"));
  }
  let previous = sessions.get(peer);
  // A dead entry never blocks reconnection. Same-direction reconnects
  // always replace; only the live winner of a crossed dial can stay.
  if let Some(previous) = previous
    && previous.alive()
    && keep_connection(local, peer, previous.direction)
    && !keep_connection(local, peer, entry.direction)
  {
    return Ok((SessionPublication::KeptExisting, None));
  }
  Arc::make_mut(&mut entry.meta).generation = previous
    .map(|previous| previous.meta.generation.saturating_add(1))
    .unwrap_or(1);
  let previous = sessions.insert(peer.clone(), entry);
  drop(sessions);
  let retired = previous.as_ref().map(retire_entry);
  Ok((SessionPublication::Published, retired))
}

/// The public session metadata allocated at registration: the
/// server-allocated id, the per-peer replacement generation, the
/// attachment endpoint (dial target for outbound, accepting listener for
/// inbound), and the session-scoped selected features.
#[derive(Clone)]
pub(crate) struct SessionMeta {
  pub(crate) id: crate::SessionId,
  pub(crate) generation: u64,
  pub(crate) endpoint: crate::Endpoint,
  pub(crate) features: Vec<crate::FeatureTag>,
}

/// One established session's send-side handle in the session table.
#[derive(Clone)]
pub(crate) struct SessionEntry {
  pub(crate) frames: BoundedSender,
  /// The session's pending admissions (the origin's waiters and the
  /// forwarding hops' relays): the map carries its own per-session bound
  /// and lock discipline, so no caller locks it directly.
  pub(crate) pending_acks: PendingAdmissions,
  pub(crate) clock: Arc<dyn crate::time::WallClock>,
  /// How long an origin pump waits for the peer's admission before it
  /// fails the stream typed. The one bound on the admission wait when
  /// session liveness is disabled (the liveness observer otherwise expires
  /// it after one idle timeout).
  pub(crate) admission_deadline: Duration,
  /// The public session metadata.
  pub(crate) meta: Arc<SessionMeta>,
  alive: Arc<AtomicBool>,
  direction: DialDirection,
  /// Which plane dialed this session: pruning only ever retires
  /// recovery-dialed edges; caller-configured, application, inbound, and
  /// bridge-probe sessions are never reclaimed by the pruning pass.
  class: DialClass,
  retire: watch::Sender<()>,
}

impl SessionEntry {
  /// Only preserve a return right across a hop that negotiated it. A
  /// plain Open (return, internal or legacy) is never promoted by a relay.
  pub(crate) fn open_frame(&self, open: &wire::OpenFrame) -> crate::Result<SessionFrame> {
    let kind = if open.replyable && wire::returns_negotiated(&self.meta.features) {
      PacketKind::RequestOpen
    } else {
      PacketKind::Open
    };
    Ok(SessionFrame::new(kind, wire::encode_open(open)?))
  }

  /// Whether the session's reader loop is still serving the connection.
  pub(crate) fn alive(&self) -> bool {
    self.alive.load(Ordering::SeqCst)
  }

  /// Explicit retirement can precede writer exit; a transport failure or
  /// cancellation can drop the writer without an explicit retirement.
  pub(super) async fn ended(&self) {
    // Subscribe before checking liveness so retirement cannot race the wait.
    let retirement = self.retire.subscribe();
    if self.alive() {
      tokio::select! {
        () = retire_observer(retirement) => {}
        () = self.frames.closed() => {}
      }
    }
  }

  /// The session incarnation's server-allocated id.
  #[cfg(test)]
  pub(crate) fn session_id(&self) -> &crate::SessionId {
    &self.meta.id
  }

  /// Which plane dialed this session (the edge class the bounded pruning
  /// pass in the recovery tick reads).
  pub(crate) fn dial_class(&self) -> DialClass {
    self.class
  }

  /// Hop overhead plus the recent heartbeat RTT, in milliseconds.
  pub(crate) fn link_cost(&self) -> u16 {
    self.frames.rtt().link_cost()
  }

  /// The queued outbound frame count (runtime status view).
  pub(crate) fn queued_messages(&self) -> usize {
    self.frames.queued_messages()
  }

  /// The queued outbound frame bytes (runtime status view).
  pub(crate) fn queued_bytes(&self) -> u64 {
    self.frames.queued_bytes()
  }

  /// Frames admitted into the channel but not drained (soak diagnostic).
  pub(crate) fn queue_audit_delta(&self) -> usize {
    self.frames.audit_delta()
  }

  /// A synthetic live entry for runtime wiring tests: lanes that drive
  /// the session table without a real connection (the degree
  /// maintenance tick's unit lane) need a liveness-carrying entry and
  /// nothing more. Never compiled outside the test profile.
  #[cfg(test)]
  pub(crate) fn synthetic_entry(
    entropy: &dyn crate::api::Entropy, endpoint: crate::Endpoint, class: DialClass,
  ) -> crate::Result<Self> {
    let (frames, _receiver) = super::queue::BoundedSender::channel(8, 4096, None);
    Ok(Self {
      frames,
      pending_acks: PendingAdmissions::new(1),
      clock: Arc::new(crate::time::HostWallClock),
      admission_deadline: test_admission_deadline(),
      meta: Arc::new(SessionMeta {
        id: crate::SessionId::generate(entropy)?,
        generation: 0,
        endpoint,
        features: Vec::new(),
      }),
      alive: Arc::new(AtomicBool::new(true)),
      direction: DialDirection::Outgoing,
      class,
      retire: watch::channel(()).0,
    })
  }
}

/// Runs one established session until the connection closes or the node
/// shuts down: registers the session in the table (retiring any previous
/// session to the same peer) and drives both halves of the connection.
///
/// The argument list mirrors one session's node-shared collaborators; no
/// subset forms a meaningful grouping.
#[allow(clippy::too_many_arguments)]
#[instrument(name = "session", skip_all, fields(peer = %session.peer()))]
pub(crate) async fn run_session(
  connection: Connection, session: EstablishedSession, context: Arc<SessionPacketContext>,
  table: SessionTable, shutdown: watch::Receiver<()>, direction: DialDirection,
  attachment: crate::Endpoint, registered: Option<oneshot::Sender<Result<SessionPublication>>>,
  class: DialClass,
) {
  let peer = session.peer().clone();
  let (writer, mut reader) = connection.into_split();
  let (frames, frames_rx) = BoundedSender::channel(
    context.policy.queue_messages,
    context.policy.queue_bytes,
    Some((context.local().clone(), peer.clone())),
  );
  let last_activity = Arc::new(std::sync::atomic::AtomicU64::new(clock_seconds(
    context.clock.as_ref(),
  )));
  let (ping_tx, ping_rx) = watch::channel(());
  let session_id = match crate::SessionId::generate(context.entropy.as_ref()) {
    Ok(id) => id,
    Err(error) => {
      warn!(kind = ?error.kind(), "session id generation failed");
      if let Some(registered) = registered {
        let _ = registered.send(Err(error));
      }
      return;
    }
  };
  // The exact session incarnation this read loop serves: forwarded hops bind
  // their upstream ownership to it (never to the peer alone), and this
  // session's teardown closes only the hops it registered. A replacement
  // session for the same peer is a different identity.
  let identity = forward::SessionIdentity::new(peer.clone(), session_id.clone());
  let grant = SessionGrant::for_session(&session, identity.clone());
  let pending_acks =
    PendingAdmissions::for_session(context.policy.pending_admissions, grant.retire.clone());
  let entry = SessionEntry {
    frames: frames.clone(),
    pending_acks: pending_acks.clone(),
    clock: context.clock.clone(),
    admission_deadline: context.routing.relay_hop_deadline(),
    meta: Arc::new(SessionMeta {
      id: session_id,
      generation: 0, // resolved against the previous entry at insert
      endpoint: attachment,
      features: session.selected_features().to_vec(),
    }),
    alive: Arc::clone(&grant.alive),
    direction,
    class,
    retire: grant.retire.clone(),
  };
  // The final authorization gate: the peer was
  // admitted against the durable binding before the exchange, but a
  // revocation may have committed while the handshake was completing.
  // Publication re-checks the revoked-subject ledger under the boundary
  // section shared with the revocation effect, so a revoked identity
  // either is refused here or was already inserted when the revocation's
  // retirement ran and is removed with it. The section ends with the
  // insertion: it never spans the connection service below.
  let revoked = context.authorization_boundary().section().await;
  let publication = publish_session(&table, &revoked, context.local(), &peer, entry, &shutdown);
  drop(revoked);
  let publication = publication.map(|(outcome, retired)| {
    if outcome == SessionPublication::Published {
      context
        .events
        .emit(crate::SessionChanged::new(peer.clone()));
    }
    if let Some(retired) = retired {
      debug!("session replaced; drained the previous connection");
      retired.report();
    }
    outcome
  });
  let serve = match &publication {
    Ok(SessionPublication::Published) => true,
    Ok(SessionPublication::KeptExisting) => {
      debug!("crossed dial: keeping the deterministic owner, closing this connection");
      false
    }
    Err(error) => {
      warn!(kind = ?error.kind(), "session publication refused");
      false
    }
  };
  if let Some(registered) = registered {
    let _ = registered.send(publication);
  }
  if !serve {
    return;
  }

  debug!("session established; serving packet streams");
  // Own the writer in this select: cancelling the session also drops a
  // blocked write, even if the table still holds a frame sender.
  tokio::select! {
    () = read_loop(
      &mut reader,
      &grant,
      &context,
      &frames,
      &pending_acks,
      &last_activity,
    ) => {
      trace!("session reader ended");
    }
    () = shutdown_observer(shutdown) => {
      trace!("session ended by shutdown signal");
    }
    () = retire_observer(grant.retirement.clone()) => {
      trace!("session retired");
    }
    () = liveness_observer(
      &last_activity,
      &pending_acks,
      context.clock.clone(),
      context.policy.idle_timeout,
      context.policy.keepalive_schedule.clone(),
      context.policy.keepalive_timeout,
      &ping_tx,
    ) => {
      debug!("session closed by the liveness policy");
    }
    () = run_writer(writer, frames_rx, ping_rx) => {
      // A writer that ends (send/ping failure) must tear the session down;
      // otherwise a half-open connection would keep its table entry and
      // every outbound packet would fail forever.
      trace!("session writer ended");
    }
  }

  teardown_ended_session(
    &context,
    &table,
    &peer,
    &identity,
    &grant.alive,
    &pending_acks,
  )
  .await;
}

/// Tears one ended session down: marks it dead, removes its
/// still-registered table entry (so a dead entry cannot block a later
/// reconnection from either direction), fails the
/// session's pending admissions, and closes the forwarding hops this
/// exact incarnation registered.
async fn teardown_ended_session(
  context: &SessionPacketContext, table: &SessionTable, peer: &NodeId,
  identity: &forward::SessionIdentity, alive: &AtomicBool, pending_acks: &PendingAdmissions,
) {
  alive.store(false, Ordering::SeqCst);
  // Remove this session's entry when it is still the registered one, so a
  // dead entry cannot block a later reconnection from either direction.
  let mut removed = false;
  if let Ok(mut sessions) = table.lock()
    && let Some(current) = sessions.get(peer)
    && !current.alive()
  {
    sessions.remove(peer);
    removed = true;
  }
  if removed {
    context
      .events
      .emit(crate::SessionChanged::new(peer.clone()));
  }
  // Local pending acks fail with StreamInterrupted and dropped body
  // channels close without an end marker. Relaying the failure upstream
  // is best-effort. Every hop fed by THIS
  // session incarnation terminates downstream explicitly; the winner's
  // routes registered by a replacement session for the same peer are a
  // different identity and stay untouched.
  let (interrupted, relays) = fail_pending_waits(pending_acks);
  forward::close_drained_attempts(&context.routing.forwarding, pending_acks);
  if interrupted > 0 {
    debug!(interrupted, "session closed pending admissions");
  }
  for (trace_id, upstream) in relays {
    upstream.try_send_status(&trace_id, crate::packet::wire::AckStatus::Failed);
  }
  forward::close_for_session(&context.routing.forwarding, identity).await;
}

/// Resolves when the runtime signals or drops the shutdown channel.
async fn shutdown_observer(mut signal: watch::Receiver<()>) {
  let _ = signal.changed().await;
}

/// Resolves when this incarnation is retired, including when it exhausts
/// the bounded namespace for unanswered relay ACKs.
async fn retire_observer(mut signal: watch::Receiver<()>) {
  let _ = signal.changed().await;
}

/// UNIX-seconds from the injected wall clock.
pub(crate) fn clock_seconds(clock: &dyn crate::time::WallClock) -> u64 {
  crate::time::to_seconds(clock.now())
}

/// Closes the authenticated session to `peer` from the node side: removes
/// the entry so no further routing occurs and retires it so its reader and
/// writer loops end (DisconnectPeer, partition simulation).
/// A missing or already-dead entry is a no-op.
pub(crate) fn retire_session(table: &SessionTable, peer: &NodeId) -> Result<()> {
  retire_session_deferred(table, peer)?.report();
  Ok(())
}

/// Retire and enqueue failures inside the authorization section, deferring
/// only the tracing callbacks until the caller has released its guard.
pub(crate) fn retire_session_deferred(table: &SessionTable, peer: &NodeId) -> Result<RetiredAcks> {
  let entry = table
    .lock()
    .map_err(|_| crate::Error::poisoned("session table"))?
    .remove(peer);
  Ok(entry.as_ref().map(retire_entry).unwrap_or_default())
}

/// Tears down every registered session at node shutdown: each entry's
/// pending admissions fail exactly once and its frame sender drops, so
/// even a session task whose abort landed before the graceful shutdown
/// signal (skipping its exit cleanup) still closes its writer and
/// connection, and a peer observes the teardown either way.
pub(crate) fn retire_all_sessions(table: &SessionTable) -> Result<()> {
  let entries: Vec<SessionEntry> = {
    let mut guard = table
      .lock()
      .map_err(|_| crate::Error::poisoned("session table"))?;
    std::mem::take(&mut *guard).into_values().collect()
  };
  for entry in &entries {
    retire(entry);
  }
  Ok(())
}

/// Drains one replaced session: it stops accepting new work, its pending
/// admissions fail exactly once with `StreamInterrupted`, and the retire
/// signal closes its reader so the connection tears down after the winner
/// is registered. Crate-visible so the recovery plane can retire one
/// exact entry it observed under the session-table lock (identity, not
/// key: a reconnect in the scan window replaces the map entry, and the
/// replacement must not be retired as the old edge).
pub(crate) fn retire(entry: &SessionEntry) {
  retire_entry(entry).report();
}

/// At most one outcome per slot in the session's bounded admission map.
#[derive(Default)]
#[must_use]
pub(crate) struct RetiredAcks(Vec<(BoundedSender, AckFrame, bool)>);

impl RetiredAcks {
  pub(crate) fn report(self) {
    for (upstream, ack, queued) in self.0 {
      if let Some(point) = upstream.point("relay", "out") {
        point.ack(&ack, if queued { "queued" } else { "failed" });
      }
    }
  }
}

fn retire_entry(entry: &SessionEntry) -> RetiredAcks {
  entry.alive.store(false, Ordering::SeqCst);
  let (_, relays) = fail_pending_waits(&entry.pending_acks);
  let outcomes = relays
    .into_iter()
    .map(|(trace_id, upstream)| {
      let ack = AckFrame {
        trace_id,
        status: AckStatus::Failed,
        admitted_at_millis: 0,
      };
      let queued = upstream.try_ack(&ack);
      (upstream, ack, queued)
    })
    .collect();
  let _ = entry.retire.send(());
  RetiredAcks(outcomes)
}

/// Drains one session's pending admission acks, failing every local
/// waiter with the typed interruption, and returns the count plus the
/// forwarded hops' upstream senders for the caller's relay handling.
fn fail_pending_waits(pending_acks: &PendingAdmissions) -> (usize, Vec<(TraceId, BoundedSender)>) {
  let drained = pending_acks.drain();
  let interrupted = drained.len();
  let mut relays = Vec::new();
  for (trace_id, ack) in drained {
    match ack {
      PendingAck::Wait { notify, .. } => {
        let _ = notify.send(Err(ErrorKind::StreamInterrupted));
      }
      PendingAck::Relay { upstream } => relays.push((trace_id, upstream)),
    }
  }
  (interrupted, relays)
}

/// Writes queued session frames in order until the queue closes or the
/// connection fails.
async fn run_writer(
  mut writer: ConnectionWriter, mut frames: BoundedReceiver, mut ping: watch::Receiver<()>,
) {
  debug!("session writer started");
  loop {
    tokio::select! {
      pong = writer.next_pong() => {
        if pong.send().await.is_err() {
          warn!("session keepalive pong failed");
          return;
        }
      }
      frame = frames.recv() => {
        let Some(frame) = frame else {
          trace!("session writer channel closed");
          return;
        };
        if writer
          .send(frame.kind.kind_id(), &frame.body)
          .await
          .is_err()
        {
          warn!(kind = ?frame.kind, "session writer send failed");
          return;
        }
        trace!(kind = ?frame.kind, "session frame sent");
      }
      changed = ping.changed() => {
        if changed.is_err() {
          return;
        }
        // Arm before the send: the reader can observe a pong before it returns.
        frames.rtt().on_ping();
        if writer.ping().await.is_err() {
          warn!("session keepalive ping failed");
          return;
        }
      }
    }
  }
}

/// Test-only: a live session entry around a test queue, so sync-layer
/// tests can drive per-peer dispatch without a real connection.
/// The admission deadline `test_entry` installs, shared with the tests
/// that assert against it.
#[cfg(test)]
pub(crate) const fn test_admission_deadline() -> Duration {
  Duration::from_secs(5)
}

#[cfg(test)]
pub(crate) fn test_entry(entropy: &dyn crate::api::Entropy) -> (SessionEntry, BoundedReceiver) {
  let (frames, receiver) = test_queue(256, 8 * 1_024 * 1_024);
  let entry = SessionEntry {
    frames,
    pending_acks: PendingAdmissions::new(MAX_PENDING_ADMISSIONS),
    clock: Arc::new(crate::time::HostWallClock),
    admission_deadline: test_admission_deadline(),
    meta: Arc::new(SessionMeta {
      id: crate::SessionId::generate(entropy).unwrap(),
      generation: 0,
      endpoint: crate::Endpoint::parse("wss://127.0.0.1:9").unwrap(),
      features: Vec::new(),
    }),
    alive: Arc::new(std::sync::atomic::AtomicBool::new(true)),
    direction: DialDirection::Outgoing,
    class: DialClass::Caller,
    retire: watch::channel(()).0,
  };
  (entry, receiver)
}

#[cfg(test)]
pub(super) async fn test_connection() -> (Connection, tokio::io::DuplexStream) {
  use crate::transport::{TransportAdmission, connection::CHANNEL_BINDING_LEN};

  let (io, peer) = tokio::io::duplex(128);
  let (read, write) = tokio::io::split(io);
  let connection = Connection::accept_raw(
    Box::new(read),
    Box::new(write),
    [0; CHANNEL_BINDING_LEN],
    super::connection_frame_rules().unwrap(),
    None,
    TransportAdmission::Addressless,
    None,
  )
  .await
  .unwrap();
  (connection, peer)
}

#[tokio::test]
async fn idle_writer_answers_a_backpressured_ping_while_the_reader_handles_a_chunk() {
  use futures_util::FutureExt;
  use tokio::io::AsyncReadExt;

  use crate::{
    protocol::{PRELUDE_LEN, wire::BASE_SCHEMA_ID},
    transport::framing::{TAG_PONG, write_data, write_ping},
  };

  let (connection, mut peer) = test_connection().await;
  let (mut writer, mut reader) = connection.into_split();
  let kind = PacketKind::Chunk.kind_id();
  let chunk = |size| {
    wire::encode_chunk(&wire::ChunkFrame {
      trace_id: TraceId::parse("trace-000000000000000000001").unwrap(),
      sequence: 8,
      bytes: vec![1; size].into(),
    })
    .unwrap()
  };
  // Drain just enough of the hint and outbound frame to let send finish
  // with the entire 128-byte outbound buffer still full.
  let outbound = chunk(128);
  let mut prefix = vec![0; 3 + 1 + PRELUDE_LEN + outbound.len() - 128];
  tokio::try_join!(writer.send(kind, &outbound), async {
    peer.read_exact(&mut prefix).await.unwrap();
    Ok(())
  })
  .unwrap();
  let (_frames, frames_rx) = test_queue(1, 4096);
  let (_ping, ping_rx) = watch::channel(());
  let mut task = std::pin::pin!(run_writer(writer, frames_rx, ping_rx));
  assert!(futures_util::poll!(&mut task).is_pending());
  write_ping(&mut peer).await.unwrap();
  let inbound = chunk(1);
  write_data(
    &mut peer,
    super::connection_frame_rules().unwrap(),
    BASE_SCHEMA_ID,
    kind,
    0,
    &inbound,
  )
  .await
  .unwrap();
  let message = reader
    .receive_event()
    .now_or_never()
    .expect("a blocked pong must not hold up the chunk")
    .unwrap()
    .unwrap()
    .expect_message();
  assert_eq!(message.body, inbound);
  // A full consumer window can now hold handle_chunk in reserve_many.
  // Only the idle session writer is available to resume the reply.
  assert!(futures_util::poll!(&mut task).is_pending());
  peer.read_exact(&mut [0; 128]).await.unwrap();
  assert!(futures_util::poll!(&mut task).is_pending());
  assert!(matches!(
    futures_util::poll!(std::pin::pin!(peer.read_u8())),
    std::task::Poll::Ready(Ok(TAG_PONG))
  ));
}

#[tokio::test]
async fn closed_ping_channel_stops_the_writer() {
  let (connection, _peer) = test_connection().await;
  let (writer, _reader) = connection.into_split();
  let (_frames, frames_rx) = test_queue(1, 4096);
  let (ping, ping_rx) = watch::channel(());
  drop(ping);
  let mut task = Box::pin(run_writer(writer, frames_rx, ping_rx));
  assert!(futures_util::poll!(&mut task).is_ready());
}

#[cfg(test)]
mod replacement_tests {
  use super::{
    DialDirection, RevokedSubjects, SessionPublication, SessionTable, keep_connection,
    publish_session, test_entry,
  };
  use crate::{NodeId, api::SystemEntropy};

  fn node(value: u8) -> NodeId {
    NodeId::parse(&format!("node-{value:021}")).unwrap()
  }

  #[tokio::test]
  async fn session_end_tracks_replacement_and_writer_exit_per_incarnation() {
    let table = SessionTable::default();
    let revoked = RevokedSubjects::default();
    let (local, peer) = (node(1), node(2));
    let (_tx, shutdown) = tokio::sync::watch::channel(());
    let (old, _old_writer) = test_entry(&SystemEntropy);
    table.lock().unwrap().insert(peer.clone(), old.clone());
    let mut ended = std::pin::pin!(old.ended());
    assert!(futures_util::poll!(&mut ended).is_pending());

    let (new, writer) = test_entry(&SystemEntropy);
    let (_, retired) =
      publish_session(&table, &revoked, &local, &peer, new.clone(), &shutdown).unwrap();
    retired.unwrap().report();
    // The old writer is still held. Both parked and late waiters see
    // retirement.
    assert!(futures_util::poll!(&mut ended).is_ready());
    assert!(futures_util::poll!(std::pin::pin!(old.ended())).is_ready());

    let mut ended = std::pin::pin!(new.ended());
    assert!(futures_util::poll!(&mut ended).is_pending());
    drop(writer);
    assert!(futures_util::poll!(&mut ended).is_ready());
    assert!(futures_util::poll!(std::pin::pin!(new.ended())).is_ready());
  }

  #[test]
  fn crossed_publication_identifies_the_live_winner_but_replaces_a_dead_one() {
    let table = SessionTable::default();
    let revoked = RevokedSubjects::default();
    let (local, peer) = (node(2), node(1));
    let (mut inbound, _rx) = test_entry(&SystemEntropy);
    inbound.direction = DialDirection::Incoming;
    let winner = inbound.session_id().clone();
    let (_tx, shutdown) = tokio::sync::watch::channel(());
    let publish = |entry| {
      publish_session(&table, &revoked, &local, &peer, entry, &shutdown)
        .unwrap()
        .0
    };
    assert_eq!(publish(inbound), SessionPublication::Published);
    assert_eq!(
      publish(test_entry(&SystemEntropy).0),
      SessionPublication::KeptExisting
    );
    {
      let sessions = table.lock().unwrap();
      let current = &sessions[&peer];
      assert_eq!(current.session_id(), &winner);
      assert!(current.alive());
      current
        .alive
        .store(false, std::sync::atomic::Ordering::SeqCst);
    }
    let (outbound, _rx) = test_entry(&SystemEntropy);
    let replacement = outbound.session_id().clone();
    assert_eq!(publish(outbound), SessionPublication::Published);
    assert_eq!(table.lock().unwrap()[&peer].session_id(), &replacement);
  }

  /// Every completion ordering picks the same single session owner from
  /// durable identities.
  #[test]
  fn crossed_dial_converges_to_the_smaller_initiator_connection() {
    let smaller = node(1);
    let larger = node(2);

    // Smaller node keeps its outgoing dial; larger keeps its incoming one:
    // both sides converge to the smaller's connection.
    assert!(keep_connection(&smaller, &larger, DialDirection::Outgoing));
    assert!(!keep_connection(&smaller, &larger, DialDirection::Incoming));
    assert!(!keep_connection(&larger, &smaller, DialDirection::Outgoing));
    assert!(keep_connection(&larger, &smaller, DialDirection::Incoming));

    // The rule is total for every ordering: exactly one direction wins per
    // side, and the winning pair is the same connection.
    for (local, peer) in [
      (smaller.clone(), larger.clone()),
      (larger.clone(), smaller.clone()),
    ] {
      let keep_outgoing = keep_connection(&local, &peer, DialDirection::Outgoing);
      let keep_incoming = keep_connection(&local, &peer, DialDirection::Incoming);
      assert_ne!(keep_outgoing, keep_incoming);
    }
  }
}

#[cfg(test)]
mod authorization_boundary_tests {
  use std::{
    sync::{
      Arc,
      atomic::{AtomicBool, Ordering},
    },
    time::Duration,
  };

  use super::{AuthorizationBoundary, RevokedSubjects};
  use crate::NodeId;

  fn node(value: u8) -> NodeId {
    NodeId::parse(&format!("node-{value:021}")).unwrap()
  }

  /// The ledger is the final publication gate: a recorded subject is
  /// revoked, and a purged one is admitted again within the incarnation
  /// (the operator's escape hatch).
  #[test]
  fn ledger_records_and_forgets_revoked_subjects() {
    let mut ledger = RevokedSubjects::default();
    let subject = node(7);
    assert!(!ledger.contains(&subject));
    ledger.record(&subject);
    assert!(ledger.contains(&subject));
    ledger.forget(&subject);
    assert!(!ledger.contains(&subject));
  }

  #[tokio::test]
  async fn retirement_queues_relay_failures_before_unlock_but_reports_them_afterwards() {
    use tracing_subscriber::prelude::*;

    use super::{
      BoundedSender, PendingAck, SessionTable, publish_session, retire_session_deferred, test_entry,
    };

    struct Probe(AuthorizationBoundary, Arc<AtomicBool>);
    impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for Probe {
      fn on_event(&self, event: &tracing::Event<'_>, _: tracing_subscriber::layer::Context<'_, S>) {
        if event.metadata().target() == crate::packet::observe::TARGET {
          assert!(
            self.0.revoked.try_lock().is_ok(),
            "subscriber under authorization lock"
          );
          self.1.store(true, Ordering::SeqCst);
        }
      }
    }

    let boundary = AuthorizationBoundary::default();
    let observed = Arc::new(AtomicBool::new(false));
    let subscriber = tracing_subscriber::registry().with(Probe(boundary.clone(), observed.clone()));
    let _guard = tracing::subscriber::set_default(subscriber);
    for replace in [true, false] {
      observed.store(false, Ordering::SeqCst);
      let table = SessionTable::default();
      let peer = node(2);
      let (entry, _frames) = test_entry(&crate::api::SystemEntropy);
      let (upstream, _reader) = BoundedSender::channel(1, 4096, Some((node(1), node(3))));
      let trace = crate::TraceId::parse("trace-000000000000000000007").unwrap();
      entry
        .pending_acks
        .try_reserve_admission(
          &trace,
          PendingAck::Relay {
            upstream: upstream.clone(),
          },
        )
        .unwrap();
      table.lock().unwrap().insert(peer.clone(), entry);
      let mut revoked = boundary.section().await;
      let reports = if replace {
        let (_tx, shutdown) = tokio::sync::watch::channel(());
        let (replacement, _receiver) = test_entry(&crate::api::SystemEntropy);
        publish_session(&table, &revoked, &node(1), &peer, replacement, &shutdown)
          .unwrap()
          .1
          .unwrap()
      } else {
        revoked.record(&peer);
        retire_session_deferred(&table, &peer).unwrap()
      };
      assert_eq!(upstream.queued_messages(), 1);
      assert!(!observed.load(Ordering::SeqCst));
      drop(revoked);
      reports.report();
      assert!(observed.load(Ordering::SeqCst));
    }
  }

  /// The boundary is one exclusive section: a
  /// second acquirer (the other side of the revocation/publication pair)
  /// waits until the first releases, so the two critical sections can
  /// never interleave.
  #[tokio::test]
  async fn sections_are_exclusive_until_released() {
    let boundary = AuthorizationBoundary::default();
    let first = boundary.section().await;
    let contender_started = Arc::new(AtomicBool::new(false));
    let contender_entered = Arc::new(AtomicBool::new(false));
    let contender = {
      let boundary = boundary.clone();
      let started = Arc::clone(&contender_started);
      let entered = Arc::clone(&contender_entered);
      tokio::spawn(async move {
        started.store(true, Ordering::SeqCst);
        let _section = boundary.section().await;
        entered.store(true, Ordering::SeqCst);
      })
    };
    // The contender runs (it started) but cannot enter while the section
    // is held; a bounded wait keeps the negative observation honest.
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(contender_started.load(Ordering::SeqCst));
    assert!(
      !contender_entered.load(Ordering::SeqCst),
      "the section must stay exclusive while held"
    );
    drop(first);
    tokio::time::timeout(Duration::from_secs(5), contender)
      .await
      .expect("the contender must enter after the release")
      .expect("the contender task must not panic");
    assert!(contender_entered.load(Ordering::SeqCst));
  }
}

#[cfg(test)]
mod pending_admission_tests {
  use std::{
    sync::{Arc, atomic::AtomicBool},
    time::{Duration, UNIX_EPOCH},
  };

  use tokio::sync::{oneshot, watch};

  use super::{BoundedSender, DialClass, DialDirection, PendingAck, SessionEntry, SessionMeta};
  use crate::{
    ErrorKind, NodeId, ProtocolTag, StreamMetadata, StreamTarget, TraceId,
    packet::StaticBody,
    routing::outbound::run_outbound,
    session::{DeliveryLeg, pending::PendingAdmissions},
    storage::contract::helpers::ManualClock,
  };

  fn node(value: u8) -> NodeId {
    NodeId::parse(&format!("node-{value:021}")).unwrap()
  }

  /// A session entry whose pending map is pre-filled with relayed
  /// admissions, ready for one more outbound pump.
  fn saturated_entry(pending_admissions: usize) -> SessionEntry {
    let (frames, _frames_rx) = BoundedSender::channel(8, 1 << 20, None);
    let pending_acks = PendingAdmissions::new(pending_admissions);
    for seed in 0..pending_admissions {
      let trace_id = TraceId::parse(&format!("trace-{seed:021}")).unwrap();
      pending_acks
        .try_reserve_admission(
          &trace_id,
          PendingAck::Relay {
            upstream: frames.clone(),
          },
        )
        .unwrap();
    }
    let (retire, _) = watch::channel(());
    SessionEntry {
      frames,
      pending_acks,
      clock: Arc::new(ManualClock::new(UNIX_EPOCH + Duration::from_secs(1))),
      admission_deadline: super::test_admission_deadline(),
      meta: Arc::new(SessionMeta {
        id: crate::SessionId::parse("session-000000000000000000001").unwrap(),
        generation: 1,
        endpoint: crate::Endpoint::parse("wss://saturated:9000").unwrap(),
        features: Vec::new(),
      }),
      alive: Arc::new(AtomicBool::new(true)),
      direction: DialDirection::Outgoing,
      class: DialClass::Caller,
      retire,
    }
  }

  /// A session at its concurrent-admission bound rejects a new outbound
  /// open with typed `Overloaded` backpressure and the pending map stays
  /// bounded.
  #[tokio::test]
  async fn admission_bound_rejects_new_opens_with_overloaded() {
    let entry = saturated_entry(4);
    let (ack_tx, ack_rx) = oneshot::channel();
    let request = crate::packet::OutboundRequest {
      replyable: true,
      trace_id: TraceId::parse("trace-000000000000000000099").unwrap(),
      target: StreamTarget::Exact(node(2)),
      routing_policy: crate::RoutingPolicy::DIRECT,
      load_balancer: None,
      max_hops: 1,
      protocol: ProtocolTag::parse("radiata.woooo.tech/protocols/test").unwrap(),
      metadata: StreamMetadata::new(),
      body: Box::pin(StaticBody::new(Arc::from(&b"x"[..]))),
      ack_notify: ack_tx,
    };
    run_outbound(DeliveryLeg::Session(entry), node(1), request, None, None).await;
    assert_eq!(
      ack_rx.await.ok().and_then(|outcome| outcome.err()),
      Some(ErrorKind::Overloaded)
    );
  }
}
