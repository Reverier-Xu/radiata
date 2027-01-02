//! The session-carried reconciliation plane: the engine, the trigger
//! paths, and the link adaptation layer.
//!
//! One [`Engine`] per session and per lane lives behind this plane, fed
//! through the attachment points of the engine's lane seam:
//!
//! 0. **the lane seam** - everything lane-specific (the store namespaces, the
//!    row projection, the reclaimed-evidence predicate, the receive filter, the
//!    merge semantics, and the audit hooks) lives behind [`super::lane::Lane`],
//!    implemented next to the module that owns the rows. This plane is
//!    lane-agnostic: it plans, drives, applies, prunes, and audits through the
//!    trait, so a lane change never edits it;
//! 1. **local writes** - the driver's tick reads the store's namespace-granular
//!    write epochs (the `note_local_write*` paths): only the lanes whose key
//!    spaces actually changed are rescanned, every other lane is zero-scan in
//!    the steady state (an un-namespaced note degrades to the full rescan so no
//!    write can hide);
//! 2. **session frames** - the [`ReconcileConsumer`] receives admitted streams
//!    on the reconcile v1 protocol, decodes one [`super::wire::Message`] per
//!    frame, and drives the sender's engine with [`Drive::Message`];
//! 3. **establishment and cadence** - a peer newly present in the alive set (or
//!    one whose engines an inbound frame created before the driver saw the
//!    session) is primed with the full lane row set and driven with
//!    [`Drive::RootExchange`]; every
//!    [`crate::sync_common::DETECTION_CADENCE_TICKS`] ticks (divided by the
//!    link profile's cadence multiplier on weak links) a bounded rotation
//!    window of the alive set exchanges ROOTs, the quiet fallback that heals
//!    any loss the message-driven exchange never observed;
//! 4. **outbound** - every drive's returned messages encode through
//!    [`super::wire`] onto the session as one bounded body each, carried by the
//!    shared pump and admission-ack discipline
//!    ([`crate::sync_common::send_payload`]);
//! 5. **applied-rows fan-out** - rows a consumer applies propagate to every
//!    sibling session's engine of the same lane with `insert_row` plus
//!    [`Drive::LocalChange`] (the epidemic wave is hints between sessions;
//!    payload crosses each edge once).
//!
//! The per-lane pull serialization closes the payload-once invariant:
//! a node holds a sibling session's hint (rows still applying) while
//! any engine of the same lane but the source session's own has an
//! open round (a hint from the round's own session walks the engine's
//! pending-hint discipline instead), and the engine's root initiation
//! is ordered (`root_precedes`: the data-poorer side of an edge
//! initiates, so the richer side never pushes from a stale whole-lane
//! claim). One node, one negotiation per lane: two
//! parallel answerers can never race the same rows onto the wire
//! twice. Responses are never held: a peer's initiation must always
//! answer, or two nodes holding each other's hints would deadlock.
//!
//! The trigger layer rides the same seams: a local write debounces
//! into the next tick's lane scan and leaves the engine as one coalesced
//! HINT (plus, on a healthy link, the eager-delta row piggyback, the
//! originator's bounded push head); a received HINT that matches the
//! local fingerprints is silence, and one that does not initiates the
//! negotiation; the quiet ROOT cadence is the loss-recovery backstop.
//! The per-session [`LinkProfile`] observes admission-ack latency and
//! loss and drives exactly three knobs: the cadence multiplier, the
//! hint retry budget, and the eager-delta toggle. The payload path is
//! untouched by all of them: rows cross a session only under
//! receiver-evidenced lack (or the bounded 4 KiB eager piggyback), never
//! as a loss premium.
//!
//! Engines are derived views, never journals. A scan prunes evicted
//! resource deletions and removals superseded by readmission. Only
//! explicitly deferred inbound work survives outside the engines,
//! independent of session lifetime. Its source fingerprint suppresses
//! redundant transfers while a binding is still missing.
//! The same receive-boundary discipline gates the rows the lane's
//! apply *refuses*: a stale descriptor revision, a conflicting binding,
//! and an unhealable first install never enter an engine,
//! because the store will refuse them again on every re-delivery while
//! the peers whose stores list them keep answering the resulting
//! fingerprint divergence with the same bytes, an unbounded
//! re-negotiation loop (the leave/restart livelock the transport-chaos
//! lane caught on a starved core). The apply still runs first and its
//! outcome decides the gate, so the lane's merge semantics stay the one
//! source of truth. A leave awaiting a binding retries on an epoch change.
//!
//! Rows carry each lane's merge state in their content and apply through
//! the lane's merge semantics: descriptors batch into one
//! [`crate::membership::store::apply_descriptor_batch`] commit, trust bindings
//! adopt per record, resource records apply in a batch without waiting
//! for writer descriptors, and tombstones verify against the trusted-binding
//! set exactly as the announcement plane does. The cleanup checkpoint GC is
//! untouched; collected tombstones fail open at the apply boundary
//! (a record at or before the local checkpoint watermark was collected
//! on purpose, and re-persisting it would resurrect collected evidence).

use std::{
  collections::{BTreeMap, BTreeSet, VecDeque},
  fmt::{Debug, Formatter},
  mem,
  sync::{Arc, Mutex, MutexGuard, OnceLock, Weak},
  time::{Duration, Instant},
};

use minicbor::bytes::ByteVec;

use super::{
  engine::{Drive, Engine},
  lane::{LaneContext, LaneOutcome, LaneRows},
  wire::{self, LaneId, Message},
};
use crate::{
  Error, FeatureTag, IncomingStream, NodeId, ProtocolTag, Result, StoreNamespace,
  api::{BoxFuture, Entropy},
  extension_registry::{PacketConsumer, ProtocolDefinition},
  identity::{lifecycle::LocalIdentityContext, trust::store::has_more_than_bindings},
  node::{EventHub, MemberRevisionSignal},
  protocol::feature::DATA_MESSAGES,
  runtime::RuntimeClient,
  session::stream::SessionTable,
  storage::MetadataStore,
  sync_common::{
    DETECTION_CADENCE_TICKS, alive_peers, decode_plain_sync_envelope, delivered_within_bound,
    drain_body, encode_sync_envelope, rotation_window, send_payload,
  },
};

/// The canonical protocol tag of the reconciliation stream.
pub(crate) const RECONCILE_PROTOCOL: &str = "radiata.woooo.tech/protocols/v1/reconcile";

/// The wire schema of one reconciliation frame: one encoded
/// [`super::wire::Message`] per body.
pub(crate) const RECONCILE_SCHEMA: &str = "radiata.woooo.tech/schemas/v1/reconcile";

/// The peers one tick drives with a cadence ROOT exchange: the bounded
/// fair window over the alive set, the only steady traffic the plane has.
/// ROOT bodies are tens of bytes, so the bound is a per-tick dispatch
/// discipline. The sync-budget harness reads it, so the modeled rotation
/// is the deployed one.
pub(crate) const ROOT_EXCHANGE_WINDOW: usize = 2;

/// The per-lane row sets of one scan pass.
type LaneScan = Vec<(LaneId, LaneRows)>;

/// One node-wide set of unresolved deliveries, never inferred from a
/// peer's fingerprint. Rows already include their exact identity.
type RepairIndex = BTreeMap<LaneId, BTreeSet<(Vec<u8>, Vec<u8>)>>;

/// The messages one pass step produced, each addressed to the peer it
/// goes to.
type Outbound = Vec<(NodeId, Message)>;

/// One peer's plane state: one engine per active lane, the cadence
/// counter, the session's link profile, and the bounded hint-retry slot.
/// An unprimed entry holds no rows (an inbound frame created it before
/// the driver saw the session); the next tick primes it and opens with a
/// root exchange.
struct PeerState {
  engines: BTreeMap<LaneId, Engine>,
  primed: bool,
  ticks_since_exchange: u32,
  profile: LinkProfile,
  hint_retry: Option<PendingHint>,
}

impl PeerState {
  fn fresh() -> Self {
    Self {
      engines: BTreeMap::new(),
      primed: false,
      ticks_since_exchange: 0,
      profile: LinkProfile::default(),
      hint_retry: None,
    }
  }

  /// The peer's engine of one lane, created empty on first touch.
  fn engine(&mut self, lane: LaneId) -> &mut Engine {
    self
      .engines
      .entry(lane)
      .or_insert_with(|| Engine::new(lane))
  }
}

/// One undelivered hint awaiting its backoff on a weak link: the
/// message, the remaining retry budget, and the tick it may re-send at.
/// The slot arms once: a session already holding a retry keeps its
/// remaining attempts (a later undelivered hint leaves the slot
/// untouched),
/// a recovered link drops its pending hint, and the budget's
/// exhaustion drops it (the detection cadence is the backstop, and
/// hints are advisory by contract).
struct PendingHint {
  message: Message,
  attempts_left: u8,
  resume_at_tick: u64,
}

/// The hint-retry budget on a weak link: four attempts with a doubling
/// backoff (1, 2, 4, 8 ticks), after which the cadence ROOT exchange
/// absorbs the loss: the hint is a summary, and its information never
/// expires, only its urgency does.
const HINT_RETRY_MAX: u8 = 4;

/// One session's link profile: the EWMA admission-ack latency (the
/// session's observable round trip) and the EWMA dispatch-loss rate,
/// observed on every message the plane sends the peer. The knobs the
/// profile drives are deliberately exactly three, all on the summary
/// side of the plane: the cadence multiplier, the hint retry budget,
/// and the eager-delta toggle. The payload path is never a knob: rows
/// cross a session only under receiver-evidenced lack, whatever the
/// link quality.
///
/// # The knob curve
///
/// The profile's weakness signal is one boolean with the thresholds
/// below; a session is **weak** when the loss EWMA is at least 10% or
/// the RTT EWMA is at least 1.5 s (a loopback or LAN session sits four
/// orders of magnitude below both; a WAN session under churn crosses
/// them), and healthy otherwise (including a fresh session with no
/// samples yet: knobs default open so a quiet but healthy link pays no
/// premium). The curve is a deliberate step: two bands cover the two
/// failure shapes in play (ack-starved saturation and lossy long links),
/// and every extra band is another threshold to calibrate against the
/// same evidence. The steps:
///
/// | knob | healthy | weak |
/// | --- | --- | --- |
/// | cadence multiplier | 1x (32 ticks) | 4x (8 ticks) |
/// | hint redundancy | one send, no retry | bounded backoff retry ([`HINT_RETRY_MAX`]) |
/// | eager-delta | on | off (a lost 4 KiB piggyback buys nothing) |
#[derive(Default)]
struct LinkProfile {
  /// The EWMA admission latency in milliseconds; `None` until the
  /// first delivered sample.
  rtt_ewma_ms: Option<f64>,
  /// The EWMA dispatch-loss rate in `[0, 1]` (1 = everything undelivered).
  loss_ewma: f64,
}

/// The RTT EWMA weight: one sample moves a quarter of the distance, so
/// the profile follows a real degradation within a few messages without
/// tracking single-message jitter.
const RTT_EWMA_ALPHA: f64 = 0.25;
/// The loss EWMA weight: slower than the RTT weight so a burst of drops
/// in one busy tick does not flap the knobs.
const LOSS_EWMA_ALPHA: f64 = 0.125;
/// The weakness thresholds: a loss EWMA at or above 10%, or an RTT EWMA
/// at or above 1.5 s.
const WEAK_LOSS: f64 = 0.10;
const WEAK_RTT_MS: f64 = 1_500.0;

impl LinkProfile {
  /// Records one dispatched message's outcome: `Some(latency)` for a
  /// message the peer admitted, `None` for a dispatch failure or an
  /// admission-ack timeout.
  fn observe(&mut self, delivered: Option<Duration>) {
    match delivered {
      Some(elapsed) => {
        let sample = elapsed.as_secs_f64() * 1_000.0;
        self.rtt_ewma_ms = Some(match self.rtt_ewma_ms {
          Some(ewma) => ewma + RTT_EWMA_ALPHA * (sample - ewma),
          None => sample,
        });
        self.loss_ewma *= 1.0 - LOSS_EWMA_ALPHA;
      }
      None => self.loss_ewma += LOSS_EWMA_ALPHA * (1.0 - self.loss_ewma),
    }
  }

  /// The weakness verdict (see the knob-curve table).
  fn weak(&self) -> bool {
    self.loss_ewma >= WEAK_LOSS || self.rtt_ewma_ms.is_some_and(|ms| ms >= WEAK_RTT_MS)
  }

  /// The cadence divisor: weak links exchange ROOTs four times as
  /// often, so a lost change heals in a quarter of the quiet window.
  fn cadence_divisor(&self) -> u32 {
    if self.weak() { 4 } else { 1 }
  }

  /// The eager-delta toggle: off on weak links.
  fn eager_delta(&self) -> bool {
    !self.weak()
  }
}

/// The driver-owned plane state behind one mutex: the per-peer engines
/// plus the rescan epoch, the cadence rotation point, and the
/// forced-rescan lanes.
struct PlaneState {
  peers: BTreeMap<NodeId, PeerState>,
  /// The register epoch at the driver's last namespace-dirty query: the
  /// watermark the incremental scan consumes dirty namespaces against.
  install_epoch: u64,
  /// The rotation continuation point for the cadence window.
  rotation: Option<NodeId>,
  /// Confirm inbound changes and retry failed scans even without a write.
  force_rescan: BTreeSet<LaneId>,
  repair_pending: RepairIndex,
  /// The per-lane pull serialization: hints held while any engine of
  /// the lane has an open round (their rows applied, their ranges
  /// waiting), and root-exchange drives (the prime and the cadence
  /// re-drive are initiations too) held under the same rule. One node
  /// never runs two negotiations of one lane at once, so two parallel
  /// answerers can never race the same rows onto the wire twice: the
  /// payload-once discipline of the proposal's section 8, one round per node
  /// per lane. Responses are never
  /// held (a peer's initiation must always answer, or two nodes holding
  /// each other's hints would deadlock).
  held_hints: BTreeMap<LaneId, VecDeque<(NodeId, Vec<wire::RangeFingerprint>)>>,
  /// Root-exchange drives waiting out their lane's open round: the
  /// prime's and the cadence's initiations, re-driven at the release
  /// point when the lane goes quiet (a fresh whole-lane claim then
  /// replaces the stale one the wait would have acted on).
  held_roots: BTreeMap<LaneId, VecDeque<NodeId>>,
  /// The monotonic tick counter (the hint-retry backoff clock).
  tick_count: u64,
}

/// The single tick driver's in-flight work. New deliveries mark the
/// shared set independently, even for a lane already being scanned. On
/// error or cancellation, merge unfinished work back without overwriting
/// those marks. No state lock is held across a store await.
struct ScanPlan<'a> {
  shared: &'a PlaneShared,
  epoch: u64,
  lanes: BTreeSet<LaneId>,
}

impl Drop for ScanPlan<'_> {
  fn drop(&mut self) {
    if !self.lanes.is_empty()
      && let Ok(mut plane) = self.shared.lock()
    {
      plane.force_rescan.append(&mut self.lanes);
    }
  }
}

/// The per-lane hold on held hints: one round's worth of concurrent
/// notices, the same discipline as the engine's pending set. The
/// sync-budget harness reads it, so the modeled hold is the deployed
/// one.
pub(crate) const HELD_HINTS_PER_LANE: usize = 8;

impl PlaneState {
  /// Whether any engine of one lane has an open round, optionally
  /// excluding one session's engine (a message from that session walks
  /// the engine's own `pending_hints` discipline; the node-level hold
  /// serializes on a different session's round).
  fn lane_in_round(&self, lane: LaneId, except: Option<&NodeId>) -> bool {
    self.peers.iter().any(|(peer, state)| {
      Some(peer) != except && state.engines.get(&lane).is_some_and(|e| e.round_open())
    })
  }

  /// A busy lane always defers another session's initiation. When the
  /// hold is full, the next cadence replaces the dropped drive.
  fn defer_root_exchange(&mut self, lane: LaneId, peer: &NodeId) -> bool {
    if !self.lane_in_round(lane, Some(peer)) {
      return false;
    }
    let held = self.held_roots.entry(lane).or_default();
    if held.len() < HELD_HINTS_PER_LANE && !held.contains(peer) {
      held.push_back(peer.clone());
    }
    true
  }

  /// Release hints before ROOT drives. Each drive may open a new round;
  /// leave the rest queued until that round settles.
  fn release_held_hints(&mut self) -> Outbound {
    let mut outbound = Vec::new();
    for lane in LaneId::all() {
      if !self.held_hints.contains_key(&lane) && !self.held_roots.contains_key(&lane) {
        continue;
      }
      while !self.lane_in_round(lane, None) {
        let (peer, drive) = if let Some((peer, ranges)) =
          self.held_hints.get_mut(&lane).and_then(VecDeque::pop_front)
        {
          (
            peer,
            Drive::Message(Message::Hint {
              lane,
              ranges,
              rows: Vec::new(),
            }),
          )
        } else if let Some(peer) = self.held_roots.get_mut(&lane).and_then(VecDeque::pop_front) {
          (peer, Drive::RootExchange)
        } else {
          break;
        };
        let Some(state) = self.peers.get_mut(&peer) else {
          continue;
        };
        let root = matches!(drive, Drive::RootExchange);
        let engine = state.engine(lane);
        match engine.drive(drive) {
          Ok(messages) => {
            if root && engine.peer_agrees() {
              lane.policy().pass_settled(&peer);
            }
            outbound.extend(messages.into_iter().map(|message| (peer.clone(), message)));
          }
          Err(error) => {
            tracing::debug!(lane = ?lane, kind = ?error.kind(), "reconcile held drive failed");
          }
        }
      }
    }
    self.held_hints.retain(|_, held| !held.is_empty());
    self.held_roots.retain(|_, held| !held.is_empty());
    outbound
  }
}

/// The plane's shared state: the per-peer engines plus the node-scoped
/// collaborators the lane apply paths run against. Both the consumer
/// (inbound frames) and the driver (the tick) go through the state
/// mutex; store-touching apply work always runs outside it.
pub(crate) struct PlaneShared {
  // Held weakly so the registry shared with a live node handle never
  // pins the node's metadata store after shutdown (the same rule the
  // membership sync consumer follows); a frame or tick arriving after
  // the runtime dropped is rejected as shutting down.
  context: Weak<LocalIdentityContext>,
  entropy: Arc<dyn Entropy>,
  events: Arc<EventHub>,
  revision: MemberRevisionSignal,
  sessions: SessionTable,
  /// Inbound resource commits use the same expiry window as the sweep.
  resource_removal_retention: Duration,
  state: Mutex<PlaneState>,
}

impl PlaneShared {
  /// Locks the plane state; poisoning only follows a panic inside a
  /// drive, which is a bug, not an input condition.
  fn lock(&self) -> Result<MutexGuard<'_, PlaneState>> {
    self
      .state
      .lock()
      .map_err(|_| Error::internal("reconcile plane"))
  }

  /// Upgrades the identity context: `None` means the runtime dropped
  /// while a frame or tick was still in flight.
  fn context(&self) -> Result<Arc<LocalIdentityContext>> {
    self
      .context
      .upgrade()
      .ok_or_else(|| Error::shutting_down("reconcile plane"))
  }
}

/// The node-scoped reconciliation plane: register the consumer, drive
/// the tick. Cheap to clone (one `Arc`).
#[derive(Clone)]
pub(crate) struct ReconcilePlane {
  shared: Arc<PlaneShared>,
}

impl ReconcilePlane {
  pub(crate) fn new(
    context: Arc<LocalIdentityContext>, entropy: Arc<dyn Entropy>, events: Arc<EventHub>,
    revision: MemberRevisionSignal, sessions: SessionTable, resource_removal_retention: Duration,
  ) -> Self {
    Self {
      shared: Arc::new(PlaneShared {
        context: Arc::downgrade(&context),
        entropy,
        events,
        revision,
        sessions,
        resource_removal_retention,
        state: Mutex::new(PlaneState {
          peers: BTreeMap::new(),
          install_epoch: 0,
          rotation: None,
          force_rescan: BTreeSet::new(),
          repair_pending: RepairIndex::new(),
          tick_count: 0,
          held_hints: BTreeMap::new(),
          held_roots: BTreeMap::new(),
        }),
      }),
    }
  }

  pub(crate) fn shared(&self) -> Arc<PlaneShared> {
    Arc::clone(&self.shared)
  }

  /// The protocol definition that gates the reconciliation stream on
  /// authenticated sessions: owned by the data-messages feature both
  /// sides select.
  pub(crate) fn protocol_definition() -> Result<ProtocolDefinition> {
    Ok(ProtocolDefinition::new(
      ProtocolTag::parse(RECONCILE_PROTOCOL)?,
      FeatureTag::parse(DATA_MESSAGES)?,
    ))
  }

  /// One anti-entropy tick of the plane: prime fresh peers (full row
  /// set plus a root exchange), rescan the lane namespaces on every
  /// register-epoch advance and drive local changes, exchange ROOTs
  /// with the cadence window, and drain every engine's backlog. The
  /// epoch pass retries deferred deliveries outside the lock.
  pub(crate) async fn tick(&self, runtime: &RuntimeClient) -> Result<()> {
    let context = self.shared.context()?;
    // A detached write can land after a scan consumes its dirty mark.
    // Reopen fences that write and rebuilds every peer index from scratch.
    context.require_unblocked()?;
    let store = context.store();
    let Some(peers) = self.live_peers(store).await? else {
      return Ok(());
    };
    let mut plan = self.scan_plan(store, &peers)?;
    let rows: LaneScan = if plan.lanes.is_empty() {
      Vec::new()
    } else {
      scan_lanes(store, &plan.lanes).await?
    };
    context.require_unblocked()?;
    let mut outbound: Outbound = Vec::new();
    let repair: BTreeMap<LaneId, LaneRows>;
    let retries;
    {
      let mut guard = self.shared.lock()?;
      // One state borrow for the whole pass: the lock is never released
      // between the phases below, so no inbound frame observes a
      // half-applied tick.
      let plane = &mut *guard;
      if !plan.lanes.is_empty() {
        plane.install_epoch = plan.epoch;
      }
      // Keep the originals until apply finishes, including on cancellation.
      repair = plane
        .repair_pending
        .iter()
        .filter(|(lane, _)| plan.lanes.contains(lane))
        .map(|(lane, pending)| (*lane, pending.iter().cloned().collect()))
        .collect();
      outbound.extend(drive_peers(plane, &peers, &rows, &repair));
      outbound.extend(cadence_window(plane));
      // Rounds the cadence closed release their held hints and root
      // re-drives too.
      outbound.extend(plane.release_held_hints());
      outbound.extend(drain_engines(&mut plane.peers, &peers));
      let tick_now = plane.tick_count;
      retries = retry_hints(&mut plane.peers, tick_now);
    }
    // Only the asynchronous repairs remain unconfirmed. Keep them armed
    // until each succeeds, even if the tick is cancelled during apply.
    plan.lanes = repair.keys().copied().collect();
    let result = self.apply_repair(runtime, &repair, &mut plan).await;
    if let Err(blocked) = context.require_unblocked() {
      return result.and(Err(blocked));
    }
    for (peer, message) in outbound {
      send_message(&self.shared, runtime, &peer, message, Dispatch::Initial);
    }
    for (peer, message) in retries {
      send_message(&self.shared, runtime, &peer, message, Dispatch::Retry);
    }
    result
  }

  /// The tick's gate: the quiescence probe the membership tick shares
  /// (before any member is admitted the node's store writes are
  /// quiescent, keeping the admission commit sequence deterministic for
  /// fault-injecting providers) and the alive set this tick drives.
  /// `None` means the tick has nothing to do: either the probe has not
  /// cleared, or no session is live, and with nothing deliverable the
  /// per-peer engines are dropped so a returning peer is caught up in
  /// full, including everything written while it was unreachable.
  async fn live_peers(&self, store: &MetadataStore) -> Result<Option<Vec<NodeId>>> {
    if !has_more_than_bindings(store, 1).await? && self.shared.lock()?.repair_pending.is_empty() {
      return Ok(None);
    }
    let peers = alive_peers(&self.shared.sessions)?;
    if peers.is_empty() {
      let mut guard = self.shared.lock()?;
      guard.peers.clear();
      guard.rotation = None;
      if guard.repair_pending.is_empty() {
        return Ok(None);
      }
    }
    Ok(Some(peers))
  }

  /// The scan plan: which lanes this tick rescans. Fresh peers need the
  /// full set (the prime fill), a forced lane needs itself (an apply
  /// fault retries its repair), and everything else is
  /// namespace-granular: the store reports the families written past
  /// the plane's watermark. The same pass retires peers no live session
  /// carries any more and advances the tick clock.
  fn scan_plan(&self, store: &MetadataStore, peers: &[NodeId]) -> Result<ScanPlan<'_>> {
    let mut guard = self.shared.lock()?;
    // One set-membership test per live peer keeps the retain linear at
    // connection-degree scale.
    let alive: BTreeSet<&NodeId> = peers.iter().collect();
    guard.peers.retain(|peer, _| alive.contains(peer));
    guard.tick_count = guard.tick_count.saturating_add(1);
    let has_unprimed = peers
      .iter()
      .any(|peer| guard.peers.get(peer).is_none_or(|state| !state.primed));
    let changes = store.dirty_namespaces_since(guard.install_epoch);
    let mut lanes = mem::take(&mut guard.force_rescan);
    if has_unprimed {
      lanes.extend(LaneId::all());
    } else {
      lanes.extend(changes.namespaces.iter().filter_map(lane_of_namespace));
      // Both membership projections read the checkpoint and its covered
      // leave set. A sweep can expose a surviving row with another key
      // without changing that row's own namespace.
      if lanes.contains(&LaneId::Tombstones) {
        lanes.extend([LaneId::Trust, LaneId::Descriptors]);
      }
      if changes.epoch != guard.install_epoch {
        lanes.extend(guard.repair_pending.keys());
      }
    }
    Ok(ScanPlan {
      shared: &self.shared,
      epoch: changes.epoch,
      lanes,
    })
  }

  /// A failed or cancelled apply leaves the pending rows and forced scan
  /// intact. A missing dependency waits for the next register change.
  async fn apply_repair(
    &self, runtime: &RuntimeClient, repair: &BTreeMap<LaneId, LaneRows>, plan: &mut ScanPlan<'_>,
  ) -> Result<()> {
    let mut first_error = None;
    for (lane, lane_rows) in repair {
      tracing::debug!(lane = ?lane, rows = lane_rows.len(), "reconcile derived-view repair");
      match apply_rows(&self.shared, lane, lane_rows, None, Some(runtime)).await {
        Err(error) => {
          tracing::warn!(lane = ?lane, kind = ?error.kind(), "reconcile repair failed");
          first_error.get_or_insert(error);
        }
        Ok(outcome) => {
          let deferred: BTreeSet<_> = outcome.deferred.into_iter().collect();
          let mut state = self.shared.lock()?;
          if !outcome.refused.is_empty() {
            state.force_rescan.insert(*lane);
          }
          if let Some(pending) = state.repair_pending.get_mut(lane) {
            for row in lane_rows {
              if !deferred.contains(row) {
                pending.remove(row);
              }
            }
            if pending.is_empty() {
              state.repair_pending.remove(lane);
            }
          }
          plan.lanes.remove(lane);
        }
      }
    }
    first_error.map_or(Ok(()), Err)
  }

  /// Delivers one decoded inbound message from `source`: drives the
  /// sender's engine, applies carried rows through the lane's merge
  /// semantics, fans the rows out to the sibling sessions' engines, and
  /// sends the results (responses to the source, hints to the
  /// siblings). The phases stay separate: row extraction, the receive
  /// filter, the apply boundary, the message rewrite, the negotiation
  /// drive, the sibling fan-out, and the dispatch.
  pub(crate) async fn deliver(
    &self, runtime: &RuntimeClient, source: &NodeId, message: Message,
  ) -> Result<()> {
    let context = self.shared.context()?;
    context.require_unblocked()?;
    let lane = message.lane();
    let mut message = message;
    let mut rows = carried_rows(&message);
    let carried = rows.len();
    self.receive_filter(&lane, &mut rows).await?;
    self
      .apply_received(&lane, source, runtime, &mut rows)
      .await?;
    context.require_unblocked()?;
    if rows.len() != carried {
      message = retain_rows(message, &rows);
    }
    let Some(outbound) = self.negotiate(&lane, source, message, &rows)? else {
      return Ok(());
    };
    for (peer, message) in outbound {
      send_message(&self.shared, runtime, &peer, message, Dispatch::Initial);
    }
    Ok(())
  }

  /// Exclude already collected membership evidence before apply. Resource
  /// removals depend on key presence and are judged at the write snapshot.
  async fn receive_filter(&self, lane: &LaneId, rows: &mut LaneRows) -> Result<()> {
    if rows.is_empty() {
      return Ok(());
    }
    let context = self.shared.context()?;
    lane.policy().receive(context.store(), rows).await
  }

  /// The apply-boundary phase: the store decides before any engine
  /// does. Rows apply through the lane's merge semantics FIRST, and the
  /// rows the lane deterministically refused never reach the derived
  /// view.
  /// Without this gate a refused row (a stale descriptor revision, a
  /// conflicting binding) enters the engine anyway, the epoch
  /// pass prunes it as superseded, the prune's hint re-announces the
  /// change, and the peers that still list the row re-deliver it: an
  /// unbounded re-negotiation loop between the refusing node and every
  /// fingerprint it exchanges (the leave/restart livelock: one starved
  /// core never drains it and the data plane starves).
  async fn apply_received(
    &self, lane: &LaneId, source: &NodeId, runtime: &RuntimeClient, rows: &mut LaneRows,
  ) -> Result<()> {
    if rows.is_empty() {
      return Ok(());
    }
    let outcome = match apply_rows(&self.shared, lane, rows, Some(source), Some(runtime)).await {
      Ok(outcome) => outcome,
      Err(error)
        if lane.policy().retry_failed_delivery()
          && !self.shared.context()?.store().is_blocked()? =>
      {
        tracing::warn!(lane = ?lane, kind = ?error.kind(), "deferring failed delivery");
        LaneOutcome {
          deferred: mem::take(rows),
          ..LaneOutcome::default()
        }
      }
      Err(error) => return Err(error),
    };
    rows.retain(|row| !outcome.refused.contains(row));
    if !outcome.deferred.is_empty() {
      let mut state = self.shared.lock()?;
      state.force_rescan.insert(*lane);
      let pending = state.repair_pending.entry(*lane).or_default();
      // Bound retained work to one full row batch. Overflow remains absent
      // from the fingerprint and can be requested again over the wire.
      let mut overflow = BTreeSet::new();
      for row in outcome.deferred {
        if pending.len() < wire::MAX_ROWS_PER_MESSAGE {
          pending.insert(row);
        } else if !pending.contains(&row) {
          overflow.insert(row);
        }
      }
      drop(state);
      if !overflow.is_empty() {
        rows.retain(|row| !overflow.contains(row));
      }
    }
    Ok(())
  }

  /// The negotiation-drive phase, under one state borrow: the inbound
  /// root's staleness drop, the per-lane pull serialization (hold), the
  /// source engine's drive, and the release of whatever the delivery
  /// just closed. `None` means the message dropped (a stale root's
  /// claim is re-issued by the next exchange) and the delivery ends.
  fn negotiate(
    &self, lane: &LaneId, source: &NodeId, message: Message, rows: &LaneRows,
  ) -> Result<Option<Outbound>> {
    let mut outbound: Outbound = Vec::new();
    let mut guard = self.shared.lock()?;
    // An inbound root whose lane still negotiates elsewhere at this
    // node drops: its whole-lane claim is a then-snapshot, and
    // initiating from a stale claim re-delivers what the open round
    // is already bringing over the same edge. Roots are cheap and
    // cadence-refreshed, so the drop costs one quiet window of
    // peer-view latency, never correctness: the fresh claim comes
    // back with the next exchange. A root from the round's own
    // session still processes (the engine suppresses its initiation
    // against its own open round; its agreement close must run).
    if matches!(message, Message::Root { .. }) && guard.lane_in_round(*lane, Some(source)) {
      return Ok(None);
    }
    // The per-lane pull serialization: a hint arriving while a
    // *different* session's engine of the lane still negotiates
    // holds its ranges (the piggyback rows below still apply, since
    // payload is never held) and releases when the lane goes quiet,
    // where a fingerprint comparison usually resolves it to silence.
    // A hint from the round's own session walks the engine's pending
    // set instead (its own discipline). Responses are never held: a
    // peer's initiation must always answer, or two nodes holding
    // each other's hints would deadlock.
    if let Message::Hint { ranges, .. } = &message
      && guard.lane_in_round(*lane, Some(source))
    {
      // Overflow drops only the advisory ranges, never the lane gate.
      let held = guard.held_hints.entry(*lane).or_default();
      if held.len() < HELD_HINTS_PER_LANE {
        held.push_back((source.clone(), ranges.clone()));
      }
      // The piggyback rows still enter the source engine: payload is
      // never held, only the negotiation candidacy, and without
      // eager candidacy (a receive path is not the originator's
      // local write; its rows never ride a later piggyback).
      let engine = guard
        .peers
        .entry(source.clone())
        .or_insert_with(PeerState::fresh)
        .engine(*lane);
      for (key, content) in rows {
        if let Err(error) = engine.insert_row_quiet(key, content) {
          tracing::debug!(kind = ?error.kind(), "reconcile held-hint row skipped");
        }
      }
    } else {
      let engine = guard
        .peers
        .entry(source.clone())
        .or_insert_with(PeerState::fresh)
        .engine(*lane);
      // A drive failure is diagnostics, like every other drive site:
      // the messages accumulated so far still send, and the cadence
      // (or the bounded hint retry) re-negotiates what this drive
      // dropped. Failing the delivery here would discard them.
      match engine.drive(Drive::Message(message)) {
        Ok(messages) => {
          outbound.extend(
            messages
              .into_iter()
              .map(|message| (source.clone(), message)),
          );
        }
        Err(error) => {
          tracing::debug!(lane = ?lane, kind = ?error.kind(), "reconcile inbound drive failed");
        }
      }
    }
    // Publish the completed pull to siblings under the same lock before
    // any held hint can compare against their fingerprints.
    // Suppress repeat transfers from the source, but never advertise
    // evidence awaiting a local binding to a sibling.
    if let Some(pending) = guard.repair_pending.get(lane) {
      let confirmed = rows
        .iter()
        .filter(|row| !pending.contains(*row))
        .cloned()
        .collect();
      outbound.extend(Self::fan_out(&mut guard, lane, source, &confirmed));
    } else {
      outbound.extend(Self::fan_out(&mut guard, lane, source, rows));
    }
    outbound.extend(guard.release_held_hints());
    Ok(Some(outbound))
  }

  /// The sibling fan-out phase: update existing engines even before
  /// prime, but only drive primed peers. Unconfirmed rows never propagate.
  fn fan_out(guard: &mut PlaneState, lane: &LaneId, source: &NodeId, rows: &LaneRows) -> Outbound {
    let mut outbound: Outbound = Vec::new();
    if rows.is_empty() {
      return outbound;
    }
    // Arm confirmation under the last engine mutation's lock. A tick
    // between store apply and fan-out cannot spend this delivery's mark
    // before the rows are visible, even if the lane was already forced.
    guard.force_rescan.insert(*lane);
    for (peer, state) in guard.peers.iter_mut() {
      if peer == source {
        continue;
      }
      // A held hint already created its lane engine. It must see these
      // rows on release, even if the session's first tick is still due.
      let primed = state.primed;
      if !primed && !state.engines.contains_key(lane) {
        continue;
      }
      let engine = state.engine(*lane);
      for (key, content) in rows {
        if let Err(error) = engine.insert_row_quiet(key, content) {
          tracing::debug!(kind = ?error.kind(), "reconcile fan-out row skipped");
        }
      }
      if !primed {
        continue;
      }
      match engine.drive(Drive::LocalChange) {
        Ok(messages) => {
          outbound.extend(messages.into_iter().map(|message| (peer.clone(), message)));
        }
        Err(error) => {
          tracing::debug!(kind = ?error.kind(), "reconcile fan-out drive failed");
        }
      }
    }
    outbound
  }
}

/// The rows one inbound message carries, in wire order.
fn carried_rows(message: &Message) -> LaneRows {
  match message {
    Message::Rows { rows, .. } | Message::Hint { rows, .. } => rows
      .iter()
      .map(|row| (row.key.clone(), row.content.clone()))
      .collect(),
    _ => Vec::new(),
  }
}

/// Rewrites one inbound message to carry only the rows that survived the
/// receive filter and the apply boundary: driving the original body
/// would re-admit exactly what was refused (the engine applies
/// piggybacked and carried rows alike before any comparison).
fn retain_rows(message: Message, rows: &LaneRows) -> Message {
  let retained_rows = rows
    .iter()
    .map(|(key, content)| wire::Row {
      key: key.clone(),
      content: content.clone(),
    })
    .collect();
  match message {
    Message::Rows { lane, .. } => Message::Rows {
      lane,
      rows: retained_rows,
    },
    Message::Hint { lane, ranges, .. } => Message::Hint {
      lane,
      ranges,
      rows: retained_rows,
    },
    other => other,
  }
}

/// Project the exact scan into every peer before driving any changes.
/// In particular, a fresh ROOT must not advertise a superseded removal.
fn drive_peers(
  plane: &mut PlaneState, peers: &[NodeId], rows: &LaneScan, repair: &BTreeMap<LaneId, LaneRows>,
) -> Outbound {
  let listed: Vec<_> = rows
    .iter()
    .map(|(lane, entries)| {
      entries
        .iter()
        .chain(repair.get(lane).into_iter().flatten())
        .map(|(key, content)| (key.as_slice(), content.as_slice()))
        .collect::<BTreeSet<_>>()
    })
    .collect();
  let mut outbound: Outbound = Vec::new();
  for peer in peers {
    let held_prime_lanes: Vec<LaneId> = if plane.peers.get(peer).is_some_and(|state| state.primed) {
      Vec::new()
    } else {
      LaneId::all()
        .filter(|lane| plane.defer_root_exchange(*lane, peer))
        .collect()
    };
    let state = plane
      .peers
      .entry(peer.clone())
      .or_insert_with(PeerState::fresh);
    for ((lane, lane_rows), known) in rows.iter().zip(&listed) {
      let engine = state.engine(*lane);
      let prune: LaneRows = engine
        .rows()
        .filter(|row| !known.contains(row))
        .map(|(key, content)| (key.to_vec(), content.to_vec()))
        .collect();
      for (key, content) in prune {
        if let Err(error) = engine.remove_row(&key, &content) {
          tracing::debug!(lane = ?lane, kind = ?error.kind(), "reconcile prune failed");
        }
      }
      for (key, content) in lane_rows {
        if let Err(error) = engine.insert_row(key, content) {
          tracing::debug!(
            lane = ?lane,
            kind = ?error.kind(),
            "reconcile row skipped at the local-write boundary"
          );
        }
      }
    }
    if !state.primed {
      // Session establishment: the full row set is in, the root
      // exchange opens the first negotiation, gated by the per-lane
      // serialization like every initiation.
      state.primed = true;
      state.ticks_since_exchange = 0;
      for lane in LaneId::all() {
        if held_prime_lanes.contains(&lane) {
          continue;
        }
        match state.engine(lane).drive(Drive::RootExchange) {
          Ok(messages) => {
            outbound.extend(messages.into_iter().map(|message| (peer.clone(), message)));
          }
          Err(error) => {
            tracing::debug!(lane = ?lane, kind = ?error.kind(), "reconcile prime failed");
          }
        }
      }
    } else {
      // The local-write drive over the scanned lanes: the eager
      // piggyback rides only on this path (the originator's push head)
      // and only while the session profile allows it.
      let eager = state.profile.eager_delta();
      for &(lane, _) in rows {
        let drive = if eager {
          Drive::LocalChangeEager
        } else {
          Drive::LocalChange
        };
        match state.engine(lane).drive(drive) {
          Ok(messages) => {
            outbound.extend(messages.into_iter().map(|message| (peer.clone(), message)));
          }
          Err(error) => {
            tracing::debug!(lane = ?lane, kind = ?error.kind(), "reconcile change failed");
          }
        }
      }
    }
  }
  outbound
}

/// The cadence window: a bounded fair window of the primed peers due a
/// ROOT exchange serves this tick, and each lane's initiation is gated
/// like every other: a lane still negotiating elsewhere re-drives at the
/// release point with a fresh claim. The per-session cadence divisor is
/// the weak-link knob: a lossy link exchanges roots four times as often,
/// so a lost change heals in a quarter of the quiet window. Returns the
/// outbound messages.
fn cadence_window(plane: &mut PlaneState) -> Outbound {
  let mut outbound: Outbound = Vec::new();
  let due: Vec<NodeId> = plane
    .peers
    .iter()
    .filter(|(_, state)| state.primed)
    .filter(|(_, state)| {
      let cadence = DETECTION_CADENCE_TICKS / state.profile.cadence_divisor().max(1);
      state.ticks_since_exchange >= cadence.max(1)
    })
    .map(|(peer, _)| peer.clone())
    .collect();
  for state in plane.peers.values_mut() {
    state.ticks_since_exchange = state.ticks_since_exchange.saturating_add(1);
  }
  let (window, rotation) = rotation_window(&due, plane.rotation.as_ref(), ROOT_EXCHANGE_WINDOW);
  plane.rotation = rotation.cloned();
  for peer in window.iter().copied() {
    // The cadence's per-lane gating, computed ahead of the state borrow.
    let held_cadence_lanes: Vec<LaneId> = LaneId::all()
      .filter(|lane| plane.defer_root_exchange(*lane, peer))
      .collect();
    if let Some(state) = plane.peers.get_mut(peer) {
      state.ticks_since_exchange = 0;
      for lane in LaneId::all() {
        // The cadence initiation is gated like every other: a lane
        // still negotiating elsewhere re-drives at the release point
        // with a fresh claim.
        if held_cadence_lanes.contains(&lane) {
          continue;
        }
        match state.engine(lane).drive(Drive::RootExchange) {
          Ok(messages) => {
            // The lane's quiet-pass audit hook: it fires only on observed
            // agreement (the peer's last-seen whole-lane fingerprint
            // equals ours after the exchange), so a settled-pass event
            // never means a bare dispatch.
            if state.engine(lane).peer_agrees() {
              lane.policy().pass_settled(peer);
            }
            outbound.extend(messages.into_iter().map(|message| (peer.clone(), message)));
          }
          Err(error) => {
            tracing::debug!(lane = ?lane, kind = ?error.kind(), "reconcile cadence failed");
          }
        }
      }
    }
  }
  outbound
}

/// Drains every engine's backlog behind the triggered drives: the bodies
/// the drives' own rounds did not carry leave here, so a tick never
/// leaves a pending message for the next one. Returns the outbound
/// messages.
fn drain_engines(peers: &mut BTreeMap<NodeId, PeerState>, alive: &[NodeId]) -> Outbound {
  let mut outbound: Outbound = Vec::new();
  for peer in alive {
    if let Some(state) = peers.get_mut(peer) {
      for lane in LaneId::all() {
        if let Some(engine) = state.engines.get_mut(&lane) {
          match engine.drive(Drive::Drain) {
            Ok(messages) => {
              outbound.extend(messages.into_iter().map(|message| (peer.clone(), message)));
            }
            Err(error) => {
              tracing::debug!(lane = ?lane, kind = ?error.kind(), "reconcile drain failed");
            }
          }
        }
      }
    }
  }
  outbound
}

/// The hint-retry budget: an undelivered hint on a link the profile still
/// reads as weak re-sends once its backoff expires, up to the bounded
/// attempt count, and a recovered link drops its pending hint: the
/// cadence is the backstop, and hints are advisory by contract. The slot
/// is taken out and put back while the backoff has not expired, so the
/// 2/4/8-tick legs of the schedule all fire. Returns the messages to
/// re-send.
fn retry_hints(peers: &mut BTreeMap<NodeId, PeerState>, tick_now: u64) -> Outbound {
  let mut retries: Vec<(NodeId, Message)> = Vec::new();
  for (peer, state) in peers.iter_mut() {
    let Some(pending) = state.hint_retry.take() else {
      continue;
    };
    if !state.profile.weak() || pending.attempts_left == 0 {
      continue;
    }
    if pending.resume_at_tick > tick_now {
      state.hint_retry = Some(pending);
      continue;
    }
    let backoff = 1_u64 << (HINT_RETRY_MAX - pending.attempts_left);
    state.hint_retry = Some(PendingHint {
      message: pending.message.clone(),
      attempts_left: pending.attempts_left - 1,
      resume_at_tick: tick_now.saturating_add(backoff),
    });
    retries.push((peer.clone(), pending.message));
  }
  retries
}

/// The core receiver of reconciliation streams over authenticated
/// sessions: one frame, one message, one drive.
pub(crate) struct ReconcileConsumer {
  shared: Arc<PlaneShared>,
}

impl ReconcileConsumer {
  pub(crate) fn new(shared: Arc<PlaneShared>) -> Self {
    Self { shared }
  }
}

impl Debug for ReconcileConsumer {
  fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
    formatter.write_str("ReconcileConsumer(..)")
  }
}

impl PacketConsumer for ReconcileConsumer {
  fn accept<'a>(&'a self, mut packet: IncomingStream) -> BoxFuture<'a, Result<()>> {
    Box::pin(async move {
      let source = packet.source().clone();
      let runtime = packet.reply_runtime();
      let bytes = drain_body(packet.body(), "reconcile body").await?;
      let payload = decode_plain_sync_envelope(
        &bytes,
        RECONCILE_SCHEMA,
        "reconcile frame canonical form",
        "reconcile frame schema",
      )?;
      let message = wire::decode(payload.as_ref())?;
      let plane = ReconcilePlane {
        shared: Arc::clone(&self.shared),
      };
      plane.deliver(&runtime, &source, message).await
    })
  }
}

/// The reconcile protocol tag, parsed once: the tag grammar is a pure
/// function of the constant string, so per-message re-parsing was pure
/// latency on the send path. `None` is unreachable (the constant is
/// well-formed); a failure there skips the dispatch exactly like an
/// encode failure.
fn reconcile_protocol_tag() -> Option<&'static ProtocolTag> {
  static TAG: OnceLock<Option<ProtocolTag>> = OnceLock::new();
  TAG
    .get_or_init(|| ProtocolTag::parse(RECONCILE_PROTOCOL).ok())
    .as_ref()
}

/// Only a first send may arm the retry slot. A retry can complete after
/// the tick that retired its slot, so vacancy is not authority to re-arm.
enum Dispatch {
  Initial,
  Retry,
}

/// Sends one message to one peer: encode, envelope, one bounded body on
/// the shared pump with the admission-ack discipline. A dispatch
/// failure is diagnostics only: loss heals at the next root exchange
/// (or, on a link the profile reads as weak, the bounded hint retry).
/// The dispatch outcome feeds the session's link profile: the
/// admission latency is the session's observable round trip, and an
/// undelivered dispatch is a loss sample.
fn send_message(
  shared: &Arc<PlaneShared>, runtime: &RuntimeClient, peer: &NodeId, message: Message,
  dispatch: Dispatch,
) {
  let lane = message.lane();
  let rows = match &message {
    Message::Rows { rows, .. } | Message::Hint { rows, .. } => rows.len(),
    _ => 0,
  };
  let Ok(encoded) = wire::encode(&message)
    .and_then(|body| encode_sync_envelope(RECONCILE_SCHEMA, None, ByteVec::from(body)))
  else {
    tracing::debug!(lane = ?lane, "reconcile message encode failed");
    return;
  };
  // The lane's sent-side audit hook: every row that crosses a session
  // records here, so the eager-delta piggyback counts exactly like a
  // ROWS message.
  if rows > 0 {
    lane.policy().rows_emitted(rows);
  }
  let entropy = Arc::clone(&shared.entropy);
  let Some(protocol) = reconcile_protocol_tag() else {
    tracing::debug!(lane = ?lane, "reconcile protocol tag unavailable");
    return;
  };
  let protocol = protocol.clone();
  let runtime = runtime.clone();
  let peer = peer.clone();
  let shared = Arc::clone(shared);
  let is_hint = matches!(message, Message::Hint { .. });
  let retry_message =
    (matches!(dispatch, Dispatch::Initial) && is_hint && rows == 0).then_some(message);
  let sent_at = Instant::now();
  tokio::spawn(async move {
    let delivered = match send_payload(&runtime, &entropy, &peer, &protocol, &encoded).await {
      Ok(ack) => delivered_within_bound(ack).await,
      Err(error) => {
        tracing::debug!(peer = %peer.as_str(), kind = ?error.kind(), "reconcile dispatch failed");
        false
      }
    };
    let elapsed = sent_at.elapsed();
    if !delivered {
      tracing::debug!(peer = %peer.as_str(), "reconcile message not admitted");
    }
    // The profile sample: an admission is a round-trip observation, a
    // failure is a loss observation. The retry slot takes only plain
    // hints (a piggybacked hint re-sent blind would spend the eager
    // budget on a link the profile already distrusts) and only while
    // the profile still reads weak, so the profile's knobs decide the
    // retry.
    // The budget arms once: a slot already holding a retry keeps its
    // remaining attempts, so a persistently failing session exhausts
    // the bounded budget and the detection cadence absorbs the loss.
    if let Ok(mut guard) = shared.state.lock() {
      let tick_now = guard.tick_count;
      if let Some(state) = guard.peers.get_mut(&peer) {
        state.profile.observe(delivered.then_some(elapsed));
        if !delivered
          && let Some(message) = retry_message
          && state.profile.weak()
          && state.hint_retry.is_none()
        {
          state.hint_retry = Some(PendingHint {
            message,
            attempts_left: HINT_RETRY_MAX,
            resume_at_tick: tick_now.saturating_add(1),
          });
        }
      }
    }
  });
}

/// Maps one store namespace to the lane that reconciles it: the
/// incremental scan's namespace->lane dictionary, derived from the single
/// lane<->namespace map ([`LaneId::namespaces`]). A namespace outside every
/// lane's key space maps to nothing (its writes cannot change any lane's
/// row set, so no scan is armed for them).
fn lane_of_namespace(namespace: &StoreNamespace) -> Option<LaneId> {
  let tag = namespace.as_str();
  LaneId::all().find(|lane| lane.namespaces().contains(&tag))
}

/// Scans the planned lanes' namespaces into canonical `(key, content)`
/// rows through each lane's own scan policy: the lane owns its namespaces,
/// its decode gate, and the reclaimed evidence it skips at the boundary
/// (so collected evidence never enters the derived view and never primes a
/// new peer either).
async fn scan_lanes(store: &MetadataStore, plan: &BTreeSet<LaneId>) -> Result<LaneScan> {
  let snapshot = store.snapshot().await?;
  let mut lanes = Vec::new();
  for lane in LaneId::all() {
    if !plan.contains(&lane) {
      continue;
    }
    lanes.push((lane, lane.policy().scan(snapshot.as_ref()).await?));
  }
  Ok(lanes)
}

/// Applies one message batch of rows through the lane's merge semantics.
/// `source` is the sending peer when the rows arrived on the wire (the
/// leave receipt addresses it); the derived-view repair path passes
/// `None`. The outcome excludes policy refusals and redundant resource
/// writes from engine admission. Transient deferrals (contention or a
/// missing subject binding) remain eligible for cross-lane repair.
async fn apply_rows(
  shared: &PlaneShared, lane: &LaneId, rows: &LaneRows, source: Option<&NodeId>,
  runtime: Option<&RuntimeClient>,
) -> Result<LaneOutcome> {
  let context = shared.context()?;
  let lane_context = LaneContext {
    identity: &context,
    entropy: &shared.entropy,
    events: &shared.events,
    revision: &shared.revision,
    resource_removal_retention: shared.resource_removal_retention,
  };
  lane
    .policy()
    .apply(&lane_context, rows, source, runtime, &shared.sessions)
    .await
}

#[cfg(test)]
mod tests {
  use std::{
    collections::{BTreeMap, BTreeSet},
    str,
    sync::{Arc, Mutex},
    time::{Duration, SystemTime},
  };

  use super::{super::wire::LaneId, lane_of_namespace, scan_lanes};
  use crate::{
    Endpoint, EventOptions, EventReceive, LabelSet, LabelValue, NodeId, PublicKey, ResourceChanged,
    ResourceName, ResourceOrigin, ResourceUri,
    api::SystemEntropy,
    identity::{
      leave::{is_left, sign_leave_record},
      lifecycle::LocalIdentityContext,
      records::IdentityBinding,
      testing::{
        ScriptedKeys, SequenceEntropy, fresh_reference, inject_enveloped_entry, open_context,
      },
      trust::store::{adopt_binding, trusted_bindings},
    },
    membership::{
      NodeDescriptor,
      store::{read_descriptor, store_descriptor},
      tombstone::collected_row,
    },
    node::{EventHub, MemberRevisionSignal},
    packet::RoutedAck,
    reconcile::wire::{self, Message},
    resource::{
      ResourceRecord,
      retention::{RESOURCE_REMOVAL_RETENTION, reclaimed, sweep_removed},
      store::{commit_expected_record, read_record},
    },
    routing::RouteTable,
    runtime::RuntimeClient,
    session::stream::{SessionTable, test_entry},
    storage::families::namespace,
    sync_common::{decode_plain_sync_envelope, drain_body},
    time::{HostWallClock, now_millis},
    trigger::TRIGGER_NAMESPACE,
  };

  #[test]
  fn each_reconciled_namespace_maps_back_to_its_owning_lane() {
    for lane in LaneId::all() {
      for tag in lane.namespaces() {
        let namespace = namespace(tag).unwrap();
        assert_eq!(lane_of_namespace(&namespace), Some(lane), "namespace {tag}");
      }
    }
    // A namespace outside every lane's key space arms no scan.
    let unrelated = namespace(TRIGGER_NAMESPACE).unwrap();
    assert_eq!(lane_of_namespace(&unrelated), None);
  }

  fn node(value: u64) -> NodeId {
    NodeId::parse(&format!("node-{value:021}")).unwrap()
  }

  fn key(value: u64) -> PublicKey {
    crate::identity::testing::scripted_public_key(value)
  }

  async fn context_with_bindings(bindings: &[u64]) -> Arc<LocalIdentityContext> {
    let (_, factory) = fresh_reference();
    with_bindings(&factory, bindings).await
  }

  async fn with_bindings(
    factory: &Arc<dyn crate::provider::StorageFactory>, bindings: &[u64],
  ) -> Arc<LocalIdentityContext> {
    let keys = ScriptedKeys::full_at(9_100);
    let entropy = Arc::new(SequenceEntropy::default());
    let context = Arc::new(open_context(factory, &keys, &entropy).await.unwrap());
    for value in bindings {
      adopt_binding(
        context.store(),
        entropy.as_ref(),
        &node(*value),
        &key(*value),
      )
      .await
      .unwrap();
    }
    context
  }

  /// The trust lane's row projection: the binding namespace scans into
  /// one row per binding, keyed by the node id, the append-only key
  /// space the plane reconciles.
  #[tokio::test]
  async fn the_trust_lane_scans_one_row_per_binding() {
    let context = context_with_bindings(&[101, 102]).await;
    let plan: BTreeSet<LaneId> = [LaneId::Trust].into_iter().collect();
    let lanes = scan_lanes(context.store(), &plan).await.unwrap();
    let trust = lanes
      .iter()
      .find(|(lane, _)| matches!(lane, super::super::wire::LaneId::Trust))
      .unwrap();
    assert_eq!(trust.1.len(), 2, "one row per adopted binding");
    for (row_key, _) in &trust.1 {
      let text = str::from_utf8(row_key).unwrap();
      assert!(text.starts_with("node-"), "keys are node ids: {text}");
    }
  }

  /// The resources lane trusts the authenticated session that delivered
  /// the row, exactly as the descriptors lane does: a row batch whose
  /// writer has no local descriptor applies immediately (no bounded
  /// writer wait, no per-record signature) and the register installs
  /// every row whose tuple wins.
  #[tokio::test]
  async fn the_resources_lane_applies_rows_without_a_writer_descriptor() {
    use crate::resource::ResourceRecord;

    let context = context_with_bindings(&[]).await;
    let writer = node(7);
    let mut rows = Vec::new();
    for index in 0..4_u64 {
      let name = ResourceName::parse(&format!("example.org/resources/unknown-{index}")).unwrap();
      let record = ResourceRecord::new(
        name.clone(),
        LabelValue::parse("document").unwrap(),
        ResourceUri::parse("u://unknown").unwrap(),
        LabelSet::new(),
        1_000 + index as i64,
        writer.clone(),
        0,
        false,
      )
      .unwrap();
      rows.push((name.as_str().as_bytes().to_vec(), record.encode().unwrap()));
    }
    let shared = plane_shared(&context).await;
    super::apply_rows(
      shared.as_ref(),
      &super::super::wire::LaneId::Resources,
      &rows,
      None,
      None,
    )
    .await
    .unwrap();
    // Every row installed: the session is the trust boundary, so an
    // unknown writer is no reason to skip or defer a row.
    for (row_key, _) in &rows {
      let name = ResourceName::parse(str::from_utf8(row_key).unwrap()).unwrap();
      assert!(
        read_record(context.store(), &name).await.unwrap().is_some(),
        "a row delivered over the authenticated session installs"
      );
    }
  }

  /// The poison-row contract, descriptors and trust arms: a batch
  /// carrying undecodable or key-misattributed rows applies its good
  /// rows and skips the poison with a typed reason, and a second pass
  /// over the same batch (the derived-view repair's shape) applies the
  /// same good rows again.
  #[tokio::test]
  async fn poison_rows_skip_and_good_rows_apply() {
    use super::super::wire::LaneId;

    let context = context_with_bindings(&[]).await;
    let shared = plane_shared(&context).await;

    // Descriptors: one good row, one undecodable, one misattributed key.
    let good = NodeDescriptor::new(
      node(51),
      key(51),
      vec![Endpoint::parse("wss://good:9000").unwrap()],
      1,
      1,
    );
    let good_key = node(51).as_str().as_bytes().to_vec();
    let stale_key = node(52).as_str().as_bytes().to_vec();
    let descriptor_rows = vec![
      (good_key, good.encode().unwrap()),
      (node(53).as_str().as_bytes().to_vec(), vec![0xFF, 0x00]),
      (stale_key, good.encode().unwrap()),
    ];
    super::apply_rows(
      shared.as_ref(),
      &LaneId::Descriptors,
      &descriptor_rows,
      None,
      None,
    )
    .await
    .unwrap();
    assert!(
      read_descriptor(context.store(), &node(51))
        .await
        .unwrap()
        .is_some(),
      "the good descriptor row applied"
    );
    // The repair channel's shape: the same batch applies again without
    // wedging on its poison rows.
    super::apply_rows(
      shared.as_ref(),
      &LaneId::Descriptors,
      &descriptor_rows,
      None,
      None,
    )
    .await
    .unwrap();

    // Trust: one good binding, one undecodable, one misattributed key.
    let binding = IdentityBinding::new(node(54), key(54));
    let binding_rows = vec![
      (
        node(54).as_str().as_bytes().to_vec(),
        binding.encode().unwrap(),
      ),
      (node(55).as_str().as_bytes().to_vec(), vec![0xFF, 0x00]),
      (
        node(56).as_str().as_bytes().to_vec(),
        binding.encode().unwrap(),
      ),
    ];
    super::apply_rows(shared.as_ref(), &LaneId::Trust, &binding_rows, None, None)
      .await
      .unwrap();
    super::apply_rows(shared.as_ref(), &LaneId::Trust, &binding_rows, None, None)
      .await
      .unwrap();
    let bindings = trusted_bindings(context.store()).await.unwrap();
    assert_eq!(
      bindings.get(&node(54)),
      Some(&key(54)),
      "the good binding row applied"
    );
    assert!(
      !bindings.contains_key(&node(56)),
      "the misattributed row did not adopt under a foreign key"
    );
  }

  /// A valid resource row applies without a writer descriptor even when
  /// another row in the same batch is corrupt.
  #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
  async fn poison_rows_skip_and_good_resource_rows_apply() {
    use crate::resource::ResourceRecord;

    let context = context_with_bindings(&[]).await;
    let shared = plane_shared(&context).await;
    let name = ResourceName::parse("example.org/resources/good").unwrap();
    let record = ResourceRecord::new(
      name.clone(),
      LabelValue::parse("document").unwrap(),
      ResourceUri::parse("u://good").unwrap(),
      LabelSet::new(),
      1_000,
      node(57),
      0,
      false,
    )
    .unwrap();
    let rows = vec![
      (name.as_str().as_bytes().to_vec(), record.encode().unwrap()),
      (b"example.org/resources/poison".to_vec(), vec![0xFF, 0x00]),
    ];
    super::apply_rows(
      shared.as_ref(),
      &super::super::wire::LaneId::Resources,
      &rows,
      None,
      None,
    )
    .await
    .unwrap();
    super::apply_rows(
      shared.as_ref(),
      &super::super::wire::LaneId::Resources,
      &rows,
      None,
      None,
    )
    .await
    .unwrap();
    assert!(
      read_record(context.store(), &name).await.unwrap().is_some(),
      "the good resource row applied behind the poison row"
    );
  }

  /// The poison-row contract, tombstone dispatch: undecodable
  /// leave/checkpoint rows and unknown-kind rows
  /// skip; a good signed leave row in the same batch persists; the
  /// repair shape re-applies the batch without wedging.
  #[tokio::test]
  async fn poison_rows_skip_and_good_tombstone_rows_apply() {
    let context = context_with_bindings(&[]).await;
    let shared = plane_shared(&context).await;
    // A properly signed leave for the context's own node; its binding
    // is adopted into the trusted set first, so the evidence gate
    // passes and the signature verifies.
    adopt_binding(
      context.store(),
      &SystemEntropy,
      context.identity().node(),
      context.identity().public_key(),
    )
    .await
    .unwrap();
    let record = sign_leave_record(&context, context.keys()).await.unwrap();
    let leaver = context.identity().node().clone();
    let mut key = vec![1_u8];
    key.extend_from_slice(leaver.as_str().as_bytes());
    let rows = vec![
      // Undecodable leave row.
      (vec![1_u8, 0xFF], vec![0xFF, 0x00]),
      // The good leave row.
      (key, record.encode().unwrap()),
      // Retired kind bytes and an undecodable checkpoint.
      (vec![2_u8, 0xFF], vec![0xFF, 0x00]),
      (vec![3_u8, 0xFF], vec![0xFF, 0x00]),
      (vec![4_u8], vec![0xFF, 0x00]),
      // An unknown kind byte.
      (vec![9_u8], record.encode().unwrap()),
    ];
    let apply = |rows: Vec<_>| {
      let shared = Arc::clone(&shared);
      async move {
        super::apply_rows(
          shared.as_ref(),
          &super::super::wire::LaneId::Tombstones,
          &rows,
          None,
          None,
        )
        .await
      }
    };
    apply(rows.clone()).await.unwrap();
    apply(rows).await.unwrap();
    assert!(
      is_left(context.store(), &leaver).await.unwrap(),
      "the good leave row applied behind the poison rows"
    );
  }

  #[tokio::test]
  async fn a_conflicting_binding_skips_without_wedging_the_batch() {
    let context = context_with_bindings(&[61]).await;
    let shared = plane_shared(&context).await;
    let conflicting = IdentityBinding::new(node(61), key(63));
    let good_binding = IdentityBinding::new(node(62), key(62));
    let rows = vec![
      (
        node(61).as_str().as_bytes().to_vec(),
        conflicting.encode().unwrap(),
      ),
      (
        node(62).as_str().as_bytes().to_vec(),
        good_binding.encode().unwrap(),
      ),
    ];
    super::apply_rows(
      shared.as_ref(),
      &super::super::wire::LaneId::Trust,
      &rows,
      None,
      None,
    )
    .await
    .unwrap();
    super::apply_rows(
      shared.as_ref(),
      &super::super::wire::LaneId::Trust,
      &rows,
      None,
      None,
    )
    .await
    .unwrap();
    let bindings = trusted_bindings(context.store()).await.unwrap();
    assert_eq!(bindings.get(&node(61)), Some(&key(61)));
    assert_eq!(
      bindings.get(&node(62)),
      Some(&key(62)),
      "the good binding behind the refused row still applied"
    );
  }

  /// One plane-shared fixture around a context, carrying the shipped
  /// removal-evidence window.
  async fn plane_shared(context: &Arc<LocalIdentityContext>) -> Arc<super::PlaneShared> {
    plane_shared_with_retention(context, RESOURCE_REMOVAL_RETENTION).await
  }

  /// One plane-shared fixture around a context with an explicit
  /// removal-evidence window: the reclaimed-knowledge predicate must read
  /// the caller's configured window, not the shipped default.
  async fn plane_shared_with_retention(
    context: &Arc<LocalIdentityContext>, resource_removal_retention: Duration,
  ) -> Arc<super::PlaneShared> {
    let entropy = Arc::new(SequenceEntropy::starting_at(9_000_000));
    let events = Arc::new(EventHub::new());
    let (revision_tx, _revision_rx) = tokio::sync::watch::channel(0_u64);
    let sessions: SessionTable = Arc::new(Mutex::new(BTreeMap::new()));
    super::ReconcilePlane::new(
      Arc::clone(context),
      entropy,
      events,
      MemberRevisionSignal::new(revision_tx),
      sessions,
      resource_removal_retention,
    )
    .shared()
  }

  /// A live single-peer session fixture: the session table holds one
  /// alive peer, and the runtime's packet channel drains (and acks) in
  /// the background so the plane's fire-and-forget dispatches never
  /// wedge the tick.
  fn live_peer(shared: &Arc<super::PlaneShared>) -> (NodeId, RuntimeClient) {
    let peer = node(900);
    let (entry, _rx) = test_entry(shared.entropy.as_ref());
    shared.sessions.lock().unwrap().insert(peer.clone(), entry);
    let (packet_tx, mut packet_rx) = tokio::sync::mpsc::channel(64);
    let routes: RouteTable = Arc::new(Mutex::new(BTreeMap::new()));
    let runtime =
      RuntimeClient::routing_only(packet_tx, routes, crate::NodeConfig::new().route_capacity());
    tokio::spawn(async move {
      while let Some(request) = packet_rx.recv().await {
        let _ = request.ack_notify.send(Ok(RoutedAck {
          by: NodeId::parse("node-000000000000000000090").unwrap(),
          admitted_at: SystemTime::now(),
        }));
      }
    });
    (peer, runtime)
  }

  async fn deliver_leave(
    plane: &super::ReconcilePlane, runtime: &RuntimeClient, peer: &NodeId,
    record: &crate::identity::leave::LeaveRecord,
  ) {
    plane
      .deliver(
        runtime,
        peer,
        Message::Rows {
          lane: LaneId::Tombstones,
          rows: vec![wire::Row {
            key: wire::TombstoneKind::Leave.row_key(record.node().as_str().as_bytes()),
            content: record.encode().unwrap(),
          }],
        },
      )
      .await
      .unwrap();
  }

  async fn join(server: &LocalIdentityContext, member: &LocalIdentityContext) -> bool {
    use crate::identity::{
      credential::GenerationId,
      leave::prior_removal,
      merge::{MergeId, MergeProposal, adopt_merge, commit_merge},
    };
    let prior = prior_removal(
      member.store().snapshot().await.unwrap().as_ref(),
      member.identity(),
    )
    .await
    .unwrap();
    let proposal = MergeProposal::new(
      member.identity().node().clone(),
      member.identity().public_key().clone(),
      GenerationId::generate(&SystemEntropy).unwrap(),
      MergeId::generate(&SystemEntropy).unwrap(),
    );
    let grant = commit_merge(server, server.keys(), &SystemEntropy, &proposal)
      .await
      .unwrap();
    adopt_merge(
      member,
      &SystemEntropy,
      &grant,
      server.identity().public_key(),
      prior,
    )
    .await
    .unwrap()
  }

  #[tokio::test]
  async fn a_leave_waiting_for_its_binding_survives_the_last_disconnect() {
    let server = context_with_bindings(&[101, 102]).await;
    let (_, factory) = fresh_reference();
    let member = Arc::new(
      open_context(
        &factory,
        &ScriptedKeys::full_at(200),
        &Arc::new(SequenceEntropy::starting_at(200)),
      )
      .await
      .unwrap(),
    );
    let mut pending = Vec::new();
    for (context, leaver) in [(&server, &member), (&member, &server)] {
      crate::identity::lifecycle::ensure_self_binding(context, &SystemEntropy)
        .await
        .unwrap();
      let shared = plane_shared(context).await;
      let (peer, runtime) = live_peer(&shared);
      let plane = super::ReconcilePlane { shared };
      let record = sign_leave_record(leaver, leaver.keys()).await.unwrap();
      plane.tick(&runtime).await.unwrap();
      deliver_leave(&plane, &runtime, &peer, &record).await;
      plane.tick(&runtime).await.unwrap();
      assert_eq!(
        engine_rows(&plane.shared, &peer, LaneId::Tombstones).len(),
        1
      );
      assert!(!is_left(context.store(), record.node()).await.unwrap());
      pending.push((context, record, plane, runtime));
    }
    // Each side learns the other's key through the real join transaction,
    // but neither gets another session tick before the link goes away.
    assert!(!join(&server, &member).await);
    for (context, record, plane, runtime) in pending {
      plane.shared.sessions.lock().unwrap().clear();
      plane.tick(&runtime).await.unwrap();
      assert!(is_left(context.store(), record.node()).await.unwrap());
    }
  }

  #[tokio::test]
  async fn readmission_rejects_cached_and_late_removal_without_an_empty_session_tick() {
    use crate::identity::{
      cleanup::{CleanupCheckpoint, issue_checkpoint, persist_checkpoint},
      leave::{TerminalInstall, known_leave_records, persist_leave_record, sign_removal_record},
      lifecycle::ensure_self_binding,
      sweep::{collect_checkpoint_watermark, collect_checkpoint_watermark_with_retirements},
    };
    let server = context_with_bindings(&[]).await;
    let (_, factory) = fresh_reference();
    let keys = ScriptedKeys::full_at(200);
    let entropy = Arc::new(SequenceEntropy::starting_at(200));
    let member = Arc::new(open_context(&factory, &keys, &entropy).await.unwrap());
    for context in [&member, &server] {
      ensure_self_binding(context, &SystemEntropy).await.unwrap();
    }
    let id = member.identity().node().clone();
    let peer = server.identity().node();
    assert!(!join(&server, &member).await);
    let shared = plane_shared(&member).await;
    let (other, runtime) = live_peer(&shared);
    let plane = super::ReconcilePlane { shared };
    let reconnect = || {
      let (session, _rx) = test_entry(plane.shared.entropy.as_ref());
      plane
        .shared
        .sessions
        .lock()
        .unwrap()
        .insert(peer.clone(), session);
    };
    reconnect();
    plane.tick(&runtime).await.unwrap();
    let record = sign_removal_record(&server, server.keys(), &id)
      .await
      .unwrap();
    persist_leave_record(server.store(), &SystemEntropy, &record)
      .await
      .unwrap();
    deliver_leave(&plane, &runtime, peer, &record).await;
    assert!(is_left(member.store(), &id).await.unwrap());
    assert!(plane.shared.sessions.lock().unwrap().is_empty());
    for source in [peer, &other] {
      assert_eq!(
        engine_rows(&plane.shared, source, LaneId::Tombstones).len(),
        1
      );
    }
    let watermark = issue_checkpoint(&server, &SystemEntropy).await.unwrap();
    assert_eq!(
      collect_checkpoint_watermark(server.store(), &SystemEntropy, watermark)
        .await
        .unwrap(),
      1
    );
    assert!(join(&server, &member).await);
    reconnect();
    plane.tick(&runtime).await.unwrap();
    assert!(!is_left(member.store(), &id).await.unwrap());
    assert!(engine_rows(&plane.shared, peer, LaneId::Tombstones).is_empty());
    deliver_leave(&plane, &runtime, peer, &record).await;
    assert!(plane.shared.sessions.lock().unwrap().contains_key(peer));
    assert!(engine_rows(&plane.shared, peer, LaneId::Tombstones).is_empty());
    drop(plane);
    drop(member);

    let member = open_context(&factory, &keys, &entropy).await.unwrap();
    let store = member.store();
    assert_eq!(
      persist_leave_record(store, &SystemEntropy, &record)
        .await
        .unwrap(),
      TerminalInstall::Collected
    );
    assert!(known_leave_records(store, 1).await.unwrap().is_empty());
    persist_checkpoint(
      store,
      &SystemEntropy,
      &CleanupCheckpoint::new(watermark, peer.clone()),
    )
    .await
    .unwrap();
    assert_eq!(
      collect_checkpoint_watermark_with_retirements(store, &SystemEntropy, watermark, |_| panic!(
        "readmitted member retired"
      ))
      .await
      .unwrap(),
      1
    );
    assert_eq!(
      collect_checkpoint_watermark(store, &SystemEntropy, watermark)
        .await
        .unwrap(),
      0
    );
    assert!(trusted_bindings(store).await.unwrap().contains_key(&id));
    assert!(!is_left(store, &id).await.unwrap());
  }

  /// The peer's engine row count for one lane.
  fn engine_rows(
    shared: &Arc<super::PlaneShared>, peer: &NodeId, lane: LaneId,
  ) -> Vec<(Vec<u8>, Vec<u8>)> {
    let guard = shared.state.lock().unwrap();
    guard
      .peers
      .get(peer)
      .and_then(|state| state.engines.get(&lane))
      .map(|engine| {
        engine
          .rows()
          .map(|(key, content)| (key.to_vec(), content.to_vec()))
          .collect()
      })
      .unwrap_or_default()
  }

  fn resource_hint(key: &[u8], content: &[u8]) -> Message {
    let digest = crate::reconcile::digest::item_digest(key, content).unwrap();
    Message::Hint {
      lane: LaneId::Resources,
      ranges: vec![wire::RangeFingerprint {
        start: digest,
        end: digest,
        count: 1,
        xor: digest,
      }],
      rows: Vec::new(),
    }
  }

  fn resource_done() -> Message {
    Message::Done {
      lane: LaneId::Resources,
      round_token: 0,
    }
  }

  fn negotiate_resources(
    plane: &super::ReconcilePlane, peer: u64, message: Message,
  ) -> super::Outbound {
    let rows = super::carried_rows(&message);
    plane
      .negotiate(&LaneId::Resources, &node(peer), message, &rows)
      .unwrap()
      .unwrap()
  }

  #[tokio::test]
  async fn held_hints_recheck_the_lane_and_compare_against_the_completed_pull() {
    for primed in [false, true] {
      check_held_hints_after_pull(primed).await;
    }
  }

  async fn check_held_hints_after_pull(primed: bool) {
    let context = context_with_bindings(&[101, 102]).await;
    let shared = plane_shared(&context).await;
    let plane = super::ReconcilePlane {
      shared: Arc::clone(&shared),
    };
    let lane = LaneId::Resources;
    if primed {
      for peer in 1..=3 {
        let mut state = super::PeerState::fresh();
        state.primed = true;
        shared.lock().unwrap().peers.insert(node(peer), state);
      }
    }
    let hint = resource_hint(b"key", b"value");
    let opening = negotiate_resources(&plane, 1, resource_hint(b"other", b"row"));
    assert!(matches!(opening.as_slice(), [(_, Message::Need { .. })]));
    for peer in [2, 3] {
      assert!(negotiate_resources(&plane, peer, hint.clone()).is_empty());
    }
    let release = negotiate_resources(&plane, 1, resource_done());
    assert!(
      matches!(release.as_slice(), [(peer, Message::Need { .. })] if *peer == node(2)),
      "only the first held peer may start pulling: {release:?}"
    );
    assert_eq!(shared.lock().unwrap().held_hints[&lane].len(), 1);
    let row = wire::Row {
      key: b"key".to_vec(),
      content: b"value".to_vec(),
    };
    let settled = negotiate_resources(
      &plane,
      2,
      Message::Rows {
        lane,
        rows: vec![row],
      },
    );
    assert!(
      !settled
        .iter()
        .any(|(_, message)| matches!(message, Message::Need { .. } | Message::Offer { .. })),
      "a sibling must see the completed pull even before prime (primed={primed}): {settled:?}"
    );
    if !primed {
      assert!(
        !settled
          .iter()
          .any(|(_, message)| matches!(message, Message::Hint { .. }))
      );
    }
    assert!(!shared.lock().unwrap().lane_in_round(lane, None));
    assert!(!shared.lock().unwrap().held_hints.contains_key(&lane));
    assert_eq!(engine_rows(&shared, &node(3), lane).len(), 1);
  }

  #[tokio::test]
  async fn full_hint_hold_still_applies_rows_and_answers_requests_without_opening_a_round() {
    let context = context_with_bindings(&[101, 102]).await;
    let shared = plane_shared(&context).await;
    let (_, runtime) = live_peer(&shared);
    let plane = super::ReconcilePlane {
      shared: Arc::clone(&shared),
    };
    let lane = LaneId::Resources;
    negotiate_resources(&plane, 1, resource_hint(b"other", b"row"));
    for _ in 0..super::HELD_HINTS_PER_LANE {
      negotiate_resources(&plane, 2, resource_hint(b"held", b"row"));
    }
    let name = ResourceName::parse("radiata.woooo.tech/resources/held").unwrap();
    let (key, content) = resource_row(&name, 101, now_millis(), false);
    let row = wire::Row { key, content };
    let mut overflow = resource_hint(b"missing", b"row");
    if let Message::Hint { rows, .. } = &mut overflow {
      rows.push(row.clone());
    }
    plane.deliver(&runtime, &node(3), overflow).await.unwrap();
    assert!(read_record(context.store(), &name).await.unwrap().is_some());
    let answer = negotiate_resources(
      &plane,
      3,
      Message::Need {
        lane,
        bounds: vec![wire::DigestRange {
          start: 0,
          end: u64::MAX,
        }],
      },
    );
    assert!(matches!(answer.as_slice(), [(_, Message::Rows { rows, .. })] if rows == &[row]));
    {
      let guard = shared.lock().unwrap();
      assert_eq!(guard.held_hints[&lane].len(), super::HELD_HINTS_PER_LANE);
      assert!(!guard.lane_in_round(lane, Some(&node(1))));
    }
    // Once the held work settles, a fresh notice for the dropped range
    // can immediately initiate its own pull.
    let release = negotiate_resources(&plane, 1, resource_done());
    assert!(matches!(release.as_slice(), [(peer, Message::Need { .. })] if *peer == node(2)));
    let held = wire::Row {
      key: b"held".to_vec(),
      content: b"row".to_vec(),
    };
    negotiate_resources(
      &plane,
      2,
      Message::Rows {
        lane,
        rows: vec![held],
      },
    );
    assert!(!shared.lock().unwrap().held_hints.contains_key(&lane));
    let resumed = negotiate_resources(&plane, 3, resource_hint(b"missing", b"row"));
    assert!(matches!(resumed.as_slice(), [(peer, Message::Need { .. })] if *peer == node(3)));
  }

  #[tokio::test]
  async fn cadence_reaches_the_tail_when_the_first_peers_become_due_again() {
    let context = context_with_bindings(&[]).await;
    let shared = plane_shared(&context).await;
    let mut plane = shared.lock().unwrap();
    // The first window becomes due again with one peer still unserved.
    let windows = super::DETECTION_CADENCE_TICKS as usize + 1;
    let count = windows * super::ROOT_EXCHANGE_WINDOW + 1;
    for index in 0..count {
      let mut state = super::PeerState::fresh();
      state.primed = true;
      state.ticks_since_exchange = super::DETECTION_CADENCE_TICKS;
      plane.peers.insert(node(index as u64 + 1), state);
    }
    let served: std::collections::BTreeSet<_> = (0..=windows)
      .flat_map(|_| super::cadence_window(&mut plane))
      .filter_map(|(peer, message)| matches!(message, Message::Root { .. }).then_some(peer))
      .collect();
    assert_eq!(served.len(), count);
  }

  #[tokio::test]
  async fn held_roots_are_bounded_at_prime_and_cadence_and_release_one_round_at_a_time() {
    let context = context_with_bindings(&[101, 102]).await;
    let shared = plane_shared(&context).await;
    let plane = super::ReconcilePlane {
      shared: Arc::clone(&shared),
    };
    let lane = LaneId::Resources;
    let (_, runtime) = live_peer(&shared);
    let overflow = super::HELD_HINTS_PER_LANE as u64 + 1;
    for peer in 1..=overflow {
      let (entry, _rx) = test_entry(shared.entropy.as_ref());
      shared.sessions.lock().unwrap().insert(node(peer), entry);
      // Leave a known divergence for each deferred ROOT drive.
      negotiate_resources(
        &plane,
        peer,
        Message::Root {
          lane,
          count: 1,
          xor: peer,
        },
      );
      negotiate_resources(&plane, peer, resource_done());
    }
    // The priming re-drive must still see a divergent peer root, so its
    // own round remains open through the tick's drain.
    negotiate_resources(
      &plane,
      900,
      Message::Root {
        lane,
        count: 1,
        xor: 900,
      },
    );
    plane.tick(&runtime).await.unwrap();
    {
      let mut guard = shared.lock().unwrap();
      assert_eq!(guard.held_roots[&lane].len(), super::HELD_HINTS_PER_LANE);
      guard
        .peers
        .get_mut(&node(overflow))
        .unwrap()
        .ticks_since_exchange = super::DETECTION_CADENCE_TICKS;
      let cadence = super::cadence_window(&mut guard);
      assert!(!cadence.iter().any(|(_, message)| message.lane() == lane));
      assert!(!guard.lane_in_round(lane, Some(&node(900))));
    }
    for peer in [900, 1] {
      let release = negotiate_resources(&plane, peer, resource_done());
      assert_eq!(
        release
          .iter()
          .filter(|(_, message)| matches!(message, Message::Need { .. }))
          .count(),
        1
      );
    }
  }

  /// The hint-retry budget exhausts. A weak link's pending hint
  /// spends its attempts one backoff at a time, the exhausted slot
  /// drops (the detection cadence is the backstop), and the budget
  /// never re-arms while a retry is still pending, so a persistently
  /// failing session cannot loop forever.
  #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
  async fn the_hint_retry_budget_exhausts_to_the_cadence() {
    for last_fails_late in [true, false] {
      check_retry_completion_order(last_fails_late).await;
    }
  }

  async fn check_retry_completion_order(last_fails_late: bool) {
    let context = context_with_bindings(&[101, 102]).await;
    let shared = plane_shared(&context).await;
    let peer = node(900);
    let (entry, _rx) = test_entry(shared.entropy.as_ref());
    shared.sessions.lock().unwrap().insert(peer.clone(), entry);
    let (packet_tx, mut packet_rx) = tokio::sync::mpsc::channel(8);
    let routes: RouteTable = Arc::new(Mutex::new(BTreeMap::new()));
    let runtime =
      RuntimeClient::routing_only(packet_tx, routes, crate::NodeConfig::new().route_capacity());
    let plane = super::ReconcilePlane {
      shared: Arc::clone(&shared),
    };
    {
      let mut guard = shared.state.lock().unwrap();
      // Start after prime so only the controlled hints affect the profile.
      guard.install_epoch = context.store().dirty_namespaces_since(0).epoch;
      let state = guard
        .peers
        .entry(peer.clone())
        .or_insert_with(super::PeerState::fresh);
      state.primed = true;
      // A weak link (sustained loss) with two retry attempts left.
      for _ in 0..12 {
        state.profile.observe(None);
      }
      state.hint_retry = Some(super::PendingHint {
        message: Message::Hint {
          lane: LaneId::Trust,
          ranges: Vec::new(),
          rows: Vec::new(),
        },
        attempts_left: 2,
        resume_at_tick: 1,
      });
    }
    plane.tick(&runtime).await.unwrap();
    {
      let guard = shared.state.lock().unwrap();
      let state = guard.peers.get(&peer).unwrap();
      let pending = state.hint_retry.as_ref().unwrap();
      assert_eq!(
        pending.attempts_left, 1,
        "the due retry spent one attempt and kept its remaining budget"
      );
    }
    // Dropping the admission sender fails a dispatch. Wait for its profile
    // sample so the assertion observes completion, not just submission.
    let fail = async |request| {
      let loss = shared.lock().unwrap().peers[&peer].profile.loss_ewma;
      drop(request);
      tokio::time::timeout(Duration::from_secs(5), async {
        while shared.lock().unwrap().peers[&peer].profile.loss_ewma == loss {
          tokio::task::yield_now().await;
        }
      })
      .await
      .unwrap();
    };
    let mut receive = async || {
      tokio::time::timeout(Duration::from_secs(5), packet_rx.recv())
        .await
        .unwrap()
        .unwrap()
    };
    let first = receive().await;
    // The unexpired 4-tick backoff holds the slot: ticks 2-4 neither
    // spend nor drop it, and an unexpired retry keeps its message and
    // its remaining budget until the due tick.
    plane.tick(&runtime).await.unwrap();
    plane.tick(&runtime).await.unwrap();
    plane.tick(&runtime).await.unwrap();
    {
      let guard = shared.state.lock().unwrap();
      let state = guard.peers.get(&peer).unwrap();
      let pending = state.hint_retry.as_ref().unwrap();
      assert_eq!(
        pending.attempts_left, 1,
        "the unexpired backoff kept the retry slot with its budget"
      );
    }
    // Fail one retry before the spent slot drops, the other after it.
    plane.tick(&runtime).await.unwrap();
    let last = receive().await;
    let (early, late) = if last_fails_late {
      (first, last)
    } else {
      (last, first)
    };
    fail(early).await;
    plane.tick(&runtime).await.unwrap();
    {
      let guard = shared.state.lock().unwrap();
      let state = guard.peers.get(&peer).unwrap();
      assert!(
        state.hint_retry.is_none(),
        "the exhausted retry slot dropped to the detection cadence"
      );
    }
    fail(late).await;
    assert!(
      shared.lock().unwrap().peers[&peer].hint_retry.is_none(),
      "a late retry failure must not start another budget"
    );

    // A new first send, even of the same summary, may start a new budget.
    let fresh = Message::Hint {
      lane: LaneId::Trust,
      ranges: Vec::new(),
      rows: Vec::new(),
    };
    super::send_message(&shared, &runtime, &peer, fresh, super::Dispatch::Initial);
    fail(receive().await).await;
    let guard = shared.lock().unwrap();
    let pending = guard.peers[&peer].hint_retry.as_ref().unwrap();
    assert_eq!(pending.attempts_left, super::HINT_RETRY_MAX);
    assert_eq!(pending.resume_at_tick, guard.tick_count + 1);
  }

  /// Counts the hint re-sends the recording sink holds: a bare hint
  /// is the retry slot's own dispatch, distinct from a piggybacked
  /// rows-carrying hint.
  fn hint_count(recorded: &Mutex<Vec<&'static str>>) -> usize {
    recorded
      .lock()
      .unwrap()
      .iter()
      .filter(|kind| **kind == "hint")
      .count()
  }

  /// Waits deterministically for the recording sink to hold `expected`
  /// cumulative hint re-sends and returns the count: the plane's
  /// dispatches are spawned fire-and-forget, so the tick's return does
  /// not join them, and a fixed observation window can only conflate
  /// "the send happened" with "the send was observed inside the
  /// window", so a loaded runner can read one tick's send into the next
  /// tick's observation. Waiting for the count itself makes the
  /// attribution structural: a send dispatched at tick N is observed
  /// before the
  /// test advances to tick N+1, so a slow runtime can delay an
  /// observation, it cannot misattribute it. The generous bound only
  /// fails a genuinely missing send, with everything the sink did
  /// record, and a count past `expected` fails at once: a stray send
  /// cannot hide behind the wait.
  async fn await_hint_count(recorded: &Mutex<Vec<&'static str>>, expected: usize) -> usize {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
      let count = hint_count(recorded);
      assert!(
        count <= expected,
        "the wire carried {count} hint sends where at most {expected} were expected so far: {:?}",
        *recorded.lock().unwrap(),
      );
      if count == expected {
        return count;
      }
      assert!(
        tokio::time::Instant::now() < deadline,
        "the wire held only {count} of the {expected} hint sends expected so far: {:?}",
        *recorded.lock().unwrap(),
      );
      tokio::time::sleep(Duration::from_millis(5)).await;
    }
  }

  /// Holds a modest quiet window after a tick the schedule leaves
  /// silent and asserts no hint re-send landed across it: the
  /// deterministic wait returns the moment the expected count is
  /// reached, so a stray send the last ticks spawned still needs a
  /// time-bounded negative check to be seen, and only there, where
  /// the schedule itself says the wire must stay quiet.
  async fn quiet_hint_window(recorded: &Mutex<Vec<&'static str>>, before: usize) {
    tokio::time::sleep(Duration::from_millis(100)).await;
    let after = hint_count(recorded);
    assert_eq!(
      after,
      before,
      "a tick the schedule leaves silent sent a hint: {:?}",
      *recorded.lock().unwrap(),
    );
  }

  /// The unexpired hint retry keeps its slot until the backoff
  /// expires, and the budget spends itself on the wire, asserted on the
  /// packets the runtime received. Each re-send
  /// schedules its successor one, two, four, then eight ticks out (the
  /// doubling backoff), so the wire carries the sends at ticks 4, 5, 7,
  /// and 11 while the final +8-tick leg is scheduled but never sent, the
  /// budget spent.
  #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
  async fn an_unexpired_hint_retry_keeps_its_full_backoff_schedule() {
    let context = context_with_bindings(&[101, 102]).await;
    let shared = plane_shared(&context).await;
    let peer = node(900);
    let (entry, _rx) = test_entry(shared.entropy.as_ref());
    shared.sessions.lock().unwrap().insert(peer.clone(), entry);
    // A recording sink: every dispatch decodes to its reconcile message
    // kind and is admitted, so the profile samples flow exactly as they
    // would against a live peer.
    let (packet_tx, mut packet_rx) = tokio::sync::mpsc::channel(64);
    let routes: RouteTable = Arc::new(Mutex::new(BTreeMap::new()));
    let runtime =
      RuntimeClient::routing_only(packet_tx, routes, crate::NodeConfig::new().route_capacity());
    let recorded: Arc<Mutex<Vec<&'static str>>> = Arc::new(Mutex::new(Vec::new()));
    let recorder = Arc::clone(&recorded);
    let acker = peer.clone();
    tokio::spawn(async move {
      while let Some(mut request) = packet_rx.recv().await {
        let bytes = drain_body(request.body.as_mut(), "reconcile body")
          .await
          .unwrap_or_default();
        let decoded = decode_plain_sync_envelope(
          &bytes,
          super::RECONCILE_SCHEMA,
          "reconcile frame canonical form",
          "reconcile frame schema",
        )
        .ok()
        .and_then(|payload| wire::decode(payload.as_ref()).ok());
        if let Some(message) = decoded {
          let kind = match message {
            Message::Root { .. } => "root",
            Message::Hint { rows, .. } if rows.is_empty() => "hint",
            Message::Hint { .. } => "hint-rows",
            Message::Rows { .. }
            | Message::Offer { .. }
            | Message::Need { .. }
            | Message::Done { .. } => "other",
          };
          recorder.lock().unwrap().push(kind);
        }
        let _ = request.ack_notify.send(Ok(RoutedAck {
          by: acker.clone(),
          admitted_at: SystemTime::now(),
        }));
      }
    });
    let plane = super::ReconcilePlane {
      shared: Arc::clone(&shared),
    };
    {
      let mut guard = shared.state.lock().unwrap();
      let state = guard
        .peers
        .entry(peer.clone())
        .or_insert_with(super::PeerState::fresh);
      // A weak link (sustained loss) with the full budget armed for
      // tick 4.
      for _ in 0..12 {
        state.profile.observe(None);
      }
      state.hint_retry = Some(super::PendingHint {
        message: Message::Hint {
          lane: LaneId::Trust,
          ranges: Vec::new(),
          rows: Vec::new(),
        },
        attempts_left: super::HINT_RETRY_MAX,
        resume_at_tick: 4,
      });
    }
    // Thirteen ticks: the retry becomes due at tick 4, spends the whole
    // budget by tick 11, and ticks 12-13 observe the exhausted slot.
    // Each tick's wire read waits for the schedule's cumulative send
    // count at that tick, deterministic, so a slow runner can only
    // delay a send's observation, never hand it to the next tick's
    // window, and ticks 12-13 additionally hold a quiet window: the
    // budget spent, the wire stays silent.
    let schedule: [u64; 4] = [4, 5, 7, 11];
    let mut hint_ticks: Vec<u64> = Vec::new();
    let mut resumes: Vec<(u8, u64)> = Vec::new();
    let mut settled = 0_usize;
    for tick in 1_u64..=13 {
      plane.tick(&runtime).await.unwrap();
      let expected = schedule.iter().filter(|due| **due <= tick).count();
      let count = await_hint_count(&recorded, expected).await;
      if count > settled {
        settled = count;
        hint_ticks.push(tick);
        // The slot snapshot taken after a send: the resume tick its
        // successor was scheduled at.
        let guard = shared.state.lock().unwrap();
        if let Some(pending) = guard
          .peers
          .get(&peer)
          .and_then(|state| state.hint_retry.as_ref())
        {
          resumes.push((pending.attempts_left, pending.resume_at_tick));
        }
      }
      if tick >= 12 {
        quiet_hint_window(&recorded, count).await;
      }
    }
    assert_eq!(
      hint_ticks, schedule,
      "the retry re-sent on the wire at the doubling schedule"
    );
    // The schedule's slot side, pinned at each send: the sends at ticks
    // 4, 5, 7, and 11 scheduled their successors at +1, +2, +4, and +8
    // ticks: the last leg's +8 resume is the part the spent budget
    // leaves unsent.
    assert_eq!(
      resumes,
      vec![(3, 5), (2, 7), (1, 11), (0, 19)],
      "each send scheduled its successor on the 1/2/4/8-tick backoff"
    );
    {
      let guard = shared.state.lock().unwrap();
      let state = guard.peers.get(&peer).unwrap();
      assert!(
        state.hint_retry.is_none(),
        "the exhausted retry slot dropped to the detection cadence"
      );
    }
  }

  #[tokio::test]
  async fn checkpoint_failure_preserves_forced_and_cross_lane_scan_work() {
    use crate::identity::cleanup::{CHECKPOINT_NAMESPACE, CleanupCheckpoint, checkpoint_key};

    let (reference, factory) = fresh_reference();
    let keys = ScriptedKeys::full_at(9_100);
    let entropy = Arc::new(SequenceEntropy::default());
    let context = Arc::new(open_context(&factory, &keys, &entropy).await.unwrap());
    let store = context.store();
    for value in [101, 102] {
      adopt_binding(store, entropy.as_ref(), &node(value), &key(value))
        .await
        .unwrap();
    }
    let shared = plane_shared(&context).await;
    let (peer, runtime) = live_peer(&shared);
    let plane = super::ReconcilePlane { shared };
    plane.tick(&runtime).await.unwrap();
    let (_, leaver_factory) = fresh_reference();
    let leaver = open_context(
      &leaver_factory,
      &ScriptedKeys::full_at(101),
      &Arc::new(SequenceEntropy::starting_at(100)),
    )
    .await
    .unwrap();
    let record = sign_leave_record(&leaver, leaver.keys()).await.unwrap();
    deliver_leave(&plane, &runtime, &peer, &record).await;
    plane.tick(&runtime).await.unwrap();
    assert!(plane.shared.lock().unwrap().force_rescan.is_empty());
    plane
      .shared
      .lock()
      .unwrap()
      .force_rescan
      .insert(LaneId::Resources);
    // Only the outstanding repair makes this trust change relevant to the
    // tombstone scan.
    adopt_binding(store, &SystemEntropy, record.node(), record.public_key())
      .await
      .unwrap();
    let namespace = namespace(CHECKPOINT_NAMESPACE).unwrap();
    inject_enveloped_entry(&reference, &namespace, &checkpoint_key(), vec![0xFF]);
    assert!(plane.tick(&runtime).await.is_err());
    {
      let state = plane.shared.lock().unwrap();
      assert!(state.force_rescan.contains(&LaneId::Resources));
      assert!(state.force_rescan.contains(&LaneId::Tombstones));
      assert!(state.repair_pending.contains_key(&LaneId::Tombstones));
    }
    // No new epoch, and no new delivery to schedule a retry.
    let checkpoint = CleanupCheckpoint::new(1, node(101));
    inject_enveloped_entry(
      &reference,
      &namespace,
      &checkpoint_key(),
      checkpoint.encode().unwrap(),
    );
    plane.tick(&runtime).await.unwrap();
    assert!(is_left(store, record.node()).await.unwrap());
    assert!(plane.shared.lock().unwrap().repair_pending.is_empty());
    plane.tick(&runtime).await.unwrap();
    let state = plane.shared.lock().unwrap();
    assert!(state.force_rescan.is_empty());
    assert!(state.repair_pending.is_empty());
    assert_eq!(state.install_epoch, store.register_epoch());
  }

  #[tokio::test]
  async fn a_corrupt_leave_only_excludes_its_own_member_from_the_projection() {
    use crate::identity::{
      cleanup::issue_checkpoint,
      leave::{LEAVE_NAMESPACE, leave_record_key},
    };
    let (reference, factory) = fresh_reference();
    let keys = ScriptedKeys::full_at(9_100);
    let entropy = Arc::new(SequenceEntropy::default());
    let context = open_context(&factory, &keys, &entropy).await.unwrap();
    for id in [101, 102] {
      adopt_binding(context.store(), &SystemEntropy, &node(id), &key(id))
        .await
        .unwrap();
    }
    let stamp = issue_checkpoint(&context, &SystemEntropy).await.unwrap();
    inject_enveloped_entry(
      &reference,
      &namespace(LEAVE_NAMESPACE).unwrap(),
      &leave_record_key(&node(101)),
      vec![0xFF],
    );
    let lanes = scan_lanes(context.store(), &BTreeSet::from([LaneId::Trust]))
      .await
      .unwrap();
    let rows = &lanes[0].1;
    assert_eq!(rows.len(), 1);
    assert!(crate::membership::lane::matches_member(
      &rows[0].0,
      &node(102),
      Some(stamp)
    ));
    assert!(is_left(context.store(), &node(101)).await.unwrap());
    // Conservative exclusion by key is not a valid Leave observation.
    let snapshot = context.store().snapshot().await.unwrap();
    assert!(
      crate::identity::trust::store::paged_trust(snapshot.as_ref(), None, 8)
        .await
        .is_err()
    );
  }

  #[tokio::test]
  async fn removing_a_covered_leave_reprojects_a_surviving_descriptor() {
    use crate::identity::{
      cleanup::issue_checkpoint,
      leave::{persist_leave_record, sign_removal_record},
      lifecycle::ensure_self_binding,
      sweep::collect_checkpoint_watermark,
    };
    let context = context_with_bindings(&[102]).await;
    ensure_self_binding(&context, &SystemEntropy).await.unwrap();
    let store = context.store();
    // A descriptor seen before its owner's binding may survive collection
    // of an unrelated key at the same node id.
    let id = node(101);
    let replacement = NodeDescriptor::new(id.clone(), key(103), vec![], 1, 1);
    store_descriptor(store, &SystemEntropy, &replacement)
      .await
      .unwrap();
    adopt_binding(store, &SystemEntropy, &id, &key(101))
      .await
      .unwrap();
    let leave = sign_removal_record(&context, context.keys(), &id)
      .await
      .unwrap();
    persist_leave_record(store, &SystemEntropy, &leave)
      .await
      .unwrap();
    let watermark = issue_checkpoint(&context, &SystemEntropy).await.unwrap();
    let shared = plane_shared(&context).await;
    let (peer, runtime) = live_peer(&shared);
    let plane = super::ReconcilePlane { shared };
    plane.tick(&runtime).await.unwrap();
    assert!(engine_rows(&plane.shared, &peer, LaneId::Descriptors).is_empty());
    assert_eq!(
      collect_checkpoint_watermark(store, &SystemEntropy, watermark)
        .await
        .unwrap(),
      1
    );
    assert_eq!(
      read_descriptor(store, &id).await.unwrap(),
      Some(replacement)
    );
    plane.tick(&runtime).await.unwrap();
    let rows = engine_rows(&plane.shared, &peer, LaneId::Descriptors);
    assert_eq!(rows.len(), 1);
    assert!(crate::membership::lane::matches_member(
      &rows[0].0,
      &id,
      Some(watermark)
    ));
  }

  #[tokio::test]
  async fn staggered_collection_does_not_republish_a_departed_identity() {
    use crate::identity::{
      cleanup::{CleanupCheckpoint, issue_checkpoint, persist_checkpoint},
      leave::{persist_leave_record, sign_removal_record},
      lifecycle::ensure_self_binding,
      sweep::collect_checkpoint_watermark,
    };
    let a = context_with_bindings(&[101, 102]).await;
    let b = context_with_bindings(&[101, 102]).await;
    let subject = node(101);
    let old = NodeDescriptor::new(subject.clone(), key(101), vec![], 9, 1);
    let leave = sign_removal_record(&a, a.keys(), &subject).await.unwrap();
    for context in [&a, &b] {
      ensure_self_binding(context, &SystemEntropy).await.unwrap();
      store_descriptor(context.store(), &SystemEntropy, &old)
        .await
        .unwrap();
      persist_leave_record(context.store(), &SystemEntropy, &leave)
        .await
        .unwrap();
    }
    let lanes = BTreeSet::from([LaneId::Descriptors, LaneId::Trust]);
    let delayed = super::scan_lanes(b.store(), &lanes).await.unwrap();
    let watermark = issue_checkpoint(&a, &SystemEntropy).await.unwrap();
    persist_checkpoint(
      b.store(),
      &SystemEntropy,
      &CleanupCheckpoint::new(watermark, a.identity().node().clone()),
    )
    .await
    .unwrap();
    // Both peers hold the same Leave and checkpoint; only A's sweep is due.
    assert_eq!(
      collect_checkpoint_watermark(a.store(), &SystemEntropy, watermark)
        .await
        .unwrap(),
      1
    );
    let shared = plane_shared(&a).await;
    let pending = super::scan_lanes(b.store(), &lanes).await.unwrap();
    for rows in [delayed, pending] {
      for (lane, batch) in rows {
        super::apply_rows(&shared, &lane, &batch, None, None)
          .await
          .unwrap();
        assert!(
          read_descriptor(a.store(), &subject)
            .await
            .unwrap()
            .is_none(),
          "{lane:?} restored the descriptor"
        );
        assert!(
          !trusted_bindings(a.store())
            .await
            .unwrap()
            .contains_key(&subject),
          "{lane:?} restored the binding"
        );
      }
    }
    assert_eq!(
      collect_checkpoint_watermark(b.store(), &SystemEntropy, watermark)
        .await
        .unwrap(),
      1
    );
    // A newly admitted member in the current epoch must propagate normally.
    adopt_binding(b.store(), &SystemEntropy, &subject, &key(103))
      .await
      .unwrap();
    let new = NodeDescriptor::new(subject.clone(), key(103), vec![], 1, 1);
    store_descriptor(b.store(), &SystemEntropy, &new)
      .await
      .unwrap();
    for (lane, batch) in super::scan_lanes(b.store(), &lanes).await.unwrap() {
      super::apply_rows(&shared, &lane, &batch, None, None)
        .await
        .unwrap();
    }
    assert_eq!(
      trusted_bindings(a.store()).await.unwrap().get(&subject),
      Some(&key(103))
    );
    assert_eq!(
      read_descriptor(a.store(), &subject).await.unwrap(),
      Some(new)
    );
  }

  #[tokio::test]
  async fn collected_identity_stays_absent_after_tick() {
    use crate::identity::{leave::persist_leave_record, sweep::collect_checkpoint_watermark};

    let context = context_with_bindings(&[101, 102]).await;
    let store = context.store();
    let (_, factory) = fresh_reference();
    let keys = ScriptedKeys::full_at(11_200);
    let other = open_context(
      &factory,
      &keys,
      &Arc::new(SequenceEntropy::starting_at(500)),
    )
    .await
    .unwrap();
    let leave = sign_leave_record(&other, &keys.as_provider())
      .await
      .unwrap();
    let subject = other.identity().node();
    adopt_binding(
      store,
      &SystemEntropy,
      subject,
      other.identity().public_key(),
    )
    .await
    .unwrap();
    let old = NodeDescriptor::new(
      subject.clone(),
      other.identity().public_key().clone(),
      vec![],
      9,
      1,
    );
    store_descriptor(store, &SystemEntropy, &old).await.unwrap();
    let shared = plane_shared(&context).await;
    let (peer, runtime) = live_peer(&shared);
    let plane = super::ReconcilePlane { shared };
    let cached = |lane| {
      engine_rows(&plane.shared, &peer, lane)
        .iter()
        .any(|(key, _)| key == subject.as_str().as_bytes())
    };
    plane.tick(&runtime).await.unwrap();
    assert!(cached(LaneId::Trust));
    assert!(cached(LaneId::Descriptors));
    persist_leave_record(store, &SystemEntropy, &leave)
      .await
      .unwrap();
    assert_eq!(
      collect_checkpoint_watermark(store, &SystemEntropy, leave.timestamp_millis())
        .await
        .unwrap(),
      1
    );
    assert!(!trusted_bindings(store).await.unwrap().contains_key(subject));
    for _ in 0..3 {
      plane.tick(&runtime).await.unwrap();
      assert!(!trusted_bindings(store).await.unwrap().contains_key(subject));
      assert!(!cached(LaneId::Trust));
      assert!(!cached(LaneId::Descriptors));
      assert!(read_descriptor(store, subject).await.unwrap().is_none());
      assert!(
        !plane
          .shared
          .lock()
          .unwrap()
          .repair_pending
          .contains_key(&LaneId::Trust)
      );
    }

    // A genuine delivery for a new key must still be adopted.
    let replacement = IdentityBinding::new(subject.clone(), key(103));
    plane
      .deliver(
        &runtime,
        &peer,
        Message::Rows {
          lane: LaneId::Trust,
          rows: vec![wire::Row {
            key: subject.as_str().as_bytes().to_vec(),
            content: replacement.encode().unwrap(),
          }],
        },
      )
      .await
      .unwrap();
    plane.tick(&runtime).await.unwrap();
    assert_eq!(
      trusted_bindings(store).await.unwrap().get(subject),
      Some(&key(103))
    );
    assert!(cached(LaneId::Trust));
    let new = NodeDescriptor::new(subject.clone(), key(103), vec![], 1, 1);
    store_descriptor(store, &SystemEntropy, &new).await.unwrap();
    plane.tick(&runtime).await.unwrap();
    assert!(cached(LaneId::Descriptors));
    assert_eq!(read_descriptor(store, subject).await.unwrap(), Some(new));
  }

  #[tokio::test]
  async fn uncommitted_bindings_stay_out_of_fingerprints_until_redelivery() {
    use crate::identity::testing::{CommitFault, FaultingFactory};
    let (reference, factory) = fresh_reference();
    let keys = ScriptedKeys::full_at(9_100);
    let entropy = Arc::new(SequenceEntropy::default());
    drop(open_context(&factory, &keys, &entropy).await.unwrap());
    let faults = FaultingFactory::new(&reference, vec![CommitFault::PureConflict]);
    let context = Arc::new(
      open_context(&faults.as_factory(), &keys, &entropy)
        .await
        .unwrap(),
    );
    let shared = plane_shared(&context).await;
    let (peer, runtime) = live_peer(&shared);
    let plane = super::ReconcilePlane { shared };
    plane.tick(&runtime).await.unwrap();
    let rows = || Message::Rows {
      lane: LaneId::Trust,
      rows: [103, 104]
        .map(|n| wire::Row {
          key: node(n).as_str().as_bytes().to_vec(),
          content: IdentityBinding::new(node(n), key(n)).encode().unwrap(),
        })
        .to_vec(),
    };
    plane.deliver(&runtime, &peer, rows()).await.unwrap();
    let cached = |n| {
      engine_rows(&plane.shared, &peer, LaneId::Trust)
        .iter()
        .any(|(id, _)| id == node(n).as_str().as_bytes())
    };
    assert!(!cached(103));
    assert!(cached(104));
    assert!(
      !trusted_bindings(context.store())
        .await
        .unwrap()
        .contains_key(&node(103))
    );
    plane.deliver(&runtime, &peer, rows()).await.unwrap();
    assert!(cached(103));
    assert_eq!(
      trusted_bindings(context.store())
        .await
        .unwrap()
        .get(&node(103)),
      Some(&key(103))
    );
  }

  #[tokio::test]
  async fn an_uncertain_checkpoint_stops_this_round_instead_of_deferring_delivery() {
    use crate::identity::{
      cleanup::{CHECKPOINT_KEY, CleanupCheckpoint},
      testing::{CommitFault, FaultingFactory},
    };
    let (reference, _) = fresh_reference();
    let faults = FaultingFactory::new(&reference, vec![]);
    let context = with_bindings(&faults.as_factory(), &[101, 102]).await;
    let shared = plane_shared(&context).await;
    let (peer, runtime) = live_peer(&shared);
    let plane = super::ReconcilePlane { shared };
    plane.tick(&runtime).await.unwrap();
    let mut key = vec![wire::TombstoneKind::Checkpoint.prefix()];
    key.extend_from_slice(CHECKPOINT_KEY.as_bytes());
    faults.push_commit_fault(CommitFault::UnknownApplied);
    let msg = Message::Rows {
      lane: LaneId::Tombstones,
      rows: vec![wire::Row {
        key,
        content: CleanupCheckpoint::new(1000, node(101)).encode().unwrap(),
      }],
    };
    let error = plane.deliver(&runtime, &peer, msg).await.unwrap_err();
    assert_eq!(error.kind(), crate::ErrorKind::CommitUnknown);
    assert!(plane.shared.lock().unwrap().repair_pending.is_empty());
    assert!(engine_rows(&plane.shared, &peer, LaneId::Tombstones).is_empty());
  }

  #[tokio::test]
  async fn cancelled_repair_retries_and_success_keeps_new_scan_requests() {
    use crate::identity::testing::{CommitFault, FaultingFactory};
    let (reference, _) = fresh_reference();
    let faults = FaultingFactory::new(&reference, vec![]);
    let context = with_bindings(&faults.as_factory(), &[101, 102]).await;
    let shared = plane_shared(&context).await;
    let (peer, runtime) = live_peer(&shared);
    let plane = super::ReconcilePlane { shared };
    plane.tick(&runtime).await.unwrap();
    let store = context.store();
    // Queue the checkpoint through an actual failed delivery. It must
    // stay out of the derived view until the retry commits.
    use crate::identity::cleanup::{CHECKPOINT_KEY, CleanupCheckpoint, latest_checkpoint_millis};
    let checkpoint = CleanupCheckpoint::new(1000, node(101));
    let mut key = vec![wire::TombstoneKind::Checkpoint.prefix()];
    key.extend_from_slice(CHECKPOINT_KEY.as_bytes());
    faults.push_commit_fault(CommitFault::PureAborted);
    plane
      .deliver(
        &runtime,
        &peer,
        Message::Rows {
          lane: LaneId::Tombstones,
          rows: vec![wire::Row {
            key,
            content: checkpoint.encode().unwrap(),
          }],
        },
      )
      .await
      .unwrap();
    assert!(engine_rows(&plane.shared, &peer, LaneId::Tombstones).is_empty());
    faults.push_commit_fault(CommitFault::PureAborted);
    let failure = plane.tick(&runtime).await.unwrap_err();
    assert_eq!(failure.kind(), crate::ErrorKind::Conflict);
    assert_eq!(latest_checkpoint_millis(store).await.unwrap(), None);
    assert!(
      plane
        .shared
        .lock()
        .unwrap()
        .force_rescan
        .contains(&LaneId::Tombstones)
    );
    // Force both passes to suspend after scanning, while adoption waits
    // for the store writer. Cancel the first and finish the second.
    let permit = store.write_permit().await.unwrap();
    tokio::select! {
      biased;
      _ = plane.tick(&runtime) => panic!("repair did not wait for the permit"),
      _ = std::future::ready(()) => {}
    }
    {
      let state = plane.shared.lock().unwrap();
      assert!(state.repair_pending.contains_key(&LaneId::Tombstones));
      assert!(state.force_rescan.contains(&LaneId::Tombstones));
    }
    let retry = plane.tick(&runtime);
    tokio::pin!(retry);
    tokio::select! {
      biased;
      _ = &mut retry => panic!("repair was not retried"),
      _ = std::future::ready(()) => {}
    }
    let new_work = BTreeSet::from([LaneId::Tombstones, LaneId::Resources]);
    plane.shared.lock().unwrap().force_rescan.extend(&new_work);
    drop(permit);
    retry.await.unwrap();
    assert_eq!(latest_checkpoint_millis(store).await.unwrap(), Some(1000));
    assert_eq!(plane.shared.lock().unwrap().force_rescan, new_work);
    plane.tick(&runtime).await.unwrap();
    assert!(plane.shared.lock().unwrap().force_rescan.is_empty());
  }

  #[tokio::test]
  async fn capacity_eviction_prunes_fresh_removals_and_stale_live_rows_without_reappending_feed() {
    use crate::resource::feed::read_head;

    let context = context_with_bindings(&[101, 102]).await;
    let store = context.store();
    let shared = plane_shared(&context).await;
    let (peer, runtime) = live_peer(&shared);
    let plane = super::ReconcilePlane { shared };
    let old = ResourceName::parse("example.org/resources/old").unwrap();
    let replaced = ResourceName::parse("example.org/resources/replaced").unwrap();
    let kept = ResourceName::parse("example.org/resources/kept").unwrap();
    let stamp = now_millis();
    let rows = [
      (&old, stamp - 3, true),
      (&replaced, stamp - 2, false),
      (&kept, stamp, true),
    ]
    .map(|(name, stamp, removed)| {
      let (key, content) = resource_row(name, 701, stamp, removed);
      wire::Row { key, content }
    });
    plane
      .deliver(
        &runtime,
        &peer,
        Message::Rows {
          lane: LaneId::Resources,
          rows: rows.into(),
        },
      )
      .await
      .unwrap();
    plane.tick(&runtime).await.unwrap();
    assert_eq!(
      engine_rows(&plane.shared, &peer, LaneId::Resources).len(),
      3
    );
    // Replace the live row and sweep before the next scan. Its stale
    // engine identity must not be reinstalled either.
    let (_, removal) = resource_row(&replaced, 701, stamp - 1, true);
    let removal = ResourceRecord::decode(&removal).unwrap();
    commit_expected_record(store, &SystemEntropy, &removal, None)
      .await
      .unwrap();
    let head = read_head(store.snapshot().await.unwrap().as_ref())
      .await
      .unwrap();
    // Both excess removals fit in one batch; the next pass keeps the newest.
    for expected in [2, 0] {
      assert_eq!(
        sweep_removed(store, &HostWallClock, RESOURCE_REMOVAL_RETENTION, 1)
          .await
          .unwrap(),
        expected
      );
    }
    plane.tick(&runtime).await.unwrap();
    plane.tick(&runtime).await.unwrap();
    assert_eq!(
      engine_rows(&plane.shared, &peer, LaneId::Resources),
      vec![resource_row(&kept, 701, stamp, true)]
    );
    for name in [&old, &replaced] {
      assert!(read_record(store, name).await.unwrap().is_none());
    }
    assert_eq!(
      read_head(store.snapshot().await.unwrap().as_ref())
        .await
        .unwrap(),
      head
    );
  }

  #[tokio::test]
  async fn an_unknown_applied_resource_write_reaches_an_already_synced_peer_after_reopen() {
    use crate::{
      StreamTarget,
      identity::testing::{CommitFault, FaultingFactory},
      resource::store::ResourceCommitOutcome,
    };

    let (reference, _) = fresh_reference();
    let faults = FaultingFactory::new(&reference, vec![]);
    let (_, peer_factory) = fresh_reference();
    let open = async |factory, offset| {
      let keys = ScriptedKeys::full_at(offset);
      let entropy = Arc::new(SequenceEntropy::starting_at(u128::from(offset)));
      (
        Arc::new(open_context(&factory, &keys, &entropy).await.unwrap()),
        keys,
        entropy,
      )
    };
    let (local, keys, entropy) = open(faults.as_factory(), 100).await;
    let (remote, ..) = open(peer_factory, 200).await;
    let identity = local.identity().clone();
    let us = identity.node();
    let peer = remote.identity().node();
    let (tx, mut rx) = tokio::sync::mpsc::channel(64);
    let connect = async |context: &Arc<LocalIdentityContext>, other: &NodeId| {
      let shared = plane_shared(context).await;
      for id in [&identity, remote.identity()] {
        adopt_binding(
          context.store(),
          shared.entropy.as_ref(),
          id.node(),
          id.public_key(),
        )
        .await
        .unwrap();
      }
      let entry = test_entry(shared.entropy.as_ref()).0;
      shared.sessions.lock().unwrap().insert(other.clone(), entry);
      let runtime = RuntimeClient::routing_only(
        tx.clone(),
        RouteTable::default(),
        crate::NodeConfig::new().route_capacity(),
      );
      (super::ReconcilePlane { shared }, runtime)
    };
    let (sender, runtime) = connect(&local, peer).await;
    let (receiver, peer_runtime) = connect(&remote, us).await;
    let lane = LaneId::Resources;
    let name = ResourceName::parse("example.org/resources/reconciled").unwrap();
    let mut sync =
      async |sender: &super::ReconcilePlane, runtime: &RuntimeClient, expected: &ResourceRecord| {
        sender.tick(runtime).await.unwrap();
        receiver.tick(&peer_runtime).await.unwrap();
        let assert_row = |shared, other| {
          let rows = engine_rows(shared, other, lane);
          assert_eq!(rows.len(), 1);
          assert_eq!(rows[0].0, name.as_str().as_bytes());
          assert_eq!(&ResourceRecord::decode(&rows[0].1).unwrap(), expected);
          assert_eq!(rows[0].1, expected.encode().unwrap());
        };
        assert_row(&sender.shared, peer);
        // Only forward frames emitted by the two planes, including the initial
        // ROOT exchange.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while read_record(remote.store(), &name).await.unwrap().as_ref() != Some(expected)
          || sender.shared.lock().unwrap().lane_in_round(lane, None)
          || receiver.shared.lock().unwrap().lane_in_round(lane, None)
        {
          let mut request = tokio::time::timeout_at(deadline, rx.recv())
            .await
            .unwrap()
            .unwrap();
          let (plane, client, source, target) = match &request.target {
            StreamTarget::Exact(id) if id == peer => (&receiver, &peer_runtime, us, peer),
            StreamTarget::Exact(id) if id == us => (sender, runtime, peer, us),
            _ => panic!("unexpected reconcile target"),
          };
          let bytes = drain_body(request.body.as_mut(), "reconcile body")
            .await
            .unwrap();
          let payload = decode_plain_sync_envelope(
            &bytes,
            super::RECONCILE_SCHEMA,
            "reconcile frame canonical form",
            "reconcile frame schema",
          )
          .unwrap();
          let message = wire::decode(payload.as_ref()).unwrap();
          let _ = request.ack_notify.send(Ok(RoutedAck {
            by: target.clone(),
            admitted_at: SystemTime::now(),
          }));
          plane.deliver(client, source, message).await.unwrap();
        }
        receiver.tick(&peer_runtime).await.unwrap();
        assert_row(&receiver.shared, us);
      };

    let record = |uri, stamp| {
      ResourceRecord::new(
        name.clone(),
        LabelValue::parse("document").unwrap(),
        ResourceUri::parse(uri).unwrap(),
        LabelSet::new(),
        stamp,
        us.clone(),
        0,
        false,
      )
      .unwrap()
    };
    let old = record("file:///old", 1_000);
    let new = record("file:///new", 2_000);
    let put = async |record: &ResourceRecord| {
      commit_expected_record(local.store(), sender.shared.entropy.as_ref(), record, None).await
    };
    assert!(matches!(
      put(&old).await.unwrap(),
      ResourceCommitOutcome::Installed
    ));
    sync(&sender, &runtime, &old).await;
    let commits = faults.committed_ops().len();
    faults.push_commit_fault(CommitFault::UnknownApplied);
    assert_eq!(
      put(&new).await.unwrap_err().kind(),
      crate::ErrorKind::CommitUnknown
    );
    assert!(local.store().is_blocked().unwrap());
    // The provider may still be finishing the write. Don't advance an
    // existing index or negotiate from it until a reopen fences that work.
    let before = sender.shared.lock().unwrap().install_epoch;
    assert_eq!(
      sender.tick(&runtime).await.unwrap_err().kind(),
      crate::ErrorKind::NotReady
    );
    assert_eq!(
      sender
        .deliver(&runtime, peer, resource_done())
        .await
        .unwrap_err()
        .kind(),
      crate::ErrorKind::NotReady
    );
    assert_eq!(sender.shared.lock().unwrap().install_epoch, before);
    // Even without a confirmed install, the existing index must be dirty.
    assert!(
      sender
        .scan_plan(local.store(), std::slice::from_ref(peer))
        .unwrap()
        .lanes
        .contains(&lane)
    );
    assert!(local.store().write_permit().await.is_err());
    assert_eq!(faults.committed_ops().len(), commits + 1);
    drop((sender, runtime, local));
    let reopened = Arc::new(
      open_context(&faults.as_factory(), &keys, &entropy)
        .await
        .unwrap(),
    );
    assert_eq!(reopened.identity(), &identity);
    assert!(!reopened.store().is_blocked().unwrap());
    assert_eq!(
      read_record(reopened.store(), &name).await.unwrap().as_ref(),
      Some(&new)
    );
    // Keep the receiver and its old index live across the sender restart.
    let (sender, runtime) = connect(&reopened, peer).await;
    sync(&sender, &runtime, &new).await;
    assert_eq!(faults.committed_ops().len(), commits + 1);
  }

  #[tokio::test]
  async fn failed_resource_apply_leaves_rows_missing_for_the_next_root_exchange() {
    let context = context_with_bindings(&[101, 102]).await;
    let mut shared = plane_shared(&context).await;
    let (peer, runtime) = live_peer(&shared);
    let entropy = shared.entropy.clone();
    Arc::get_mut(&mut shared).unwrap().entropy = Arc::new(SequenceEntropy::starting_at(u128::MAX));
    let mut plane = super::ReconcilePlane { shared };
    let lane = LaneId::Resources;
    let name = ResourceName::parse("example.org/resources/retry").unwrap();
    let (key, content) = resource_row(&name, 701, now_millis(), true);
    let xor = crate::reconcile::digest::item_digest(&key, &content).unwrap();
    let message = Message::Rows {
      lane,
      rows: vec![wire::Row { key, content }],
    };
    assert!(
      plane
        .deliver(&runtime, &peer, message.clone())
        .await
        .is_err()
    );
    assert!(engine_rows(&plane.shared, &peer, lane).is_empty());
    assert!(read_record(context.store(), &name).await.unwrap().is_none());
    Arc::get_mut(&mut plane.shared).unwrap().entropy = entropy;
    let root = Message::Root {
      lane,
      count: 1,
      xor,
    };
    let outbound = plane
      .negotiate(&lane, &peer, root, &vec![])
      .unwrap()
      .unwrap();
    assert!(
      outbound
        .iter()
        .any(|(_, message)| matches!(message, Message::Need { .. }))
    );
    plane.deliver(&runtime, &peer, message).await.unwrap();
    assert!(
      read_record(context.store(), &name)
        .await
        .unwrap()
        .unwrap()
        .removed()
    );
  }

  /// The retention resurrection contract: a swept removal row leaves
  /// the engines on the sweep-noted epoch pass, a re-primed peer never
  /// receives the historical removal set back, and a peer re-delivering
  /// the swept row is filtered at the receive boundary (the tombstone
  /// collected-mode mirror for resources).
  #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
  async fn a_swept_removal_row_never_resurrects() {
    use crate::resource::{ResourceName, ResourceRecord};

    let context = context_with_bindings(&[101, 102]).await;
    let shared = plane_shared(&context).await;
    let (peer, runtime) = live_peer(&shared);
    let plane = super::ReconcilePlane {
      shared: Arc::clone(&shared),
    };
    // A removal record committed directly into the store.
    let name = ResourceName::parse("radiata.woooo.tech/resources/swept").unwrap();
    let removal = ResourceRecord::new(
      name.clone(),
      LabelValue::parse("document").unwrap(),
      ResourceUri::parse("file:///swept").unwrap(),
      LabelSet::new(),
      1_000,
      node(701),
      1,
      true,
    )
    .unwrap();
    let encoded = removal.encode().unwrap();
    commit_expected_record(context.store(), &SystemEntropy, &removal, None)
      .await
      .unwrap();
    // The plane primes: the removal row is live data (within any
    // retention window) and enters the engines.
    plane.tick(&runtime).await.unwrap();
    let primed = engine_rows(&shared, &peer, LaneId::Resources);
    assert_eq!(
      primed.len(),
      1,
      "the removal row enters the engine while the store holds it"
    );

    // A received batch passed the receive filter while the key existed.
    // Delay its apply until the sweep has removed the incumbent.
    let mut pending = vec![(name.as_str().as_bytes().to_vec(), encoded.clone())];
    plane
      .receive_filter(&LaneId::Resources, &mut pending)
      .await
      .unwrap();
    assert_eq!(pending.len(), 1);

    // The retention sweep reclaims it (zero window, immediate).
    let swept = sweep_removed(context.store(), &HostWallClock, Duration::ZERO, 0)
      .await
      .unwrap();
    assert_eq!(swept, 1, "the removal swept");
    let epoch = context.store().register_epoch();
    plane
      .apply_received(&LaneId::Resources, &peer, &runtime, &mut pending)
      .await
      .unwrap();
    assert!(pending.is_empty(), "a swept removal passed the page commit");
    assert_eq!(context.store().register_epoch(), epoch);
    assert!(read_record(context.store(), &name).await.unwrap().is_none());
    // The sweep-noted epoch pass prunes the row out of the engines:
    // the repair set never sees it.
    plane.tick(&runtime).await.unwrap();
    let pruned = engine_rows(&shared, &peer, LaneId::Resources);
    assert!(
      pruned.is_empty(),
      "the swept removal row left the engines, not the repair set"
    );
    assert!(
      read_record(context.store(), &name).await.unwrap().is_none(),
      "the repair did not resurrect the swept row"
    );

    // A peer re-delivering the swept row is filtered at the receive
    // boundary: no engine admission, no store write.
    plane
      .deliver(
        &runtime,
        &peer,
        Message::Rows {
          lane: LaneId::Resources,
          rows: vec![wire::Row {
            key: name.as_str().as_bytes().to_vec(),
            content: encoded.clone(),
          }],
        },
      )
      .await
      .unwrap();
    assert!(
      engine_rows(&shared, &peer, LaneId::Resources).is_empty(),
      "the swept row never re-enters the engine"
    );
    assert!(
      read_record(context.store(), &name).await.unwrap().is_none(),
      "the swept row never re-materializes in the store"
    );

    // The re-prime contract: a returning session receives only the
    // current row set: the historical removal is gone with the sweep.
    shared.sessions.lock().unwrap().clear();
    plane.tick(&runtime).await.unwrap();
    shared
      .sessions
      .lock()
      .unwrap()
      .insert(peer.clone(), test_entry(shared.entropy.as_ref()).0);
    plane.tick(&runtime).await.unwrap();
    assert!(
      engine_rows(&shared, &peer, LaneId::Resources).is_empty(),
      "a re-primed peer receives no historical removal set"
    );
  }

  /// One resources-lane record row for `name`: the row shape
  /// `(key, content)` exactly as a peer's ROWS message carries it.
  fn resource_row(
    name: &ResourceName, writer_value: u64, stamp: i64, removed: bool,
  ) -> (Vec<u8>, Vec<u8>) {
    let record = ResourceRecord::new(
      name.clone(),
      LabelValue::parse("document").unwrap(),
      ResourceUri::parse("file:///record").unwrap(),
      LabelSet::new(),
      stamp,
      node(writer_value),
      if removed { 1 } else { 0 },
      removed,
    )
    .unwrap();
    (name.as_str().as_bytes().to_vec(), record.encode().unwrap())
  }

  #[tokio::test]
  async fn an_expired_removal_cannot_displace_or_reorder_eligible_page_rows() {
    for expired_first in [true, false] {
      let context = context_with_bindings(&[101, 102]).await;
      let shared = plane_shared(&context).await;
      let (peer, runtime) = live_peer(&shared);
      let mut events = shared
        .events
        .subscribe::<ResourceChanged>(EventOptions::new());
      let plane = super::ReconcilePlane { shared };
      let a = ResourceName::parse("example.org/resources/a").unwrap();
      let b = ResourceName::parse("example.org/resources/b").unwrap();
      let live = vec![
        resource_row(&b, 761, 1_000, false),
        resource_row(&a, 761, 1_000, false),
      ];
      let mut rows = live.clone();
      rows.insert(
        if expired_first { 0 } else { 2 },
        resource_row(&a, 761, 2_000, true),
      );
      plane
        .apply_received(&LaneId::Resources, &peer, &runtime, &mut rows)
        .await
        .unwrap();
      assert_eq!(rows, live);
      for name in [&b, &a] {
        let EventReceive::Item(event) = events.try_recv().unwrap() else {
          panic!("missing change")
        };
        assert_eq!(event.resource(), name);
        assert!(!event.removal());
      }
      assert!(matches!(events.try_recv().unwrap(), EventReceive::Empty));
    }
  }

  /// A peer-converged resource row is a commit too: the reconcile
  /// resources arm reports each applied record through the same
  /// `ResourceChanged` event as a local write, tagged `Remote`, and the
  /// removal flag follows the winning record.
  #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
  async fn remote_resource_commits_report_their_origin_and_removal() {
    let context = context_with_bindings(&[101, 102]).await;
    let shared = plane_shared(&context).await;
    let (peer, runtime) = live_peer(&shared);
    let plane = super::ReconcilePlane {
      shared: Arc::clone(&shared),
    };
    let mut events = shared
      .events
      .subscribe::<ResourceChanged>(EventOptions::new());
    let name = ResourceName::parse("radiata.woooo.tech/resources/remote-event").unwrap();
    let fresh = now_millis();
    let (row_key, live) = resource_row(&name, 761, fresh - 1_000, false);
    let (_, removal) = resource_row(&name, 761, fresh, true);

    plane
      .deliver(
        &runtime,
        &peer,
        Message::Rows {
          lane: LaneId::Resources,
          rows: vec![wire::Row {
            key: row_key.clone(),
            content: live,
          }],
        },
      )
      .await
      .unwrap();
    match events.try_recv().unwrap() {
      EventReceive::Item(changed) => {
        assert_eq!(changed.resource(), &name);
        assert_eq!(changed.origin(), ResourceOrigin::Remote);
        assert!(!changed.removal());
      }
      _ => panic!("expected the remote put event"),
    }

    plane
      .deliver(
        &runtime,
        &peer,
        Message::Rows {
          lane: LaneId::Resources,
          rows: vec![wire::Row {
            key: row_key,
            content: removal,
          }],
        },
      )
      .await
      .unwrap();
    match events.try_recv().unwrap() {
      EventReceive::Item(changed) => {
        assert_eq!(changed.resource(), &name);
        assert_eq!(changed.origin(), ResourceOrigin::Remote);
        assert!(changed.removal());
      }
      _ => panic!("expected the remote removal event"),
    }
  }

  /// The swept predicate's reclaim basis is the retention
  /// deadline: a fresh removal for a key the store does not hold is
  /// unseen-key evidence, while the same shape past the deadline is what
  /// the sweep deletes and never re-admits.
  #[test]
  fn the_swept_predicate_needs_the_retention_deadline_not_key_absence() {
    let fresh_stamp = now_millis();
    let expired_stamp = 1_000_i64;
    let name = ResourceName::parse("radiata.woooo.tech/resources/predicate").unwrap();
    let now = SystemTime::now();
    let retention = RESOURCE_REMOVAL_RETENTION;
    let (_key, fresh_removal) = resource_row(&name, 721, fresh_stamp, true);
    let (_, expired_removal) = resource_row(&name, 721, expired_stamp, true);
    let (_, live_row) = resource_row(&name, 721, fresh_stamp, false);
    let reclaimed = |key_present: bool, content: &[u8]| {
      reclaimed(
        key_present,
        &crate::resource::ResourceRecord::decode(content).unwrap(),
        now,
        retention,
      )
    };
    // An absent key with a fresh removal is an unseen resource: the
    // deletion evidence stays legitimate within the retention contract.
    assert!(
      !reclaimed(false, &fresh_removal),
      "a fresh removal for an unseen key is not swept"
    );
    // The same shape past the retention deadline is reclaimed knowledge.
    assert!(
      reclaimed(false, &expired_removal),
      "an expired removal with the key gone is swept"
    );
    // A key the store still holds is never reclaim evidence, whatever
    // the record's age: the sweep deletes nothing that is still there.
    assert!(
      !reclaimed(true, &expired_removal),
      "a held key is not swept"
    );
    // Live rows never enter the swept predicate at all.
    assert!(
      !reclaimed(false, &live_row),
      "a live row for an absent key is not swept"
    );
  }

  /// The reclaimed-knowledge window is the caller's configured policy:
  /// the same expired removal is admitted under the default month-long
  /// window and dropped at commit under an hour-long one, so
  /// the predicate reads
  /// [`super::PlaneShared::resource_removal_retention`].
  #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
  async fn the_page_commit_reads_the_configured_removal_window() {
    let name = ResourceName::parse("radiata.woooo.tech/resources/configured-window").unwrap();
    // Stamped an hour ago: inside the shipped month, outside an hour.
    let stamp = now_millis().saturating_sub(60 * 60 * 1_000);
    let (key, removal) = resource_row(&name, 731, stamp, true);

    // A fresh store per window: the admitted pass installs the removal,
    // and the swept predicate only reclaims a key the store no longer
    // holds.
    for (retention, admitted) in [
      (RESOURCE_REMOVAL_RETENTION, true),
      (Duration::from_secs(60 * 60), false),
    ] {
      let context = context_with_bindings(&[101, 102]).await;
      let shared = plane_shared_with_retention(&context, retention).await;
      let (peer, runtime) = live_peer(&shared);
      let plane = super::ReconcilePlane {
        shared: Arc::clone(&shared),
      };
      plane
        .deliver(
          &runtime,
          &peer,
          Message::Rows {
            lane: LaneId::Resources,
            rows: vec![wire::Row {
              key: key.clone(),
              content: removal.clone(),
            }],
          },
        )
        .await
        .unwrap();
      let rows = engine_rows(&shared, &peer, LaneId::Resources);
      assert_eq!(
        rows.len(),
        usize::from(admitted),
        "a removal stamped an hour ago under a {retention:?} window"
      );
    }
  }

  /// A fresh deletion for a resource this node has never held
  /// is legitimate evidence. The receive
  /// boundary keeps it (the store installs the tombstone), and the
  /// older live value arriving afterwards loses the register's tuple
  /// contest.
  #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
  async fn a_fresh_removal_for_an_unseen_resource_beats_the_older_live_row() {
    let context = context_with_bindings(&[101, 102]).await;
    let shared = plane_shared(&context).await;
    let (peer, runtime) = live_peer(&shared);
    let plane = super::ReconcilePlane {
      shared: Arc::clone(&shared),
    };
    let name = ResourceName::parse("radiata.woooo.tech/resources/unseen-removal-first").unwrap();
    let fresh = now_millis();
    let (removal_key, removal) = resource_row(&name, 731, fresh, true);
    let (_, older_live) = resource_row(&name, 731, fresh - 60_000, false);

    // Removal first, on a node that never saw the live record.
    plane
      .deliver(
        &runtime,
        &peer,
        Message::Rows {
          lane: LaneId::Resources,
          rows: vec![wire::Row {
            key: removal_key.clone(),
            content: removal.clone(),
          }],
        },
      )
      .await
      .unwrap();
    let stored = read_record(context.store(), &name)
      .await
      .unwrap()
      .expect("the fresh deletion installed as the register's winner");
    assert!(
      stored.removed(),
      "the unseen-key deletion evidence survived"
    );
    assert_eq!(
      engine_rows(&shared, &peer, LaneId::Resources).len(),
      1,
      "the deletion row entered the engine"
    );

    // The older live value arrives later and must lose.
    plane
      .deliver(
        &runtime,
        &peer,
        Message::Rows {
          lane: LaneId::Resources,
          rows: vec![wire::Row {
            key: removal_key.clone(),
            content: older_live.clone(),
          }],
        },
      )
      .await
      .unwrap();
    let stored = read_record(context.store(), &name)
      .await
      .unwrap()
      .expect("the register still holds the deletion");
    assert!(
      stored.removed(),
      "the older live value lost the contest to the earlier deletion"
    );
    assert_eq!(
      engine_rows(&shared, &peer, LaneId::Resources).len(),
      1,
      "the losing live row never enters the engine"
    );
    plane.tick(&runtime).await.unwrap();
    let rows = engine_rows(&shared, &peer, LaneId::Resources);
    assert_eq!(rows.len(), 1, "only the deletion identity remains");
    assert_eq!(rows[0].1, removal, "the engine holds the deletion row");
  }

  /// The same convergence from the opposite delivery order,
  /// plus the duplicate delivery: the live value arriving first
  /// installs, the fresh removal arriving second (twice: duplicate and
  /// re-ordered redeliveries are the epidemic norm) wins the register,
  /// and the duplicate changes nothing.
  #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
  async fn an_out_of_order_and_duplicate_removal_delivery_converges() {
    let context = context_with_bindings(&[101, 102]).await;
    let shared = plane_shared(&context).await;
    let (peer, runtime) = live_peer(&shared);
    let plane = super::ReconcilePlane {
      shared: Arc::clone(&shared),
    };
    let name = ResourceName::parse("radiata.woooo.tech/resources/unseen-live-first").unwrap();
    let fresh = now_millis();
    let (row_key, older_live) = resource_row(&name, 741, fresh - 60_000, false);
    let (_, removal) = resource_row(&name, 741, fresh, true);

    let deliver_row = |content: Vec<u8>| {
      let plane_ref = &plane;
      let runtime_ref = &runtime;
      let peer_ref = &peer;
      let key = row_key.clone();
      async move {
        plane_ref
          .deliver(
            runtime_ref,
            peer_ref,
            Message::Rows {
              lane: LaneId::Resources,
              rows: vec![wire::Row { key, content }],
            },
          )
          .await
          .unwrap();
      }
    };

    // Live first: the node never saw the resource, so the live value
    // installs as the first winner.
    deliver_row(older_live).await;
    let stored = read_record(context.store(), &name)
      .await
      .unwrap()
      .expect("the live value installed");
    assert!(!stored.removed());

    // The fresh removal wins the register, delivered twice.
    deliver_row(removal.clone()).await;
    deliver_row(removal.clone()).await;
    let stored = read_record(context.store(), &name)
      .await
      .unwrap()
      .expect("the register holds a record");
    assert!(
      stored.removed(),
      "the fresh removal won the register over the older live value"
    );
    // The epoch pass leaves exactly the removal identity in the engine.
    plane.tick(&runtime).await.unwrap();
    let rows = engine_rows(&shared, &peer, LaneId::Resources);
    assert_eq!(rows.len(), 1, "one identity after the supersession prune");
    assert_eq!(rows[0].1, removal, "the engine holds the removal row");
  }

  /// The other side of the deadline basis: an expired removal
  /// for a key this node never held is reclaimed knowledge under the
  /// retention contract, so the receive boundary drops it exactly like
  /// a swept row: no tombstone materializes, no engine seat, and the
  /// historical removal set never floods a node that never saw it.
  #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
  async fn an_expired_removal_for_an_unseen_key_stays_reclaimed_knowledge() {
    let context = context_with_bindings(&[101, 102]).await;
    let shared = plane_shared(&context).await;
    let (peer, runtime) = live_peer(&shared);
    let plane = super::ReconcilePlane {
      shared: Arc::clone(&shared),
    };
    let name = ResourceName::parse("radiata.woooo.tech/resources/expired-unseen").unwrap();
    let (row_key, expired) = resource_row(&name, 751, 1_000, true);
    plane
      .deliver(
        &runtime,
        &peer,
        Message::Rows {
          lane: LaneId::Resources,
          rows: vec![wire::Row {
            key: row_key,
            content: expired,
          }],
        },
      )
      .await
      .unwrap();
    assert!(
      read_record(context.store(), &name).await.unwrap().is_none(),
      "the expired removal never materialized a tombstone"
    );
    assert!(
      engine_rows(&shared, &peer, LaneId::Resources).is_empty(),
      "the expired removal never entered the engine"
    );
  }

  /// A superseded identity (a descriptor revision bump) leaves the
  /// engine row set on the epoch pass (the engine tracks the store's
  /// current row per key) and a peer
  /// re-primed afterwards receives only the current identity (no
  /// historical rows).
  #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
  async fn a_revision_bump_prunes_the_superseded_engine_row() {
    let context = context_with_bindings(&[101, 102]).await;
    let shared = plane_shared(&context).await;
    let (peer, runtime) = live_peer(&shared);
    let plane = super::ReconcilePlane {
      shared: Arc::clone(&shared),
    };
    let descriptor = NodeDescriptor::new(
      node(700),
      key(700),
      vec![Endpoint::parse("wss://127.0.0.1:1").unwrap()],
      1,
      1,
    );
    store_descriptor(context.store(), &SystemEntropy, &descriptor)
      .await
      .unwrap();
    plane.tick(&runtime).await.unwrap();
    let primed = engine_rows(&shared, &peer, LaneId::Descriptors);
    assert_eq!(primed.len(), 1, "the engine holds the one descriptor row");
    let old_identity = primed[0].clone();

    // The revision bump: the same key under new content supersedes the
    // primed identity.
    let bumped = NodeDescriptor::new(
      node(700),
      key(700),
      vec![Endpoint::parse("wss://127.0.0.1:2").unwrap()],
      2,
      1,
    );
    store_descriptor(context.store(), &SystemEntropy, &bumped)
      .await
      .unwrap();
    plane.tick(&runtime).await.unwrap();
    let pruned = engine_rows(&shared, &peer, LaneId::Descriptors);
    assert_eq!(
      pruned.len(),
      1,
      "the engine row set did not grow on a revision bump"
    );
    assert_eq!(
      pruned[0].1,
      bumped.encode().unwrap(),
      "the current identity"
    );
    assert_ne!(pruned[0], old_identity, "the superseded identity left");

    // The re-prime contract: the session drops and returns, the fresh
    // engine fills with exactly the current row set: the historical
    // identity never re-crosses.
    shared.sessions.lock().unwrap().clear();
    plane.tick(&runtime).await.unwrap();
    shared
      .sessions
      .lock()
      .unwrap()
      .insert(peer.clone(), test_entry(shared.entropy.as_ref()).0);
    plane.tick(&runtime).await.unwrap();
    let reprimed = engine_rows(&shared, &peer, LaneId::Descriptors);
    assert_eq!(
      reprimed.len(),
      1,
      "a re-primed peer receives only the current row set"
    );
    assert_eq!(reprimed[0].1, bumped.encode().unwrap());
  }

  /// The leave/restart livelock: a descriptor row the store
  /// deterministically refuses (a stale revision here) never enters
  /// the engines at the receive boundary. Admitting it would make every
  /// fingerprint exchange re-detect the divergence: the epoch pass
  /// pruned the row, the prune's hint re-announced the change, and the
  /// peers that still listed the stale revision pushed it back, an
  /// unbounded re-negotiation loop that starved a single core's data
  /// plane (the transport-chaos relay wedges).
  #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
  async fn a_stale_descriptor_row_never_enters_the_engines() {
    let context = context_with_bindings(&[101, 102]).await;
    let shared = plane_shared(&context).await;
    let (peer, runtime) = live_peer(&shared);
    let plane = super::ReconcilePlane {
      shared: Arc::clone(&shared),
    };
    // The store holds node(700) at revision 2 (its binding is adopted,
    // so the first install at revision 1 was healable and applied).
    let stale = NodeDescriptor::new(
      node(700),
      key(700),
      vec![Endpoint::parse("wss://127.0.0.1:1").unwrap()],
      1,
      1,
    );
    let current = NodeDescriptor::new(
      node(700),
      key(700),
      vec![Endpoint::parse("wss://127.0.0.1:2").unwrap()],
      2,
      1,
    );
    for descriptor in [&stale, &current] {
      store_descriptor(context.store(), &SystemEntropy, descriptor)
        .await
        .unwrap();
    }
    plane.tick(&runtime).await.unwrap();
    assert_eq!(
      engine_rows(&shared, &peer, LaneId::Descriptors).len(),
      1,
      "the engine holds the one current descriptor row"
    );

    // A lagging peer re-delivers the superseded revision.
    plane
      .deliver(
        &runtime,
        &peer,
        Message::Rows {
          lane: LaneId::Descriptors,
          rows: vec![wire::Row {
            key: node(700).as_str().as_bytes().to_vec(),
            content: stale.encode().unwrap(),
          }],
        },
      )
      .await
      .unwrap();
    let rows = engine_rows(&shared, &peer, LaneId::Descriptors);
    assert_eq!(
      rows.len(),
      1,
      "the refused row never entered the engine, even transiently"
    );
    assert_eq!(rows[0].1, current.encode().unwrap(), "the current row only");
    assert_eq!(
      read_descriptor(context.store(), &node(700))
        .await
        .unwrap()
        .as_ref()
        .map(NodeDescriptor::revision),
      Some(2),
      "the store kept the newer revision"
    );
    // The follow-up epoch pass stays quiet: nothing to prune, nothing
    // to repair, no hint about a change that was never news.
    plane.tick(&runtime).await.unwrap();
    assert_eq!(
      engine_rows(&shared, &peer, LaneId::Descriptors).len(),
      1,
      "the pass found no superseded row to prune"
    );
  }

  /// The leaver shape: a wiped store holds no binding for the row's
  /// subject, so a first descriptor install above revision 1 is refused
  /// forever. The row must not sit in the engines as repair evidence:
  /// the repair can never succeed, and every exchange would re-deliver
  /// the same refused bytes (the leave/rejoin livelock carrier).
  #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
  async fn an_unhealable_first_install_stays_out_of_the_engines() {
    let context = context_with_bindings(&[101, 102]).await;
    let shared = plane_shared(&context).await;
    let (peer, runtime) = live_peer(&shared);
    let plane = super::ReconcilePlane {
      shared: Arc::clone(&shared),
    };
    plane.tick(&runtime).await.unwrap();
    // node(700) has no binding here and no stored descriptor: revision 3
    // is an unhealable first install.
    let orphan = NodeDescriptor::new(
      node(700),
      key(700),
      vec![Endpoint::parse("wss://127.0.0.1:1").unwrap()],
      3,
      1,
    );
    plane
      .deliver(
        &runtime,
        &peer,
        Message::Rows {
          lane: LaneId::Descriptors,
          rows: vec![wire::Row {
            key: node(700).as_str().as_bytes().to_vec(),
            content: orphan.encode().unwrap(),
          }],
        },
      )
      .await
      .unwrap();
    assert!(
      engine_rows(&shared, &peer, LaneId::Descriptors).is_empty(),
      "the unhealable first install never entered the engine"
    );
    assert!(
      read_descriptor(context.store(), &node(700))
        .await
        .unwrap()
        .is_none(),
      "the store refused the first install, as designed"
    );
    // The epoch pass does not adopt it as repair work: the repair set
    // stays empty and the row never re-crosses to a peer.
    plane.tick(&runtime).await.unwrap();
    assert!(
      engine_rows(&shared, &peer, LaneId::Descriptors).is_empty(),
      "no repair candidate appeared for the refused row"
    );
  }

  /// An incoming conflicting key must not replace the authoritative
  /// binding in the derived view, even before the next epoch pass.
  #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
  async fn a_conflicting_binding_never_enters_the_engines() {
    // Priming requires more than one binding.
    let context = context_with_bindings(&[61, 900]).await;
    let shared = plane_shared(&context).await;
    let (peer, runtime) = live_peer(&shared);
    let plane = super::ReconcilePlane {
      shared: Arc::clone(&shared),
    };
    plane.tick(&runtime).await.unwrap();
    let subject = node(61);
    let before = engine_rows(&shared, &peer, LaneId::Trust);
    assert!(
      before
        .iter()
        .any(|(name, _)| name == subject.as_str().as_bytes())
    );
    let binding = IdentityBinding::new(subject.clone(), key(63));
    plane
      .deliver(
        &runtime,
        &peer,
        Message::Rows {
          lane: LaneId::Trust,
          rows: vec![wire::Row {
            key: subject.as_str().as_bytes().to_vec(),
            content: binding.encode().unwrap(),
          }],
        },
      )
      .await
      .unwrap();
    assert_eq!(engine_rows(&shared, &peer, LaneId::Trust), before);
  }

  /// Collected tombstone rows never enter the derived view on
  /// either side: the scan filters them (so a prime cannot carry them)
  /// and the receive-side predicate is exactly the apply boundary's
  /// collected test.
  #[tokio::test]
  async fn collected_tombstone_rows_stay_out_of_the_scan() {
    let context = context_with_bindings(&[101, 102]).await;
    let record = sign_leave_record(&context, context.keys()).await.unwrap();
    let stamp = record.timestamp_millis();
    let leaver = context.identity().node().clone();
    let mut key = vec![1_u8];
    key.extend_from_slice(leaver.as_str().as_bytes());
    let content = record.encode().unwrap();
    // The checkpoint sits past the record's stamp: the row is collected.
    let collected = collected_row(Some(stamp), &key, &content);
    assert!(collected, "a record at the watermark is collected");
    assert!(
      !collected_row(Some(stamp - 1), &key, &content),
      "a record after the watermark is live"
    );
    assert!(
      !collected_row(None, &key, &content),
      "no checkpoint means nothing is collected"
    );
    // The checkpoint itself is not collected.
    assert!(!collected_row(Some(i64::MAX), &[4], &content));
  }

  /// The link profile's knob curve. A fresh session (no
  /// samples) is healthy with every knob open; sustained undelivered
  /// dispatches cross the loss threshold and flip all three knobs; a
  /// slow-but-delivered session crosses on the RTT threshold alone;
  /// recovery (delivered traffic decaying the loss EWMA) restores the
  /// healthy band. The knobs never touch the payload path.
  #[test]
  fn the_link_profile_curve_drives_exactly_three_knobs() {
    let mut profile = super::LinkProfile::default();
    assert!(!profile.weak(), "a fresh session is healthy");
    assert_eq!(profile.cadence_divisor(), 1, "the base cadence");
    assert!(profile.eager_delta(), "eager-delta defaults on");

    // Sustained loss: twelve undelivered dispatches push the loss EWMA
    // (1 - 0.875^12, near 0.80) far past the 10% threshold.
    for _ in 0..12 {
      profile.observe(None);
    }
    assert!(profile.weak(), "a lossy link is weak");
    assert_eq!(profile.cadence_divisor(), 4, "the weak-link cadence ¼");
    assert!(!profile.eager_delta(), "eager-delta off on a weak link");

    // Recovery: delivered traffic decays the loss EWMA below the
    // threshold (0.8 * 0.875^n < 0.10 needs n >= 15).
    for _ in 0..16 {
      profile.observe(Some(Duration::from_micros(400)));
    }
    assert!(!profile.weak(), "a recovered link is healthy again");
    assert!(profile.eager_delta());

    // The RTT band: a delivered but slow session is weak on latency
    // alone: a 3 s admission latency crosses the 1.5 s threshold even
    // with zero loss.
    let mut slow = super::LinkProfile::default();
    slow.observe(Some(Duration::from_secs(3)));
    assert!(slow.weak(), "a slow link is weak");
    assert_eq!(slow.cadence_divisor(), 4);
    assert!(!slow.eager_delta());
  }
}
