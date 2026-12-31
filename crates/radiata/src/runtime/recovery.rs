//! The recovery plane: the known-online healing policy over the
//! authenticated session set and the recovery-observation worker that
//! drives the bounded recovery tick off the
//! supervisor's select loop.

use std::{
  collections::{BTreeMap, BTreeSet},
  sync::{
    Arc, Mutex, PoisonError,
    atomic::{AtomicUsize, Ordering},
  },
  time::{Instant, SystemTime},
};

use minicbor::{Decode, Encode};
use tracing::debug;

use super::{
  dial::dial_member,
  supervisor::{Supervisor, TickState},
  task_effects::kick_self_descriptor_publication,
};
use crate::{
  DialObservation, Endpoint, Error, NodeId, Result, SessionChanged, StoreRevision, TaskOutput,
  identity::{leave::left_nodes_through, trust::store::trusted_bindings_in},
  membership::{
    descriptor_namespace,
    page::decode_stored_row,
    recovery::{RecoveryController, RecoveryState},
  },
  provider::StoreSnapshot,
  session::stream::{DialClass, SessionEntry, retire},
  storage::MetadataStore,
  task::output::{decode, encode},
  time::{from_millis, from_seconds, now_seconds, to_millis},
};

crate::task::declare_core_tasks! {
  START_RECOVERY, TASK_START_RECOVERY_TAG, "radiata.woooo.tech/tasks/start-recovery", Local, false, Once, None;
}

/// The public view of one immediate recovery observation.
///
/// The recovery contract is "any one route suffices": a node with at
/// least one authenticated session is connected, and the recovery plane
/// never expands such a node's topology; a fully isolated node retries
/// every member in its table (bounded fan-out, wall-clock backoff) until
/// any one connects.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecoveryView {
  is_connected: bool,
  unreachable_members: usize,
  next_attempt_at: Option<SystemTime>,
}

impl RecoveryView {
  /// Whether at least one authenticated path to the cluster exists.
  /// Under the any-one-route contract this is the deployment's
  /// connectivity signal; it says nothing about how many members are
  /// directly reachable.
  pub const fn is_connected(&self) -> bool {
    self.is_connected
  }

  /// How many known members the controller still counts as unreachable.
  /// A diagnostic count, not an outage signal: a connected node can keep
  /// a nonzero count indefinitely (peers it never sessioned and need not
  /// reach), and the recovery plane does not act while
  /// [`RecoveryView::is_connected`] holds.
  pub const fn unreachable_members(&self) -> usize {
    self.unreachable_members
  }

  /// The next scheduled recovery dial, not a convergence deadline.
  /// `None` when connected, idle, or outside the platform's clock range.
  pub const fn next_attempt_at(&self) -> Option<SystemTime> {
    self.next_attempt_at
  }

  pub(crate) const fn new(
    is_connected: bool, unreachable_members: usize, next_attempt_at: Option<SystemTime>,
  ) -> Self {
    Self {
      is_connected,
      unreachable_members,
      next_attempt_at,
    }
  }
}

/// The start-recovery result: the recovery controller's observation.
pub(crate) fn encode_recovery(view: &RecoveryView) -> Result<TaskOutput> {
  encode(&RecoveryViewWire {
    is_connected: view.is_connected(),
    unreachable_members: u64::try_from(view.unreachable_members())
      .map_err(|_| Error::internal("task output encode"))?,
    next_attempt_at: view.next_attempt_at().map(to_millis),
  })
}

pub(crate) fn decode_recovery(bytes: &[u8]) -> Result<RecoveryView> {
  let wire: RecoveryViewWire = decode(bytes)?;
  let next_attempt_at = wire.next_attempt_at.map(from_millis);
  Ok(RecoveryView::new(
    wire.is_connected,
    usize::try_from(wire.unreachable_members)
      .map_err(|_| Error::internal(crate::task::output::DECODE_FAILURE))?,
    next_attempt_at,
  ))
}

#[derive(Decode, Encode)]
#[cbor(array)]
struct RecoveryViewWire {
  #[n(0)]
  is_connected: bool,
  #[n(1)]
  unreachable_members: u64,
  #[n(2)]
  next_attempt_at: Option<i64>,
}

/// The recovery state changed: connectivity restored, a
/// component became unreachable, or an immediate recovery started.
/// Transient: subscribers re-read the recovery view.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecoveryChanged {
  recovery: RecoveryView,
}

impl RecoveryChanged {
  pub fn recovery(&self) -> &RecoveryView {
    &self.recovery
  }

  pub(crate) const fn new(recovery: RecoveryView) -> Self {
    Self { recovery }
  }
}

impl crate::operation::private::Sealed for RecoveryChanged {}

impl crate::operation::Event for RecoveryChanged {}

pub(super) type RecoveryReply = tokio::sync::oneshot::Sender<Result<RecoveryView>>;

/// Both periodic and manual observations use this worker; neither waits
/// for the independently scheduled retention sweeps.
///
/// The cadence is a `sched` expression (`{0,10,20,30,40,50}` seconds);
/// the driver skips a stale tick and a tick whose previous body is
/// still in flight, never queueing either. A tick is an observation of
/// current state (session table, member table), not
/// an event to process, so a skipped tick loses nothing the next one
/// would not recompute: queueing or merging would only stack
/// stale observations behind a slow store. Bounded accounting:
/// exactly one task for the node's lifetime, aborted
/// and awaited by the shutdown path, never one spawned task per tick.
pub(super) async fn run_recovery_worker_with_schedule(
  state: Arc<TickState>, schedule: &str, requests: tokio::sync::mpsc::Receiver<RecoveryReply>,
) {
  let shutdown = state.shutdown.clone();
  let requests = tokio_stream::wrappers::ReceiverStream::new(requests);
  super::cadence::run_with_requests(schedule, shutdown, requests, move |reply| {
    let state = Arc::clone(&state);
    async move {
      if let Some(reply) = reply {
        // Manual work observes and schedules only. It must not accelerate
        // retention or the tick-based pruning cooldown.
        let _ = reply.send(state.observe_recovery(true).await);
      } else if let Err(error) = state.observe_recovery(false).await {
        tracing::warn!(kind = ?error.kind(), "recovery tick failed");
      }
    }
  })
  .await;
}

/// Recovery-tick cooldown between pruning two recovery-dialed redundant
/// edges: one cut per four 2s ticks (8s) drains a post-partition mesh
/// gradually enough to observe stability between cuts while still
/// converging in seconds-to-a-minute on small clusters.
const RECOVERY_PRUNE_COOLDOWN_TICKS: u32 = 4;

impl Supervisor {
  /// The last observation, not an active reachability probe.
  pub(super) fn recovery_view(&self) -> RecoveryView {
    controller_view(&self.recovery)
  }
  /// Reads the same leave set as recovery for this snapshot.
  pub(super) async fn departed_exclusions(&self, snapshot: &dyn StoreSnapshot) -> Result<Departed> {
    departed_exclusions(&self.exclusion_cache, snapshot).await
  }
}

/// The public recovery observation over the shared controller, with the
/// poisoned-lock fallback shared by the supervisor's read view and the
/// recovery worker's before/after emission check: a poisoned lock only
/// costs the observation, and the view reports the recovering fallback
/// while the read still answers.
fn controller_view(recovery: &Arc<Mutex<RecoveryController>>) -> RecoveryView {
  match recovery.lock() {
    Ok(controller) => recovery_view(&controller),
    Err(_) => RecoveryView::new(false, 0, None),
  }
}

/// The active member count (including self) for degree planning and
/// the full recovery universe with EVERY published endpoint per
/// member: a multi-homed member's later endpoints stay dial candidates,
/// and recovery and degree maintenance share the same per-member sweep.
pub(super) async fn known_online_member_endpoints(
  cache: &ExclusionCache, store: &MetadataStore, local: &NodeId,
) -> Result<(usize, BTreeMap<NodeId, Vec<Endpoint>>)> {
  // A departed member cannot reconnect. Counting it as pending would
  // keep the controller recovering forever at maximum backoff.
  let snapshot = store.snapshot().await?;
  let excluded = departed_exclusions(cache, snapshot.as_ref()).await?;
  // The member table IS the recovery universe: every member with a
  // trusted binding, a live descriptor, and a published endpoint is a
  // retry candidate while the node is isolated. Scanning it every tick
  // (not once at startup) is what lets a first-join leaf (whose
  // descriptor table filled only after its first recovery tick)
  // still dial a different member after its bootstrap dies.
  let bindings = trusted_bindings_in(snapshot.as_ref()).await?;
  let namespace = descriptor_namespace()?;
  let mut scan = snapshot.scan_from(&namespace, &[], None).await?;
  // Count self once even before the local descriptor is published.
  let mut active_members = 1_usize;
  let mut known_members: BTreeMap<NodeId, Vec<Endpoint>> = BTreeMap::new();
  while let Some(entry) = scan.next().await? {
    let decoded = decode_stored_row(entry.value().as_bytes());
    let descriptor = match decoded {
      Ok(descriptor) => descriptor,
      // The table scan is best-effort over durable evidence; a corrupt
      // entry skips this round, but never silently.
      Err(error) => {
        tracing::debug!(kind = ?error.kind(), "recovery skipped an undecodable descriptor");
        continue;
      }
    };
    let node = descriptor.node().clone();
    if &node == local
      || excluded.contains(&node)
      || bindings.get(&node) != Some(descriptor.public_key())
    {
      continue;
    }
    active_members = active_members.saturating_add(1);
    if descriptor.endpoints().is_empty() {
      // No published endpoint: recovery stays best-effort, and the
      // skip is visible in diagnostics.
      tracing::debug!(member = %node.as_str(), "no published endpoint; skipped");
      continue;
    }
    known_members.insert(node, descriptor.endpoints().to_vec());
  }
  Ok((active_members, known_members))
}

impl TickState {
  /// One recovery observation tick: feed the controller the member-table
  /// set (the recovery universe) and the current direct sessions, prune
  /// one redundant recovery-dialed edge per cooldown while connected,
  /// then, while fully isolated, dial unreachable members whose
  /// endpoints are published, through the configured bounded fan-out
  /// (recovery restores authenticated path connectivity to known members
  /// and quiesces; it never dials strangers or the local node, so it
  /// cannot add edges beyond the configured topology). Runs on the
  /// recovery worker (see [`run_recovery_worker`]), never inline in the
  /// supervisor's select loop.
  async fn observe_recovery(&self, immediate: bool) -> Result<RecoveryView> {
    let before = controller_view(self.recovery());
    let result = self.recovery_tick_inner(now_seconds, immediate).await;
    let after = controller_view(self.recovery());
    if after != before {
      self.events.emit(RecoveryChanged::new(after.clone()));
    }
    result.map(|()| after)
  }

  async fn recovery_tick_inner(&self, clock: impl FnOnce() -> u64, immediate: bool) -> Result<()> {
    let store = self.context().store();
    let local = self.context().identity().node().clone();
    let (_, known_members) =
      known_online_member_endpoints(self.exclusion_cache(), store, &local).await?;
    let known: BTreeSet<NodeId> = known_members.keys().cloned().collect();
    // Bound rotation state to current dial candidates, not dial history.
    self
      .endpoint_selector()
      .retain_members(|member| known_members.contains_key(member));
    // Observe sessions after the potentially slow membership read.
    let direct: BTreeSet<NodeId> = self
      .sessions()
      .lock()
      .map_err(|_| Error::poisoned("session table"))?
      .iter()
      .filter(|(_, entry)| entry.alive())
      .map(|(peer, _)| peer.clone())
      .collect();
    // Only this worker admits dials. Completions can only free more slots
    // after this snapshot, so the controller's full window fits the budget.
    let pending = self
      .recovery_pending
      .lock()
      .unwrap_or_else(PoisonError::into_inner)
      .clone();
    let now = clock();
    let step = {
      let mut controller = self
        .recovery()
        .lock()
        .map_err(|_| Error::poisoned("recovery controller"))?;
      controller.observe(&known, &direct);
      if immediate {
        controller.immediate(now);
      }
      // In-flight members still count in the observation. Exclude them
      // from the dial window only if *every* published endpoint is busy.
      // Keep the full endpoint list for the policy's stable index rotation.
      controller.step_if_due(
        now,
        &known,
        pending.len(),
        self.entropy().as_ref(),
        |peer| {
          pending.is_empty()
            || known_members.get(peer).is_some_and(|endpoints| {
              endpoints
                .iter()
                .any(|endpoint| !pending.contains(&(peer.clone(), endpoint.clone())))
            })
        },
      )
    };
    let Some(step) = step else {
      if immediate {
        return Ok(());
      }
      return self.maybe_prune_recovery_edges(&direct);
    };
    for member in step.targets {
      let Some(endpoints) = known_members.get(&member) else {
        continue;
      };
      // The selector advances this member's sweep independently of the
      // schedule and only returns descriptor-published endpoints.
      let Some(endpoint) = self.endpoint_selector().next_endpoint(&member, endpoints) else {
        continue;
      };
      // Recovery dials run in their own task so the tick worker never
      // blocks on a handshake (each holds its in-flight slot no longer
      // than the configured dial deadline plus the authentication
      // deadline); the shared dial lifecycle below owns the execution
      // and tracking mechanics, and the result is reconciled by the next
      // observation tick.
      spawn_member_dial(
        self,
        member,
        endpoint,
        DialClass::Recovery,
        report_recovery_dial_failure,
      );
    }
    Ok(())
  }

  /// Bounded pruning of recovery-accumulated redundant edges.
  /// While connected, retires at most one recovery-dialed session per
  /// cooldown, choosing the highest peer id deterministically. An edge is
  /// pruned only while at least one non-reclaimable session remains: a
  /// node holding only recovery-dialed sessions never prunes (those edges
  /// are its lifeline), so pruning can never re-isolate the node, and a
  /// restored primary edge (inbound on this side) gradually displaces the
  /// recovery mesh. Caller-configured, application, and inbound sessions
  /// are never reclaimed here.
  ///
  /// A probe can be the only bridge across a partition. Neither worker
  /// cuts it: the maintenance plane bounds how many it opens instead.
  /// It counts as a non-reclaimable edge for the star-preservation rule.
  ///
  /// The cooldown is an atomic because the tick state is Arc-shared
  /// between the two workers; only the recovery worker mutates it, so a
  /// racing read at worst shifts one cut by one tick.
  pub(super) fn maybe_prune_recovery_edges(&self, direct: &BTreeSet<NodeId>) -> Result<()> {
    let connected = match self.recovery().lock() {
      Ok(controller) => controller.state() == RecoveryState::Connected,
      // A poisoned lock only costs this tick's prune: the edge set
      // stays as it is.
      Err(_) => false,
    };
    if !connected {
      return Ok(());
    }
    let cooldown = self.prune_cooldown.load(Ordering::Relaxed);
    self
      .prune_cooldown
      .store(cooldown.saturating_sub(1), Ordering::Relaxed);
    if cooldown > 1 {
      return Ok(());
    }
    // The scan and the removal share ONE session-table lock span: the
    // victim is removed by the exact entry identity the scan observed
    // (re-verified as an alive, direct, recovery-dialed edge), so a
    // reconnect that replaces the map entry in any window can never be
    // retired as the old redundant edge (the dial class belongs to the
    // entry, not the key).
    let victim: Option<(NodeId, SessionEntry)> = {
      let mut sessions = self
        .sessions()
        .lock()
        .map_err(|_| Error::poisoned("session table"))?;
      let mut marked = Vec::new();
      let mut unmarked = Vec::new();
      for (peer, entry) in sessions.iter() {
        if !direct.contains(peer) || !entry.alive() {
          continue;
        }
        if reclaimable(entry) {
          marked.push(peer.clone());
        } else {
          unmarked.push(peer.clone());
        }
      }
      // The star-preservation rule: pruning requires a non-reclaimable
      // edge to keep this node connected, so the fallback route survives
      // the cut. The highest peer id remains the deterministic victim.
      let Some(victim) = marked.iter().max().cloned() else {
        return Ok(());
      };
      if unmarked.is_empty() {
        return Ok(());
      }
      let removable = sessions
        .get(&victim)
        .is_some_and(|entry| entry.alive() && reclaimable(entry));
      removable
        .then(|| sessions.remove(&victim).map(|entry| (victim, entry)))
        .flatten()
    };
    // Retire the exact observed entry outside the table lock; the entry
    // is already removed, so the key is free for a concurrent dial.
    let Some((victim, entry)) = victim else {
      return Ok(());
    };
    retire(&entry);
    self.events.emit(SessionChanged::new(victim.clone()));
    self
      .prune_cooldown
      .store(RECOVERY_PRUNE_COOLDOWN_TICKS, Ordering::Relaxed);
    tracing::debug!(
      peer = %victim.as_str(),
      class = ?entry.dial_class(),
      "pruned a redundant recovery-dialed edge"
    );
    Ok(())
  }
}

/// Whether one session edge is reclaimable by the redundancy prune: only a
/// recovery-dialed edge is. Caller-configured, application, and inbound
/// sessions are the node's own topology, and a bridge-probe edge is the
/// route across the partition it healed: cutting it would re-split what
/// the probe just joined (the degree plane's one-live-probe-edge cap
/// keeps probe edges from accumulating).
fn reclaimable(entry: &SessionEntry) -> bool {
  entry.dial_class() == DialClass::Recovery
}

/// Recovery counts distinct in-flight targets, not members: a slow
/// endpoint must not block rotation to another address of the same peer.
pub(super) type RecoveryDials = Arc<Mutex<BTreeSet<(NodeId, Endpoint)>>>;

/// Held across the dial await, including cancellation and panic unwind.
enum DialPermit {
  Recovery {
    pending: RecoveryDials,
    target: (NodeId, Endpoint),
  },
  Maintenance(Arc<AtomicUsize>),
}

impl DialPermit {
  fn acquire(
    state: &TickState, class: DialClass, peer: &NodeId, endpoint: &Endpoint,
  ) -> Option<Self> {
    match class {
      DialClass::Recovery => {
        let pending = &state.recovery_pending;
        let target = (peer.clone(), endpoint.clone());
        if !pending
          .lock()
          .unwrap_or_else(PoisonError::into_inner)
          .insert(target.clone())
        {
          return None;
        }
        Some(Self::Recovery {
          pending: Arc::clone(pending),
          target,
        })
      }
      DialClass::Caller | DialClass::Probe => {
        state.maintenance_pending.fetch_add(1, Ordering::Relaxed);
        Some(Self::Maintenance(Arc::clone(&state.maintenance_pending)))
      }
    }
  }
}

impl Drop for DialPermit {
  fn drop(&mut self) {
    match self {
      Self::Recovery { pending, target } => {
        pending
          .lock()
          .unwrap_or_else(PoisonError::into_inner)
          .remove(target);
      }
      Self::Maintenance(pending) => {
        pending.fetch_sub(1, Ordering::Relaxed);
      }
    }
  }
}

/// The plane-owned failure diagnostics the shared dial lifecycle calls
/// when a member dial resolves to an error: each plane keeps its own
/// log target, level, and message: a recovery failure is expected while
/// a peer restarts and surfaces at warn for the controller's next
/// observation tick; a maintenance failure is best-effort by contract
/// and stays at debug.
pub(super) type DialFailureReport = fn(&NodeId, &Error);

/// The dial lifecycle both dial planes share (recovery fan-out and
/// degree maintenance): resolve the endpoint's transport, spawn
/// [`dial_member`] in its own task under a scoped [`DialPermit`] (the
/// slot releases on completion, panic unwind, or cancellation), and
/// register the JoinHandle with the tracked connection-task set the
/// supervisor reaps and the shutdown path drains. The planes keep
/// their own selection policies and budgets: the edge class determines
/// which plane's permit the task holds.
///
/// Outcomes feed the selection policy only after the transport resolves:
/// an endpoint whose scheme has no registered transport fails before
/// any observation exists, so it stays "unobserved" to an
/// outcome-weighted policy (the selector has already advanced).
pub(super) fn spawn_member_dial(
  state: &TickState, peer: NodeId, receiver: Endpoint, class: DialClass, report: DialFailureReport,
) {
  let transport = match state.extensions.resolve_transport(&receiver.selector()) {
    Ok(transport) => transport,
    // No transport for the endpoint: the dial cannot even start, so no
    // in-flight slot is taken, and the next tick picks again (possibly
    // the same member).
    Err(error) => {
      debug!(
        peer = %peer.as_str(),
        endpoint = %receiver.as_str(),
        kind = ?error.kind(),
        "member dial unresolvable"
      );
      return;
    }
  };
  let Some(permit) = DialPermit::acquire(state, class, &peer, &receiver) else {
    return;
  };
  let operations = Arc::clone(&state.operations);
  let driver = state.driver().clone();
  let sessions = state.sessions().clone();
  let packet = state.packet().clone();
  let shutdown = state.shutdown.clone();
  let connection_tasks = state.connection_tasks().clone();
  let dial_deadline = state.config().dial_deadline();
  // The dial's outcome feeds the endpoint-selection policy's observation
  // table (a no-op under the default published-order policy): the scheme
  // keyed EWMA is what the outcome-weighted built-in ranks candidates
  // from. Strictly observational: the dial path itself never branches
  // on it.
  let selector = state.endpoint_selector().clone();
  state.connection_tasks().spawn(async move {
    let _slot = permit;
    // Shutdown can win between tick dispatch and this task's first poll.
    if shutdown.has_changed().unwrap_or(true) {
      return;
    }
    let started = Instant::now();
    let result = dial_member(
      transport,
      driver,
      sessions,
      packet,
      shutdown,
      connection_tasks,
      receiver.clone(),
      &peer,
      class,
      dial_deadline,
    )
    .await;
    selector.observe_outcome(
      &receiver,
      match &result {
        Ok(_) => DialObservation::Delivered(started.elapsed()),
        Err(_) => DialObservation::Failed,
      },
    );
    if let Err(error) = result {
      report(&peer, &error);
    } else {
      // A restart can interrupt the original join's publication.
      kick_self_descriptor_publication(&operations);
    }
  });
}

/// The recovery plane's failure diagnostics for the shared dial
/// lifecycle: a refused dial is expected while a peer restarts; the
/// failure surfaces at warn for the recovery controller's next
/// observation tick.
fn report_recovery_dial_failure(peer: &NodeId, error: &Error) {
  tracing::warn!(
    peer = %peer.as_str(),
    kind = ?error.kind(),
    "recovery dial failed"
  );
}

/// The memoized departed-members exclusion set, keyed by the store
/// revision it was computed at. Shared between the supervisor's own
/// pages/ticks and the identity effects (the checkpoint guard), so the
/// memo serves one truth per incarnation.
pub(super) type ExclusionCache = Arc<Mutex<Option<(StoreRevision, Departed)>>>;

type Departed = Arc<BTreeSet<NodeId>>;

/// The public recovery observation over one controller snapshot:
/// whether an authenticated path exists, the diagnostic count of
/// candidates without direct sessions, and the next scheduled attempt.
/// Shared by the supervisor's read and the start-recovery effect, so
/// both report the one controller truth.
pub(super) fn recovery_view(controller: &RecoveryController) -> RecoveryView {
  let now = now_seconds();
  RecoveryView::new(
    controller.state() == RecoveryState::Connected,
    controller.pending_count(),
    controller.next_attempt_seconds(now).and_then(from_seconds),
  )
}

/// Share one leave scan per store revision across ticks, member views
/// and the checkpoint guard. A poisoned cache only costs a recompute.
pub(super) async fn departed_exclusions(
  cache: &ExclusionCache, snapshot: &dyn StoreSnapshot,
) -> Result<Departed> {
  let revision = snapshot.revision().clone();
  if let Ok(guard) = cache.lock()
    && let Some((cached_revision, cached)) = guard.as_ref()
    && cached_revision == &revision
  {
    return Ok(cached.clone());
  }
  let departed = Arc::new(left_nodes_through(snapshot, i64::MAX).await?);
  if let Ok(mut guard) = cache.lock() {
    *guard = Some((revision, departed.clone()));
  }
  Ok(departed)
}

#[cfg(test)]
mod tests {
  use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{
      Arc,
      atomic::{AtomicUsize, Ordering},
    },
  };

  use tokio::sync::watch;

  use super::{DialClass, DialPermit, run_recovery_worker_with_schedule, spawn_member_dial};
  use crate::{
    BoxFuture, Endpoint, NodeConfig,
    membership::recovery::{RecoveryController, RecoveryPolicy},
    provider::{
      CommitOutcome, ReconcileOutcome, Storage, StorageFactory, StoreCapabilities,
      StoreRequirements, StoreSnapshot, StoreTransaction,
    },
    runtime::supervisor::test_support::{
      insert_live_session, install_member, member_id, member_key, reference_and_config,
      refusing_peer, silent_peer, supervisor_over,
    },
  };

  fn endpoint(port: u16) -> Endpoint {
    Endpoint::parse(&format!("wss://10.0.0.1:{port}")).unwrap()
  }

  fn node(value: u8) -> crate::NodeId {
    crate::NodeId::parse(&format!("node-{value:021}")).unwrap()
  }

  #[test]
  fn a_deadline_outside_the_host_clock_does_not_break_recovery_observation() {
    let mut controller = RecoveryController::new(RecoveryPolicy::new(1, u64::MAX, u64::MAX));
    let members = BTreeSet::from([node(1)]);
    controller.observe(&members, &BTreeSet::new());
    // Activation is immediate. Only a dispatched step has a retry deadline.
    controller.next_step(
      u64::MAX - 1,
      &members,
      &crate::identity::testing::SequenceEntropy::default(),
    );
    assert_eq!(controller.next_attempt_seconds(0), Some(u64::MAX));
    let view = super::recovery_view(&controller);
    assert_eq!(view.unreachable_members(), 1);
    assert_eq!(
      view.next_attempt_at(),
      std::time::UNIX_EPOCH.checked_add(std::time::Duration::from_secs(u64::MAX))
    );
  }

  /// The failover liveness contract, exhaustively: for every
  /// candidate count (1..=8), endpoint count (1..=4), and fan-out
  /// (1, 2, 3), driving `candidates * endpoints` recovery steps must
  /// dial every endpoint of every member at least once. A shared
  /// schedule-level serial fails this whenever
  /// gcd(candidate_count, endpoint_count) > 1 (the aliasing above);
  /// independent per-member rotations avoid it. Driven through the
  /// endpoint selector, the shared implementation the recovery and
  /// degree planes both resolve through, with the default
  /// published-order policy, so the contract pins the exact rotation
  /// the planes run.
  #[test]
  fn every_member_sweeps_every_endpoint_for_any_schedule_shape() {
    for candidate_count in 1..=8_usize {
      for endpoint_count in 1..=4_usize {
        for fan_out in [1_usize, 2, 3] {
          let entropy = crate::identity::testing::SequenceEntropy::default();
          let candidates: BTreeSet<crate::NodeId> = (0..u8::try_from(candidate_count).unwrap())
            .map(node)
            .collect();
          let endpoints: BTreeMap<crate::NodeId, Vec<Endpoint>> = candidates
            .iter()
            .map(|member| {
              (
                member.clone(),
                (1..=u16::try_from(endpoint_count).unwrap())
                  .map(endpoint)
                  .collect::<Vec<_>>(),
              )
            })
            .collect();
          let mut controller = RecoveryController::new(RecoveryPolicy::new(fan_out, 1, 60));
          controller.observe(&candidates, &BTreeSet::new());
          let selector =
            crate::EndpointSelector::new(std::sync::Arc::new(crate::PublishedOrderPolicy));
          let mut dialed: BTreeMap<crate::NodeId, BTreeSet<usize>> = BTreeMap::new();
          for step in 0..candidate_count * endpoint_count {
            let decision = controller.next_step(step as u64, &candidates, &entropy);
            for target in decision.targets {
              let index = selector
                .next_endpoint(&target, &endpoints[&target])
                .and_then(|landed| endpoints[&target].iter().position(|other| *other == landed))
                .unwrap();
              dialed.entry(target).or_default().insert(index);
            }
          }
          for member in &candidates {
            let indexes = dialed.get(member).cloned().unwrap_or_default();
            assert_eq!(
              indexes,
              (0..endpoint_count).collect::<BTreeSet<_>>(),
              "candidates={candidate_count} endpoints={endpoint_count} fan_out={fan_out}: \
               member {member:?} must sweep all its endpoints"
            );
          }
        }
      }
    }
  }

  /// The gated-snapshot injection: once armed, every `snapshot` call
  /// parks forever (and counts itself), so the test holds one tick's
  /// storage IO open for as long as it wants. Every read path of a tick
  /// enters the store through one snapshot, so gating here gates the
  /// tick.
  #[derive(Debug)]
  struct SnapshotGate {
    hold: std::sync::atomic::AtomicBool,
    entered: std::sync::atomic::AtomicUsize,
    entries: watch::Sender<usize>,
  }

  #[derive(Debug)]
  struct GatedFactory {
    inner: Arc<dyn StorageFactory>,
    gate: Arc<SnapshotGate>,
  }

  impl StorageFactory for GatedFactory {
    fn open<'a>(
      &'a self, requirements: StoreRequirements,
    ) -> BoxFuture<'a, crate::Result<Box<dyn Storage>>> {
      let inner = &self.inner;
      let gate = Arc::clone(&self.gate);
      Box::pin(async move {
        let storage = inner.open(requirements).await?;
        Ok(Box::new(GatedStorage { storage, gate }) as Box<dyn Storage>)
      })
    }
  }

  #[derive(Debug)]
  struct GatedStorage {
    storage: Box<dyn Storage>,
    gate: Arc<SnapshotGate>,
  }

  impl Storage for GatedStorage {
    fn capabilities(&self) -> StoreCapabilities {
      self.storage.capabilities()
    }

    fn snapshot<'a>(&'a self) -> BoxFuture<'a, crate::Result<Box<dyn StoreSnapshot>>> {
      let gate = Arc::clone(&self.gate);
      let storage = &self.storage;
      Box::pin(async move {
        if gate.hold.load(std::sync::atomic::Ordering::Relaxed) {
          gate
            .entered
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
          gate
            .entries
            .send_replace(gate.entered.load(std::sync::atomic::Ordering::Relaxed));
          // Park until the test ends: a tick whose storage IO never
          // resolves is the slow-store shape under test.
          std::future::pending::<()>().await;
        }
        storage.snapshot().await
      })
    }

    fn commit<'a>(
      &'a self, transaction: StoreTransaction,
    ) -> BoxFuture<'a, crate::Result<CommitOutcome>> {
      self.storage.commit(transaction)
    }

    fn reconcile<'a>(
      &'a self, transaction: &'a crate::TransactionId, digest: &'a crate::Digest,
    ) -> BoxFuture<'a, crate::Result<ReconcileOutcome>> {
      self.storage.reconcile(transaction, digest)
    }

    fn flush<'a>(&'a self) -> BoxFuture<'a, crate::Result<()>> {
      self.storage.flush()
    }
  }

  #[tokio::test]
  async fn a_stalled_control_read_does_not_block_recovery_status_or_shutdown() {
    use crate::runtime::Control;

    let gate = Arc::new(SnapshotGate {
      hold: false.into(),
      entered: 0.into(),
      entries: watch::channel(0).0,
    });
    let factory = Arc::new(GatedFactory {
      inner: crate::identity::testing::fresh_reference().1,
      gate: gate.clone(),
    });
    let (client, ..) = supervised_runtime(factory, NodeConfig::new()).await;
    let mut entries = gate.entries.subscribe();
    gate.hold.store(true, Ordering::Relaxed);
    let read = client.send_command(|reply| Control::GetResource {
      name: crate::ResourceName::parse("example.org/resources/slow").unwrap(),
      reply,
    });
    tokio::pin!(read);
    let guard = std::time::Duration::from_secs(3);
    tokio::select! {
      result = &mut read => panic!("read was not gated: {result:?}"),
      result = tokio::time::timeout(guard, entries.changed()) => result.unwrap().unwrap(),
    }
    tokio::time::timeout(
      guard,
      client.send_command(|reply| Control::GetRecovery { reply }),
    )
    .await
    .expect("a snapshot must not block the recovery view")
    .unwrap();
    tokio::time::timeout(guard, client.shutdown())
      .await
      .expect("shutdown must cancel control reads")
      .unwrap();
    assert_eq!(
      read.await.unwrap_err().kind(),
      crate::ErrorKind::ShuttingDown
    );
  }

  /// Boundedness of the derived recovery tick:
  /// while one tick's storage IO never resolves, NO further tick work
  /// piles up behind it: after two more schedule deadlines fire, exactly
  /// one gated snapshot has been entered. A spawn-per-tick or queued
  /// design would start one tick per deadline and grow the
  /// counter; the single worker (and sched's in-flight skip) holds the
  /// work at one tick.
  #[tokio::test]
  async fn recovery_worker_holds_one_tick_in_flight_under_a_stalled_store() {
    let reference = Arc::new(crate::storage::contract::ReferenceFactory::new(
      crate::storage::contract::required_capabilities(),
    ));
    let gate = Arc::new(SnapshotGate {
      hold: std::sync::atomic::AtomicBool::new(false),
      entered: std::sync::atomic::AtomicUsize::new(0),
      entries: watch::channel(0).0,
    });
    let factory: Arc<dyn StorageFactory> = Arc::new(GatedFactory {
      inner: reference as Arc<dyn StorageFactory>,
      gate: Arc::clone(&gate),
    });
    // An hourly anti-entropy cadence keeps the sync driver out of the
    // armed window: its next round is far past every wait below.
    let config = NodeConfig::new()
      .with_anti_entropy_schedule("{*}-{*}-{*}T{0}:{0}:{0}Z")
      .unwrap();
    let (supervisor, _entropy, _sessions) = supervisor_over(factory, config).await;
    assert_eq!(
      gate.entered.load(std::sync::atomic::Ordering::Relaxed),
      0,
      "no snapshot may be gated before the gate is armed"
    );

    let ticks = supervisor.tick_state().unwrap();
    let mut entries = gate.entries.subscribe();
    gate.hold.store(true, std::sync::atomic::Ordering::Relaxed);
    // A one-second cadence exercises the overlap policy without waiting
    // for the production ten-second schedule.
    let worker = tokio::spawn(run_recovery_worker_with_schedule(
      Arc::new(ticks),
      "{*}-{*}-{*}T{*}:{*}:{*}Z",
      tokio::sync::mpsc::channel(1).1,
    ));

    // The first scheduled tick reaches the gated snapshot (a watch
    // value, so no wakeup is lost). The box is a hang guard, not a
    // latency claim.
    tokio::time::timeout(std::time::Duration::from_secs(30), entries.changed())
      .await
      .expect("the first tick must reach the store")
      .unwrap();
    assert_eq!(*entries.borrow_and_update(), 1);

    // Two more schedule deadlines pass while the first tick is still
    // parked on the store: no second tick may start.
    tokio::time::sleep(std::time::Duration::from_millis(2_500)).await;
    assert_eq!(
      gate.entered.load(std::sync::atomic::Ordering::Relaxed),
      1,
      "overlapping ticks must be skipped, never queued"
    );

    worker.abort();
  }

  #[tokio::test]
  async fn recovery_does_not_queue_behind_a_stalled_retention_pass() {
    use crate::{
      TaskKind,
      runtime::task_manager::{TaskPayload, TaskSpec},
    };
    let config = NodeConfig::new()
      .with_task_reconcile_controller_slots(1)
      .unwrap()
      .with_recovery_schedule("{*}-{*}-{*}T{*}:{*}:{*}Z")
      .unwrap();
    let (client, ..) =
      supervised_runtime(crate::identity::testing::fresh_reference().1, config).await;
    let tasks = client.admit().unwrap();
    let started = Arc::new(tokio::sync::Notify::new());
    let ready = started.clone();
    tasks
      .submit(
        TaskSpec::new(TaskKind::TOMBSTONE_COLLECTION, TaskPayload::None),
        Arc::new(move |_, _| {
          let ready = ready.clone();
          Box::pin(async move {
            ready.notify_one();
            std::future::pending().await
          })
        }),
      )
      .await
      .unwrap();
    let guard = std::time::Duration::from_secs(5);
    tokio::time::timeout(guard, async {
      started.notified().await;
      while !tasks
        .observer
        .table
        .has_non_terminal(&TaskKind::RESOURCE_REMOVAL_RETENTION)
      {
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
      }
    })
    .await
    .expect("retention must be queued behind the occupied controller slot");
    let task = crate::runtime::start_recovery(tasks).await.unwrap();
    tokio::time::timeout(guard, task.wait())
      .await
      .expect("retention stalled manual recovery")
      .unwrap();
    assert!(
      tasks
        .observer
        .table
        .has_non_terminal(&TaskKind::RESOURCE_REMOVAL_RETENTION)
    );
    client.shutdown().await.unwrap();
  }

  /// The identity-tombstone GC rides the periodic retention
  /// sweeps, gated on the cleanup checkpoint: with no checkpoint the pass
  /// is a no-op (the collected tombstone stays), and once a checkpoint
  /// makes the tombstone eligible the pass collects it.
  #[tokio::test]
  async fn retention_worker_collects_identity_tombstones_only_under_a_checkpoint() {
    use crate::identity::{
      cleanup::issue_checkpoint, leave::is_left, testing::fresh_reference,
      trust::store::adopt_binding,
    };

    let (_reference, factory) = fresh_reference();
    let (supervisor, entropy, _sessions) = supervisor_over(factory, NodeConfig::new()).await;
    let ticks = supervisor.tick_state().unwrap();
    let context = ticks.context();
    let store = context.store();
    let subject = member_id(9_000);
    adopt_binding(store, entropy.as_ref(), &subject, &member_key(9_000))
      .await
      .unwrap();
    record_removal(&ticks, &subject).await;
    assert!(is_left(store, &subject).await.unwrap());

    // No checkpoint: the pass is a no-op and the tombstone stays.
    ticks.collected_tombstone_sweep().await;
    assert!(
      is_left(store, &subject).await.unwrap(),
      "without a checkpoint the sweep must not collect"
    );

    // A checkpoint makes the tombstone eligible: the retention pass
    // collects it.
    issue_checkpoint(context, entropy.as_ref()).await.unwrap();
    ticks.retention_pass().await;
    assert!(
      !is_left(store, &subject).await.unwrap(),
      "the retention pass must collect an eligible tombstone"
    );
  }

  /// A silent peer that reports BOTH acceptance and close: it accepts
  /// every connection, swallows the client's bytes without ever
  /// answering (a wss dial parks in the TLS handshake until its
  /// deadline), and counts the connection closed the moment the dial
  /// side drops the socket. The close count is the observable the
  /// shutdown-ordering assertion needs: an aborted dial drops its
  /// transport immediately, while a dial nobody owns holds it until
  /// the deadline.
  async fn closing_silent_peer() -> (
    u16,
    Arc<std::sync::atomic::AtomicUsize>,
    Arc<std::sync::atomic::AtomicUsize>,
    tokio::task::JoinHandle<()>,
  ) {
    use tokio::io::AsyncReadExt;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let accepted = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let closed = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let (peer_accepted, peer_closed) = (Arc::clone(&accepted), Arc::clone(&closed));
    let handle = tokio::spawn(async move {
      let mut readers = tokio::task::JoinSet::new();
      while let Ok((stream, _)) = listener.accept().await {
        peer_accepted.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let closed = Arc::clone(&peer_closed);
        readers.spawn(async move {
          let mut stream = stream;
          let mut sink = [0_u8; 256];
          // Swallow every byte and never answer: the client's handshake
          // waits forever, and the first EOF or error marks the dial
          // side gone.
          loop {
            match stream.read(&mut sink).await {
              Ok(0) | Err(_) => break,
              Ok(_) => {}
            }
          }
          closed.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        });
      }
    });
    (port, accepted, closed, handle)
  }

  /// A caller-registered transport whose connect future counts the
  /// attempt and then panics mid-dial: a custom
  /// transport future unwinding through the dial task. The attempt
  /// counter is the observable: it rising again after the panic proves a
  /// later dial still launched.
  #[derive(Debug)]
  struct PanickingWire {
    attempts: Arc<AtomicUsize>,
  }

  impl crate::TransportProvider for PanickingWire {
    fn bind(
      &self, _endpoint: Endpoint,
    ) -> crate::BoxFuture<'static, crate::Result<Box<dyn crate::ProviderListener>>> {
      Box::pin(async { Err(crate::Error::not_found("listener")) })
    }

    fn connect(
      &self, _endpoint: Endpoint,
    ) -> crate::BoxFuture<'static, crate::Result<Box<dyn crate::TransportStream>>> {
      let attempts = Arc::clone(&self.attempts);
      Box::pin(async move {
        attempts.fetch_add(1, Ordering::Relaxed);
        panic!("the custom transport's connect future panics mid-dial");
      })
    }
  }

  /// Installs one dialable member (descriptor plus trusted binding)
  /// straight into the reference factory's state, the same pair
  /// `test_support::install_member` lays through the supervisor's store,
  /// injected here before the runtime opens the factory: the real
  /// supervision path owns the store from `spawn_runtime` on, and the
  /// reference factory refuses a second open while the node holds it.
  fn install_dialable_member(
    reference: &Arc<crate::storage::contract::ReferenceFactory>, seed: u64, endpoint: Endpoint,
  ) {
    let node = member_id(seed);
    let descriptor =
      crate::membership::NodeDescriptor::new(node.clone(), member_key(seed), vec![endpoint], 1, 1);
    let namespace =
      crate::storage::families::namespace(crate::membership::NODE_DESCRIPTOR_NAMESPACE).unwrap();
    let key = crate::StoreKey::new(Arc::from(node.as_str().as_bytes().to_vec()));
    // The injected descriptor row is the sealed row envelope over the
    // record bytes: exactly what the production persist path stores.
    crate::identity::testing::inject_enveloped_entry(
      reference,
      &namespace,
      &key,
      descriptor.encode().unwrap(),
    );
    let (binding_namespace, binding_key) =
      crate::identity::records::identity_binding_key(&node).unwrap();
    let binding = crate::identity::records::IdentityBinding::new(node, member_key(seed));
    crate::identity::testing::inject_enveloped_entry(
      reference,
      &binding_namespace,
      &binding_key,
      binding.encode().unwrap(),
    );
  }

  /// Boots a node through the REAL supervision path (`spawn_runtime` then
  /// `supervise`, the same construction `NodeBuilder::start` performs)
  /// and hands the test the tracked connection-task registry the
  /// shutdown path drains, so the test observes exactly the handles
  /// `into_dependencies` aborts and `finish_shutdown` awaits.
  async fn supervised_runtime(
    reference: Arc<dyn StorageFactory>, config: NodeConfig,
  ) -> (
    crate::runtime::RuntimeClient,
    Arc<crate::runtime::connections::ConnectionTasks>,
    Arc<AtomicUsize>,
  ) {
    let keys = crate::identity::testing::ScriptedKeys::full();
    let entropy: Arc<dyn crate::api::Entropy> =
      Arc::new(crate::identity::testing::SequenceEntropy::default());
    let mut extensions = crate::extension_registry::ExtensionRegistry::new();
    extensions.register_default().unwrap();
    // The panicking custom transport the panic tests dial through,
    // under its own scheme name: only endpoints that advertise it
    // resolve here, so the other fixtures never touch it.
    let attempts = Arc::new(AtomicUsize::new(0));
    extensions
      .register_transport(
        crate::TransportName::parse("panicwire").unwrap(),
        Arc::new(PanickingWire {
          attempts: Arc::clone(&attempts),
        }),
      )
      .unwrap();
    let (revision_tx, _revision_rx) = tokio::sync::watch::channel(0_u64);
    let (round_tx, round_rx) =
      tokio::sync::mpsc::channel(crate::runtime::SYNC_ROUND_CHANNEL_CAPACITY);
    let (packet_tx, packet_rx) =
      tokio::sync::mpsc::channel(crate::runtime::PACKET_CHANNEL_CAPACITY);
    let connection_tasks = Arc::default();
    let extensions = Arc::new(extensions);
    // The same registration-channel resolution the node builder applies.
    let route_policy = extensions
      .effective_route_policy(config.route_policy())
      .unwrap();
    let endpoint_policy = extensions
      .effective_endpoint_policy(config.endpoint_policy(), config.endpoint_preference())
      .unwrap();
    let client = crate::runtime::spawn_runtime(
      crate::runtime::RuntimeDependencies {
        storage_factory: reference,
        context: None,
        keys: Some(keys.as_provider()),
        config,
        route_policy,
        endpoint_policy,
        entropy,
        extensions,
        sessions: Default::default(),
        routes: Default::default(),
        events: Arc::new(crate::node::EventHub::new()),
        member_revision: crate::node::MemberRevisionSignal::new(revision_tx),
        leave_applied: crate::membership::sync::LeaveAppliedSignal::new(),
        reconcile: None,
        sync_round_requests: round_tx,
        connection_tasks: Arc::clone(&connection_tasks),
        listeners: Default::default(),
        task_manager: None,
        tasks: None,
        operations: None,
        runtime_seed: None,
      },
      (packet_tx, packet_rx),
      round_rx,
    )
    .await
    .unwrap();
    (client, connection_tasks, attempts)
  }

  #[tokio::test]
  async fn supervision_reaps_completed_connections_without_another_registration_or_tick() {
    let (reference, config) = reference_and_config();
    let never = "{*}-02-30T{*}:{*}:{*}Z";
    let config = config
      .with_recovery_schedule(never)
      .unwrap()
      .with_degree_schedule(never)
      .unwrap()
      .with_anti_entropy_schedule(never)
      .unwrap();
    let (client, tracked, _) = supervised_runtime(reference, config).await;
    // The trigger engine is the only resident in this registry.
    assert_eq!(tracked.jobs.lock().unwrap().len(), 1);
    for _ in 0..2 {
      let (release, wait) = tokio::sync::oneshot::channel();
      let (done, finished) = tokio::sync::oneshot::channel();
      tracked.spawn(async move {
        wait.await.unwrap();
        done.send(()).unwrap();
      });
      assert_eq!(tracked.jobs.lock().unwrap().len(), 2);
      release.send(()).unwrap();
      finished.await.unwrap();
      tokio::time::timeout(std::time::Duration::from_secs(2), async {
        while tracked.jobs.lock().unwrap().len() != 1 {
          tokio::task::yield_now().await;
        }
      })
      .await
      .expect("the supervisor must join the finished task even while idle");
    }
    client.shutdown().await.unwrap();
    assert!(tracked.jobs.lock().unwrap().is_empty());
  }

  #[tokio::test]
  async fn untrackable_member_dial_releases_its_slot_without_spawning() {
    let (factory, config) = reference_and_config();
    let (supervisor, ..) = supervisor_over(factory, config).await;
    let ticks = supervisor.tick_state().unwrap();
    let registry = Arc::clone(ticks.connection_tasks());
    std::thread::spawn(move || {
      let _guard = registry.jobs.lock().unwrap();
      panic!("poison the connection tasks");
    })
    .join()
    .unwrap_err();

    spawn_member_dial(
      &ticks,
      member_id(101),
      endpoint(443),
      DialClass::Recovery,
      |_, _| panic!("untracked dial ran"),
    );
    // No yield: even an aborted spawned task would still hold its permit.
    assert!(ticks.recovery_pending.lock().unwrap().is_empty());
  }

  #[tokio::test]
  async fn shutdown_between_member_dial_dispatch_and_first_poll_prevents_connect() {
    let (factory, config) = reference_and_config();
    let (supervisor, ..) = supervisor_over(factory, config).await;
    let ticks = supervisor.tick_state().unwrap();
    let (port, accepted, holder) = silent_peer().await;
    spawn_member_dial(
      &ticks,
      member_id(101),
      Endpoint::parse(&format!("wss://127.0.0.1:{port}")).unwrap(),
      DialClass::Recovery,
      |_, _| panic!("dial ran after shutdown"),
    );
    assert_eq!(ticks.recovery_pending.lock().unwrap().len(), 1);
    ticks.operations.planes().shutdown.send(()).unwrap();
    ticks
      .connection_tasks()
      .take()
      .join_next()
      .await
      .unwrap()
      .unwrap();
    assert!(ticks.recovery_pending.lock().unwrap().is_empty());
    assert_eq!(accepted.load(Ordering::Relaxed), 0);
    holder.abort();
  }

  /// A recovery dial is a spawned task whose
  /// JoinHandle must be registered in the tracked connection-task set,
  /// or shutdown neither cancels nor awaits it. This drives the real
  /// shutdown path end to end: the node's recovery worker dials a
  /// member whose endpoint parks in the TLS handshake against a silent
  /// peer (a 30s dial deadline holds it there), then
  /// `RuntimeClient::shutdown` (the control message, `into_dependencies`,
  /// `finish_shutdown`, and the reply) must (a) resolve far inside that
  /// deadline because the dial is aborted, and (b) leave the dial task
  /// finished by then: `finish_shutdown` awaits every drained handle
  /// before the reply resolves, so the dial's transport drops with it
  /// and the silent peer observes the connection close with the reply.
  /// A detached dial would hold the socket until the deadline, and the
  /// registration poll and the close poll would both time out.
  #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
  async fn shutdown_aborts_and_awaits_an_in_flight_recovery_dial() {
    let reference = Arc::new(crate::storage::contract::ReferenceFactory::new(
      crate::storage::contract::required_capabilities(),
    ));
    // A dial deadline far beyond every box below, so a parked dial is
    // observable as parked and never as briefly slow, and a fan-out of
    // one, so exactly one dial is ever in flight for the one member.
    // The per-second recovery schedule keeps the first tick inside a
    // second instead of racing the default ten-second boundary.
    let config = NodeConfig::new()
      .with_dial_deadline(std::time::Duration::from_secs(30))
      .unwrap()
      .with_recovery_schedule("{*}-{*}-{*}T{*}:{*}:{*}Z")
      .unwrap()
      .with_recovery_policy(
        crate::RecoveryConfig::new(
          1,
          std::time::Duration::from_secs(1),
          std::time::Duration::from_secs(2),
        )
        .unwrap(),
      );
    let (port, accepted, closed, holder) = closing_silent_peer().await;
    install_dialable_member(
      &reference,
      101,
      Endpoint::parse(&format!("wss://127.0.0.1:{port}")).unwrap(),
    );

    let (client, connection_tasks, _attempts) = supervised_runtime(reference, config).await;

    // The recovery worker's next scheduled tick dials the only member:
    // the peer accepts the connection and the dial parks in the TLS
    // handshake for its 30s deadline.
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
      loop {
        if accepted.load(std::sync::atomic::Ordering::Relaxed) >= 1 {
          break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
      }
    })
    .await
    .expect("the recovery tick must dial the silent member");

    // The parked dial's JoinHandle must sit in the tracked set the
    // shutdown path drains: an empty set means the dial is detached.
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
      loop {
        if connection_tasks.jobs.lock().unwrap().len() > 1 {
          break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
      }
    })
    .await
    .expect("the recovery dial must register its JoinHandle");

    // (a) The shutdown reply resolves far inside the parked dial's
    // deadline: the dial is aborted with the node, not awaited alive.
    tokio::time::timeout(std::time::Duration::from_secs(5), client.shutdown())
      .await
      .expect("shutdown must not wait out the parked dial's deadline")
      .expect("the shutdown reply must resolve");

    // (b) The dial task was aborted and awaited BEFORE the reply
    // resolved (finish_shutdown awaits every drained handle first), so
    // its transport is gone and the silent peer sees the connection
    // close immediately: the box only tolerates the peer-side read
    // wakeup, never a lingering dial.
    tokio::time::timeout(std::time::Duration::from_secs(2), async {
      loop {
        if closed.load(std::sync::atomic::Ordering::Relaxed) >= 1 {
          break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
      }
    })
    .await
    .expect("the parked dial must close with the shutdown reply");
    holder.abort();
  }

  #[tokio::test]
  async fn manual_recovery_dials_a_silent_endpoint_only_once_until_completion() {
    use std::time::Duration;

    let (reference, config) = reference_and_config();
    let (supervisor, ..) = supervisor_over(reference.clone(), config).await;
    let ticks = supervisor.tick_state().unwrap();
    let (port, accepted, holder) = silent_peer().await;
    install_member(&supervisor, &reference, 101, &[port]).await;

    for attempt in 1..=2 {
      ticks.observe_recovery(true).await.unwrap();
      tokio::time::timeout(Duration::from_secs(1), async {
        while accepted.load(Ordering::Relaxed) < attempt {
          tokio::task::yield_now().await;
        }
      })
      .await
      .expect("a free endpoint must receive the manual dial");

      // A manual reply waits only for dispatch. Count tracked tasks now,
      // before a second connect would even need to reach the listener.
      ticks.observe_recovery(true).await.unwrap();
      let mut dials = ticks.connection_tasks().take();
      assert_eq!(dials.len(), 1, "duplicate dial while TLS is stalled");
      if attempt == 1 {
        // Let the first dial finish at its deadline, then retry the same pair.
        tokio::time::timeout(Duration::from_secs(5), dials.join_next())
          .await
          .unwrap()
          .unwrap()
          .unwrap();
      } else {
        dials.abort_all();
        assert!(dials.join_next().await.unwrap().unwrap_err().is_cancelled());
      }
      assert_eq!(accepted.load(Ordering::Relaxed), attempt);
      assert!(ticks.recovery_pending.lock().unwrap().is_empty());
    }
    holder.abort();
  }

  #[tokio::test]
  async fn a_stalled_member_cannot_consume_the_last_free_slot_twice() {
    use std::time::Duration;
    let (reference, config) = reference_and_config();
    let config = config
      .with_dial_deadline(Duration::from_secs(30))
      .unwrap()
      .with_recovery_policy(
        crate::RecoveryConfig::new(2, Duration::from_secs(1), Duration::from_secs(2)).unwrap(),
      );
    let (supervisor, ..) = supervisor_over(reference.clone(), config).await;
    let ticks = supervisor.tick_state().unwrap();
    let (stalled, accepted, holder) = silent_peer().await;
    let (refused, rejecting) = refusing_peer().await;
    install_member(&supervisor, &reference, 101, &[stalled]).await;
    install_member(&supervisor, &reference, 102, &[refused]).await;
    ticks.observe_recovery(true).await.unwrap();
    let mut first = ticks.connection_tasks().take();
    assert_eq!(first.len(), 2);
    tokio::time::timeout(Duration::from_secs(5), first.join_next())
      .await
      .unwrap()
      .unwrap()
      .unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
      while accepted.load(Ordering::Relaxed) == 0 {
        tokio::task::yield_now().await;
      }
    })
    .await
    .expect("the first peer must still be holding the connection");
    assert_eq!(ticks.recovery_pending.lock().unwrap().len(), 1);
    let view = ticks.observe_recovery(true).await.unwrap();
    assert_eq!(view.unreachable_members(), 2);
    let mut retry = ticks.connection_tasks().take();
    assert_eq!(retry.len(), 1, "the free slot must retry the other member");
    tokio::time::timeout(Duration::from_secs(5), retry.join_next())
      .await
      .unwrap()
      .unwrap()
      .unwrap();
    assert_eq!(accepted.load(Ordering::Relaxed), 1);
    first.shutdown().await;
    holder.abort();
    rejecting.abort();
  }

  /// The in-flight bound, through the real recovery tick: while a
  /// previous step's dial stays parked against a silent peer, the next
  /// step must hold the in-flight count AT the fan-out bound, clear of
  /// the `2*fan_out - 1` overshoot the pre-batch gate alone admits
  /// because a slot frees between the steps. Member 101's
  /// first endpoint refuses connections (its slot frees inside the poll
  /// below), so the second step starts with one held slot and a fan-out
  /// of two: exactly one further dial may launch.
  #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
  async fn recovery_steps_hold_in_flight_dials_at_the_fan_out_bound() {
    let reference = Arc::new(crate::storage::contract::ReferenceFactory::new(
      crate::storage::contract::required_capabilities(),
    ));
    let config = NodeConfig::new()
      .with_dial_deadline(std::time::Duration::from_secs(30))
      .unwrap()
      .with_recovery_policy(
        crate::RecoveryConfig::new(
          2,
          std::time::Duration::from_secs(1),
          std::time::Duration::from_secs(2),
        )
        .unwrap(),
      );
    let (supervisor, _entropy, _sessions) = supervisor_over(
      reference.clone() as Arc<dyn crate::provider::StorageFactory>,
      config,
    )
    .await;
    let ticks = supervisor.tick_state().unwrap();
    // A refusing peer: the dial fails fast and deterministically at the
    // handshake, releasing its in-flight slot and giving the second step
    // exactly one held slot to start from. The silent peer parks for the
    // long dial deadline, so the window it leaves is wide on every
    // platform.
    let (refused_port, refused_holder) = refusing_peer().await;
    let (first_port, first_connections, first_holder) = silent_peer().await;
    let (second_port, second_connections, second_holder) = silent_peer().await;
    install_member(&supervisor, &reference, 101, &[refused_port, first_port]).await;
    install_member(&supervisor, &reference, 102, &[second_port]).await;

    // Step 1 (attempt 1): 101 dials its refused first endpoint and 102
    // parks against the silent peer: two slots taken, then one. The
    // poll also awaits the parked dial's accept, since the connection
    // lands asynchronously.
    ticks.observe_recovery(false).await.unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(60), async {
      loop {
        if ticks.recovery_pending.lock().unwrap().len() == 1
          && second_connections.load(std::sync::atomic::Ordering::Relaxed) >= 1
        {
          break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
      }
    })
    .await
    .expect("the refused dial must release its in-flight slot");
    assert_eq!(
      second_connections.load(std::sync::atomic::Ordering::Relaxed),
      1,
      "the parked dial must hold against the counted silent peer"
    );

    // Step 2 (attempt 2, once the backoff comes due): one held slot,
    // fan-out two: the step must stop at the bound, since spawning
    // both targets would park three dials in flight.
    tokio::time::timeout(std::time::Duration::from_secs(6), async {
      loop {
        if ticks
          .recovery()
          .lock()
          .unwrap()
          .due(crate::time::now_seconds())
        {
          break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
      }
    })
    .await
    .expect("the second recovery attempt must come due");
    ticks.observe_recovery(false).await.unwrap();
    assert_eq!(
      ticks.recovery_pending.lock().unwrap().len(),
      2,
      "the step must hold in-flight dials at the fan-out bound, never 2*fan_out - 1"
    );
    // The re-dial connects asynchronously: await its accept before
    // counting, then check the bound left the second target alone.
    tokio::time::timeout(std::time::Duration::from_secs(60), async {
      loop {
        if first_connections.load(std::sync::atomic::Ordering::Relaxed) >= 1 {
          break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
      }
    })
    .await
    .expect("attempt 2 must rotate 101 to its second endpoint");
    assert_eq!(
      second_connections.load(std::sync::atomic::Ordering::Relaxed),
      1,
      "the bound must leave the second target to a later step"
    );
    first_holder.abort();
    second_holder.abort();
    refused_holder.abort();
  }

  #[derive(Debug)]
  struct MixedLatencyWire {
    attempts: tokio::sync::mpsc::UnboundedSender<Endpoint>,
    slow: Vec<Endpoint>,
  }

  impl crate::TransportProvider for MixedLatencyWire {
    fn bind(
      &self, _endpoint: Endpoint,
    ) -> BoxFuture<'static, crate::Result<Box<dyn crate::ProviderListener>>> {
      Box::pin(async { Err(crate::Error::not_found("listener")) })
    }

    fn connect(
      &self, endpoint: Endpoint,
    ) -> BoxFuture<'static, crate::Result<Box<dyn crate::TransportStream>>> {
      let attempts = self.attempts.clone();
      let slow = self.slow.contains(&endpoint);
      Box::pin(async move {
        attempts.send(endpoint).unwrap();
        if slow {
          std::future::pending::<()>().await;
        }
        Err(crate::Error::not_found("peer"))
      })
    }
  }

  async fn recording_supervisor(
    factory: Arc<dyn StorageFactory>, config: NodeConfig, slow: Vec<Endpoint>,
  ) -> (
    super::Supervisor,
    tokio::sync::mpsc::UnboundedReceiver<Endpoint>,
  ) {
    let (attempts, connects) = tokio::sync::mpsc::unbounded_channel();
    let wire = Arc::new(MixedLatencyWire { attempts, slow });
    let fixture =
      crate::runtime::supervisor::test_support::runtime_fixture_over(factory, config, |registry| {
        for scheme in ["wss", "tcp"] {
          registry
            .register_transport(crate::TransportName::parse(scheme).unwrap(), wire.clone())
            .unwrap();
        }
      })
      .await;
    let supervisor =
      super::Supervisor::new(fixture.dependencies, fixture.packet_tx, fixture.sync_rounds)
        .unwrap_or_else(|failure| panic!("supervisor construction failed: {}", failure.0));
    (supervisor, connects)
  }

  #[tokio::test(start_paused = true)]
  async fn manual_recovery_rotates_past_an_in_flight_endpoint() {
    let (reference, config) = reference_and_config();
    let peers = [101, 102].map(|port| Endpoint::parse(&format!("wss://127.0.0.1:{port}")).unwrap());
    let (supervisor, mut connects) =
      recording_supervisor(reference.clone(), config, peers.to_vec()).await;
    install_member(&supervisor, &reference, 101, &[101, 102]).await;
    let ticks = supervisor.tick_state().unwrap();

    for expected in peers {
      ticks.observe_recovery(true).await.unwrap();
      let dial = tokio::time::timeout(std::time::Duration::from_secs(1), connects.recv())
        .await
        .unwrap();
      assert_eq!(dial, Some(expected));
    }
    ticks.observe_recovery(true).await.unwrap();
    assert_eq!(ticks.connection_tasks().jobs.lock().unwrap().len(), 2);
  }

  /// A and C time out after 15s; B and D fail immediately so isolation
  /// persists across sweeps. Count only polled transport connects, not
  /// planned targets or spawned tasks. Drive wall and dial time together.
  #[tokio::test(start_paused = true)]
  async fn partial_recovery_slots_do_not_skip_the_last_member() {
    use std::time::Duration;

    let (reference, config) = reference_and_config();
    let config = config
      .with_dial_deadline(Duration::from_secs(15))
      .unwrap()
      .with_recovery_policy(
        crate::RecoveryConfig::new(2, Duration::from_secs(1), Duration::from_secs(2)).unwrap(),
      );
    let peers = [101, 102, 103, 104, 105]
      .map(|port| Endpoint::parse(&format!("wss://127.0.0.1:{port}")).unwrap());
    let (supervisor, mut connects) = recording_supervisor(
      reference.clone(),
      config,
      vec![peers[0].clone(), peers[2].clone()],
    )
    .await;
    for port in [101, 102, 103] {
      install_member(&supervisor, &reference, u64::from(port), &[port]).await;
    }
    install_member(&supervisor, &reference, 104, &[104, 105]).await;
    let ticks = supervisor.tick_state().unwrap();

    let start = tokio::time::Instant::now();
    let clock = || 100 + start.elapsed().as_secs();
    // D must get its first endpoint on the first sweep and its second
    // on the next: a truncated target must not rotate its endpoint.
    for last in [&peers[3..4], &peers[4..]] {
      for expected in [&peers[..2], &peers[2..3], last] {
        let now = clock();
        ticks.recovery_tick_inner(clock, false).await.unwrap();
        assert_eq!(ticks.recovery_pending.lock().unwrap().len(), 2);
        assert!(!ticks.recovery().lock().unwrap().due(now + 1));
        let mut actual = Vec::new();
        for _ in expected {
          actual.push(
            tokio::time::timeout(Duration::from_secs(1), connects.recv())
              .await
              .unwrap()
              .unwrap(),
          );
        }
        actual.sort();
        assert_eq!(actual, expected, "actual connects at {now}");
        tokio::time::sleep(Duration::from_secs(2)).await;
        if expected == &peers[2..3] {
          // Both slow dials are still active. A due tick cannot consume
          // the retry or move the cursor until one of them completes.
          ticks.recovery_tick_inner(clock, false).await.unwrap();
          assert!(ticks.recovery().lock().unwrap().due(clock()));
        }
        tokio::time::sleep(Duration::from_secs(8)).await;
      }
    }
  }

  #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
  async fn dial_permit_releases_the_slot_on_panic_and_cancellation() {
    let (factory, config) = reference_and_config();
    let (supervisor, ..) = supervisor_over(factory, config).await;
    let ticks = supervisor.tick_state().unwrap();
    let acquire = || DialPermit::acquire(&ticks, DialClass::Recovery, &node(1), &endpoint(443));
    let panicking = {
      let permit = acquire().unwrap();
      assert!(acquire().is_none());
      assert!(DialPermit::acquire(&ticks, DialClass::Recovery, &node(2), &endpoint(443)).is_some());
      tokio::spawn(async move {
        let _slot = permit;
        panic!("the dial future panics");
      })
    };
    assert!(panicking.await.unwrap_err().is_panic());

    let cancelled = {
      let permit = acquire().expect("the panic unwind must release the slot");
      tokio::spawn(async move {
        let _slot = permit;
        std::future::pending::<()>().await;
      })
    };
    cancelled.abort();
    assert!(cancelled.await.unwrap_err().is_cancelled());
    assert!(
      acquire().is_some(),
      "the cancellation must release the slot"
    );
  }

  /// The recovery shape, through the real supervision path: a
  /// caller-supplied transport whose connect future panics mid-dial must
  /// not strand its fan-out slot. The scoped permit releases on the
  /// unwind, so the plane keeps dialing, the fan-out gate admits the
  /// next step, and the attempt counter keeps climbing.
  #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
  async fn a_panicking_transport_future_releases_its_recovery_slot() {
    let reference = Arc::new(crate::storage::contract::ReferenceFactory::new(
      crate::storage::contract::required_capabilities(),
    ));
    // Fan-out one, so the single slot the panic must release is the
    // plane's whole budget; the initial backoff schedules the second
    // attempt within seconds (the base doubles to 2s, which has no
    // whole-second jitter spread to sample).
    // The per-second recovery schedule keeps the first attempt inside a
    // second instead of racing the default ten-second boundary.
    let config = NodeConfig::new()
      .with_dial_deadline(std::time::Duration::from_secs(5))
      .unwrap()
      .with_recovery_schedule("{*}-{*}-{*}T{*}:{*}:{*}Z")
      .unwrap()
      .with_recovery_policy(
        crate::RecoveryConfig::new(
          1,
          std::time::Duration::from_secs(1),
          std::time::Duration::from_secs(2),
        )
        .unwrap(),
      );
    install_dialable_member(
      &reference,
      101,
      Endpoint::parse("panicwire://unreachable").unwrap(),
    );

    let (_client, _connection_tasks, attempts) = supervised_runtime(reference, config).await;

    // Attempt 1 fires on the worker's next scheduled tick and panics
    // inside the custom transport's future.
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
      loop {
        if attempts.load(Ordering::Relaxed) >= 1 {
          break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
      }
    })
    .await
    .expect("the recovery worker must dial the panicking transport");

    // The slot must come back: the second attempt is due after the
    // doubled initial backoff, and only a released slot lets the
    // fan-out-of-one gate admit it.
    tokio::time::timeout(std::time::Duration::from_secs(15), async {
      loop {
        if attempts.load(Ordering::Relaxed) >= 2 {
          break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
      }
    })
    .await
    .expect("recovery must keep dialing after a panicking transport");
  }

  async fn record_removal(ticks: &super::TickState, peer: &crate::NodeId) {
    use crate::identity::{
      leave::{persist_leave_record, sign_removal_record},
      lifecycle::ensure_self_binding,
    };

    let context = ticks.context();
    ensure_self_binding(context, ticks.entropy().as_ref())
      .await
      .unwrap();
    let record = sign_removal_record(context, context.keys(), peer)
      .await
      .unwrap();
    persist_leave_record(context.store(), ticks.entropy().as_ref(), &record)
      .await
      .unwrap();
  }

  #[tokio::test]
  async fn removal_excludes_the_peer_from_recovery_degree_and_probes_until_readmitted() {
    use crate::identity::{cleanup::issue_checkpoint, leave::is_left};

    // No session: recovery. One session: exercise the derived target,
    // a healthy bridge probe (1) and an explicit deficit (2).
    for (connected, target) in [(false, 0), (true, 0), (true, 1), (true, 2)] {
      let (reference, config) = reference_and_config();
      let (supervisor, mut connects) = recording_supervisor(
        reference.clone(),
        config.with_connection_degree(target),
        vec![],
      )
      .await;
      let ticks = supervisor.tick_state().unwrap();
      let context = ticks.context();
      let peer = member_id(101);
      install_member(&supervisor, &reference, 101, &[101]).await;
      if connected {
        install_member(&supervisor, &reference, 102, &[]).await;
        insert_live_session(
          ticks.sessions(),
          member_id(102),
          ticks.entropy().as_ref(),
          DialClass::Caller,
        );
      }
      record_removal(&ticks, &peer).await;
      assert!(is_left(context.store(), &peer).await.unwrap());
      for now in [100, 1000, 2000, 3000] {
        let readmitted = now == 3000;
        if now == 2000 {
          issue_checkpoint(context, ticks.entropy().as_ref())
            .await
            .unwrap();
          ticks.collected_tombstone_sweep().await;
          assert!(!is_left(context.store(), &peer).await.unwrap());
          assert!(supervisor.member(peer.clone()).await.unwrap().is_none());
        }
        if readmitted {
          install_member(&supervisor, &reference, 101, &[101]).await;
        }
        if connected {
          ticks.bridge_probe_ticks.store(1, Ordering::Relaxed);
          ticks.maintenance_tick().await.unwrap();
        } else {
          ticks.recovery_tick_inner(|| now, false).await.unwrap();
        }
        ticks.connection_tasks().take().join_all().await;
        if readmitted {
          assert_eq!(connects.try_recv().unwrap().as_str(), "wss://127.0.0.1:101");
        }
        assert!(
          connects.is_empty(),
          "unexpected dial: connected={connected}, target={target}, tick={now}"
        );
        let degree = supervisor.connection_degree_view().await.unwrap();
        assert_eq!(
          degree.target(),
          if target != 0 {
            target
          } else {
            usize::from(connected) + usize::from(readmitted)
          }
        );
      }
    }
  }

  #[tokio::test]
  async fn a_retained_leave_excludes_only_its_subject_from_recovery() {
    let (reference, config) = reference_and_config();
    let (supervisor, mut connects) = recording_supervisor(reference.clone(), config, vec![]).await;
    for port in [101_u16, 102] {
      install_member(&supervisor, &reference, port.into(), &[port]).await;
    }
    let ticks = supervisor.tick_state().unwrap();
    let peer = member_id(101);
    record_removal(&ticks, &peer).await;
    let member = supervisor.member(peer.clone()).await.unwrap().unwrap();
    assert_eq!(member.status(), crate::MemberStatus::Left);
    let page = supervisor
      .page_members(crate::PageSpec::first(8).unwrap())
      .await
      .unwrap();
    assert!(
      page
        .items()
        .iter()
        .any(|item| item.node_id() == &peer && item.status() == crate::MemberStatus::Left)
    );
    ticks.recovery_tick_inner(|| 100, false).await.unwrap();
    ticks.connection_tasks().take().join_all().await;
    assert_eq!(connects.try_recv().unwrap().as_str(), "wss://127.0.0.1:102");
    assert!(connects.is_empty());
    assert_eq!(
      supervisor.connection_degree_view().await.unwrap().target(),
      1
    );
  }

  /// Observe actual connects one recovery tick at a time. The first WSS
  /// failure promotes TCP above the second WSS address immediately; the
  /// sweep must still finish that address before trying TCP again.
  #[tokio::test]
  async fn an_observed_dial_failure_reorders_the_member_s_next_dial() {
    use std::time::Duration;

    let (reference, config) = reference_and_config();
    let config = config
      .with_endpoint_policy(crate::OutcomeWeightedPolicy::tag().unwrap())
      .with_recovery_policy(
        crate::RecoveryConfig::new(1, Duration::from_secs(1), Duration::from_secs(2)).unwrap(),
      );
    let peers = [
      Endpoint::parse("wss://127.0.0.1:101").unwrap(),
      Endpoint::parse("wss://127.0.0.1:102").unwrap(),
      Endpoint::parse("tcp://127.0.0.1:103").unwrap(),
    ];
    let descriptor =
      crate::membership::NodeDescriptor::new(member_id(101), member_key(101), peers.to_vec(), 1, 1);
    let namespace =
      crate::storage::families::namespace(crate::membership::NODE_DESCRIPTOR_NAMESPACE).unwrap();
    let key = crate::StoreKey::new(Arc::from(member_id(101).as_str().as_bytes().to_vec()));
    crate::identity::testing::inject_enveloped_entry(
      &reference,
      &namespace,
      &key,
      descriptor.encode().unwrap(),
    );
    let (binding_namespace, binding_key) =
      crate::identity::records::identity_binding_key(&member_id(101)).unwrap();
    let binding = crate::identity::records::IdentityBinding::new(member_id(101), member_key(101));
    crate::identity::testing::inject_enveloped_entry(
      &reference,
      &binding_namespace,
      &binding_key,
      binding.encode().unwrap(),
    );

    let (supervisor, mut connects) = recording_supervisor(reference, config, vec![]).await;
    let ticks = supervisor.tick_state().unwrap();

    // Wait for each failure to reach the selector before the next tick.
    // After two WSS failures and one TCP failure, TCP opens sweep two.
    for (now, expected) in [(100, 0), (102, 2), (104, 1), (106, 2)] {
      ticks.recovery_tick_inner(|| now, false).await.unwrap();
      ticks
        .connection_tasks()
        .take()
        .join_next()
        .await
        .unwrap()
        .unwrap();
      assert_eq!(connects.try_recv().unwrap(), peers[expected], "tick {now}");
      assert!(connects.is_empty());
    }
  }

  /// The bridge probe's landed edge is never reclaimed by the redundancy
  /// prune. Two sub-partitions of a six-node cluster: this node's half
  /// (101, 102) is connected, the probe edge (105) is the route across to
  /// the far half, and member 104 is still unreachable: cutting the probe
  /// edge would re-split the partition it just joined. The prune keeps
  /// working in the same tick (the recovery-dialed edge 103 is reclaimed
  /// because a caller edge remains), and it still leaves the probe edge
  /// alone once the mesh completes: a probe edge retires with its session,
  /// never with a cut. The probe peer is the HIGHEST otherwise reclaimable
  /// peer on purpose, so a prune that treated probe edges as reclaimable
  /// would pick it first.
  #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
  async fn a_probe_edge_is_never_reclaimed_by_the_redundancy_prune() {
    let reference = Arc::new(crate::storage::contract::ReferenceFactory::new(
      crate::storage::contract::required_capabilities(),
    ));
    let (supervisor, entropy, sessions) = supervisor_over(
      reference.clone() as Arc<dyn crate::provider::StorageFactory>,
      NodeConfig::new(),
    )
    .await;
    let ticks = supervisor.tick_state().unwrap();
    let (port, _connections, holder) = silent_peer().await;
    for seed in 101..=105 {
      install_member(&supervisor, &reference, seed, &[port]).await;
    }
    // The local half (101, 102), one recovery-dialed edge (103), and the
    // landed probe edge (105); the far half (104) is still unconnected,
    // so the partition holds.
    for seed in [101, 102] {
      insert_live_session(
        &sessions,
        member_id(seed),
        entropy.as_ref(),
        crate::session::stream::DialClass::Caller,
      );
    }
    insert_live_session(
      &sessions,
      member_id(103),
      entropy.as_ref(),
      crate::session::stream::DialClass::Recovery,
    );
    insert_live_session(
      &sessions,
      member_id(105),
      entropy.as_ref(),
      crate::session::stream::DialClass::Probe,
    );

    // Partitioned: the prune reclaims the redundant recovery-dialed edge
    // and must leave the probe edge in place: it is the only route
    // across the partition.
    ticks.observe_recovery(false).await.unwrap();
    assert_eq!(
      supervisor.recovery_view().unreachable_members(),
      1,
      "the far-half member stays unreachable while the partition holds"
    );
    {
      let table = sessions.lock().unwrap();
      assert!(
        table.contains_key(&member_id(105)),
        "the probe edge must survive while a member is unreachable"
      );
      assert!(
        !table.contains_key(&member_id(103)),
        "the redundant recovery-dialed edge is reclaimed"
      );
    }

    // The mesh completes: the far half reconnects (103 through a caller
    // dial, 104 directly), so every known member has an authenticated
    // path. The probe edge is still not reclaimed (a cut would re-split
    // the partition it healed), while the caller edges stay put.
    for seed in [103, 104] {
      insert_live_session(
        &sessions,
        member_id(seed),
        entropy.as_ref(),
        crate::session::stream::DialClass::Caller,
      );
    }
    for _ in 0..super::RECOVERY_PRUNE_COOLDOWN_TICKS {
      ticks.observe_recovery(false).await.unwrap();
    }
    assert_eq!(
      supervisor.recovery_view().unreachable_members(),
      0,
      "a complete mesh has no unreachable members"
    );
    let table = sessions.lock().unwrap();
    assert!(
      table.contains_key(&member_id(105)),
      "the probe edge is never reclaimed by the prune, not even once the mesh is complete"
    );
    for seed in [101, 102, 103, 104] {
      assert!(
        table.contains_key(&member_id(seed)),
        "caller edges are never reclaimed by the prune"
      );
    }
    drop(table);
    holder.abort();
  }
}
