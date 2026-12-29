//! The connection-degree maintenance plane: while the node's live
//! authenticated session count sits below its target degree, a periodic
//! tick dials uniformly random unconnected members from the active
//! member universe until the target is reached.
//!
//! Plane separation, deliberately narrow: the maintenance plane is
//! additive-only: it never prunes sessions, never gates functionality,
//! and never touches the zero-session case (the recovery plane's
//! high-frequency backoff owns a fully offline node). Its deficit dials
//! land as ordinary caller-class edges, so the recovery plane's
//! redundancy pruning never fights the maintenance target. The degree gates
//! only the status query and this cadence; below target with at least one
//! session everything keeps working.
//!
//! The tick runs on the dedicated maintenance worker, never inline in
//! the supervisor's select loop, and every selected member carries ALL of
//! its published endpoints: each dial of a member rotates that member to
//! its next endpoint with the same
//! per-member endpoint-level failover the recovery plane applies, so a
//! multi-homed member whose first endpoint is unreachable is retried on
//! the others.
//!
//! The one deliberate exception to "healthy means dial nothing" is the
//! bridge probe: healthy nodes that still have unconnected members
//! (two sub-partitions each internally meshed at or above the degree
//! target, including nodes holding surplus app-initiated sessions above
//! the target) would otherwise never re-bridge, because the deficit
//! budget is zero (`degree_plan`) and the recovery controller quiesces on
//! any one route. At most once per probe interval the tick dials ONE
//! uniformly random unconnected member through the ordinary maintenance
//! dial path. The interval bracket alone bounds the dial rate (one dial
//! per node per five minutes, whatever the session count), and a failed
//! probe dial is recorded at debug level only: a refused or stalled
//! peer is the probe's expected outcome while a partition persists,
//! never an error condition.
//!
//! Neither age nor a successful dial proves an alternate path to a
//! bridge peer. Keep the first probe session and, once it has aged,
//! allow a second to give a same-side landing another chance. With two
//! live locally initiated probes, stop until a session ends. Both may
//! be on the same side; this is bounded exploration, not a guarantee
//! that every partition will heal.

use std::{
  collections::{BTreeMap, BTreeSet},
  sync::{Arc, Weak},
};

use tracing::debug;

use super::{
  recovery::spawn_member_dial,
  supervisor::{Supervisor, TickState},
};
use crate::{Error, NodeId, Result};

/// The nominal gap between maintenance ticks, for the bridge-probe
/// arithmetic and tests that reason about the cadence.
#[cfg(test)]
pub(super) const DEGREE_MAINTENANCE_TICK_PERIOD: std::time::Duration =
  std::time::Duration::from_secs(30);

/// The bridge-probe cadence, in maintenance ticks: a healthy node with
/// unconnected members may dial one of them at most once per this many
/// eligible ticks (10 x 30s = 5 minutes), even if every dial fails.
pub(super) const BRIDGE_PROBE_INTERVAL_TICKS: u32 = 10;

/// Once the cadence bracket opens, a lone probe must survive this many
/// eligible maintenance ticks (120 x 30 s = one hour) before a second
/// probe is allowed. A failed follow-up only re-arms the cadence.
const FOLLOW_UP_PROBE_TICKS: u32 = 120;

/// Track the exact session without keeping it alive. Even a reconnect
/// to the same peer starts its own wait for a second probe.
#[derive(Debug, Default)]
pub(super) struct ProbeLedger {
  edge: Weak<crate::session::stream::SessionMeta>,
  age: u32,
}

/// Runs the degree-maintenance worker: one long-lived task that owns the
/// maintenance cadence, so a slow member-table scan or a stalled dial
/// batch never parks control-plane reads and
/// packet admission behind it.
///
/// The cadence is a `sched` expression (`{0,30}` seconds); the driver
/// skips a stale tick and a tick whose previous body is still in flight,
/// never queueing either. A tick recomputes the dial plan from current
/// state (and its dials are already bounded by the in-flight counter),
/// so a skipped tick only delays the next deficit batch: queueing
/// would stack stale plans behind a slow store for no gain. Bounded
/// accounting: exactly one task for the node's lifetime, aborted and
/// awaited by the shutdown path.
pub(super) async fn run_maintenance_worker_with_schedule(state: Arc<TickState>, schedule: &str) {
  let shutdown = state.shutdown.clone();
  let body_state = Arc::clone(&state);
  super::cadence::run(schedule, shutdown, move || {
    let state = Arc::clone(&body_state);
    async move {
      // Best-effort by contract: a failed tick (store outage) waits
      // for the next one, but never silently: the same attribution
      // rule as the recovery tick.
      if let Err(error) = state.maintenance_tick().await {
        tracing::warn!(kind = ?error.kind(), "degree maintenance tick failed");
      }
    }
  })
  .await;
}

impl TickState {
  /// One maintenance tick: recompute the degree plan from the active
  /// member universe and the live session table, and dial the deficit
  /// in tracked tasks (each bounded by the configured dial deadline
  /// plus the authentication deadline, reconciled by the next tick).
  /// A skipped or failed dial simply waits for the next tick: the
  /// plane is best-effort by contract.
  pub(super) async fn maintenance_tick(&self) -> Result<()> {
    let store = self.context().store();
    let local = self.context().identity().node().clone();
    let (active_members, members) =
      super::recovery::known_online_member_endpoints(self.exclusion_cache(), store, &local).await?;
    let connected: BTreeSet<NodeId> = self
      .sessions()
      .lock()
      .map_err(|_| Error::poisoned("session table"))?
      .iter()
      .filter(|(_, entry)| entry.alive())
      .map(|(peer, _)| peer.clone())
      .collect();
    let plan = crate::membership::degree::degree_plan(
      active_members,
      self.config().connection_degree(),
      connected.len(),
    );
    if plan.dial_budget == 0 {
      // Healthy at target, fully offline (recovery owns it), or nothing
      // left to reach. The healthy-at-target case with unconnected
      // members left is the plane's residual boundary, where neither
      // plane dials, so the low-frequency bridge probe takes over.
      return self.bridge_probe_tick(&local, &members, &connected, &plan);
    }
    // Previous tick's dials may still be in flight (dial deadline plus
    // authentication deadline exceeds one cadence): never exceed the
    // deficit with concurrent dials, or a slow mesh doubles its own
    // dial load every tick. This gate skips the whole tick when the
    // budget is already exhausted; the spawn loop below re-checks per
    // spawn, because a PARTIALLY free budget must not overshoot either.
    if self
      .maintenance_pending
      .load(std::sync::atomic::Ordering::Relaxed)
      >= plan.dial_budget
    {
      debug!(
        pending = self
          .maintenance_pending
          .load(std::sync::atomic::Ordering::Relaxed),
        budget = plan.dial_budget,
        "degree maintenance tick deferred: dials in flight"
      );
      return Ok(());
    }
    let dials = crate::membership::degree::select_degree_dials(
      plan.dial_budget,
      &local,
      &members,
      &connected,
      self.entropy().as_ref(),
    )?;
    // Share each member's endpoint sweep with recovery and probes.
    for (peer, endpoints) in dials {
      // In-flight bound re-check per spawn: the
      // pre-batch gate compares the counter to the budget once, but
      // previous ticks' dials can still hold slots when this batch
      // starts, so spawning the whole batch would admit up to
      // `2*dial_budget - 1` concurrent dials. The check right before
      // each spawn holds the batch at the budget; unserved members
      // wait for the next tick's plan.
      if self
        .maintenance_pending
        .load(std::sync::atomic::Ordering::Relaxed)
        >= plan.dial_budget
      {
        debug!("degree maintenance batch truncated at the in-flight budget");
        break;
      }
      let Some(endpoint) = self.endpoint_selector().next_endpoint(&peer, &endpoints) else {
        continue;
      };
      self.spawn_maintenance_dial(
        peer,
        endpoint.clone(),
        crate::session::stream::DialClass::Caller,
      );
    }
    Ok(())
  }

  /// Probe one unconnected member through the ordinary maintenance dial
  /// path. Only locally initiated probe sessions spend the two slots;
  /// surplus application sessions do not suppress exploration.
  fn bridge_probe_tick(
    &self, local: &NodeId, members: &BTreeMap<NodeId, Vec<crate::Endpoint>>,
    connected: &BTreeSet<NodeId>, plan: &crate::membership::degree::DegreePlan,
  ) -> Result<()> {
    // A fully connected node never even spends the cadence bracket.
    let eligible = plan.state == crate::ConnectionDegreeState::Healthy
      && members.keys().any(|node| !connected.contains(node));
    if !eligible {
      return Ok(());
    }
    // One bridge dial in flight at a time: the same in-flight bound
    // the deficit path applies to its batch, so a stalled probe dial
    // defers the next probe.
    if self
      .maintenance_pending
      .load(std::sync::atomic::Ordering::Relaxed)
      >= 1
    {
      debug!("bridge probe deferred: a maintenance dial is in flight");
      return Ok(());
    }
    // Leave the bracket open while waiting for a probe slot. Only the
    // maintenance worker mutates it, so load/store cannot race here.
    let countdown = self
      .bridge_probe_ticks
      .load(std::sync::atomic::Ordering::Relaxed);
    if countdown > 1 {
      self
        .bridge_probe_ticks
        .store(countdown - 1, std::sync::atomic::Ordering::Relaxed);
      return Ok(());
    }
    if !self.probe_slot_available()? {
      return Ok(());
    }
    self.bridge_probe_ticks.store(
      BRIDGE_PROBE_INTERVAL_TICKS,
      std::sync::atomic::Ordering::Relaxed,
    );
    let dials = crate::membership::degree::select_degree_dials(
      1,
      local,
      members,
      connected,
      self.entropy().as_ref(),
    )?;
    for (peer, endpoints) in dials {
      let Some(endpoint) = self.endpoint_selector().next_endpoint(&peer, &endpoints) else {
        continue;
      };
      debug!(
        peer = %peer.as_str(),
        endpoint = %endpoint.as_str(),
        interval_ticks = BRIDGE_PROBE_INTERVAL_TICKS,
        "degree bridge probe dial"
      );
      self.spawn_maintenance_dial(
        peer,
        endpoint.clone(),
        crate::session::stream::DialClass::Probe,
      );
    }
    Ok(())
  }

  /// Read the table after checking in-flight dials: a previous probe
  /// may have landed since the degree snapshot. The maintenance worker
  /// is the only producer of local probes, and never cuts a live edge.
  fn probe_slot_available(&self) -> Result<bool> {
    let edge = {
      let sessions = self
        .sessions()
        .lock()
        .map_err(|_| Error::poisoned("session table"))?;
      let mut probes = sessions.values().filter(|entry| {
        entry.alive() && entry.dial_class() == crate::session::stream::DialClass::Probe
      });
      let Some(first) = probes.next() else {
        return Ok(true);
      };
      if probes.next().is_some() {
        return Ok(false);
      }
      Arc::downgrade(&first.meta)
    };
    let mut ledger = self
      .probe_ledger
      .lock()
      .map_err(|_| Error::internal("probe ledger"))?;
    if !ledger.edge.ptr_eq(&edge) {
      ledger.edge = edge;
      ledger.age = 0;
    }
    ledger.age = ledger.age.saturating_add(1);
    Ok(ledger.age >= FOLLOW_UP_PROBE_TICKS)
  }

  /// Spawns one maintenance dial through the shared member dial
  /// lifecycle (see `runtime/recovery.rs`): the maintenance worker never
  /// blocks on a handshake, the scoped permit releases the in-flight
  /// slot on completion, panic, or cancellation, and the JoinHandle
  /// joins the tracked connection-task set, the same path the probe
  /// dials through. The edge class travels with the dial: a deficit
  /// dial is caller-class (never reclaimed), a probe dial is probe-class
  /// (never reclaimed either, and capped at two live edges).
  fn spawn_maintenance_dial(
    &self, peer: NodeId, receiver: crate::Endpoint, class: crate::session::stream::DialClass,
  ) {
    spawn_member_dial(
      self,
      Arc::clone(&self.maintenance_pending),
      peer,
      receiver,
      class,
      report_maintenance_dial_failure,
    );
  }
}

/// The maintenance plane's failure diagnostics for the shared dial
/// lifecycle: a failed deficit or probe dial is the expected outcome
/// while a partition or outage persists: recorded at debug only, never
/// an error condition.
fn report_maintenance_dial_failure(peer: &NodeId, error: &Error) {
  debug!(
    peer = %peer.as_str(),
    kind = ?error.kind(),
    "degree maintenance dial failed"
  );
}

impl Supervisor {
  /// The public connection-degree observation: the effective target,
  /// the live session count, and the resulting health. Recomputed from
  /// the stores per query (the same bounded scan the recovery tick
  /// runs every two seconds), so an operator's read never trails a
  /// membership change by more than the store itself.
  pub(super) async fn connection_degree_view(&self) -> Result<crate::ConnectionDegreeView> {
    let context = self.context()?;
    let local = context.identity().node().clone();
    let (active_members, _) = super::recovery::known_online_member_endpoints(
      &self.exclusion_cache,
      context.store(),
      &local,
    )
    .await?;
    let sessions = self
      .dependencies
      .sessions
      .lock()
      .map_err(|_| Error::poisoned("session table"))?
      .values()
      .filter(|entry| entry.alive())
      .count();
    let plan = crate::membership::degree::degree_plan(
      active_members,
      self.dependencies.config.connection_degree(),
      sessions,
    );
    Ok(crate::ConnectionDegreeView::new(
      plan.state,
      sessions,
      plan.target,
    ))
  }
}

#[cfg(test)]
mod tests {
  use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
  };

  use crate::{
    identity::{
      cleanup::{persist_cleanup_record, sign_cleanup_record},
      lifecycle::ensure_self_binding,
    },
    runtime::supervisor::test_support::{
      self, insert_live_session, install_member, member_id, member_key, refusing_peer, silent_peer,
      supervisor_over,
    },
    session::stream::DialClass,
  };

  /// Installs one active member whose only endpoint addresses the
  /// panicking custom transport: descriptor through the supervisor's
  /// store plus the trusted binding injected into the reference factory,
  /// the same pair `test_support::install_member` lays down for a wss
  /// endpoint.
  async fn install_panicking_member(
    supervisor: &crate::runtime::supervisor::Supervisor,
    reference: &Arc<crate::storage::contract::ReferenceFactory>, seed: u64, endpoint: &str,
  ) {
    let node = member_id(seed);
    let endpoints = vec![crate::Endpoint::parse(endpoint).unwrap()];
    let descriptor =
      crate::membership::NodeDescriptor::new(node.clone(), member_key(seed), endpoints, 1, 1);
    crate::membership::store::store_descriptor(
      supervisor.context().unwrap().store(),
      supervisor.dependencies.entropy.as_ref(),
      &descriptor,
    )
    .await
    .unwrap();
    let (namespace, key) = crate::identity::records::identity_binding_key(&node).unwrap();
    let binding = crate::identity::records::IdentityBinding::new(node, member_key(seed));
    crate::identity::testing::inject_enveloped_entry(
      reference,
      &namespace,
      &key,
      binding.encode().unwrap(),
    );
  }

  /// A caller-registered transport whose connect future counts the
  /// attempt and then panics mid-dial: a custom transport future
  /// unwinding through the dial task. The attempt
  /// counter is the observable: it rising again after the panic proves a
  /// later dial still launched.
  #[derive(Debug)]
  struct PanickingWire {
    attempts: Arc<AtomicUsize>,
  }

  impl crate::TransportProvider for PanickingWire {
    fn bind(
      &self, _endpoint: crate::Endpoint,
    ) -> crate::BoxFuture<'static, crate::Result<Box<dyn crate::ProviderListener>>> {
      Box::pin(async { Err(crate::Error::not_found("listener")) })
    }

    fn connect(
      &self, _endpoint: crate::Endpoint,
    ) -> crate::BoxFuture<'static, crate::Result<Box<dyn crate::TransportStream>>> {
      let attempts = Arc::clone(&self.attempts);
      Box::pin(async move {
        attempts.fetch_add(1, Ordering::Relaxed);
        panic!("the custom transport's connect future panics mid-dial");
      })
    }
  }

  #[tokio::test]
  async fn endpointless_member_counts_toward_degree_with_or_without_a_local_descriptor() {
    let (reference, config) = test_support::reference_and_config();
    let (supervisor, entropy, _) = supervisor_over(reference.clone(), config).await;
    install_member(&supervisor, &reference, 101, &[]).await;

    let view = supervisor.connection_degree_view().await.unwrap();
    assert_eq!(view.target(), 1);
    assert_eq!(view.state(), crate::ConnectionDegreeState::Unhealthy);

    let context = supervisor.context().unwrap();
    ensure_self_binding(&context, entropy.as_ref())
      .await
      .unwrap();
    crate::membership::store::ensure_local_descriptor(
      context.store(),
      entropy.as_ref(),
      context.identity().node(),
      context.identity().public_key(),
      None,
    )
    .await
    .unwrap();
    let view = supervisor.connection_degree_view().await.unwrap();
    assert_eq!(view.target(), 1);

    let record = sign_cleanup_record(&context, context.keys(), &member_id(101))
      .await
      .unwrap();
    persist_cleanup_record(context.store(), entropy.as_ref(), &record)
      .await
      .unwrap();
    let view = supervisor.connection_degree_view().await.unwrap();
    assert_eq!(view.target(), 0);
    assert_eq!(view.state(), crate::ConnectionDegreeState::Healthy);
  }

  #[tokio::test]
  async fn endpointless_inbound_peer_leaves_a_deficit_for_the_dialable_member() {
    let (reference, config) = test_support::reference_and_config();
    let (supervisor, entropy, sessions) = supervisor_over(reference.clone(), config).await;
    let ticks = supervisor.tick_state().unwrap();
    let (port, _connections, holder) = silent_peer().await;
    install_member(&supervisor, &reference, 101, &[]).await;
    install_member(&supervisor, &reference, 102, &[port]).await;
    insert_live_session(
      &sessions,
      member_id(101),
      entropy.as_ref(),
      DialClass::Caller,
    );

    // The first tick is too early for a bridge probe. Only a deficit
    // dial to member 102 can occupy a maintenance slot.
    ticks.maintenance_tick().await.unwrap();
    assert_eq!(ticks.maintenance_pending.load(Ordering::Relaxed), 1);
    let view = supervisor.connection_degree_view().await.unwrap();
    assert_eq!(view.target(), 2);
    assert_eq!(view.state(), crate::ConnectionDegreeState::Unhealthy);
    holder.abort();
  }

  /// The maintenance tick's wiring: with one live session and four
  /// dialable members, the derived plan for five nodes is k(5) = 3, so
  /// the tick dials the deficit of two in detached tasks (observed as
  /// in-flight slots), the status view reports the same plan, and the
  /// slots release once the dials hit their deadline. With zero sessions
  /// the tick must defer to the recovery plane.
  #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
  async fn maintenance_tick_dials_the_deficit_and_defers_when_offline() {
    let (reference, config) = test_support::reference_and_config();
    let (supervisor, _entropy, sessions) = supervisor_over(
      reference.clone() as Arc<dyn crate::provider::StorageFactory>,
      config,
    )
    .await;
    let ticks = supervisor.tick_state().unwrap();
    let (port, _connections, holder) = silent_peer().await;

    // Four active members (seeds offset above the supervisor's own
    // deterministic identity space): the cluster size is five
    // including self.
    for seed in 101..=104 {
      install_member(&supervisor, &reference, seed, &[port]).await;
    }

    // Fully offline: the recovery plane owns the zero-session case.
    ticks.maintenance_tick().await.unwrap();
    assert_eq!(
      ticks
        .maintenance_pending
        .load(std::sync::atomic::Ordering::Relaxed),
      0,
      "a fully offline node must defer to the recovery plane"
    );
    let view = supervisor.connection_degree_view().await.unwrap();
    assert_eq!(view.sessions(), 0);
    assert_eq!(view.target(), 3, "k(5) = 3 from the shipped degree table");
    assert_eq!(view.state(), crate::ConnectionDegreeState::Unhealthy);

    // One live session: the deficit is two, dialed immediately and kept
    // in flight by the silent peer, so the slot count is deterministic.
    insert_live_session(
      &sessions,
      member_id(101),
      ticks.entropy().as_ref(),
      DialClass::Caller,
    );
    ticks.maintenance_tick().await.unwrap();
    let pending = ticks
      .maintenance_pending
      .load(std::sync::atomic::Ordering::Relaxed);
    assert_eq!(pending, 2, "the tick dials exactly the deficit");
    let view = supervisor.connection_degree_view().await.unwrap();
    assert_eq!(view.sessions(), 1);
    assert_eq!(view.state(), crate::ConnectionDegreeState::Unhealthy);

    // The slots release when the dials hit their deadline, so a later
    // tick can dial again and in-flight work never piles up.
    tokio::time::timeout(std::time::Duration::from_secs(6), async {
      loop {
        if ticks
          .maintenance_pending
          .load(std::sync::atomic::Ordering::Relaxed)
          == 0
        {
          break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
      }
    })
    .await
    .expect("the expired dials must release their in-flight slots");
    holder.abort();
  }

  /// Endpoint-level failover for the degree plane: a multi-homed member
  /// whose first endpoint is unreachable is dialed on its SECOND endpoint
  /// by the next maintenance tick,
  /// the same per-member rotation the recovery plane applies, so maintenance
  /// dials never hammer a dead first endpoint forever. A single-endpoint
  /// projection would dial the first endpoint again and the second listener
  /// would never see a connection.
  #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
  async fn maintenance_dials_rotate_to_the_second_endpoint_when_the_first_stalls() {
    let (reference, config) = test_support::reference_and_config();
    let (supervisor, _entropy, sessions) = supervisor_over(
      reference.clone() as Arc<dyn crate::provider::StorageFactory>,
      config,
    )
    .await;
    let ticks = supervisor.tick_state().unwrap();
    let (first_port, first_connections, first_holder) = silent_peer().await;
    let (second_port, second_connections, second_holder) = silent_peer().await;

    // A three-node cluster: one connected member leaves exactly one
    // dial candidate (the multi-homed member with both silent
    // endpoints), so the observed connection counts are deterministic.
    install_member(&supervisor, &reference, 101, &[first_port]).await;
    install_member(&supervisor, &reference, 102, &[first_port, second_port]).await;
    insert_live_session(
      &sessions,
      member_id(101),
      ticks.entropy().as_ref(),
      DialClass::Caller,
    );

    // First tick: attempt 1 dials the member's FIRST endpoint...
    ticks.maintenance_tick().await.unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(6), async {
      loop {
        if ticks
          .maintenance_pending
          .load(std::sync::atomic::Ordering::Relaxed)
          == 0
        {
          break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
      }
    })
    .await
    .expect("the first maintenance dial must release its in-flight slot");
    assert_eq!(
      first_connections.load(std::sync::atomic::Ordering::Relaxed),
      1,
      "attempt 1 dials the first published endpoint"
    );
    assert_eq!(
      second_connections.load(std::sync::atomic::Ordering::Relaxed),
      0,
      "attempt 1 must not touch the second endpoint"
    );

    // ...and the next tick rotates to the SECOND endpoint.
    ticks.maintenance_tick().await.unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(6), async {
      loop {
        if second_connections.load(std::sync::atomic::Ordering::Relaxed) >= 1 {
          break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
      }
    })
    .await
    .expect("attempt 2 must dial the second published endpoint");
    assert_eq!(
      first_connections.load(std::sync::atomic::Ordering::Relaxed),
      1,
      "attempt 2 leaves the first endpoint alone"
    );
    first_holder.abort();
    second_holder.abort();
  }

  /// The same in-flight bound for the deficit path:
  /// with one dial still parked from the previous tick, the next tick
  /// must hold the batch AT the dial budget, clear of the
  /// `2*dial_budget - 1` overshoot the pre-batch gate alone admits
  /// because a slot frees between the ticks. A four-node
  /// cluster (k(4) = 3) with one live session leaves a deficit of two
  /// and exactly two dial candidates; member 101's first endpoint
  /// refuses connections (its slot frees inside the poll below) and
  /// its second endpoint is the silent first listener, so the second
  /// tick starts with one held slot: exactly one further dial may
  /// launch, whichever member the uniform pick serves first.
  #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
  async fn maintenance_tick_holds_in_flight_dials_at_the_dial_budget() {
    let (reference, config) = test_support::reference_and_config();
    // A long dial deadline keeps the parked dial in flight for the whole
    // test, so the one-held-slot window the second tick needs is wide on
    // every platform.
    let config = config
      .with_dial_deadline(std::time::Duration::from_secs(30))
      .unwrap();
    let (supervisor, _entropy, sessions) = supervisor_over(
      reference.clone() as Arc<dyn crate::provider::StorageFactory>,
      config,
    )
    .await;
    let ticks = supervisor.tick_state().unwrap();
    // A refusing peer: the dial fails fast and deterministically at the
    // handshake, releasing its in-flight slot and giving the second tick
    // exactly one held slot to start from.
    let (refused_port, refused_holder) = refusing_peer().await;
    let (first_port, first_connections, first_holder) = silent_peer().await;
    let (second_port, second_connections, second_holder) = silent_peer().await;

    install_member(&supervisor, &reference, 101, &[refused_port, first_port]).await;
    install_member(&supervisor, &reference, 102, &[second_port]).await;
    // The connected member completes the k(4) = 3 arithmetic: one live
    // session leaves the deficit at two with 101/102 as the only
    // candidates, so the batch and the connection counts are
    // deterministic.
    install_member(&supervisor, &reference, 103, &[first_port]).await;
    insert_live_session(
      &sessions,
      member_id(103),
      ticks.entropy().as_ref(),
      DialClass::Caller,
    );

    // First tick: the budget of two dials 101's refused first endpoint
    // and parks 102 against the silent peer: two slots taken, then
    // one. The poll also awaits the parked dial's accept, since the
    // connection lands asynchronously.
    ticks.maintenance_tick().await.unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(60), async {
      loop {
        if ticks
          .maintenance_pending
          .load(std::sync::atomic::Ordering::Relaxed)
          == 1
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

    // Second tick: one held slot, budget two: the batch must stop at
    // the bound, since spawning both candidates would park three dials
    // in flight.
    ticks.maintenance_tick().await.unwrap();
    assert_eq!(
      ticks
        .maintenance_pending
        .load(std::sync::atomic::Ordering::Relaxed),
      2,
      "the tick must hold in-flight dials at the dial budget, never 2*dial_budget - 1"
    );
    // The re-dial connects asynchronously: await its accept before
    // counting, then check the bound stopped the remaining candidate.
    tokio::time::timeout(std::time::Duration::from_secs(60), async {
      loop {
        let dialed = first_connections.load(std::sync::atomic::Ordering::Relaxed)
          + second_connections.load(std::sync::atomic::Ordering::Relaxed);
        if dialed >= 2 {
          break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
      }
    })
    .await
    .expect("the second tick must launch exactly one re-dial");
    let dialed = first_connections.load(std::sync::atomic::Ordering::Relaxed)
      + second_connections.load(std::sync::atomic::Ordering::Relaxed);
    assert_eq!(
      dialed, 2,
      "exactly one re-dial may join the parked first dial; the bound stops the rest"
    );
    first_holder.abort();
    second_holder.abort();
    refused_holder.abort();
  }

  #[tokio::test]
  async fn a_reconnected_probe_does_not_inherit_the_previous_sessions_age() {
    let (reference, config) = test_support::reference_and_config();
    let (supervisor, _, sessions) = supervisor_over(reference, config).await;
    let ticks = supervisor.tick_state().unwrap();
    for _ in 0..2 {
      insert_live_session(
        &sessions,
        member_id(105),
        ticks.entropy().as_ref(),
        DialClass::Probe,
      );
      for _ in 1..super::FOLLOW_UP_PROBE_TICKS {
        assert!(!ticks.probe_slot_available().unwrap());
      }
      assert!(ticks.probe_slot_available().unwrap());
    }
  }

  /// The bridge probe's residual boundary: two sub-partitions each
  /// internally meshed at/above the degree target never re-bridge:
  /// the deficit budget is zero and the recovery controller quiesces
  /// on any one route. The bridge probe heals it: a healthy node with
  /// unconnected members issues ONE cross-partition maintenance dial
  /// per probe interval, never before the interval elapses and never
  /// through the recovery plane, and the interval bracket alone
  /// bounds the dial rate.
  #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
  async fn bridge_probe_dials_a_cross_partition_member_within_two_intervals() {
    let (reference, config) = test_support::reference_and_config();
    let (supervisor, _entropy, sessions) = supervisor_over(
      reference.clone() as Arc<dyn crate::provider::StorageFactory>,
      config,
    )
    .await;
    let ticks = supervisor.tick_state().unwrap();
    let (port, connections, holder) = silent_peer().await;

    // Two halves of an eight-node cluster (k(8) = 4): this node's half
    // (members 101..104) is fully meshed from here (four live
    // sessions, exactly the target), and the only unconnected members
    // are the other half (105..107). Every member shares one silent
    // listener, so whichever member the uniform pick chooses, the dial
    // lands on the counted endpoint.
    for seed in 101..=104 {
      insert_live_session(
        &sessions,
        member_id(seed),
        ticks.entropy().as_ref(),
        DialClass::Caller,
      );
    }
    for seed in 101..=107 {
      install_member(&supervisor, &reference, seed, &[port]).await;
    }
    let view = supervisor.connection_degree_view().await.unwrap();
    assert_eq!(view.target(), 4, "k(8) = 4 from the shipped degree table");
    assert_eq!(view.sessions(), 4);
    assert_eq!(view.state(), crate::ConnectionDegreeState::Healthy);

    // The boundary's exact shape, one interval long: healthy at target
    // with a zero dial budget and unconnected members: the ordinary
    // tick dials nothing, and the cadence bracket holds every tick of
    // the interval back.
    for _ in 0..super::BRIDGE_PROBE_INTERVAL_TICKS - 1 {
      ticks.maintenance_tick().await.unwrap();
      let view = supervisor.connection_degree_view().await.unwrap();
      assert_eq!(view.state(), crate::ConnectionDegreeState::Healthy);
      assert_eq!(
        connections.load(std::sync::atomic::Ordering::Relaxed),
        0,
        "the cadence bracket holds the interval's first ticks back"
      );
    }
    assert_eq!(
      ticks
        .bridge_probe_ticks
        .load(std::sync::atomic::Ordering::Relaxed),
      1,
      "eligible ticks spend the bracket one at a time"
    );

    // The interval's tick: exactly one cross-half dial, through the
    // maintenance path (its in-flight slot), never the recovery plane.
    ticks.maintenance_tick().await.unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(6), async {
      loop {
        if connections.load(std::sync::atomic::Ordering::Relaxed) >= 1 {
          break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
      }
    })
    .await
    .expect("the bridge probe must issue its cross-half dial");
    assert_eq!(
      ticks
        .maintenance_pending
        .load(std::sync::atomic::Ordering::Relaxed),
      1,
      "the probe dial runs as an ordinary maintenance dial"
    );
    assert_eq!(
      ticks
        .recovery_pending
        .load(std::sync::atomic::Ordering::Relaxed),
      0,
      "the bridge edge must never be recovery-class"
    );
    assert_eq!(
      ticks
        .bridge_probe_ticks
        .load(std::sync::atomic::Ordering::Relaxed),
      super::BRIDGE_PROBE_INTERVAL_TICKS,
      "the bracket re-arms for the next interval"
    );

    // The stalled dial releases its slot at the deadline; the re-armed
    // bracket then holds further probes back until the next interval
    // elapses: at most one probe dial per interval, whatever the
    // session count.
    tokio::time::timeout(std::time::Duration::from_secs(6), async {
      loop {
        if ticks
          .maintenance_pending
          .load(std::sync::atomic::Ordering::Relaxed)
          == 0
        {
          break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
      }
    })
    .await
    .expect("the stalled probe dial must release its in-flight slot");
    for _ in 0..3 {
      ticks.maintenance_tick().await.unwrap();
    }
    assert_eq!(
      connections.load(std::sync::atomic::Ordering::Relaxed),
      1,
      "the re-armed bracket holds the next interval's first ticks back"
    );
    holder.abort();
  }

  /// Every healthy node with
  /// unconnected members probes: a node holding surplus app-initiated
  /// sessions above `target + 1` never stays blind to the far side
  /// of a partition until a session drop: the probe fires at its
  /// interval even at six sessions over a target of four, and the
  /// interval bracket stays the sole storm bound.
  #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
  async fn a_node_above_the_target_with_unconnected_members_still_probes() {
    let (reference, config) = test_support::reference_and_config();
    let (supervisor, _entropy, sessions) = supervisor_over(
      reference.clone() as Arc<dyn crate::provider::StorageFactory>,
      config,
    )
    .await;
    let ticks = supervisor.tick_state().unwrap();
    let (port, connections, holder) = silent_peer().await;

    // An eight-node cluster (k(8) = 4) with SIX live sessions (two
    // above the probe's `target + slack` bound) and one unconnected member
    // (107), so the probe's uniform pick is deterministic and the
    // silent listener counts the dial.
    for seed in 101..=106 {
      insert_live_session(
        &sessions,
        member_id(seed),
        ticks.entropy().as_ref(),
        DialClass::Caller,
      );
    }
    for seed in 101..=107 {
      install_member(&supervisor, &reference, seed, &[port]).await;
    }
    let view = supervisor.connection_degree_view().await.unwrap();
    assert_eq!(view.target(), 4, "k(8) = 4 from the shipped degree table");
    assert_eq!(
      view.sessions(),
      6,
      "the surplus sessions sit above the target + slack bound"
    );
    assert_eq!(view.state(), crate::ConnectionDegreeState::Healthy);

    // The bracket still holds the interval's first ticks back...
    for _ in 0..super::BRIDGE_PROBE_INTERVAL_TICKS - 1 {
      ticks.maintenance_tick().await.unwrap();
    }
    assert_eq!(
      connections.load(std::sync::atomic::Ordering::Relaxed),
      0,
      "the cadence bracket holds the interval's first ticks back"
    );

    // ...and the interval's tick probes the unconnected member even
    // though the session count sits far above the target.
    ticks.maintenance_tick().await.unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(6), async {
      loop {
        if connections.load(std::sync::atomic::Ordering::Relaxed) >= 1 {
          break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
      }
    })
    .await
    .expect("a node above the target must still probe its unconnected member");
    assert_eq!(
      ticks
        .recovery_pending
        .load(std::sync::atomic::Ordering::Relaxed),
      0,
      "the bridge edge must never be recovery-class"
    );
    holder.abort();
  }

  /// Losing a young probe reopens the first slot without waiting for
  /// the follow-up threshold.
  #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
  async fn a_young_probe_suppresses_the_next_probe_until_it_retires() {
    let (reference, config) = test_support::reference_and_config();
    let (supervisor, _entropy, sessions) = supervisor_over(
      reference.clone() as Arc<dyn crate::provider::StorageFactory>,
      config,
    )
    .await;
    let ticks = supervisor.tick_state().unwrap();
    let (port, connections, holder) = silent_peer().await;

    // An eight-node cluster (k(8) = 4): four live caller sessions put
    // this node exactly at target, members 106 and 107 stay unconnected
    // (so the probe is eligible), and the live probe edge to 105 is the
    // bridge the previous probe landed.
    for seed in 101..=104 {
      insert_live_session(
        &sessions,
        member_id(seed),
        ticks.entropy().as_ref(),
        DialClass::Caller,
      );
    }
    for seed in 101..=107 {
      install_member(&supervisor, &reference, seed, &[port]).await;
    }
    insert_live_session(
      &sessions,
      member_id(105),
      ticks.entropy().as_ref(),
      DialClass::Probe,
    );
    let view = supervisor.connection_degree_view().await.unwrap();
    assert_eq!(view.target(), 4, "k(8) = 4 from the shipped degree table");
    assert_eq!(view.state(), crate::ConnectionDegreeState::Healthy);

    // Two brackets are too early for a follow-up probe.
    // The negative observation needs a
    // settle window: a probe dial that (wrongly) left the plane would
    // land on the counted listener inside it.
    for _ in 0..(2 * super::BRIDGE_PROBE_INTERVAL_TICKS) {
      ticks.maintenance_tick().await.unwrap();
    }
    let dialed = tokio::time::timeout(std::time::Duration::from_millis(500), async {
      loop {
        if connections.load(std::sync::atomic::Ordering::Relaxed) >= 1 {
          return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
      }
    })
    .await;
    assert!(
      dialed.is_err(),
      "a young probe edge must suppress follow-up probes"
    );
    assert_eq!(
      ticks
        .maintenance_pending
        .load(std::sync::atomic::Ordering::Relaxed),
      0,
      "a suppressed probe takes no in-flight slot"
    );

    // The edge retires with its session: the bracket kept advancing while
    // the probe was suppressed, so the very next eligible tick probes
    // again.
    crate::session::stream::retire_session(&sessions, &member_id(105)).unwrap();
    ticks.maintenance_tick().await.unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(6), async {
      loop {
        if connections.load(std::sync::atomic::Ordering::Relaxed) >= 1 {
          break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
      }
    })
    .await
    .expect("the plane must probe again once the probe edge retires");
    holder.abort();
  }

  /// Members 101..104 are local; 105 is the only link to the other
  /// partition. The only candidate, 106, fails its handshake.
  #[tokio::test]
  async fn a_failed_follow_up_probe_preserves_the_only_bridge() {
    let (reference, config) = test_support::reference_and_config();
    let (supervisor, _entropy, sessions) = supervisor_over(
      reference.clone() as Arc<dyn crate::provider::StorageFactory>,
      config,
    )
    .await;
    let ticks = supervisor.tick_state().unwrap();
    let (probed_port, probed_connections, probed_holder) = silent_peer().await;
    let (other_port, other_connections, other_holder) = silent_peer().await;

    // The four caller sessions meet k(7) = 4 even without the bridge.
    for seed in 101..=104 {
      insert_live_session(
        &sessions,
        member_id(seed),
        ticks.entropy().as_ref(),
        DialClass::Caller,
      );
    }
    for seed in 101..=104 {
      install_member(&supervisor, &reference, seed, &[probed_port]).await;
    }
    install_member(&supervisor, &reference, 105, &[probed_port]).await;
    install_member(&supervisor, &reference, 106, &[other_port]).await;
    insert_live_session(
      &sessions,
      member_id(105),
      ticks.entropy().as_ref(),
      DialClass::Probe,
    );
    let view = supervisor.connection_degree_view().await.unwrap();
    assert_eq!(view.target(), 4, "k(7) = 4 from the shipped degree table");
    assert_eq!(view.state(), crate::ConnectionDegreeState::Healthy);

    let bridge = sessions.lock().unwrap()[&member_id(105)].clone();
    let follow_up_tick = super::BRIDGE_PROBE_INTERVAL_TICKS + super::FOLLOW_UP_PROBE_TICKS - 1;
    for _ in 0..follow_up_tick - 1 {
      ticks.maintenance_tick().await.unwrap();
      assert_eq!(ticks.maintenance_pending.load(Ordering::Relaxed), 0);
    }
    assert_eq!(
      other_connections.load(std::sync::atomic::Ordering::Relaxed),
      0,
      "a young probe edge suppresses follow-up probes"
    );
    assert!(
      sessions.lock().unwrap().contains_key(&member_id(105)),
      "the edge is still held one tick short of the follow-up"
    );

    ticks.maintenance_tick().await.unwrap();
    assert_eq!(ticks.maintenance_pending.load(Ordering::Relaxed), 1);
    assert!(bridge.alive(), "retain the bridge during the dial");
    tokio::time::timeout(std::time::Duration::from_secs(6), async {
      while other_connections.load(Ordering::Relaxed) == 0
        || ticks.maintenance_pending.load(Ordering::Relaxed) != 0
      {
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
      }
    })
    .await
    .expect("the probe must dial 106 and time out");
    assert!(
      bridge.alive(),
      "the failed probe must not retire the only bridge"
    );
    assert!(Arc::ptr_eq(
      &bridge.meta,
      &sessions.lock().unwrap()[&member_id(105)].meta
    ));
    assert_eq!(
      probed_connections.load(std::sync::atomic::Ordering::Relaxed),
      0,
      "the follow-up probe must skip the connected bridge peer"
    );
    // A failed follow-up costs one interval, not another hour.
    for _ in 1..super::BRIDGE_PROBE_INTERVAL_TICKS {
      ticks.maintenance_tick().await.unwrap();
      assert_eq!(ticks.maintenance_pending.load(Ordering::Relaxed), 0);
    }
    ticks.maintenance_tick().await.unwrap();
    assert_eq!(ticks.maintenance_pending.load(Ordering::Relaxed), 1);
    assert!(bridge.alive());
    probed_holder.abort();
    other_holder.abort();
  }

  /// A successful same-side probe to 106 cannot establish whether 105
  /// is the only bridge or another same-side peer. Keep both sessions
  /// even with 107 still undiscovered, until either ends naturally.
  #[tokio::test]
  async fn a_same_side_follow_up_preserves_both_probes_and_blocks_a_third() {
    for retired in [105, 106] {
      let (reference, config) = test_support::reference_and_config();
      let (supervisor, _, sessions) = supervisor_over(reference.clone(), config).await;
      let ticks = supervisor.tick_state().unwrap();
      let (port, _, holder) = silent_peer().await;
      for seed in 101..=107 {
        install_member(&supervisor, &reference, seed, &[port]).await;
      }
      for seed in 101..=105 {
        let class = if seed == 105 {
          DialClass::Probe
        } else {
          DialClass::Caller
        };
        insert_live_session(&sessions, member_id(seed), ticks.entropy().as_ref(), class);
      }
      for _ in 1..super::FOLLOW_UP_PROBE_TICKS {
        assert!(!ticks.probe_slot_available().unwrap());
      }
      assert!(ticks.probe_slot_available().unwrap());
      // Model publication of the second authenticated session.
      insert_live_session(
        &sessions,
        member_id(106),
        ticks.entropy().as_ref(),
        DialClass::Probe,
      );
      let original = sessions.lock().unwrap().clone();
      for _ in 0..2 * super::FOLLOW_UP_PROBE_TICKS {
        ticks.maintenance_tick().await.unwrap();
        assert_eq!(ticks.maintenance_pending.load(Ordering::Relaxed), 0);
      }
      for peer in [member_id(105), member_id(106)] {
        assert!(original[&peer].alive());
        assert!(Arc::ptr_eq(
          &original[&peer].meta,
          &sessions.lock().unwrap()[&peer].meta
        ));
      }
      crate::session::stream::retire_session(&sessions, &member_id(retired)).unwrap();
      // If the original retired, the survivor starts its own wait.
      let wait = if retired == 105 {
        super::FOLLOW_UP_PROBE_TICKS
      } else {
        1
      };
      for _ in 1..wait {
        ticks.maintenance_tick().await.unwrap();
        assert_eq!(ticks.maintenance_pending.load(Ordering::Relaxed), 0);
      }
      ticks.maintenance_tick().await.unwrap();
      assert_eq!(ticks.maintenance_pending.load(Ordering::Relaxed), 1);
      holder.abort();
    }
  }

  /// A gated tracing capture for the probe-failure test: a global
  /// registry layer whose recording an atomic gates, so only the armed
  /// test observes events and every other test pays nothing. Library
  /// tests install no subscriber otherwise, so the global default is
  /// free to take.
  mod captured_events {
    use std::sync::{Arc, Mutex, OnceLock};

    /// One recorded event: (level, target, message).
    pub(super) type CapturedEvent = (tracing::Level, String, String);

    #[derive(Debug, Default)]
    struct Shared {
      gate: std::sync::atomic::AtomicBool,
      events: Mutex<Vec<CapturedEvent>>,
    }

    /// The armed capture handle: events flow until [`Capture::disarm`].
    pub(super) struct Capture(Arc<Shared>);

    impl Capture {
      /// Clears the recorded events and starts recording.
      pub(super) fn arm(&self) {
        if let Ok(mut events) = self.0.events.lock() {
          events.clear();
        }
        self
          .0
          .gate
          .store(true, std::sync::atomic::Ordering::Relaxed);
      }

      /// Stops recording; the recorded events stay readable.
      pub(super) fn disarm(&self) {
        self
          .0
          .gate
          .store(false, std::sync::atomic::Ordering::Relaxed);
      }

      /// The events recorded so far (other tests' concurrent events
      /// may appear too: the gate is process-wide).
      pub(super) fn events(&self) -> Vec<CapturedEvent> {
        self
          .0
          .events
          .lock()
          .map(|events| events.clone())
          .unwrap_or_default()
      }
    }

    /// Extracts an event's `message` field (the human-readable text of
    /// `tracing::debug!("...")`).
    struct Message(String);

    impl tracing::field::Visit for Message {
      fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        if field.name() == "message" {
          self.0 = format!("{value:?}");
        }
      }
    }

    struct Layer {
      shared: Arc<Shared>,
    }

    impl<S: tracing::Subscriber> tracing_subscriber::layer::Layer<S> for Layer {
      fn on_event(
        &self, event: &tracing::Event<'_>, _ctx: tracing_subscriber::layer::Context<'_, S>,
      ) {
        if !self.shared.gate.load(std::sync::atomic::Ordering::Relaxed) {
          return;
        }
        let mut message = Message(String::new());
        event.record(&mut message);
        if let Ok(mut events) = self.shared.events.lock() {
          events.push((
            *event.metadata().level(),
            event.metadata().target().to_string(),
            message.0,
          ));
        }
      }
    }

    /// Installs the capturing layer once per process and hands back the
    /// capture handle.
    pub(super) fn install() -> Capture {
      static SHARED: OnceLock<Arc<Shared>> = OnceLock::new();
      Capture(
        SHARED
          .get_or_init(|| {
            use tracing_subscriber::layer::SubscriberExt;
            let shared = Arc::new(Shared::default());
            let _ =
              tracing::subscriber::set_global_default(tracing_subscriber::registry().with(Layer {
                shared: Arc::clone(&shared),
              }));
            shared
          })
          .clone(),
      )
    }
  }

  /// A failed probe dial is an expected outcome, never an error:
  /// the refusal is recorded at debug level only (no warn/error
  /// escalation anywhere on the degree plane), the tick itself stays
  /// `Ok`, the in-flight slot releases, and the re-armed bracket probes
  /// again at the next interval.
  #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
  async fn a_failed_probe_dial_stays_at_debug_level_and_never_escalates() {
    let capture = captured_events::install();
    let (reference, config) = test_support::reference_and_config();
    let (supervisor, _entropy, sessions) = supervisor_over(
      reference.clone() as Arc<dyn crate::provider::StorageFactory>,
      config,
    )
    .await;
    let ticks = supervisor.tick_state().unwrap();
    // A refusing peer: the probe dial fails fast and deterministically
    // at the handshake on every platform.
    let (refused_port, refused_holder) = refusing_peer().await;

    // A five-node cluster (k(5) = 3) healthy at target with exactly one
    // unconnected member (104), whose only endpoint refuses.
    for seed in 101..=103 {
      insert_live_session(
        &sessions,
        member_id(seed),
        ticks.entropy().as_ref(),
        DialClass::Caller,
      );
    }
    for seed in 101..=104 {
      install_member(&supervisor, &reference, seed, &[refused_port]).await;
    }
    let view = supervisor.connection_degree_view().await.unwrap();
    assert_eq!(view.target(), 3, "k(5) = 3 from the shipped degree table");
    assert_eq!(view.sessions(), 3);
    assert_eq!(view.state(), crate::ConnectionDegreeState::Healthy);

    capture.arm();
    // The interval's first ticks hold the bracket back, then the firing
    // tick probes the refusing member: the dial starts, fails fast, and
    // the failure is recorded as a debug event of the degree plane.
    for _ in 0..super::BRIDGE_PROBE_INTERVAL_TICKS - 1 {
      ticks.maintenance_tick().await.unwrap();
    }
    ticks.maintenance_tick().await.unwrap();
    let refused_debug_records = |capture: &captured_events::Capture| {
      capture
        .events()
        .iter()
        .filter(|(level, target, message)| {
          *level == tracing::Level::DEBUG
            && target.as_str() == "radiata::runtime::degree"
            && message.contains("degree maintenance dial failed")
        })
        .count()
    };
    tokio::time::timeout(std::time::Duration::from_secs(6), async {
      loop {
        if refused_debug_records(&capture) >= 1 {
          break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
      }
    })
    .await
    .expect("the refused probe dial must be recorded at debug level");

    // The failed dial releases its in-flight slot and the plane keeps
    // probing: the re-armed bracket fires again at the next interval:
    // the failure is non-fatal, never an error condition.
    tokio::time::timeout(std::time::Duration::from_secs(6), async {
      loop {
        if ticks
          .maintenance_pending
          .load(std::sync::atomic::Ordering::Relaxed)
          == 0
        {
          break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
      }
    })
    .await
    .expect("the refused dial must release its in-flight slot");
    for _ in 0..super::BRIDGE_PROBE_INTERVAL_TICKS {
      ticks.maintenance_tick().await.unwrap();
    }
    tokio::time::timeout(std::time::Duration::from_secs(6), async {
      loop {
        if refused_debug_records(&capture) >= 2 {
          break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
      }
    })
    .await
    .expect("the re-armed bracket must probe again after the failure");

    // No escalation anywhere on the degree plane while armed: every
    // event it emitted stayed at trace/debug/info.
    assert!(
      capture.events().iter().all(|(level, target, _)| {
        target.as_str() != "radiata::runtime::degree"
          || !matches!(*level, tracing::Level::WARN | tracing::Level::ERROR)
      }),
      "a failed probe dial must never escalate past debug"
    );
    capture.disarm();
    refused_holder.abort();
  }

  /// The probe's negative space: a healthy node with NO unconnected
  /// members never probes: no dial leaves the plane, and the cadence
  /// bracket is never even spent.
  #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
  async fn a_fully_connected_healthy_node_never_probes() {
    let (reference, config) = test_support::reference_and_config();
    let (supervisor, _entropy, sessions) = supervisor_over(
      reference.clone() as Arc<dyn crate::provider::StorageFactory>,
      config,
    )
    .await;
    let ticks = supervisor.tick_state().unwrap();
    let (port, connections, holder) = silent_peer().await;

    // A five-node cluster (k(5) = 3) fully meshed from here: every
    // member connected and the target exceeded: nothing left to
    // reach, so no probe may ever fire.
    for seed in 101..=104 {
      insert_live_session(
        &sessions,
        member_id(seed),
        ticks.entropy().as_ref(),
        DialClass::Caller,
      );
    }
    for seed in 101..=104 {
      install_member(&supervisor, &reference, seed, &[port]).await;
    }

    for _ in 0..(3 * super::BRIDGE_PROBE_INTERVAL_TICKS) {
      ticks.maintenance_tick().await.unwrap();
    }
    assert_eq!(
      connections.load(std::sync::atomic::Ordering::Relaxed),
      0,
      "a fully connected node must never issue a probe dial"
    );
    assert_eq!(
      ticks
        .maintenance_pending
        .load(std::sync::atomic::Ordering::Relaxed),
      0
    );
    assert_eq!(
      ticks
        .bridge_probe_ticks
        .load(std::sync::atomic::Ordering::Relaxed),
      super::BRIDGE_PROBE_INTERVAL_TICKS,
      "a fully connected node never spends the cadence bracket"
    );
    holder.abort();
  }

  /// The maintenance cadence stays purely local (never a cluster-wide
  /// contract): pinned so a future recalibration is a deliberate act.
  #[test]
  fn maintenance_cadence_is_thirty_seconds() {
    assert_eq!(
      super::DEGREE_MAINTENANCE_TICK_PERIOD,
      std::time::Duration::from_secs(30)
    );
  }

  /// The maintenance shape: a caller-supplied transport whose
  /// connect future panics mid-dial must not strand its in-flight slot.
  /// The scoped permit releases the slot on the unwind, so the deficit
  /// gate and the bridge-probe gate (both of which read this counter)
  /// admit the next tick's dial; the probe shares this exact dial path.
  #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
  async fn a_panicking_transport_future_releases_its_maintenance_slot() {
    let (reference, config) = test_support::reference_and_config();
    let (supervisor, _entropy, sessions) = supervisor_over(
      reference.clone() as Arc<dyn crate::provider::StorageFactory>,
      config,
    )
    .await;
    let mut ticks = supervisor.tick_state().unwrap();
    // Point the plane's transport resolution at the panicking custom
    // transport: the ticks resolve endpoints through this registry.
    let attempts = Arc::new(AtomicUsize::new(0));
    let mut extensions = crate::ExtensionRegistry::new();
    extensions
      .register_transport(
        crate::TransportName::parse("panicwire").unwrap(),
        Arc::new(PanickingWire {
          attempts: Arc::clone(&attempts),
        }),
      )
      .unwrap();
    ticks.extensions = Arc::new(extensions);

    // A three-node cluster (k(3) = 2): member 101 is connected through
    // a live session, member 102 is unconnected and only dialable
    // through the panicking transport: the deficit of one is exactly
    // one dial of 102, deterministically.
    let (connected_port, _connected_connections, connected_holder) = silent_peer().await;
    install_member(&supervisor, &reference, 101, &[connected_port]).await;
    install_panicking_member(&supervisor, &reference, 102, "panicwire://unreachable").await;
    insert_live_session(
      &sessions,
      member_id(101),
      ticks.entropy().as_ref(),
      DialClass::Caller,
    );

    // First tick: the deficit dial starts and the custom transport's
    // future panics mid-dial.
    ticks.maintenance_tick().await.unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
      loop {
        if attempts.load(Ordering::Relaxed) >= 1 {
          break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
      }
    })
    .await
    .expect("the maintenance tick must dial the panicking transport");
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
      loop {
        if ticks
          .maintenance_pending
          .load(std::sync::atomic::Ordering::Relaxed)
          == 0
        {
          break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
      }
    })
    .await
    .expect("the panicking dial must release its in-flight slot");

    // The gate reads the released counter: the next tick dials again.
    // A slot leaked by the panic would truncate this tick at the budget
    // gate and freeze the attempt count at one.
    ticks.maintenance_tick().await.unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
      loop {
        if attempts.load(Ordering::Relaxed) >= 2 {
          break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
      }
    })
    .await
    .expect("the next tick must still dial after the panic");
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
      loop {
        if ticks
          .maintenance_pending
          .load(std::sync::atomic::Ordering::Relaxed)
          == 0
        {
          break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
      }
    })
    .await
    .expect("the second panicking dial must release its in-flight slot too");
    connected_holder.abort();
  }
}
