//! The mutating verbs: caller-side admission plus the effect
//! the task manager reconciles.
//!
//! Admission is the synchronous half (pure validation, then the task
//! submission) and never performs IO. The effect is the verb body,
//! separate from the supervisor's select loop: same durable writes, same
//! events, same audit lines, same typed errors. A verb's failures
//! therefore surface on the task's `wait`, while an admission failure
//! surfaces on the verb call itself.
//!
//! [`OperationDeps`] is the node-shared handle bundle every effect reads.
//! It is built once per incarnation in `spawn_runtime` and owned by the
//! task manager, never by a caller: a node handle keeps only the *submit*
//! half, so a caller holding a handle never keeps the metadata store's
//! exclusive lock alive past node shutdown.

mod identity;
mod listener;
mod resource;
mod retention;
mod session;
mod trigger;

use std::{
  sync::{
    Arc, Mutex, OnceLock,
    atomic::{AtomicBool, Ordering},
  },
  time::Duration,
};

pub(crate) use identity::{
  issue_cleanup_checkpoint, issue_merge_credential, leave, merge, patch_metadata, remove,
  rotate_merge_credential,
};
pub(crate) use listener::{listen, start_recovery, stop_listener};
pub(crate) use resource::{delete_resource, put_resource};
pub(crate) use retention::admit_core_controller;
pub(crate) use session::{connect, sync_round};
use tokio::sync::watch;
pub(crate) use trigger::{register_trigger, remove_trigger};

use super::supervisor::{ListenerRegistry, RuntimeDependencies};
use crate::{
  EndpointSelector, Error, NodeConfig, Result,
  api::Entropy,
  extension_registry::ExtensionRegistry,
  identity::lifecycle::LocalIdentityContext,
  membership::{
    recovery::{RecoveryController, RecoveryPolicy},
    sync::{LeaveAppliedSignal, PublishedEndpoints},
  },
  node::{EventHub, MemberRevisionSignal},
  session::{
    SessionDriver,
    stream::{SessionPacketContext, SessionTable},
  },
  task::ObservationScheduler,
  trigger::TriggerState,
};

/// The per-incarnation effect planes: every collaborator the verb
/// effects read. Built once by [`OperationDeps::new`]; every field is
/// a cheap clone of state the node already owns, so the bundle adds owners
/// but never a second truth.
pub(crate) struct EffectPlanes {
  /// The opened identity context: the metadata store and the local
  /// identity of every effect.
  pub(crate) context: Arc<LocalIdentityContext>,
  /// The calibrated node configuration (dial deadline, admission limits).
  pub(crate) config: NodeConfig,
  /// The node's entropy source (the effects' draws).
  pub(crate) entropy: Arc<dyn Entropy>,
  /// The session driver shared with the supervisor and the recovery
  /// plane: its credential issuer is process-wide.
  pub(crate) driver: SessionDriver,
  /// The node-shared packet context every kept session routes through.
  pub(crate) packet: Arc<SessionPacketContext>,
  /// The live authenticated sessions.
  pub(crate) sessions: SessionTable,
  /// Leave signals before network teardown, the supervisor at shutdown.
  /// Clone the original receiver without advancing it: subscribing after
  /// a slow bind or handshake would miss the publication fence.
  pub(crate) shutdown: watch::Sender<()>,
  pub(crate) shutdown_rx: watch::Receiver<()>,
  /// Sessions, dials and publication work joined by the supervisor.
  pub(crate) connection_tasks: Arc<super::connections::ConnectionTasks>,
  /// The member-set revision signal, bumped one-to-one with the member
  /// events the identity effects emit.
  pub(crate) member_revision: MemberRevisionSignal,
  /// The leave-plane applied-receipt signal the announcement parks on.
  pub(crate) leave_applied: LeaveAppliedSignal,
  /// The node's bound listeners: the listen/stop effects mutate the same
  /// registry the supervisor's pages read.
  pub(crate) listeners: ListenerRegistry,
  /// The advertised endpoints the listeners publish (never the bound
  /// wildcard sockets).
  pub(crate) published_endpoints: Arc<PublishedEndpoints>,
  /// At most one lazy publication task, including its retries.
  descriptor_publication_in_flight: AtomicBool,
  /// The memoized departed-members exclusion set, shared with the
  /// supervisor's own pages: the checkpoint guard reads the same cache.
  pub(crate) exclusion_cache: super::recovery::ExclusionCache,
  /// The node's endpoint selector: the registration-channel-resolved
  /// policy wrapped with the per-member rotation serials every dial
  /// plane shares (see `crate::endpoint_selection`).
  pub(crate) endpoint_selector: Arc<EndpointSelector>,
  /// The writer's monotonic resource-write stamp clock, shared by the
  /// put and removal effects (see
  /// [`super::resources::issue_write_stamp`]).
  pub(crate) resource_write_clock: super::resources::ResourceWriteClock,
  /// Only the recovery worker advances the controller. Manual requests
  /// go to that same owner rather than racing the periodic tick.
  pub(crate) recovery: Arc<Mutex<RecoveryController>>,
  pub(super) recovery_requests: tokio::sync::mpsc::Sender<super::recovery::RecoveryReply>,
  /// Requests for one immediate anti-entropy round, forwarded to the
  /// sync driver (the cursor owner) by the sync-round effect.
  pub(crate) sync_round_requests: tokio::sync::mpsc::Sender<super::anti_entropy::SyncRoundReply>,
  /// The leave plane's signal to the supervisor's control loop: the
  /// leave effect reports a failure that landed after its network
  /// teardown began, so the node tears down fatally and never stays
  /// `Running` with every listener and session already down (see
  /// [`super::lifecycle::LeaveSignal`]).
  pub(crate) leave_signal: tokio::sync::mpsc::Sender<super::lifecycle::LeaveSignal>,
}

impl EffectPlanes {
  /// The original receiver never advances: once teardown starts this
  /// incarnation cannot publish network state again.
  pub(super) fn network_stopped(&self) -> bool {
    self.shutdown_rx.has_changed().unwrap_or(true)
  }
}

/// The node-shared operation handles behind every mutating verb,
/// read by the manager (bookkeeping) and the verb effects (the planes).
pub(crate) struct OperationDeps {
  /// The typed event hub: the manager's phase transitions and every
  /// effect's events ride the one hub the handles subscribe to.
  events: Arc<EventHub>,
  /// The node-local extension registry: the manager's hook source and
  /// the registered transports the admissions resolve against.
  extensions: Arc<ExtensionRegistry>,
  /// The effect planes: every production incarnation carries them (the
  /// planes are built with the handles, never resolved later).
  planes: EffectPlanes,
  /// The bounded observation lanes' scheduling half, installed by
  /// [`super::task_manager::spawn_task_manager`] before any effect can
  /// run: the resource-write effects schedule their post-commit
  /// observations onto the same lanes the manager owns and aborts at
  /// drain. The manager keeps the runner handles, so this half never
  /// pins the lanes' lifetime.
  observation_lanes: OnceLock<ObservationScheduler>,
  /// The evaluation worker and dispatch engine share this one table.
  triggers: TriggerState,
}

impl OperationDeps {
  /// Builds the shared operation handles from the runtime dependencies
  /// plus the shared session driver and packet context.
  pub(super) fn new(
    dependencies: &RuntimeDependencies, driver: SessionDriver, packet: Arc<SessionPacketContext>,
    leave_signal: tokio::sync::mpsc::Sender<super::lifecycle::LeaveSignal>,
    recovery_requests: tokio::sync::mpsc::Sender<super::recovery::RecoveryReply>,
  ) -> Result<Self> {
    let (shutdown, shutdown_rx) = watch::channel(());
    Ok(Self {
      events: Arc::clone(&dependencies.events),
      extensions: Arc::clone(&dependencies.extensions),
      observation_lanes: OnceLock::new(),
      triggers: TriggerState::default(),
      planes: EffectPlanes {
        context: dependencies
          .context
          .clone()
          .ok_or_else(|| Error::internal("runtime context"))?,
        config: dependencies.config.clone(),
        entropy: Arc::clone(&dependencies.entropy),
        driver,
        packet,
        sessions: dependencies.sessions.clone(),
        shutdown_rx,
        shutdown,
        connection_tasks: Arc::clone(&dependencies.connection_tasks),
        member_revision: dependencies.member_revision.clone(),
        leave_applied: dependencies.leave_applied.clone(),
        listeners: dependencies.listeners.clone(),
        published_endpoints: Arc::default(),
        descriptor_publication_in_flight: AtomicBool::new(false),
        exclusion_cache: Arc::new(Mutex::new(None)),
        endpoint_selector: Arc::new(EndpointSelector::new(Arc::clone(
          &dependencies.endpoint_policy,
        ))),
        resource_write_clock: Arc::default(),
        recovery: Arc::new(Mutex::new(RecoveryController::new(RecoveryPolicy::new(
          dependencies.config.recovery().fan_out(),
          dependencies.config.recovery().initial_backoff_seconds(),
          dependencies.config.recovery().maximum_backoff_seconds(),
        )))),
        recovery_requests,
        sync_round_requests: dependencies.sync_round_requests.clone(),
        leave_signal,
      },
    })
  }

  /// The typed event hub.
  pub(super) fn events(&self) -> &Arc<EventHub> {
    &self.events
  }

  /// The node-local extension registry.
  pub(super) fn extensions(&self) -> &Arc<ExtensionRegistry> {
    &self.extensions
  }

  /// The effect planes: every production incarnation carries them, so
  /// the accessor is infallible: effects read the planes directly with
  /// no per-effect runtime re-proof.
  pub(super) fn planes(&self) -> &EffectPlanes {
    &self.planes
  }

  /// The node's time and event triggers.
  pub(super) fn triggers(&self) -> &TriggerState {
    &self.triggers
  }

  /// Installs the bounded observation lanes' scheduling half. Called
  /// once per incarnation by the task manager spawn, before any effect
  /// can run; a second install keeps the first and warns: the lanes
  /// belong to the incarnation that first installed them.
  pub(super) fn install_observation_lanes(&self, lanes: ObservationScheduler) {
    if self.observation_lanes.set(lanes).is_err() {
      tracing::warn!("the observation lanes were installed twice; keeping the installed ones");
    }
  }

  /// The bounded observation lanes' scheduling half. Installed before
  /// the manager's first effect on every production incarnation, so
  /// the typed internal error is unreachable there.
  pub(super) fn observation_lanes(&self) -> Result<&ObservationScheduler> {
    self
      .observation_lanes
      .get()
      .ok_or_else(|| Error::internal("observation lanes"))
  }
}

/// Lazily publishes this node's own signed descriptor (revision 1) so
/// the public views always expose the local identity, with the published
/// listener endpoints. Resource writes and listener binds await publication
/// on their own lanes. Outbound sessions and member reads schedule it via
/// [`kick_self_descriptor_publication`], never blocking the supervisor.
pub(super) async fn ensure_self_descriptor(deps: &OperationDeps) -> Result<()> {
  let planes = deps.planes();
  planes
    .published_endpoints
    .publish(
      &planes.context,
      &planes.entropy,
      deps.events(),
      &planes.member_revision,
    )
    .await
}

/// Back off transient publication failures without releasing the
/// single-flight gate or repeatedly hammering a busy store.
const DESCRIPTOR_PUBLICATION_RETRY: Duration = Duration::from_millis(100);

/// Schedules the local descriptor's lazy publication OFF the supervisor's
/// select loop. Successful outbound sessions schedule it so a listenerless
/// member becomes visible even without a local read. Member views also
/// schedule it, so a first member read on a node that never bound a listener
/// never parks every control-plane operation behind the descriptor
/// commit on slow storage. Membership suppresses the kick in steady
/// state, and the single-flight gate admits at most one task. The task
/// retries transient failures without requiring another read, but an
/// uncertain commit blocks further publication until the store reopens.
///
/// The task is enrolled in the tracked connection-task registry (the
/// same ownership path as the maintenance plane's in-flight dials): it
/// holds the metadata store's exclusive handle through the shared deps
/// Arcs, so the shutdown path must await it inside the bounded
/// cooperative window and abort the straggler before the reply returns:
/// a detached spawn would keep the store locked past shutdown. The
/// retry loop observes the same shutdown signal, so a waiting task
/// exits cooperatively and only a straggler mid-commit needs the abort.
///
/// The kicking read answers from committed state only: on a node whose
/// descriptor is not yet published, that single read may not include
/// the local node: the scheduled publication lands asynchronously with
/// its paired [`crate::MemberChanged`] event and revision bump (the
/// one-to-one promise lives inside the ensure itself), and every later
/// read observes it. Listener transitions publish synchronously in the
/// listen effect, so a read after a bound listener stays deterministic.
pub(super) fn kick_self_descriptor_publication(deps: &Arc<OperationDeps>) {
  let planes = deps.planes();
  if !planes.published_endpoints.needs_publication()
    || planes.context.require_unblocked().is_err()
    || planes
      .descriptor_publication_in_flight
      .swap(true, Ordering::AcqRel)
  {
    return;
  }
  let slot = PublicationSlot {
    deps: Arc::clone(deps),
  };
  let mut shutdown = planes.shutdown_rx.clone();
  planes.connection_tasks.spawn(async move {
    let deps = &slot.deps;
    // Warn once for transient failures, not once per backoff tick.
    let mut announced = false;
    // Leave or shutdown may race session admission before the first poll.
    while !deps.planes().network_stopped() {
      match ensure_self_descriptor(deps).await {
        Ok(()) => return,
        Err(error) if deps.planes().context.require_unblocked().is_err() => {
          tracing::warn!(kind = ?error.kind(), "local-descriptor publication requires store reopen");
          return;
        }
        Err(error) if !announced => {
          announced = true;
          tracing::warn!(
            kind = ?error.kind(),
            "lazy local-descriptor publication failed; the publication task retries"
          );
        }
        Err(error) => {
          tracing::debug!(
            kind = ?error.kind(),
            "lazy local-descriptor publication retry failed"
          );
        }
      }
      // The retry pause is cancellable by the shutdown signal: a
      // node tearing down must not sit out a backoff whose only
      // purpose is politeness toward a failing store. A closed watch
      // (sender dropped) is the same exit cue.
      tokio::select! {
        changed = shutdown.changed() => {
          let _ = changed;
          return;
        }
        _ = tokio::time::sleep(DESCRIPTOR_PUBLICATION_RETRY) => {}
      }
    }
  });
}

/// Releases the single-flight publication slot on every exit path of
/// the kicked task, including a panic unwind.
struct PublicationSlot {
  deps: Arc<OperationDeps>,
}

impl Drop for PublicationSlot {
  fn drop(&mut self) {
    self
      .deps
      .planes()
      .descriptor_publication_in_flight
      .store(false, Ordering::Release);
  }
}

#[cfg(test)]
mod descriptor_publication_tests {
  use super::kick_self_descriptor_publication;
  use crate::{Endpoint, runtime::supervisor::test_support};

  #[tokio::test]
  async fn lazy_publication_is_single_flight_and_skips_ensured_endpoints() {
    let (factory, config) = test_support::reference_and_config();
    let fixture = test_support::runtime_fixture_over(factory, config, |_| {}).await;
    let deps = fixture.dependencies.operations.unwrap();
    let tasks = &deps.planes().connection_tasks;
    let endpoint = Endpoint::parse("wss://127.0.0.1:9000").unwrap();
    for listener in [None, Some(&endpoint)] {
      if let Some(endpoint) = listener {
        deps.planes().published_endpoints.add(endpoint).unwrap();
      }
      // On the current-thread runtime neither kick yields to the task.
      kick_self_descriptor_publication(&deps);
      kick_self_descriptor_publication(&deps);
      let mut batch = tasks.take();
      assert_eq!(batch.len(), 1);
      batch.join_next().await.unwrap().unwrap();
      kick_self_descriptor_publication(&deps);
      assert!(tasks.jobs.lock().unwrap().is_empty());
    }
  }
}

#[cfg(test)]
mod lazy_publication_shutdown_tests {
  use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
  };

  use crate::{
    BoxFuture, NodeConfig, NodeId,
    extension_registry::ExtensionRegistry,
    identity::testing::{ScriptedKeys, SequenceEntropy},
    provider::{
      CommitOutcome, Storage, StorageFactory, StoreCapabilities, StoreOperation, StoreRequirements,
      StoreSnapshot, StoreTransaction,
    },
    runtime::{
      Control, PACKET_CHANNEL_CAPACITY, RuntimeClient, RuntimeDependencies,
      SYNC_ROUND_CHANNEL_CAPACITY, spawn_runtime,
    },
    storage::contract::{ReferenceFactory, required_capabilities},
  };

  /// The descriptor-commit park: a fault-injecting factory whose every
  /// descriptor-namespace commit never settles (the slow-storage commit
  /// the lazy path exists for, made permanent so the test can observe a
  /// publication wedged exactly mid-commit), while every other
  /// operation delegates to the reference store untouched.
  #[derive(Debug)]
  struct ParkedDescriptorFactory {
    reference: Arc<ReferenceFactory>,
    reached: Arc<AtomicUsize>,
  }

  impl StorageFactory for ParkedDescriptorFactory {
    fn open<'a>(
      &'a self, requirements: StoreRequirements,
    ) -> BoxFuture<'a, crate::Result<Box<dyn Storage>>> {
      let reference = &self.reference;
      let reached = Arc::clone(&self.reached);
      Box::pin(async move {
        let storage = reference.open(requirements).await?;
        Ok(Box::new(ParkedDescriptorStorage { storage, reached }) as Box<dyn Storage>)
      })
    }
  }

  #[derive(Debug)]
  struct ParkedDescriptorStorage {
    storage: Box<dyn Storage>,
    reached: Arc<AtomicUsize>,
  }

  impl ParkedDescriptorStorage {
    fn parks(transaction: &StoreTransaction) -> bool {
      let Ok(namespace) = crate::membership::descriptor_namespace() else {
        return false;
      };
      transaction
        .operations()
        .iter()
        .any(|operation| match operation {
          StoreOperation::Check {
            namespace: target, ..
          }
          | StoreOperation::Put {
            namespace: target, ..
          }
          | StoreOperation::Delete {
            namespace: target, ..
          } => *target == namespace,
        })
    }
  }

  impl Storage for ParkedDescriptorStorage {
    fn capabilities(&self) -> StoreCapabilities {
      self.storage.capabilities()
    }

    fn snapshot<'a>(&'a self) -> BoxFuture<'a, crate::Result<Box<dyn StoreSnapshot>>> {
      self.storage.snapshot()
    }

    fn commit<'a>(
      &'a self, transaction: StoreTransaction,
    ) -> BoxFuture<'a, crate::Result<CommitOutcome>> {
      if Self::parks(&transaction) {
        self.reached.fetch_add(1, Ordering::Relaxed);
        // The wedged commit: it never settles, so only a shutdown abort
        // can end it, which is exactly the straggler the grace window
        // bounds.
        return Box::pin(std::future::pending());
      }
      self.storage.commit(transaction)
    }

    fn flush<'a>(&'a self) -> BoxFuture<'a, crate::Result<()>> {
      self.storage.flush()
    }
  }

  #[tokio::test]
  async fn pending_transactions_tracks_cancelled_and_unknown_commits_until_reopen() {
    use crate::{
      identity::testing::{CommitFault, FaultingFactory, fresh_reference},
      runtime::{ObservabilitySnapshot, supervisor::test_support::supervisor_over},
    };

    let pending = crate::QualifiedTag::parse(ObservabilitySnapshot::PENDING_TRANSACTIONS).unwrap();
    let available =
      crate::QualifiedTag::parse(ObservabilitySnapshot::METADATA_STORE_AVAILABLE).unwrap();
    for fault in [
      CommitFault::HangApplied,
      CommitFault::UnknownApplied,
      CommitFault::UnknownNotApplied,
    ] {
      let factory = FaultingFactory::new(&fresh_reference().0, vec![]);
      let (mut supervisor, entropy, _) =
        supervisor_over(factory.as_factory(), NodeConfig::new()).await;
      // Release the driver's copy of the store before reopening this factory.
      let driver = supervisor.sync_driver.take().unwrap();
      driver.abort();
      let _ = driver.await;
      let deps = supervisor.dependencies.operations.as_ref().unwrap();
      let idle = supervisor.observability_snapshot(0).await.unwrap();
      assert_eq!(idle.counter(&pending), Some(0));
      assert_eq!(idle.counter(&available), Some(1));
      let attempts = factory.committed_ops().len();
      factory.push_commit_fault(fault);
      if fault == CommitFault::HangApplied {
        let mut publication = std::pin::pin!(super::ensure_self_descriptor(deps));
        assert!(futures_util::poll!(publication.as_mut()).is_pending());
        let writing = supervisor.observability_snapshot(0).await.unwrap();
        assert_eq!(writing.counter(&pending), Some(1));
        assert_eq!(writing.counter(&available), Some(1));
      } else {
        assert_eq!(
          super::ensure_self_descriptor(deps)
            .await
            .unwrap_err()
            .kind(),
          crate::ErrorKind::CommitUnknown
        );
      }
      let blocked = supervisor.observability_snapshot(0).await.unwrap();
      assert_eq!(blocked.counter(&pending), Some(1));
      assert_eq!(blocked.counter(&available), Some(0));
      super::kick_self_descriptor_publication(deps);
      assert!(
        deps
          .planes()
          .connection_tasks
          .jobs
          .lock()
          .unwrap()
          .is_empty()
      );
      assert_eq!(
        super::ensure_self_descriptor(deps)
          .await
          .unwrap_err()
          .kind(),
        crate::ErrorKind::NotReady
      );
      assert_eq!(factory.committed_ops().len(), attempts + 1);
      // The persisted identity still needs the original key provider.
      let keys = supervisor.dependencies.keys.take().unwrap();
      drop(supervisor);
      let reopened = crate::identity::lifecycle::open_local_identity(
        &factory.as_factory(),
        Some(&keys),
        entropy.as_ref(),
      )
      .await
      .unwrap();
      assert_eq!(reopened.store().commit_status().unwrap(), (0, true));
      reopened.require_unblocked().unwrap();
    }
  }

  /// Spawns a listenerless runtime over the caller's factory, the same
  /// shape `spawn_runtime` builds in production (the recovery-plane
  /// test's `supervised_runtime` precedent): the returned registry is
  /// the node's tracked connection-task set, so the test can observe
  /// what the lazy publication enrolls.
  async fn listenerless_runtime(
    factory: Arc<dyn StorageFactory>,
  ) -> (
    RuntimeClient,
    Arc<crate::runtime::connections::ConnectionTasks>,
  ) {
    let keys = ScriptedKeys::full();
    let entropy: Arc<dyn crate::api::Entropy> = Arc::new(SequenceEntropy::default());
    let mut extensions = ExtensionRegistry::new();
    extensions.register_default().unwrap();
    let extensions = Arc::new(extensions);
    // The same registration-channel resolution the node builder applies.
    let route_policy = extensions
      .effective_route_policy(NodeConfig::new().route_policy())
      .unwrap();
    let endpoint_policy = extensions
      .effective_endpoint_policy(NodeConfig::new().endpoint_policy(), None)
      .unwrap();
    let (revision_tx, _revision_rx) = tokio::sync::watch::channel(0_u64);
    let (round_tx, round_rx) = tokio::sync::mpsc::channel(SYNC_ROUND_CHANNEL_CAPACITY);
    let (packet_tx, packet_rx) = tokio::sync::mpsc::channel(PACKET_CHANNEL_CAPACITY);
    let connection_tasks = Arc::default();
    let client = spawn_runtime(
      RuntimeDependencies {
        storage_factory: factory,
        context: None,
        keys: Some(keys.as_provider()),
        config: NodeConfig::new(),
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
    (client, connection_tasks)
  }

  /// The lazy local-descriptor publication must never spawn
  /// detached, outside every shutdown registry: a member read that
  /// kicks a publication could otherwise still be mid descriptor commit when
  /// `shutdown()` returns: the storage exclusive lifetime lock
  /// outlives the reply, and an immediate reopen of the same factory
  /// fails `StorageLocked` until the stray commit finishes. This
  /// drives the real shutdown path end to end against a store whose
  /// descriptor commit parks forever (the slow-storage commit the lazy
  /// path exists for): the kicked task must sit in the tracked
  /// connection-task set, the shutdown reply must resolve inside the
  /// bounded cooperative window (the grace-edge abort: a wedged
  /// commit can never be waited out), and the same factory must reopen
  /// immediately after the reply, proving the storage capture dropped
  /// before it.
  #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
  async fn shutdown_aborts_and_awaits_the_lazy_descriptor_publication() {
    let reference = Arc::new(ReferenceFactory::new(required_capabilities()));
    let reached = Arc::new(AtomicUsize::new(0));
    let (client, connection_tasks) = listenerless_runtime(Arc::new(ParkedDescriptorFactory {
      reference: Arc::clone(&reference),
      reached: Arc::clone(&reached),
    }))
    .await;

    // The kick: one member read on the listenerless node. The view
    // answers from committed state while the publication runs behind
    // it: the read itself must never await the parked commit.
    let query = NodeId::parse("node-00000000000000000000p").unwrap();
    client
      .send_command(move |reply| Control::GetMember { node: query, reply })
      .await
      .expect("the member read resolves without awaiting the publication");

    // The kicked publication reached the store and parked inside its
    // descriptor commit (the fault): that is the window under test, a
    // commit mid-flight with the storage handle held.
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
      loop {
        if reached.load(Ordering::Relaxed) >= 1 {
          break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
      }
    })
    .await
    .expect("the kicked publication must reach its descriptor commit");

    // The parked publication's JoinHandle must sit in the tracked set
    // the shutdown path drains: an empty set means the task is detached.
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
      loop {
        if connection_tasks.jobs.lock().unwrap().len() > 1 {
          break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
      }
    })
    .await
    .expect("the lazy publication must register its JoinHandle");

    // The reply resolves via the grace-edge abort: the cooperative
    // window is 3s and the commit never settles, so the reply may only
    // come from the bounded abort, never an unbounded await (and a
    // detached task, invisible to the drain, would strand the store
    // past the reply).
    tokio::time::timeout(std::time::Duration::from_secs(4), client.shutdown())
      .await
      .expect("shutdown must resolve inside the cooperative window")
      .expect("the shutdown reply must resolve");

    // The sharpest assertion: with the reply returned, every storage
    // capture is already dropped, so the same factory reopens
    // immediately: the parked task's store handle went with the
    // abort, never past the reply. A detached spawn answers
    // `StorageLocked` here until its commit finishes, and this fault
    // never finishes.
    let reopened = tokio::time::timeout(
      std::time::Duration::from_secs(2),
      reference.open(StoreRequirements::metadata()),
    )
    .await
    .expect("the factory must reopen immediately after the reply")
    .unwrap();
    drop(reopened);
    assert_eq!(reached.load(Ordering::Relaxed), 1);
  }
}
