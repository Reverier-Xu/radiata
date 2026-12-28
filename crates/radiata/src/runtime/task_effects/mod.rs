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
  future::Future,
  pin::Pin,
  sync::{
    Arc, Mutex, OnceLock,
    atomic::{AtomicBool, Ordering},
  },
  time::Duration,
};

pub(crate) use identity::{
  cleanup, issue_cleanup_checkpoint, issue_merge_credential, join, leave, patch_metadata,
  purge_revocation, resolve_frozen_journal, revoke, rotate_merge_credential,
};
pub(crate) use listener::{listen, start_recovery, stop_listener};
pub(crate) use resource::{delete_resource, put_resource};
pub(crate) use retention::{admit_core_controller, apply_receipt_retention};
pub(crate) use session::{connect, disconnect, sync_round};
use tokio::sync::watch;
pub(crate) use trigger::{register_trigger, remove_trigger};

use super::supervisor::{ListenerRegistry, RuntimeDependencies};
use crate::{
  Endpoint, EndpointSelector, Error, NodeConfig, Result,
  api::Entropy,
  extension_registry::ExtensionRegistry,
  identity::lifecycle::LocalIdentityContext,
  membership::{
    recovery::{RecoveryController, RecoveryPolicy},
    sync::{LeaveAppliedSignal, ensure_local_descriptor},
  },
  node::{EventHub, MemberRevisionSignal},
  session::{
    SessionDriver,
    stream::{SessionPacketContext, SessionTable},
  },
  task::ObservationScheduler,
  trigger::TriggerState,
};

/// The recovery tick reaps completed tasks. Shutdown joins live dials
/// and the session pumps they create before draining admitted consumers.
pub(crate) type ConnectionTasks = Arc<Mutex<Vec<tokio::task::JoinHandle<()>>>>;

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
  /// The tracked connection tasks: kept session pumps, in-flight dials,
  /// and the lazy local-descriptor
  /// publication task. The recovery tick reaps finished handles;
  /// shutdown drains them inside its bounded cooperative window and
  /// aborts only the stragglers.
  pub(crate) connection_tasks: ConnectionTasks,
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
  pub(crate) published_endpoints: Arc<Mutex<Vec<Endpoint>>>,
  /// The local descriptor's lazy-publication gate: the endpoint set the
  /// descriptor was last successfully ensured against plus the
  /// single-flight flag bounding the read views' kicked publications at
  /// one task (see [`kick_self_descriptor_publication`]). Module-private:
  /// only this module's ensure and kick touch it.
  descriptor_publication: DescriptorPublication,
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
  /// The recovery controller, shared with the supervisor's recovery
  /// tick: the start-recovery effect forces the immediate cycle on the
  /// one controller instance the tick observes (one truth per
  /// incarnation).
  pub(crate) recovery: Arc<Mutex<RecoveryController>>,
  /// Requests for one immediate anti-entropy round, forwarded to the
  /// sync driver (the cursor owner) by the sync-round effect.
  pub(crate) sync_round_requests: tokio::sync::mpsc::Sender<tokio::sync::oneshot::Sender<()>>,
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
  /// The trigger engine's shared state (see [`Self::triggers`]). The
  /// default state has a closed fire queue: a fixture-built dependency
  /// set without the runtime's engine drops enqueued fires with a warn.
  triggers: TriggerState,
}

impl OperationDeps {
  /// Builds the shared operation handles from the runtime dependencies
  /// plus the shared session driver and packet context.
  pub(super) fn new(
    dependencies: &RuntimeDependencies, driver: SessionDriver, packet: Arc<SessionPacketContext>,
    leave_signal: tokio::sync::mpsc::Sender<super::lifecycle::LeaveSignal>,
  ) -> Result<Self> {
    let (shutdown, shutdown_rx) = watch::channel(());
    Ok(Self {
      events: Arc::clone(&dependencies.events),
      extensions: Arc::clone(&dependencies.extensions),
      observation_lanes: OnceLock::new(),
      triggers: dependencies.triggers.clone().unwrap_or_default(),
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
        descriptor_publication: DescriptorPublication::default(),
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

  /// The trigger engine's shared state: the event-trigger cache the
  /// evaluation pass refreshes and the bounded fire queue the dispatch
  /// engine drains (see `TriggerState`).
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

/// Spawns one kept session task into the node's tracked connection
/// tasks: the recovery tick reaps finished handles and the shutdown path
/// awaits the live ones inside its bounded cooperative window, aborting
/// only the stragglers. Shared by the join effect and `dial_member`, so
/// every kept outbound session pump (join, member connect, recovery,
/// and maintenance dial alike) has the one ownership path.
pub(super) fn track_connection_task(
  tasks: &ConnectionTasks, task: Pin<Box<dyn Future<Output = ()> + Send>>,
) {
  let handle = tokio::spawn(task);
  if let Ok(mut tasks) = tasks.lock() {
    tasks.push(handle);
  } else {
    // A poisoned registry cannot track the task, and a dropped handle
    // only detaches: abort it so no connection task outlives the node.
    handle.abort();
  }
}

/// The local descriptor's lazy-publication coordination: the endpoint set
/// the descriptor was last successfully ensured against, plus the
/// single-flight flag for the publication task the read views schedule.
/// Together they keep the lazy path's task population bounded: a
/// steady-state member read spawns nothing (the stamp matches), and at
/// most ONE publication task is ever alive.
#[derive(Default)]
struct DescriptorPublication {
  /// Whether a scheduled publication task is currently in flight.
  in_flight: AtomicBool,
  /// The published endpoints the descriptor was last ensured against;
  /// `None` until the first successful ensure. Invalidated only by a
  /// listener transition (the sole writers of `published_endpoints`).
  ensured: Mutex<Option<Vec<Endpoint>>>,
}

impl DescriptorPublication {
  /// Whether the descriptor was already ensured against exactly this
  /// published endpoint set: a member read then needs no ensure work.
  fn ensured_against(&self, endpoints: &[Endpoint]) -> bool {
    self
      .ensured
      .lock()
      .is_ok_and(|ensured| ensured.as_deref() == Some(endpoints))
  }

  /// Claims the single publication slot; `false` means a publication
  /// is already in flight (it re-reads the fresher published set, so
  /// the losing read needs no second task).
  fn begin(&self) -> bool {
    !self.in_flight.swap(true, Ordering::AcqRel)
  }

  /// Releases the publication slot.
  fn end(&self) {
    self.in_flight.store(false, Ordering::Release);
  }

  /// Records a successful ensure against this published endpoint set.
  fn record(&self, endpoints: &[Endpoint]) {
    if let Ok(mut ensured) = self.ensured.lock() {
      *ensured = Some(endpoints.to_vec());
    }
  }
}

/// Lazily publishes this node's own signed descriptor (revision 1) so
/// the public views always expose the local identity, with the published
/// listener endpoints. Shared by the resource-write effects (a writer's
/// descriptor anchors every record it signs), the listen effect's eager
/// publication at the listener transition, and the read views' lazy
/// kick ([`kick_self_descriptor_publication`]): every caller but the
/// kick awaits it on its own lane, never the supervisor's select loop.
/// A successful ensure memoizes the endpoint set it settled against, so
/// steady-state member reads stop scheduling ensure work entirely.
pub(super) async fn ensure_self_descriptor(deps: &OperationDeps) -> Result<()> {
  let planes = deps.planes();
  let endpoints = planes
    .published_endpoints
    .lock()
    .map(|endpoints| endpoints.clone())
    .unwrap_or_default();
  ensure_local_descriptor(
    &planes.context,
    &planes.entropy,
    endpoints.clone(),
    deps.events(),
    &planes.member_revision,
  )
  .await?;
  planes.descriptor_publication.record(&endpoints);
  Ok(())
}

/// The retry backoff between one publication task's ensure attempts: a
/// failed attempt already paid its own entry wait, so the pause only
/// keeps a persistently failing store from hammering the commit entry,
/// while the publication still lands on the same kicked task (the
/// single-flight gate stays held across retries, bounding the
/// population at one task).
const DESCRIPTOR_PUBLICATION_RETRY: Duration = Duration::from_millis(100);

/// Schedules the local descriptor's lazy publication OFF the supervisor's
/// select loop: the member read views call this and do not await the
/// ensure, so a first member read on a node that never bound a listener
/// never parks every control-plane operation behind the descriptor
/// commit on slow storage. Bounded accounting: the endpoint-set stamp
/// suppresses the kick in steady state, and the single-flight gate
/// bounds the population at exactly one task. The scheduled task is
/// PERSISTENT: it retries a failed ensure (with the short backoff
/// above) until the publication lands, so a member-visible write the
/// read path already answered for never depends on further reads to
/// complete, and on slow storage (where one background commit can
/// outlast the store's whole bounded entry wait) the entry race is
/// never lost to a die-and-re-kick cycle. The stamp still records
/// only successes, so a failing task never suppresses a later kick
/// once it terminalizes (success or shutdown).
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
  let endpoints = planes
    .published_endpoints
    .lock()
    .map(|endpoints| endpoints.clone())
    .unwrap_or_default();
  if planes.descriptor_publication.ensured_against(&endpoints) {
    return;
  }
  if !planes.descriptor_publication.begin() {
    return;
  }
  let deps = Arc::clone(deps);
  let mut shutdown = planes.shutdown_rx.clone();
  track_connection_task(
    &planes.connection_tasks,
    Box::pin(async move {
      // The slot must release even if the provider-backed ensure panics:
      // a stuck flag would suppress every later kick for the node's
      // lifetime, so the guard clears it on any exit path.
      let _slot = PublicationSlot {
        deps: Arc::clone(&deps),
      };
      // The first failure is the audible one; a store that keeps
      // refusing (busy, frozen pending reconcile) retries quietly so a
      // persistently degraded device does not spam the same warning per
      // backoff tick. The task's completion (the descriptor landing)
      // is itself the success signal.
      let mut announced = false;
      loop {
        match ensure_self_descriptor(&deps).await {
          Ok(()) => return,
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
    }),
  );
}

/// Releases the single-flight publication slot on every exit path of
/// the kicked task, including a panic unwind.
struct PublicationSlot {
  deps: Arc<OperationDeps>,
}

impl Drop for PublicationSlot {
  fn drop(&mut self) {
    self.deps.planes().descriptor_publication.end();
  }
}

#[cfg(test)]
mod descriptor_publication_tests {
  use super::DescriptorPublication;
  use crate::Endpoint;

  fn endpoints(ports: &[u16]) -> Vec<Endpoint> {
    ports
      .iter()
      .map(|port| Endpoint::parse(&format!("wss://127.0.0.1:{port}")).unwrap())
      .collect()
  }

  /// The gate's two bounds: the endpoint-set stamp suppresses ensure work
  /// while the published endpoints are unchanged (a listener transition is
  /// the only invalidation), and the single-flight flag admits exactly one
  /// publication task at a time.
  #[test]
  fn the_stamp_suppresses_unchanged_kicks_and_the_slot_serializes() {
    let gate = DescriptorPublication::default();
    assert!(
      !gate.ensured_against(&endpoints(&[1])),
      "nothing is ensured before the first record"
    );
    assert!(gate.begin(), "the first publication claims the slot");
    assert!(
      !gate.begin(),
      "a second publication waits for the in-flight one"
    );
    gate.end();
    gate.record(&endpoints(&[1]));
    assert!(
      gate.ensured_against(&endpoints(&[1])),
      "a recorded ensure suppresses the same published set"
    );
    assert!(
      !gate.ensured_against(&endpoints(&[1, 2])),
      "a listener transition invalidates the stamp"
    );
    assert!(gate.begin(), "the slot is free again once released");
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
      CommitOutcome, ReconcileOutcome, Storage, StorageFactory, StoreCapabilities, StoreOperation,
      StoreRequirements, StoreSnapshot, StoreTransaction,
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
          StoreOperation::ForgetReceipt { .. } => false,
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

    fn reconcile<'a>(
      &'a self, transaction: &'a crate::TransactionId, digest: &'a crate::Digest,
    ) -> BoxFuture<'a, crate::Result<ReconcileOutcome>> {
      self.storage.reconcile(transaction, digest)
    }

    fn flush<'a>(&'a self) -> BoxFuture<'a, crate::Result<()>> {
      self.storage.flush()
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
    Arc<std::sync::Mutex<Vec<tokio::task::JoinHandle<()>>>>,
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
    let connection_tasks = Arc::new(std::sync::Mutex::new(Vec::new()));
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
        triggers: None,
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
        if !connection_tasks.lock().unwrap().is_empty() {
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
