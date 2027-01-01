use std::{any::TypeId, sync::Arc};

use crate::{
  ConnectionDegreeView, DeclareInterruptedTransactionUncommitted, Endpoint, Error, Event,
  EventOptions, EventSubscription, EventTag, LeaveOutcome, LocalNodeView, MemberView,
  MergeCredential, MergeView, NodeId, NodeMetadataPatch, NodeStatus, ObservabilitySnapshot,
  OutboundStream, ProtocolTag, ReceiptRetentionReport, RecoveryView,
  ReplaceIdentityAndDeleteOldCoreMetadata, ResourceChanged, Result, ShutdownOutcome,
  ShutdownReason, StreamMetadata, StreamPolicy, StreamTarget, TaggedEvent, Task, TraceId,
  api::{BoxFuture, Entropy},
  extension_registry::ExtensionRegistry,
  node::{
    Credentials, EventHub, Listeners, MemberRevision, Members, Resources, Routes, Sessions, Tasks,
    Topology, Triggers, Trust,
  },
  packet::{DeliveryAck, validate_caller_path},
  protocol::tag::require_caller_domain,
  resource::feed::{ResourceWatch, ResourceWatchOptions},
  runtime::{self, Control, RuntimeClient},
};

/// A handle returned by [`crate::NodeBuilder::start`] and its clones keep
/// the node running. A handle supplied by [`crate::ReconcileContext::handle`]
/// and its clones do not: they can query and submit work while the node
/// runs, but cannot initiate [`shutdown()`](Self::shutdown). Cloning
/// preserves this distinction.
#[derive(Clone)]
pub struct NodeHandle {
  pub(super) runtime: RuntimeClient,
  entropy: Arc<dyn Entropy>,
  pub(super) extensions: Arc<ExtensionRegistry>,
  events: Arc<EventHub>,
  member_revision: MemberRevision,
}

impl NodeHandle {
  pub(crate) fn new(
    runtime: RuntimeClient, entropy: Arc<dyn Entropy>, extensions: Arc<ExtensionRegistry>,
    events: Arc<EventHub>, member_revision: MemberRevision,
  ) -> Self {
    Self {
      runtime,
      entropy,
      extensions,
      events,
      member_revision,
    }
  }

  pub(super) fn reconcile_handle(&self) -> Self {
    Self::new(
      self.runtime.internal_engine_client(),
      self.entropy.clone(),
      self.extensions.clone(),
      self.events.clone(),
      self.member_revision.clone(),
    )
  }

  /// Opens an outbound stream, allocating its core-generated [`TraceId`]
  /// synchronously from the injected entropy. No body delivery starts
  /// until [`OutboundStream::send_sync`] or [`OutboundStream::send_async`]
  /// consumes the body.
  ///
  /// An exact-node or path target rejects a load-balancer selection; a
  /// matching-node target requires one whose tag resolves in the node's
  /// [`ExtensionRegistry`]. A caller-named path is validated here for
  /// shape (non-empty, duplicate-free, inside the hop budget, ending at
  /// the destination). Admission rejects paths containing the origin and
  /// checks reachability. The routing policy tag resolves in the same
  /// registry at admission (an unregistered policy fails there), and the
  /// protocol tag must be registered.
  pub fn open_stream(
    &self, target: StreamTarget, protocol: ProtocolTag, policy: StreamPolicy,
    metadata: StreamMetadata,
  ) -> Result<OutboundStream> {
    match (&target, policy.load_balancing_policy()) {
      (StreamTarget::Exact(_) | StreamTarget::Path { .. }, Some(_)) => {
        return Err(Error::invalid_input("packet load balancer"));
      }
      (StreamTarget::Exact(_) | StreamTarget::Path { .. }, None) => {}
      (StreamTarget::MatchingNodes(_), None) => {
        return Err(Error::invalid_input("packet load balancer"));
      }
      (StreamTarget::MatchingNodes(_), Some(tag)) => {
        // Every referenced policy tag must resolve in the registry.
        if self.extensions.load_balancer(tag).is_none() {
          return Err(Error::invalid_input("packet load balancer"));
        }
      }
    }
    if let StreamTarget::Path { destination, path } = &target {
      validate_caller_path(destination, path, policy.max_hops())?;
    }
    if !self.extensions.has_protocol(&protocol)? {
      // The context names the offending tag: the error carries the
      // offending value (see `Error`'s full-detail stance).
      return Err(Error::unsupported(format!("packet protocol {protocol}")));
    }
    let trace_id = TraceId::generate(self.entropy.as_ref())?;
    Ok(OutboundStream::new(
      trace_id,
      target,
      policy,
      protocol,
      metadata,
      self.runtime.clone(),
    ))
  }

  /// Subscribes at this node's current member-set revision. Subscribe
  /// before driving an operation, then await [`MemberRevision::changed`]
  /// for the latest revision since subscription. Earlier changes are
  /// reflected in [`MemberRevision::current`] but do not wake the wait.
  pub fn member_revision(&self) -> MemberRevision {
    self.member_revision.subscribe()
  }
}

// ---------------------------------------------------------------------
// The client-go-shaped verb surface. Resource accessors hang the
// standard verbs (get/list/create/delete) off one resource; the
// node-level operation verbs below carry the cluster lifecycle and
// operator actions. Each method's contract is the declared contract of
// the command or query type it drives.
// ---------------------------------------------------------------------

impl NodeHandle {
  // -- resource accessors -------------------------------------------

  /// Current members as observed locally. `get` and `list` exclude departed
  /// identities. A member's status describes reachability, not membership.
  pub fn members(&self) -> Members {
    Members::new(&self.runtime)
  }

  /// The node's resource register: `get`, `list`, `select`, `put`,
  /// `put_expected`, and `delete` over the live winners.
  pub fn resources(&self) -> Resources {
    Resources::new(&self.runtime, &self.extensions)
  }

  /// The node's bound listeners: `create` binds a new listener,
  /// `delete` unbinds one, `list` pages the live set.
  pub fn listeners(&self) -> Listeners {
    Listeners::new(&self.runtime, &self.extensions)
  }

  /// The live authenticated sessions: `list` pages the session set.
  pub fn sessions(&self) -> Sessions {
    Sessions::new(&self.runtime)
  }

  /// Local session edges (`list`) and all known adjacencies (`learned`).
  pub fn topology(&self) -> Topology {
    Topology::new(&self.runtime, self.extensions.routing().graph())
  }

  /// Trusted key bindings, including those with a retained leave record.
  /// See [`crate::TrustedIdentityView::has_leave`].
  pub fn trust(&self) -> Trust {
    Trust::new(&self.runtime)
  }

  /// This node's merge credentials: `issue` hands out the live
  /// generation, `rotate` replaces it.
  pub fn credentials(&self) -> Credentials {
    Credentials::new(&self.runtime)
  }

  /// The in-memory packet route records: `get` reads one route's
  /// bounded status.
  pub fn routes(&self) -> Routes {
    Routes::new(&self.runtime)
  }

  /// The node's admitted operation tasks: `get`, `list`, and `wait` over
  /// the bounded live+terminal task table, and `submit` for
  /// caller-registered extension kinds.
  pub fn tasks(&self) -> Tasks {
    Tasks {
      handle: self.clone(),
    }
  }

  /// The node's trigger declarations: durable node-local rows driven by
  /// `sched` schedule expressions or subscription predicates (see
  /// [`Triggers`]).
  pub fn triggers(&self) -> Triggers {
    Triggers::new(&self.runtime, &self.extensions)
  }

  // -- lifecycle ------------------------------------------------------

  /// Shuts the node down and returns the outcome. The stop is
  /// cooperative: every runtime plane observes the stop request and
  /// completes before the outcome resolves. If an admitted leave completes
  /// or fails after network teardown during this drain, its `ActiveLeave`
  /// or `Fatal` reason takes precedence over `Explicit`.
  ///
  /// On a running node, a reconcile context's handle or its clone returns
  /// [`crate::ErrorKind::NotReady`] instead of requesting shutdown.
  pub async fn shutdown(&self) -> Result<ShutdownOutcome> {
    self.runtime.shutdown().await
  }

  /// Waits for the node to finish shutting down and returns the reason.
  pub async fn wait_for_shutdown(&self) -> Result<ShutdownReason> {
    self.runtime.wait_for_shutdown().await
  }

  /// The node's coarse lifecycle status, read locally without touching
  /// the runtime.
  pub fn status(&self) -> NodeStatus {
    self.runtime.status()
  }

  /// The local node's own public view (identity, endpoint candidates,
  /// capability labels).
  pub async fn local_node(&self) -> Result<LocalNodeView> {
    self
      .runtime
      .send_command(|reply| Control::GetLocalNode { reply })
      .await
  }

  // -- cluster lifecycle ----------------------------------------------

  /// Merges this node's cluster with the receiver's cluster. Either side
  /// may already have other members. Dial the receiver's listen endpoint
  /// with the live credential it issued ([`Self::credentials`]).
  ///
  /// One authorized merge connects the two clusters. [`Task::wait`]
  /// identifies the two peers; it does not wait for membership, trust
  /// bindings or resources to converge. Those spread asynchronously,
  /// not in a cluster-wide atomic transaction.
  ///
  /// Merging adopts the latest [cleanup checkpoint](Self::issue_cleanup_checkpoint)
  /// from either cluster: the greatest timestamp applies to **both** histories.
  /// If only one side has a checkpoint, it wins. If neither does, the merge
  /// creates none. Checkpoints converge asynchronously, not as part of `wait`.
  ///
  /// Before merging, ensure each cluster has applied all departures covered
  /// by that watermark and retire stale replicas. Otherwise an offline peer
  /// can miss a collected Leave and reintroduce a removed member.
  ///
  /// Admission-time failures are the pure shape checks (a stopped node,
  /// an endpoint whose transport selector does not resolve); the dial,
  /// the merge handshake, and the frozen-store refusal are effect-time
  /// and surface on the task's `wait`.
  pub async fn merge(
    &self, receiver: Endpoint, credential: MergeCredential,
  ) -> Result<Task<MergeView>> {
    runtime::merge(
      &self.extensions,
      self.runtime.admit()?,
      receiver,
      credential,
    )
    .await
  }

  /// Actively leaves the cluster: replaces the node's identity
  /// with a fresh node id and key, deletes the old identity's local core
  /// metadata and key through the journaled custody protocols, and shuts
  /// the node down with [`ShutdownReason::ActiveLeave`]. The explicit
  /// acknowledgement makes the identity replacement and metadata deletion
  /// a deliberate caller decision. The runtime publishes the outcome
  /// for [`Task::wait`] before signaling active-leave shutdown. A failure
  /// after network teardown begins shuts the node down with
  /// [`ShutdownReason::Fatal`].
  ///
  /// This node signs its own departure. Peers that accept the record
  /// exclude the former identity from [`Self::members`], just as
  /// for [`Self::remove`]. Only this local call authorizes identity
  /// replacement and deletion; receiving a record never does.
  ///
  /// Admission-time failures are the pure shape checks (a stopped node, a
  /// missing acknowledgement marker, a second leave while one is admitted,
  /// where the first leave holds its exclusivity slot until its terminal
  /// report); the frozen-store refusal and every journal/teardown failure
  /// are effect-time and surface on the task's `wait`.
  ///
  /// The leave is journaled before any network effect, and once the
  /// journal commits there is no abort: a crash or a restart mid-leave
  /// resumes from the durable record and completes the replacement, so
  /// the node never boots as the former identity again. Treat this as
  /// the point of no return for that node slot: the outcome names the
  /// exact former and replacement identities, and the same storage
  /// restarted afterwards boots the replacement.
  pub async fn leave(
    &self, acknowledgement: ReplaceIdentityAndDeleteOldCoreMetadata,
  ) -> Result<Task<LeaveOutcome>> {
    runtime::leave(self.runtime.admit()?, acknowledgement).await
  }

  /// Connects to an already-admitted peer using key trust only: no
  /// merge credential is consulted or required, the expected peer's
  /// trusted identity binding gates the handshake, and the negotiated
  /// feature policy is the same exact offer/selection machinery as a
  /// merge.
  ///
  /// Typed dial contract: a peer whose trusted binding has not spread
  /// to this node yet fails with [`crate::ErrorKind::NotFound`], a
  /// retryable convergence state that the runtime's healing planes
  /// (recovery, connection-degree maintenance) also absorb on their own
  /// cadence. A contradicted binding or rejected handshake proof yields
  /// [`crate::ErrorKind::AuthenticationFailed`]; a peer marked as left
  /// yields [`crate::ErrorKind::NotTrusted`]. Neither retries. A local
  /// authentication deadline expires with retryable
  /// [`crate::ErrorKind::NotReady`], a dial deadline with
  /// [`crate::ErrorKind::Io`]. A clean close during authentication carries no
  /// reason: the initiator cannot distinguish remote timeout from rejection and
  /// reports `AuthenticationFailed`.
  ///
  /// Returns the admitted [`Task`], whose `wait` resolves with the
  /// authenticated peer. Admission-time failures are the pure shape
  /// checks (a stopped node, an endpoint whose transport selector does
  /// not resolve); the dial and handshake failures are effect-time and
  /// surface on the task's `wait`.
  pub async fn connect(&self, receiver: Endpoint, peer: NodeId) -> Result<Task<NodeId>> {
    runtime::connect(&self.extensions, self.runtime.admit()?, receiver, peer).await
  }

  /// Updates the local node's own descriptor (owner-only node
  /// metadata): endpoint candidates and capability labels are applied at
  /// a strictly higher revision than `expected_revision`, and the updated
  /// member view is returned. Returns the admitted [`Task`], whose `wait`
  /// resolves with the updated view.
  ///
  /// Admission-time failures are the pure shape checks only (a stopped
  /// node); the revision compare-and-swap (same-revision or stale
  /// expectations conflict) and the frozen-store refusal are effect-time
  /// and surface on the task's `wait`.
  pub async fn patch_metadata(
    &self, expected_revision: u64, patch: NodeMetadataPatch,
  ) -> Result<Task<MemberView>> {
    runtime::patch_metadata(self.runtime.admit()?, expected_revision, patch).await
  }

  // -- identity, trust, and cleanup ------------------------------------

  /// Signs a leave record for another member using this node's key.
  /// All admitted members have equal authority to do this. The host is
  /// responsible for their continued trustworthiness.
  ///
  /// [`Task::wait`] confirms local processing, not delivery to all peers.
  /// Each peer that installs the record excludes the subject from
  /// [`Self::members`] and refuses it with
  /// [`crate::ErrorKind::NotTrusted`]. Removal never replaces the remote
  /// identity, erases remote data, or shuts down the remote node.
  /// Use [`Self::leave`] for this node instead; passing its own id to
  /// `remove` fails on `wait` with [`crate::ErrorKind::InvalidInput`].
  /// A missing subject binding yields [`crate::ErrorKind::NotFound`].
  /// If the local clock has not advanced past the current cleanup
  /// watermark, the new record cannot take effect and `wait` fails with
  /// [`crate::ErrorKind::NotReady`].
  ///
  /// Removal is not a permanent ban. After collection under a
  /// [cleanup checkpoint](Self::issue_cleanup_checkpoint), the subject
  /// can merge again with a fresh authorization. Rotate the receiver's
  /// credential first: an already used generation cannot restore an old
  /// grant after its binding is collected.
  pub async fn remove(&self, subject: NodeId) -> Result<Task<()>> {
    runtime::remove(self.runtime.admit()?, subject).await
  }

  /// Starts a new cleanup checkpoint GC epoch at the current wall
  /// clock. The highest watermark wins, including across [`Self::merge`].
  /// Issue only after all remaining nodes are online,
  /// have converged, and their clocks agree within one second. The caller
  /// must establish this: live sessions alone do not prove convergence.
  /// Stop using departed replicas and wait until the issuing clock covers
  /// all completed departures, including those signed by a departing member.
  /// As a connectivity check, the issue is refused with
  /// [`crate::ErrorKind::NotReady`] while any other known active member
  /// lacks a live authenticated session, including a newly admitted
  /// member whose descriptor has not arrived. [`Task::wait`] returns the
  /// persisted watermark, not confirmation of collection.
  ///
  /// Each peer automatically collects leave records stamped at or below
  /// the watermark and forgets the matching descriptors and bindings.
  /// This applies equally to [`Self::leave`] and [`Self::remove`]. A
  /// stale peer can then reintroduce old membership data, and a slow
  /// clock can cause new records to count as already collected.
  ///
  /// Admission-time failures are the pure shape checks only (a stopped
  /// node); the frozen-store refusal and the member-connectivity
  /// precondition are effect-time and surface on the task's `wait`.
  pub async fn issue_cleanup_checkpoint(&self) -> Result<Task<i64>> {
    runtime::issue_cleanup_checkpoint(self.runtime.admit()?).await
  }

  /// Resolves a metadata store frozen on a pending journal whose
  /// durable provider evidence permanently contradicts the journal: the
  /// journaled record is present, but the provider proves no committed
  /// receipt for the journaled transaction, so every restart-based
  /// reconciliation re-derives the same contradiction and the store
  /// refuses all admission-sensitive operations.
  ///
  /// Restart first. When exactly one pending merge has an absent or
  /// indeterminate receipt, the node can reopen frozen so the operator
  /// can use this command. Multiple unresolved merges, corrupt records
  /// or conflicting digests require storage repair before startup.
  /// Authoritative reconciliation takes precedence; this command is the
  /// operator-confirmed last resort for the permanent-contradiction
  /// case. The acknowledgement asserts the interrupted journaled
  /// transaction did not durably commit; the node re-checks the durable
  /// evidence (a provider verdict that the transaction committed or
  /// digest-conflicted refuses the declaration and keeps the store
  /// frozen), then deletes the pending journal record for the frozen
  /// purpose in one atomic transaction and unfreezes the store. The
  /// resolution is durable: a restart after it reopens ready with no
  /// pending journal. There is deliberately no opposite declaration:
  /// without provider evidence there is nothing to anchor a
  /// "committed" override on.
  ///
  /// On a store that is not frozen on a resolvable pending journal (a
  /// ready store, an in-flight commit, or a freeze matching no durable
  /// journal record), the command fails typed without changing anything.
  /// Returns the admitted [`Task`], whose `wait` resolves once the store
  /// is unfrozen. The task is deliberately non-cancellable on shutdown:
  /// the resolution is one atomic store transaction.
  ///
  /// Admission-time failures are the pure shape checks (a stopped node,
  /// a missing acknowledgement marker); the store's evidence verdict on
  /// the declaration is effect-time and surfaces on the task's `wait`.
  pub async fn resolve_frozen_journal(
    &self, acknowledgement: DeclareInterruptedTransactionUncommitted,
  ) -> Result<Task<()>> {
    runtime::resolve_frozen_journal(self.runtime.admit()?, acknowledgement).await
  }

  // -- maintenance and diagnostics -------------------------------------

  /// Forces one bounded immediate recovery cycle and returns the
  /// admitted [`Task`], whose `wait` resolves with the recovery view
  /// (with its [`crate::RecoveryChanged`] event when the observation
  /// moved).
  ///
  /// The command is a fresh schedule, not just an earlier deadline: the
  /// forced cycle is due immediately and the retry cadence that follows
  /// doubles from the configured initial backoff again, so an operator
  /// who has just repaired the network does not wait out a backoff that
  /// grew during the outage. A connected node is unaffected: it already
  /// satisfies the any-one-route contract, and recovery never expands a
  /// connected node's topology.
  ///
  /// The worker observes membership and live sessions, then schedules any
  /// eligible dials within the available slots. `wait` reports that local
  /// observation or its error. It does not wait for a connection to succeed.
  pub async fn start_recovery(&self) -> Result<Task<RecoveryView>> {
    runtime::start_recovery(self.runtime.admit()?).await
  }

  /// The recovery plane's latest observation: whether this node has
  /// a cluster connection, how many dial candidates lack a direct
  /// session, and when the next round is due. One
  /// authenticated neighbor suffices; this is not a reachability probe
  /// for every member. The pull
  /// complement of the transient [`crate::RecoveryChanged`] event.
  pub async fn recovery(&self) -> Result<RecoveryView> {
    self
      .runtime
      .send_command(|reply| Control::GetRecovery { reply })
      .await
  }

  /// The connection-degree maintenance observation: the effective
  /// target degree, the live authenticated session count, and whether
  /// the target is met. The pull complement of the maintenance plane's
  /// work: the operator's signal for reading (and fixing) mesh health.
  pub async fn connection_degree(&self) -> Result<ConnectionDegreeView> {
    self
      .runtime
      .send_command(|reply| Control::GetConnectionDegree { reply })
      .await
  }

  /// The bounded observability snapshot: one snapshot of counters and
  /// flags, never an enumeration.
  pub async fn metrics(&self) -> Result<ObservabilitySnapshot> {
    self
      .runtime
      .send_command(|reply| Control::Observability { reply })
      .await
  }

  /// Runs a bounded pass over the node's receipt anchors and retention
  /// candidates. Only expired, unreferenced receipts may be forgotten.
  /// Each cleanup commits independently. If a commit is indeterminate,
  /// `wait()` returns [`crate::ErrorKind::CommitUnknown`] rather than a
  /// partial success report; earlier commits are not rolled back. Issue
  /// it again while [`crate::ReceiptRetentionReport::remaining`] reports
  /// true. The retention worker runs the same pass on the recovery
  /// schedule; this forces one idempotent pass on demand (tests,
  /// operations, a bounded drain of a large backlog). Receipts whose last
  /// owner reference has committed away arrive at the anchor through the
  /// retention-candidate path (the final-removal transaction records the
  /// candidate and a later pass drives it through the owning cleanup state
  /// machine); a receipt that still carries owner references is never
  /// anchored.
  /// Returns the admitted [`Task`], whose `wait` resolves with the pass
  /// report.
  ///
  /// Admission-time failures are the pure shape checks only (a stopped
  /// node); the frozen-store refusal is effect-time and surfaces on the
  /// task's `wait`.
  pub async fn apply_receipt_retention(&self) -> Result<Task<ReceiptRetentionReport>> {
    runtime::apply_receipt_retention(self.runtime.admit()?).await
  }

  /// Runs one full sync round now, just like a scheduled tick. The round
  /// publishes link state, maintains membership and drives reconciliation,
  /// returning the first local error after attempting all three stages.
  /// Success does not confirm remote delivery or convergence. To check
  /// convergence, drive successive rounds and read the registers.
  ///
  /// Internally this is the submit-and-wait of one `SyncRound` task
  /// whose effect forwards the round request to the sync driver (the
  /// cursor owner): the round still executes in the driver, exactly
  /// like the wall-clock tick, and the signature stays the awaited
  /// completion callers already compose.
  pub fn sync(&self) -> impl Future<Output = Result<()>> + Send {
    let admission = self.runtime.admit().cloned();
    async move {
      let tasks = admission?;
      runtime::sync_round(&tasks).await?.wait().await
    }
  }

  // -- observation and data plane --------------------------------------

  /// Subscribes to node events. Subscriptions are bounded and
  /// transient: a lagging subscriber observes `EventReceive::Lagged`
  /// and must re-read through the paged accessors. Shutdown closes the
  /// channel after the final events; buffered items remain readable even
  /// while a handle to the stopped node is retained.
  ///
  /// An [`EventOptions::predicate`] is accepted only on a
  /// [`ResourceChanged`] subscription (it is the only event type with a
  /// resource identity and label space to filter on); any other event
  /// type fails closed here.
  pub fn watch<E: Event>(&self, options: EventOptions) -> Result<EventSubscription<E>> {
    self.runtime.admit_events("node events", || {
      validate_typed_watch_options::<E>(&options)?;
      Ok(self.events.subscribe::<E>(options))
    })
  }

  /// Publishes one caller event on the node's tag-keyed channel: every
  /// live [`NodeHandle::subscribe`] subscriber of `tag` receives a
  /// [`TaggedEvent`] carrying `tag` and the opaque `payload` bytes. The
  /// core never inspects the payload; `tag` is the publish/subscribe
  /// key.
  ///
  /// The channel shares the typed event hub's contract: subscriptions
  /// are bounded (each subscriber lags independently, so the publisher
  /// never blocks), an event with no live subscriber is
  /// dropped, and nothing is retained for replay. The nine sealed crate
  /// event types keep their own typed channel; the two coexist.
  ///
  /// The built-in `radiata.woooo.tech` domain is reserved: the crate's
  /// builtin events are the sealed types, so a caller event lives under
  /// a caller-owned [`EventTag`] domain and a reserved-domain tag is
  /// refused here. The only other failure is a node that is not running.
  pub fn publish(&self, tag: EventTag, payload: Arc<[u8]>) -> Result<()> {
    let publish = self.runtime.admit_events("tag-keyed event channel", || {
      require_caller_domain(tag.domain(), "tag-keyed event channel")?;
      Ok(self.events.prepare_publication(tag, payload))
    })?;
    publish();
    Ok(())
  }

  /// Subscribes to one tag's channel on the node's tag-keyed event
  /// channel: every later [`NodeHandle::publish`] under `tag` arrives as
  /// a [`TaggedEvent`] item over the same bounded subscription plumbing
  /// as [`NodeHandle::watch`] (lag, cancellation safety, and the stream
  /// view included). Events published before the subscription are not
  /// replayed.
  ///
  /// The built-in `radiata.woooo.tech` domain is reserved for the
  /// crate's sealed event types and is refused here. The only other
  /// failure is a node that is not running.
  pub fn subscribe(
    &self, tag: EventTag, options: EventOptions,
  ) -> Result<EventSubscription<TaggedEvent>> {
    self.runtime.admit_events("tag-keyed event channel", || {
      // A tagged payload is opaque bytes: there is no label space for a
      // subscription predicate to evaluate, so it fails closed.
      validate_tagged_watch_options(&options)?;
      require_caller_domain(tag.domain(), "tag-keyed event channel")?;
      Ok(self.events.subscribe_tagged(tag, options))
    })
  }

  /// Opens a watch over the durable resource change feed: `None` starts at
  /// the feed's current head (only later commits are observed),
  /// `Some(version)` first replays every entry with a version greater than
  /// `version` and then follows live commits. Each change carries the
  /// `resourceVersion` the commit assigned inside the same durable
  /// transaction as the record, so a consumer resumes by passing the last
  /// version it processed.
  ///
  /// The feed is persisted, not process-local: a watch created after a
  /// restart resumes from the persisted head, and the sequence continues
  /// with no gap and no reordering. The feed keeps its full history: the
  /// library never evicts entries, and trimming it is the operator's
  /// cleanup decision. A watch whose cursor the feed no longer reaches
  /// (the feed was wiped or reset) observes
  /// [`crate::ResourceFeedError::Reset`] and re-lists from the reported
  /// head; a slow consumer never blocks a resource write.
  ///
  /// A stopped node rejects subscriptions. Starting at the current head
  /// also requires a storage read, which can fail or return `Overloaded`.
  /// An explicit resume version avoids that read. Subsequent feed errors
  /// surface from [`crate::ResourceWatch::next`]. The watch
  /// holds the store open, so drop it before reopening the same storage.
  pub async fn watch_resources(&self, from: Option<u64>) -> Result<ResourceWatch> {
    let options = match from {
      Some(version) => ResourceWatchOptions::new().from(version),
      None => ResourceWatchOptions::new(),
    };
    self.watch_resources_with(options).await
  }

  /// [`NodeHandle::watch_resources`] with options: a resume version and
  /// an optional [`crate::SubscriptionPredicate`] pushed down into the
  /// replay, so non-matching records are skipped during the replay scan
  /// and while following live commits. The resume position stays based
  /// on the record stream, never on matching: the last version a
  /// consumer processed is the exact resume point, and a filtered
  /// consumer resuming from it observes every later matching change.
  ///
  /// Startup errors are the same as for [`NodeHandle::watch_resources`].
  pub async fn watch_resources_with(&self, options: ResourceWatchOptions) -> Result<ResourceWatch> {
    self
      .runtime
      .send_command(move |reply| Control::WatchResources { options, reply })
      .await
  }

  /// Sends one whole body as a single stream and waits for the
  /// destination's admission acknowledgement: the one-shot form of
  /// [`NodeHandle::open_stream`] plus `send_sync`, with empty metadata.
  /// The returned [`DeliveryAck`] proves authenticated admission to the
  /// destination's bounded incoming stream, never durable retention,
  /// processing, or success.
  ///
  /// Callers needing stream metadata or the async (route-handle) form
  /// use [`NodeHandle::open_stream`] directly.
  pub fn send<S>(
    &self, target: StreamTarget, protocol: ProtocolTag, policy: StreamPolicy, body: S,
  ) -> BoxFuture<'static, Result<DeliveryAck>>
  where
    S: futures_core::Stream<Item = Result<Arc<[u8]>>> + Send + 'static, {
    match self.open_stream(target, protocol, policy, StreamMetadata::new()) {
      Ok(stream) => stream.send_sync(body),
      Err(error) => Box::pin(async move { Err(error) }),
    }
  }
}

/// Validates the typed watch's options against the subscribed event
/// type: a subscription predicate is only meaningful on a
/// [`ResourceChanged`] subscription, and any other event type
/// fails closed.
fn validate_typed_watch_options<E: Event>(options: &EventOptions) -> Result<()> {
  if options.predicate_ref().is_some() && TypeId::of::<E>() != TypeId::of::<ResourceChanged>() {
    return Err(Error::invalid_input("event subscription predicate"));
  }
  Ok(())
}

/// Validates the tag-keyed subscription's options: a tagged payload is
/// opaque bytes, so a subscription predicate has no label space to
/// evaluate and fails closed.
fn validate_tagged_watch_options(options: &EventOptions) -> Result<()> {
  if options.predicate_ref().is_some() {
    return Err(Error::invalid_input("event subscription predicate"));
  }
  Ok(())
}

#[cfg(test)]
mod tests {
  use super::validate_typed_watch_options;
  use crate::{ErrorKind, EventOptions, MemberChanged, ResourceChanged, SubscriptionPredicate};

  #[tokio::test]
  async fn start_snapshots_crypto_registrations_per_node() -> crate::Result<()> {
    use std::sync::Arc;

    use crate::{ExtensionRegistry, NodeBuilder, adapters::memory_store, crypto::test_schemes};

    let extensions = ExtensionRegistry::new();
    let retained = extensions.crypto_registry();
    let first = NodeBuilder::new(memory_store())
      .extensions(extensions)
      .start()
      .await?;
    let first_crypto = first.extensions.crypto_registry();
    let initial = (
      first_crypto.signature_algorithms()?,
      first_crypto.kem_algorithms()?,
    );
    let (signature, kem) = test_schemes();
    retained.register_signature_scheme(signature.clone())?;
    retained.register_kem_scheme(kem.clone())?;

    // The same implementations can still be installed through a second
    // node's registry handle before that node starts.
    let other = ExtensionRegistry::new();
    let before_start = other.crypto_registry();
    before_start.register_signature_scheme(retained.signature_scheme(signature.id())?)?;
    before_start.register_kem_scheme(retained.kem_scheme(kem.id())?)?;
    let second = NodeBuilder::new(memory_store())
      .extensions(other)
      .start()
      .await?;
    let second_crypto = second.extensions.crypto_registry();
    assert!(Arc::ptr_eq(
      &signature,
      &second_crypto.signature_scheme(signature.id())?
    ));
    assert!(Arc::ptr_eq(&kem, &second_crypto.kem_scheme(kem.id())?));

    let current = first.extensions.crypto_registry();
    assert_eq!(
      (current.signature_algorithms()?, current.kem_algorithms()?),
      initial
    );
    first.shutdown().await?;
    second.shutdown().await?;
    Ok(())
  }

  /// A predicate is only meaningful on a `ResourceChanged` subscription:
  /// any other event type fails closed, and the `ResourceChanged`
  /// subscription itself accepts it.
  #[test]
  fn a_predicate_is_accepted_only_on_a_resource_changed_watch() {
    let predicate = SubscriptionPredicate::new().domain("example.net").unwrap();
    let options = EventOptions::new().predicate(predicate);
    assert!(validate_typed_watch_options::<ResourceChanged>(&options).is_ok());
    assert_eq!(
      validate_typed_watch_options::<MemberChanged>(&options)
        .unwrap_err()
        .kind(),
      ErrorKind::InvalidInput
    );
    // Absent predicate: every typed watch validates.
    assert!(validate_typed_watch_options::<MemberChanged>(&EventOptions::new()).is_ok());
  }
}
