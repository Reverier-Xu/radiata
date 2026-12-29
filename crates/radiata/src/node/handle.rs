use std::{any::TypeId, sync::Arc};

use crate::{
  ConnectionDegreeView, DeclareInterruptedTransactionUncommitted, Endpoint, Error, Event,
  EventOptions, EventSubscription, EventTag, LeaveOutcome, LocalNodeView, MemberView,
  MergeCredential, MergeView, NodeId, NodeMetadataPatch, NodeStatus, ObservabilitySnapshot,
  OutboundStream, ProtocolTag, PublicKey, ReceiptRetentionReport, RecoveryView,
  ReplaceIdentityAndDeleteOldCoreMetadata, ResourceChanged, Result, RevokeOutcome, ShutdownOutcome,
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

  /// The public membership observations: point reads (`get`) and pages
  /// (`list`).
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

  /// The public trust observations: `list` pages the trust set.
  pub fn trust(&self) -> Trust {
    Trust::new(&self.runtime)
  }

  /// The cluster's live join credentials: `issue` hands out the live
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

  /// Merges this node into the receiver's cluster by presenting the
  /// join credential: `receiver` is the receiver's listen endpoint and
  /// `credential` is the live credential the receiver issued
  /// ([`NodeHandle::credentials`]). Returns the admitted [`Task`], whose
  /// `wait` resolves with the merged membership view.
  ///
  /// Admission-time failures are the pure shape checks (a stopped node,
  /// an endpoint whose transport selector does not resolve); the dial,
  /// the merge handshake, and the frozen-store refusal are effect-time
  /// and surface on the task's `wait`.
  pub async fn join(
    &self, receiver: Endpoint, credential: MergeCredential,
  ) -> Result<Task<MergeView>> {
    runtime::join(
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
  /// a deliberate caller decision. Returns the admitted [`Task`], whose
  /// `wait` resolves with the outcome; the active-leave shutdown starts
  /// only after the task terminalizes, and the terminal publication
  /// precedes the shutdown signal, so `wait` always observes the outcome
  /// before any teardown begins. A failure after the leave began tearing
  /// the network down shuts the node down with
  /// [`ShutdownReason::Fatal`], because it has no listeners and no
  /// sessions left to serve with.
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
  /// join credential is consulted or required, the expected peer's
  /// trusted identity binding gates the handshake, and the negotiated
  /// feature policy is the same exact offer/selection machinery as a
  /// join.
  ///
  /// Typed dial contract: a peer whose trusted binding has not spread
  /// to this node yet fails with [`crate::ErrorKind::NotFound`], a
  /// retryable convergence state that the runtime's healing planes
  /// (recovery, connection-degree maintenance) also absorb on their own
  /// cadence. A contradicted or revoked binding, or a rejected
  /// handshake proof, is [`crate::ErrorKind::AuthenticationFailed`] or
  /// [`crate::ErrorKind::Revoked`] and is never retryable. An exhausted
  /// deadline is the exception: a slow handshake ends in the retryable
  /// [`crate::ErrorKind::NotReady`], an elapsed dial deadline in
  /// [`crate::ErrorKind::Io`]: transient outcomes the dial retry
  /// schedule absorbs, never a permanent identity rejection.
  ///
  /// Returns the admitted [`Task`], whose `wait` resolves with the
  /// authenticated peer. Admission-time failures are the pure shape
  /// checks (a stopped node, an endpoint whose transport selector does
  /// not resolve); the dial and handshake failures are effect-time and
  /// surface on the task's `wait`.
  pub async fn connect(&self, receiver: Endpoint, peer: NodeId) -> Result<Task<NodeId>> {
    runtime::connect(&self.extensions, self.runtime.admit()?, receiver, peer).await
  }

  /// Closes the authenticated session to one peer: the session is torn
  /// down by the admitted task and the peer leaves the recovery plane
  /// until a later session restores it. The peer's membership (binding
  /// and descriptor) is untouched; to end a membership, use the leave
  /// flow.
  ///
  /// The verb's only failure is the admission-time shutdown gate; the
  /// teardown itself is idempotent (a peer with no session is not an
  /// error), so a `wait` on the task fails only with a store or session
  /// table failure.
  pub async fn disconnect(&self, peer: NodeId) -> Result<Task<()>> {
    runtime::disconnect(self.runtime.admit()?, peer).await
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

  /// Revokes one exact subject binding's connection and admission
  /// authority: a durable local authorization boundary that
  /// closes the identity's sessions and rejects its new sessions, raw
  /// grants, and admissions, without deleting or reinterpreting any
  /// stored metadata. `expected_key` pins the exact trusted binding so a
  /// stale or substituted revocation fails closed. Returns the admitted
  /// [`Task`], whose `wait` resolves with the outcome (already-revoked is
  /// a success, not an error).
  ///
  /// Admission-time failures are the pure shape checks only (a stopped
  /// node); the frozen-store refusal, the self-subject refusal, and the
  /// expected-key pin are effect-time and surface on the task's `wait`.
  pub async fn revoke(
    &self, subject: NodeId, expected_key: PublicKey,
  ) -> Result<Task<RevokeOutcome>> {
    runtime::revoke(self.runtime.admit()?, subject, expected_key).await
  }

  /// Explicitly clears the local revocation record for one subject.
  /// Local-only and idempotent. Returns the admitted [`Task`], whose
  /// `wait` resolves once the record is gone.
  ///
  /// Admission-time failures are the pure shape checks only (a stopped
  /// node); the frozen-store refusal is effect-time and surfaces on the
  /// task's `wait`.
  pub async fn purge_revocation(&self, subject: NodeId) -> Result<Task<()>> {
    runtime::purge_revocation(self.runtime.admit()?, subject).await
  }

  /// Issues a convergent issuer-signed cleanup tombstone for one
  /// decommissioned node. Cleanup is an *operational* removal; revocation
  /// is permanent. Once the cleanup checkpoint GC has collected the
  /// tombstone, it also retires the matching descriptor and, unless
  /// pinned by a revocation, the corresponding binding. Re-admit the node
  /// through a fresh join. Do not clean a merely offline node: once the
  /// evidence is collected, stale replicas can restore old bindings.
  /// `wait` resolves after local persistence, not cluster-wide convergence.
  ///
  /// Admission-time failures are the pure shape checks only (a stopped
  /// node); the frozen-store refusal and the self-subject refusal are
  /// effect-time and surface on the task's `wait`.
  pub async fn cleanup(&self, subject: NodeId) -> Result<Task<()>> {
    runtime::cleanup(self.runtime.admit()?, subject).await
  }

  /// Starts a new cleanup checkpoint GC epoch at the current wall
  /// clock. Max-wins: a stored checkpoint with a higher
  /// watermark survives. Issue only after all remaining nodes are online,
  /// have converged, and their clocks agree within one second. The caller
  /// must establish this: live sessions alone do not prove convergence.
  /// As a connectivity check, the issue is refused with
  /// [`crate::ErrorKind::NotReady`] while any known member other than
  /// self whose removal record is not terminal (left or cleaned) lacks a
  /// live authenticated session, because tombstones that member has not
  /// received yet could be collected by the new epoch. Re-issue once the
  /// member is connected. Returns the admitted [`Task`], whose `wait`
  /// resolves with the persisted watermark.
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
  /// Restart-based reconciliation is the first remedy and stays
  /// authoritative whenever the evidence resolves; this command is the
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
  /// Admission-time failures are the pure shape checks only (a stopped
  /// node); the cycle itself never fails the task.
  pub async fn start_recovery(&self) -> Result<Task<RecoveryView>> {
    runtime::start_recovery(self.runtime.admit()?).await
  }

  /// The recovery plane's current observation: whether every known
  /// online member has an authenticated path, how many members remain
  /// unreachable, and when the next dial round is scheduled. The pull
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

  /// Applies receipt retention across the node's metadata store: every
  /// anchored receipt whose retention deadline has elapsed is forgotten
  /// through the cleanup state machine, and every other receipt is left
  /// exactly as it is. The pass is idempotent and latency bounded; issue
  /// it again while [`crate::ReceiptRetentionReport::remaining`] reports
  /// true. The recovery tick runs the same pass automatically on its
  /// sweep cadence; this forces one idempotent pass on demand (tests,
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

  /// Runs one full sync round now (the membership maintenance tick plus
  /// the reconciliation plane's tick), exactly like a wall-clock tick,
  /// and completes when the round finishes. Convergence checks become
  /// deterministic: drive rounds, await each, then read the registers,
  /// with no tick-cadence sleeps; the quiet ROOT rotation covers the
  /// alive set across consecutive rounds.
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
  /// and must re-read through the paged accessors.
  ///
  /// An [`EventOptions::predicate`] is accepted only on a
  /// [`ResourceChanged`] subscription (it is the only event type with a
  /// resource identity and label space to filter on); any other event
  /// type fails closed here.
  pub fn watch<E: Event>(&self, options: EventOptions) -> Result<EventSubscription<E>> {
    if self.runtime.status() != NodeStatus::Running {
      return Err(Error::shutting_down("node events"));
    }
    validate_typed_watch_options::<E>(&options)?;
    Ok(self.events.subscribe::<E>(options))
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
    if self.runtime.status() != NodeStatus::Running {
      return Err(Error::shutting_down("tag-keyed event channel"));
    }
    require_caller_domain(tag.domain(), "tag-keyed event channel")?;
    self.events.publish(&tag, payload);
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
    if self.runtime.status() != NodeStatus::Running {
      return Err(Error::shutting_down("tag-keyed event channel"));
    }
    if validate_tagged_watch_options(&options).is_err() {
      // A tagged payload is opaque bytes: there is no label space for a
      // subscription predicate to evaluate, so it fails closed.
      return Err(Error::invalid_input("event subscription predicate"));
    }
    require_caller_domain(tag.domain(), "tag-keyed event channel")?;
    Ok(self.events.subscribe_tagged(tag, options))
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
