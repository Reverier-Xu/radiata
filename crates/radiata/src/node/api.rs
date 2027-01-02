//! The resource-scoped accessor surface: the client-go-shaped half of
//! the [`NodeHandle`](crate::NodeHandle) verb API. Each accessor hangs
//! off one resource (`node.members()`, `node.resources()`, ...) and
//! carries exactly the verbs that resource supports: a read-only
//! resource gets `get`/`list`, a mutable one gets `create`/`delete`.
//!
//! Accessors are cheap single-use values: every verb consumes the
//! accessor and returns an owned future, so a write intent built now
//! can be held and driven later exactly like any other value.

use std::sync::Arc;

use crate::{
  CustomTaskSpec, Endpoint, Error, IssuedMergeCredential, ListenerId, ListenerPage, ListenerView,
  MemberPage, MemberView, NodeHandle, NodeId, NodeStatus, PageCursor, PageSpec, QualifiedTag,
  ReconcileContext, ReconcileDecision, ResourceMutationView, ResourceName, ResourcePage,
  ResourceVersion, ResourceView, ResourceWrite, Result, RouteHandle, RouteStatusView, Selector,
  SessionPage, SubscriptionPredicate, Task, TaskId, TaskKind, TaskOutput, TaskPage, TaskView,
  TopologyPage, TrustPage,
  extension_registry::ExtensionRegistry,
  paging::finish_page,
  protocol::tag::BUILTIN_DOMAIN,
  routing::TopologyGraph,
  runtime::{
    self, Control, EffectOutcome, RuntimeClient, TaskClient, TaskEffect, TaskPayload, TaskSpec,
  },
  trigger,
};

/// The public membership observations.
///
/// The local node's own descriptor publishes lazily: binding a
/// listener publishes it synchronously with the listen task, but on a
/// node that never bound one, the first member query only SCHEDULES
/// that publication (so a slow store can never stall the query behind
/// the descriptor's commit) and answers from committed state, so that
/// single first query may not yet list the local node. The scheduled
/// publication lands with its paired
/// [`MemberChanged`](crate::MemberChanged) event and member-revision
/// bump, and every later query observes the local node.
pub struct Members {
  runtime: RuntimeClient,
}

impl Members {
  pub(crate) fn new(runtime: &RuntimeClient) -> Self {
    Self {
      runtime: runtime.clone(),
    }
  }

  /// Reads one current member. Returns `None` if its descriptor has not
  /// arrived or a Leave excludes it, even before evidence collection.
  /// A missing route alone never removes a member.
  pub async fn get(&self, node: NodeId) -> Result<Option<MemberView>> {
    self
      .runtime
      .send_command(move |reply| Control::GetMember { node, reply })
      .await
  }

  /// Pages current member descriptors, excluding departed identities.
  /// Each page samples local reachability once, without a network probe.
  /// Topology changes may affect later reads without a metadata change.
  pub async fn list(&self, page: PageSpec) -> Result<MemberPage> {
    self
      .runtime
      .send_command(move |reply| Control::PageMembers { page, reply })
      .await
  }
}

/// The node's resource register.
pub struct Resources {
  runtime: RuntimeClient,
  /// The node-local extension registry: the resource hooks' admission
  /// source (validate and mutate run on the caller's task before any
  /// IO).
  extensions: Arc<ExtensionRegistry>,
}

impl Resources {
  pub(crate) fn new(runtime: &RuntimeClient, extensions: &Arc<ExtensionRegistry>) -> Self {
    Self {
      runtime: runtime.clone(),
      extensions: extensions.clone(),
    }
  }

  /// Reads the live winner of one named resource, when present.
  pub async fn get(&self, name: ResourceName) -> Result<Option<ResourceView>> {
    self
      .runtime
      .send_command(move |reply| Control::GetResource { name, reply })
      .await
  }

  /// Pages the live resource winners in canonical name order.
  pub async fn list(&self, page: PageSpec) -> Result<ResourcePage> {
    self
      .runtime
      .send_command(move |reply| Control::PageResources { page, reply })
      .await
  }

  /// Pages the live resource winners matching one selector.
  pub async fn select(&self, selector: Selector, page: PageSpec) -> Result<ResourcePage> {
    self
      .runtime
      .send_command(move |reply| Control::SelectResources {
        selector,
        page,
        reply,
      })
      .await
  }

  /// Submits a resource candidate without a version precondition.
  /// The candidate replaces the local record only if it wins the tuple
  /// comparison. The outcome reports the accepted candidate and whether
  /// it won; acceptance does not guarantee that it becomes or stays current.
  /// For the conditional (compare-and-swap) form, see
  /// [`Resources::put_expected`](Resources::put_expected).
  ///
  /// Admission-time failures are the pure shape checks (a stopped node,
  /// a malformed write, a resource hook's rejection); the frozen-store
  /// refusal and every commit failure are effect-time and surface on
  /// the returned task's [`Task::wait`].
  pub async fn put(&self, write: ResourceWrite) -> Result<Task<ResourceMutationView>> {
    runtime::put_resource(&self.extensions, self.runtime.admit()?, write, None).await
  }

  /// Submits a resource candidate with a local version precondition
  /// (compare-and-swap). The candidate commits only if the stored winner
  /// still matches `expected` exactly and the candidate wins the tuple
  /// comparison. Otherwise an existing winner yields
  /// [`crate::ErrorKind::Conflict`].
  ///
  /// Admission-time failures are the pure shape checks (a stopped node,
  /// a malformed write, a resource hook's rejection); the CAS outcome is
  /// effect-time and surfaces on the returned task's [`Task::wait`] (a
  /// lost race as [`crate::ErrorKind::Conflict`]; an absent register
  /// (never written, or removal evidence already swept) as
  /// [`crate::ErrorKind::NotFound`], never `Conflict`).
  pub async fn put_expected(
    &self, write: ResourceWrite, expected: ResourceVersion,
  ) -> Result<Task<ResourceMutationView>> {
    runtime::put_resource(
      &self.extensions,
      self.runtime.admit()?,
      write,
      Some(expected),
    )
    .await
  }

  /// Creates removal evidence for one resource: the removal
  /// commits only when the locally stored winner still equals `expected`
  /// exactly and the removal strictly wins the tuple, so a stale request
  /// never removes newer metadata and never poses as a newer wall-clock
  /// winner. Removal is limited to core metadata; core never follows the
  /// resource URI or touches the caller's object.
  ///
  /// Admission-time failures are the pure shape checks only (a stopped
  /// node); the stale-observation conflict and every commit failure are
  /// effect-time and surface on the returned task's [`Task::wait`] (an
  /// absent register as [`crate::ErrorKind::NotFound`], never `Conflict`).
  pub async fn delete(
    &self, name: ResourceName, expected: ResourceVersion,
  ) -> Result<Task<ResourceMutationView>> {
    runtime::delete_resource(self.runtime.admit()?, name, expected).await
  }
}

/// The node's bound listeners.
pub struct Listeners {
  runtime: RuntimeClient,
  /// The node-local extension registry: the listen admission resolves
  /// the endpoint's transport selector (a pure registry lookup).
  extensions: Arc<ExtensionRegistry>,
}

impl Listeners {
  pub(crate) fn new(runtime: &RuntimeClient, extensions: &Arc<ExtensionRegistry>) -> Self {
    Self {
      runtime: runtime.clone(),
      extensions: extensions.clone(),
    }
  }

  /// Binds one new listener on the endpoint and returns the admitted
  /// [`Task`], whose `wait` resolves with the listener's live view.
  ///
  /// Admission-time failures are the pure shape checks (a stopped node,
  /// an endpoint whose transport selector does not resolve in the
  /// registry); the bind syscall and the frozen-store refusal are
  /// effect-time and surface on the task's `wait`.
  pub async fn create(&self, endpoint: Endpoint) -> Result<Task<ListenerView>> {
    runtime::listen(&self.extensions, self.runtime.admit()?, endpoint).await
  }

  /// Unbinds one listener by id through the admitted [`Task`], whose
  /// `wait` resolves once the listener is down.
  ///
  /// Admission-time failures are the pure shape checks only (a stopped
  /// node); an unknown listener id is effect-time and surfaces on the
  /// task's `wait` as [`crate::ErrorKind::NotFound`].
  pub async fn delete(&self, listener: ListenerId) -> Result<Task<()>> {
    runtime::stop_listener(self.runtime.admit()?, listener).await
  }

  /// Pages the node's bound listeners.
  pub async fn list(&self, page: PageSpec) -> Result<ListenerPage> {
    self
      .runtime
      .send_command(move |reply| Control::PageListeners { page, reply })
      .await
  }
}

/// The live authenticated sessions.
pub struct Sessions {
  runtime: RuntimeClient,
}

impl Sessions {
  pub(crate) fn new(runtime: &RuntimeClient) -> Self {
    Self {
      runtime: runtime.clone(),
    }
  }

  /// Pages the live authenticated sessions.
  pub async fn list(&self, page: PageSpec) -> Result<SessionPage> {
    self
      .runtime
      .send_command(move |reply| Control::PageSessions { page, reply })
      .await
  }
}

/// The public topology edges.
pub struct Topology {
  runtime: RuntimeClient,
  graph: Arc<TopologyGraph>,
}

impl Topology {
  pub(crate) fn new(runtime: &RuntimeClient, graph: &Arc<TopologyGraph>) -> Self {
    Self {
      runtime: runtime.clone(),
      graph: graph.clone(),
    }
  }

  /// Pages the local node's current session edges.
  pub async fn list(&self, page: PageSpec) -> Result<TopologyPage> {
    self
      .runtime
      .send_command(move |reply| Control::PageTopology { page, reply })
      .await
  }

  /// Pages all known directed adjacencies in source then destination order,
  /// including the local node's last publication. These observations do not
  /// guarantee reachability.
  pub async fn learned(&self, page: PageSpec) -> Result<TopologyPage> {
    if self.runtime.status() != NodeStatus::Running {
      return Err(Error::shutting_down("node topology"));
    }
    let paged = self
      .graph
      .page_edges(page.cursor().map(PageCursor::as_bytes), page.limit())?;
    finish_page(paged, TopologyPage::new)
  }
}

/// The public trust observations.
pub struct Trust {
  runtime: RuntimeClient,
}

impl Trust {
  pub(crate) fn new(runtime: &RuntimeClient) -> Self {
    Self {
      runtime: runtime.clone(),
    }
  }

  /// Pages the public trust observations.
  pub async fn list(&self, page: PageSpec) -> Result<TrustPage> {
    self
      .runtime
      .send_command(move |reply| Control::PageTrust { page, reply })
      .await
  }
}

/// This node's live merge credentials.
pub struct Credentials {
  runtime: RuntimeClient,
}

impl Credentials {
  pub(crate) fn new(runtime: &RuntimeClient) -> Self {
    Self {
      runtime: runtime.clone(),
    }
  }

  /// Issues the current live merge credential generation without rotating
  /// it: the issued credential admits any number of merges until the
  /// generation is rotated or expires (ten minutes), so concurrent merges
  /// share one generation. With no live generation, one is created.
  /// Use [`Self::rotate`] to invalidate the current generation.
  ///
  /// The credential is deliberately once-only: exactly the *first*
  /// [`Task::wait`] on the returned task collects the secret, any later
  /// `wait` fails with [`crate::ErrorKind::InvalidInput`] ("task output
  /// already collected"), and every status view exposes only the
  /// generation's expiry; an issued credential is a value to hand out
  /// once. Admission-time
  /// failures are the pure shape checks only (a stopped node); the
  /// frozen-store refusal is effect-time and surfaces on the task's
  /// `wait`.
  pub async fn issue(&self) -> Result<Task<IssuedMergeCredential>> {
    runtime::issue_merge_credential(self.runtime.admit()?).await
  }

  /// Replaces the live merge credential generation: the issued
  /// replacement admits merges from now on and the former generation
  /// admits none. The receiver checks the generation and its expiry again
  /// after verifying both proofs, just before authorizing the membership
  /// commit. An earlier hello does not reserve admission. Rotation does
  /// not cancel an already authorized commit or remove existing members.
  ///
  /// The replacement is deliberately once-only: exactly the *first*
  /// [`Task::wait`] on the returned task collects the secret, any later
  /// `wait` fails with [`crate::ErrorKind::InvalidInput`] ("task output
  /// already collected"), and every status view exposes only the
  /// generation's expiry. Admission-time failures are the pure shape
  /// checks only (a stopped node); the frozen-store refusal is
  /// effect-time and surfaces on the task's `wait`.
  pub async fn rotate(&self) -> Result<Task<IssuedMergeCredential>> {
    runtime::rotate_merge_credential(self.runtime.admit()?).await
  }
}

/// The in-memory packet route records.
pub struct Routes {
  runtime: RuntimeClient,
}

impl Routes {
  pub(crate) fn new(runtime: &RuntimeClient) -> Self {
    Self {
      runtime: runtime.clone(),
    }
  }

  /// Reads the in-memory route status of one packet route handle
  /// (bounded trace metadata only, no durability claim).
  pub fn get(&self, handle: &RouteHandle) -> Result<RouteStatusView> {
    self.runtime.route_status(handle)
  }
}

/// The node's admitted operation tasks: `get`/`list`/`wait` over the
/// bounded live+terminal task table, and `submit` for caller-registered
/// extension kinds.
pub struct Tasks {
  /// Only the copy captured by the effect is non-owning.
  pub(super) handle: NodeHandle,
}

impl Tasks {
  /// One task's current status, when live or inside the bounded
  /// terminal history. `Ok(None)` for an unknown or evicted id.
  ///
  /// The read is local (no supervisor round trip) and refuses typed once
  /// the node stopped: the table's post-shutdown state is not part of
  /// the public contract.
  pub async fn get(&self, id: TaskId) -> Result<Option<TaskView>> {
    Ok(self.client()?.observer.table.view(&id))
  }

  /// Tasks in admission ordinal order (newest last).
  /// Local read like [`Tasks::get`]; see its shutdown note.
  pub async fn list(&self, page: PageSpec) -> Result<TaskPage> {
    self.client()?.observer.table.page_views(page)
  }

  /// Awaits one task's terminal phase and resolves with its terminal
  /// view (value-based: an already-terminal task resolves immediately,
  /// so there is no missed-transition race). [`crate::ErrorKind::NotFound`]
  /// for an unknown id or eviction before subscription. Later eviction
  /// does not affect this wait. [`crate::ErrorKind::ShuttingDown`] if
  /// the node stops before the effect settles (a kind the shutdown drain
  /// awaits to terminality still resolves with its real outcome, exactly
  /// like [`crate::Task::wait`]). On first poll, waiting on unfinished work in
  /// the current reconciler's own pool returns [`crate::ErrorKind::Conflict`].
  /// No timeout is built in: callers compose
  /// `tokio::time::timeout` over the runtime's own bounded retry
  /// schedules.
  pub async fn wait(&self, id: TaskId) -> Result<TaskView> {
    Ok(self.client()?.observer.await_terminal(&id).await?.view(id))
  }

  /// Submits one custom-kind task. The kind tag must live under a
  /// caller-owned domain (never the builtin `radiata.woooo.tech`
  /// domain) and must have a registered
  /// [`TaskReconciler`](crate::TaskReconciler); anything else is
  /// [`crate::ErrorKind::Unsupported`]. The admitted [`Task`] resolves
  /// with `()` on the reconciler's success: the workflow's observations
  /// ride the handle the reconciler itself received, and its optional
  /// output bytes ride the task's
  /// [`TaskOutput`](crate::TaskOutput) payload.
  ///
  /// As with a trigger, the [`ReconcileContext::handle`] and its clones
  /// can query and submit work but neither keep the node running nor
  /// initiate [`NodeHandle::shutdown`]. A caller's separately held handle
  /// is unaffected.
  ///
  /// Admission can reject a stopped node, a reserved or unregistered kind,
  /// or a nested submission from this node's extension pool
  /// ([`crate::ErrorKind::Conflict`]); every reconciler error
  /// is effect-time and surfaces on the task's `wait`. Only the
  /// reconciler's explicit
  /// [`ReconcileDecision::Retry`](ReconcileDecision::Retry)
  /// decision re-arms the bounded extension retry schedule; a returned
  /// `Err` or an explicit
  /// [`ReconcileDecision::Failed`](ReconcileDecision::Failed)
  /// decision terminalizes the task as failed with that error and never
  /// retries it; re-driving a failed workflow is the caller's own
  /// re-submission.
  pub async fn submit(&self, spec: CustomTaskSpec) -> Result<Task<()>> {
    if spec.kind().domain() == BUILTIN_DOMAIN {
      // Both refusals name the offending kind: the error context
      // carries the offending value (see `Error`'s full-detail stance).
      return Err(Error::unsupported(format!("task kind {}", spec.kind())));
    }
    let Some(reconciler) = self.handle.extensions.task_reconciler(spec.kind()) else {
      return Err(Error::unsupported(format!("task kind {}", spec.kind())));
    };
    let client = self.client()?;
    let kind = TaskKind::from(spec.kind().clone());
    let handle = self.handle.reconcile_handle();
    let effect: TaskEffect = Arc::new(move |_deps, attempt| {
      let reconciler = Arc::clone(&reconciler);
      let handle = handle.clone();
      let spec = spec.clone();
      Box::pin(async move {
        let context = ReconcileContext::new(handle, spec, attempt.attempt, attempt.last_error);
        match reconciler.reconcile(context).await {
          Ok(ReconcileDecision::Succeeded) => {
            Ok(EffectOutcome::new(TaskOutput::new(Arc::from([]))))
          }
          Ok(ReconcileDecision::SucceededWithOutput(bytes)) => {
            Ok(EffectOutcome::new(TaskOutput::new(bytes.into())))
          }
          // The explicit no-progress decision is the only re-arm path:
          // it rides the bounded extension schedule as the typed
          // overload marker the next attempt's context reads.
          Ok(ReconcileDecision::Retry) => {
            Ok(EffectOutcome::Retry(Error::overloaded("custom task retry")))
          }
          // The explicit terminal-failure decision and a returned error
          // both terminalize the task with their error; nothing retries
          // either.
          Ok(ReconcileDecision::Failed(error)) => Err(error.into_error()),
          Err(error) => Err(error),
        }
      })
    });
    let id = client
      .submit(TaskSpec::new(kind.clone(), TaskPayload::None), effect)
      .await?;
    Ok(Task::from_parts(id, kind, client.observer.clone()))
  }

  fn client(&self) -> Result<&TaskClient> {
    self.handle.runtime.task_client("node tasks")
  }
}

/// The node's trigger declarations: durable, node-local rows whose
/// source is a `sched` schedule expression (time triggers) or a
/// [`crate::SubscriptionPredicate`] (event triggers), and whose target
/// is a registered caller-owned task reconciler kind, the same rule
/// the `tasks().submit` admission enforces.
///
/// A successful [`Task::wait`] confirms the durable registration,
/// replacement or removal, not a change to the running dispatcher.
/// The evaluation worker attempts an initial load at startup, then
/// targets one refresh per second. This is not a deadline: controller
/// contention, slow reads or failed passes can delay installation.
/// Until a refresh installs a snapshot reflecting the change, the old
/// declaration can still fire, even after a successful removal.
///
/// The dispatcher matches each live resource change against the cache
/// it reads when processing that change, not when the change was published.
/// A refresh neither replays past events nor retracts fires already
/// selected for dispatch or tasks already admitted.
/// A new or changed time schedule starts with the next window after
/// installation. `sched` skips stale windows rather than replaying them,
/// including windows missed while the node was down.
///
/// Time and event triggers share a limit of 256 distinct names per node.
/// At capacity, registering a new name fails on the returned task's `wait()`
/// with [`crate::ErrorKind::ResourceExhausted`]. Existing names can still
/// be replaced or removed. All names due in one window are considered
/// for admission. A name with an active task is skipped, and ordinary
/// task overload can still refuse a fire. Neither case is replayed.
/// [`crate::TriggerFired`] reports admissions, not completions.
///
/// Schedule expressions are forwarded to `sched` as written: `Z`, a
/// fixed offset, or an IANA zone selects the time zone explicitly.
/// Without a zone, `sched` uses the device-local time zone.
pub struct Triggers {
  runtime: RuntimeClient,
  /// The node-local extension registry: the target reconciler lookup
  /// behind registration.
  extensions: Arc<ExtensionRegistry>,
}

impl Triggers {
  pub(crate) fn new(runtime: &RuntimeClient, extensions: &Arc<ExtensionRegistry>) -> Self {
    Self {
      runtime: runtime.clone(),
      extensions: extensions.clone(),
    }
  }

  /// Registers one time trigger: `pattern` is the `sched` schedule text,
  /// `target` the qualified tag of a registered caller-owned task
  /// reconciler. Re-registering an existing name replaces its declaration
  /// without a separate removal. `wait()` confirms persistence, not
  /// installation (see [`Triggers`]); repeated commit conflicts fail the task.
  pub async fn register_time(
    &self, name: &str, pattern: &str, target: QualifiedTag,
  ) -> Result<Task<()>> {
    trigger::validate_trigger_target(&self.extensions, &target)?;
    // Parsing and zone binding are CPU work plus a possible first
    // timezone-database read: keep them off the async worker.
    let name = name.to_owned();
    let pattern = pattern.to_owned();
    let prepared =
      tokio::task::spawn_blocking(move || trigger::prepare_time_trigger(&name, &pattern, target))
        .await
        .map_err(|_| Error::internal("trigger preparation"))??;
    runtime::register_trigger(self.admit_client()?, prepared).await
  }

  /// Registers one event trigger: `predicate` filters the live resource
  /// change stream (the same emit-side evaluation the watch
  /// subscriptions use), `target` the qualified tag of a registered
  /// caller-owned task reconciler. Re-registering an existing name
  /// replaces its declaration. `wait()` confirms persistence, not
  /// activation (see [`Triggers`]); repeated commit conflicts fail the task.
  pub async fn register_event(
    &self, name: &str, predicate: SubscriptionPredicate, target: QualifiedTag,
  ) -> Result<Task<()>> {
    let row = trigger::prepare_event_trigger(name, predicate, target.clone())?;
    trigger::validate_trigger_target(&self.extensions, &target)?;
    runtime::register_trigger(self.admit_client()?, row).await
  }

  /// Removes one trigger declaration by name. A successful `wait()`
  /// confirms the stored deletion or absence, not that dispatch has
  /// stopped (see [`Triggers`]). Removal is idempotent: an absent
  /// name counts as success, including after a concurrent removal.
  /// If repeated commit conflicts leave the name present after bounded
  /// retries, the task fails with [`crate::ErrorKind::Conflict`].
  pub async fn remove(&self, name: &str) -> Result<Task<()>> {
    runtime::remove_trigger(self.admit_client()?, name.to_owned()).await
  }

  fn admit_client(&self) -> Result<&TaskClient> {
    self.runtime.task_client("node triggers")
  }
}

#[cfg(test)]
mod tests {
  use std::time::Duration;

  use tokio::sync::Notify;

  use super::*;
  use crate::{
    BoxFuture, EventOptions, EventReceive, EventSubscription, LabelValue, NodeBuilder, NodeConfig,
    ResourceLabels, ResourceUri, TaskChanged, TaskPhase, TaskReconciler, TriggerFired,
  };

  #[derive(Debug)]
  struct Probe;

  impl TaskReconciler for Probe {
    fn reconcile<'a>(&'a self, _: ReconcileContext) -> BoxFuture<'a, Result<ReconcileDecision>> {
      Box::pin(async { Ok(ReconcileDecision::Succeeded) })
    }
  }

  async fn next_evaluation(changes: &mut EventSubscription<TaskChanged>) -> TaskId {
    while let EventReceive::Item(change) = changes.recv().await.unwrap() {
      if change.kind() == &TaskKind::TRIGGER_EVALUATION && change.phase() == TaskPhase::Pending {
        return change.task().clone();
      }
    }
    panic!("lost the evaluation task stream");
  }

  async fn assert_dispatch(
    node: &NodeHandle, fires: &mut EventSubscription<TriggerFired>, expected: &str,
  ) {
    let name = ResourceName::parse("example.org/resources/change").unwrap();
    let labels = ResourceLabels::new(
      LabelValue::parse("document").unwrap(),
      ResourceUri::parse("file:///document").unwrap(),
    );
    let write = node
      .resources()
      .put(ResourceWrite::new(name, labels))
      .await
      .unwrap();
    let result = write.wait().await.unwrap();
    // The engine iterates a cache snapshot in name order. Admission of
    // the last name proves it finished matching both other names.
    for name in [expected, "z-marker"] {
      let EventReceive::Item(fire) = fires.recv().await.unwrap() else {
        panic!("lost the trigger stream");
      };
      assert_eq!(fire.trigger(), name);
      assert_eq!(
        fire.resource_change().unwrap().version(),
        result.accepted().version()
      );
      let task = node.tasks().wait(fire.task().clone()).await.unwrap();
      assert_eq!(task.phase(), TaskPhase::Succeeded);
    }
  }

  #[tokio::test]
  async fn durable_registration_and_removal_do_not_wait_for_dispatch_refresh() -> Result<()> {
    tokio::time::timeout(Duration::from_secs(30), async {
      let target = QualifiedTag::parse("example.org/tasks/probe")?;
      let mut extensions = ExtensionRegistry::new();
      extensions.register_task_reconciler(target.clone(), Arc::new(Probe))?;
      let node = NodeBuilder::new(crate::identity::testing::fresh_reference().1)
        .config(NodeConfig::new().with_task_reconcile_controller_slots(1)?)
        .extensions(extensions)
        .start()
        .await?;
      let register = async |name: &str| {
        node
          .triggers()
          .register_event(name, SubscriptionPredicate::new(), target.clone())
          .await?
          .wait()
          .await
      };
      register("old").await?;
      register("z-marker").await?;
      let mut changes = node.watch::<TaskChanged>(EventOptions::new())?;
      let initial = next_evaluation(&mut changes).await;
      assert_eq!(
        node.tasks().wait(initial).await?.phase(),
        TaskPhase::Succeeded
      );

      // Occupy the sole controller slot, not a local writer or target slot.
      let entered = Arc::new(Notify::new());
      let release = Arc::new(Notify::new());
      let effect: TaskEffect = {
        let entered = entered.clone();
        let release = release.clone();
        Arc::new(move |_, _| {
          let release = release.clone();
          entered.notify_one();
          Box::pin(async move {
            release.notified().await;
            Ok(EffectOutcome::new(crate::task::encode_unit()?))
          })
        })
      };
      let spec = TaskSpec::new(TaskKind::RESOURCE_REMOVAL_RETENTION, TaskPayload::None);
      node.tasks().client()?.submit(spec, effect).await?;
      entered.notified().await;
      register("new").await?;
      node.triggers().remove("old").await?.wait().await?;

      // Cross the advertised target interval while a real evaluation
      // is queued. Neither the sleep nor write completion proves dispatch.
      tokio::time::sleep(Duration::from_millis(1_100)).await;
      let queued = loop {
        let id = next_evaluation(&mut changes).await;
        let view = node.tasks().get(id.clone()).await?.unwrap();
        if view.phase() == TaskPhase::Pending {
          break id;
        }
      };
      let mut fires = node.watch::<TriggerFired>(EventOptions::new())?;
      assert_dispatch(&node, &mut fires, "old").await;
      release.notify_one();
      assert_eq!(
        node.tasks().wait(queued).await?.phase(),
        TaskPhase::Succeeded
      );
      assert_dispatch(&node, &mut fires, "new").await;
      node.shutdown().await?;
      Ok(())
    })
    .await
    .unwrap()
  }
}
