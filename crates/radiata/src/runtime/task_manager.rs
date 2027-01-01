//! The task manager: the node-local reconcile plane behind the
//! declarative verb surface. One spawned manager owns admission (id
//! composition, dedup/coalescing, the `Pending` publication), three
//! bounded worker pools (one counting semaphore per slot class: the
//! core local kinds, the merge/connect dials, and the caller-registered
//! extension workflows, over the per-task reconcile futures), the
//! bounded retry schedule with per-kind policies, and the shutdown
//! drain (cancellable kinds exit on the cancel watch; the journaled
//! kinds are awaited to completion).
//!
//! Effects are crate-internal closures over the verb bodies
//! (`runtime::task_effects`); this module knows policies, ordering, and
//! status, never verb semantics. Each effect runs as its own spawned task
//! awaited by its task's worker future, so user-registered hook code
//! and reconcilers never run on the manager task, and a panicking
//! effect surfaces as the task's typed internal failure without
//! touching the manager. Transition observations (the action hooks)
//! run on the node's bounded observation lanes, off the worker pools:
//! a wedged or panicking hook can never hold an execution slot, delay
//! a terminal report, or delay the leave shutdown behind the task's
//! own success, and the lanes' runners are aborted when the manager
//! drains, so a wedged hook never outlives the incarnation.

use std::{
  collections::BTreeMap,
  fmt,
  future::Future,
  pin::Pin,
  sync::{Arc, OnceLock},
  task::{Context, Poll},
  time::Duration,
};

use tokio::{
  sync::{Semaphore, mpsc, oneshot, watch},
  time::{Instant, Sleep},
};

use super::lifecycle::LeaveSignal;
use crate::{
  BoxFuture, Endpoint, Error, ExtensionRegistry, IssuedMergeCredential, NodeId, Result,
  TaskChanged, TaskId, TaskKind, TaskOrdinal, TaskOutput, TaskPhase,
  api::Entropy,
  identity::credential::encode_credential,
  node::EventHub,
  task::{
    Coalescing, ObservationLanes, ObservationScheduler, RetryClass, SlotClass, TaskError,
    TaskObserver, TaskReconcilePolicy, TaskTable, TaskTransition, notify_action_hooks,
  },
  time::WallClock,
};

/// The submission channel width: mirrors the control channel's capacity
/// so one bound governs both admission ends.
pub(crate) const TASK_CHANNEL_CAPACITY: usize = 32;

/// The three execution-slot channels, one per slot class (see
/// [`crate::task::SlotClass`]). A merge or connect dial can hold its
/// slot for a whole dial deadline, so the dials draw from their own
/// semaphore while every core local kind keeps its own budget: four
/// wedged dials must never queue a resource write. The caller-registered
/// extension kinds draw from their own channel for the mirror reason: an
/// extension reconciler routinely awaits other admitted tasks through its
/// public handle, so it must never occupy the core local capacity its own
/// child operations need. All three budgets come from
/// [`NodeConfig::with_task_reconcile_slots`](crate::NodeConfig::with_task_reconcile_slots)
/// and
/// [`NodeConfig::with_task_reconcile_extension_slots`](crate::NodeConfig::with_task_reconcile_extension_slots)
/// and default to two slots per channel.
struct ReconcileChannels {
  local: Arc<Semaphore>,
  network: Arc<Semaphore>,
  extension: Arc<Semaphore>,
  controller: Arc<Semaphore>,
}

impl ReconcileChannels {
  fn new(local: usize, network: usize, extension: usize, controller: usize) -> Self {
    Self {
      local: Arc::new(Semaphore::new(local)),
      network: Arc::new(Semaphore::new(network)),
      extension: Arc::new(Semaphore::new(extension)),
      controller: Arc::new(Semaphore::new(controller)),
    }
  }

  /// The channel one kind's effect draws from.
  fn for_class(&self, class: SlotClass) -> &Arc<Semaphore> {
    match class {
      SlotClass::Local => &self.local,
      SlotClass::Network => &self.network,
      SlotClass::Extension => &self.extension,
      SlotClass::Controller => &self.controller,
    }
  }
}

/// The bounded terminal history: the newest terminal tasks stay
/// readable through the observation surface; older ones are evicted
/// (oldest-terminal first) and read as absent.
pub(crate) const TASK_TERMINAL_HISTORY: usize = 256;

/// The controller runs' own terminal history window: the recurring
/// controllers terminate on every runtime tick, so their records live
/// in a separate small window: without the split they would evict the
/// user-facing verb tasks from the observation surface within minutes.
pub(crate) const TASK_CONTROLLER_HISTORY: usize = 32;

/// The per-class admission bound on non-terminal tasks: once one slot
/// class holds this many live (admitted, unsettled) entries, further
/// admissions of that class fail typed
/// [`ErrorKind::Overloaded`](crate::ErrorKind::Overloaded): the
/// caller-facing backpressure of a stalled effect plane. The bound
/// sits above the admission channel's capacity and the slot budgets (a
/// full channel of distinct intents still queues behind the slots
/// without refusing) while capping each class's worst-case memory:
/// entries, captured effects, and waiting workers are each bounded by
/// it. The three slot classes carry separate budgets, so saturating
/// one class's backlog never consumes another's.
pub(crate) const TASK_RECONCILE_BACKLOG: usize = 64;

/// The idle retry timer: far enough out to never fire while the
/// schedule is empty, near enough to stay inside tokio's `Instant`
/// arithmetic.
const RETRY_TIMER_IDLE: Duration = Duration::from_secs(86_400 * 365);

/// The bounded retry schedules: attempt budget plus exponential backoff
/// (`initial * 4^(attempt-1)`, capped, no jitter: the
/// lockstep-slamming rationale behind the recovery plane's jitter does
/// not apply at these scales). Each schedule is keyed by the retry class the
/// kind's admission-resolved registration policy declares (see
/// [`crate::task::RetryClass`]), never matched off the tag again.
pub(crate) struct RetryPolicy {
  pub(crate) max_attempts: u32,
  initial: Duration,
  max: Duration,
}

impl RetryPolicy {
  /// The backoff after the `failed_attempt`-th attempt (1-based).
  pub(crate) fn backoff(&self, failed_attempt: u32) -> Duration {
    let factor = 4_u32.saturating_pow(failed_attempt.saturating_sub(1));
    self.initial.saturating_mul(factor).min(self.max)
  }
}

/// Merge and connect dials: four attempts, 100 ms to 10 s.
const NETWORK_RETRY: RetryPolicy = RetryPolicy {
  max_attempts: 4,
  initial: Duration::from_millis(100),
  max: Duration::from_secs(10),
};

/// Everything else (resource writes, leave, credentials, recovery,
/// retention, the sync round, frozen-journal resolution): one attempt.
/// The resource effects own their bounded commit-race retry internally
/// ([`super::resources::with_commit_race_retry`]), so a `Conflict` that
/// escapes one of them is a lost CAS (the caller's expected version no
/// longer matches the register) and is deliberately final: the manager
/// never re-runs it.
const ONCE: RetryPolicy = RetryPolicy {
  max_attempts: 1,
  initial: Duration::ZERO,
  max: Duration::ZERO,
};

/// Caller-registered custom kinds: only the reconciler's explicit
/// `Retry` decision re-arms this bounded schedule (the reconciler owns
/// the semantics; the manager owns the bound). A returned `Err` or an
/// explicit `Failed` decision terminalizes the task: business
/// retry belongs to the caller's logic, not the schedule.
const EXTENSION_RETRY: RetryPolicy = RetryPolicy {
  max_attempts: 4,
  initial: Duration::from_millis(100),
  max: Duration::from_secs(10),
};

/// The bounded schedule one retry class rides (single classification
/// site, derived from the admission-resolved registration policy).
pub(crate) fn retry_policy(class: RetryClass) -> &'static RetryPolicy {
  match class {
    RetryClass::Network => &NETWORK_RETRY,
    RetryClass::Extension => &EXTENSION_RETRY,
    RetryClass::Once => &ONCE,
  }
}

/// Whether a kind's in-flight effect exits on the shutdown cancel
/// watch, or is awaited to its terminal phase by the shutdown drain.
/// `Leave` and `ResolveFrozenJournal` are journaled/store-atomic
/// operations whose outcome must settle before teardown completes.
pub(crate) fn cancellable(policy: &TaskReconcilePolicy) -> bool {
  !policy.drains_on_shutdown
}

/// One attempt's terminal payload: either the public output plus, for
/// the credential kinds, the consumed-once secret slot, or an explicit
/// re-arm request carrying the error the next attempt's context reads.
pub(crate) enum EffectOutcome {
  /// The attempt succeeded; the task terminalizes with the payloads.
  Done {
    output: TaskOutput,
    secret: Option<IssuedMergeCredential>,
  },
  /// The attempt made no progress and explicitly asked for a re-arm:
  /// the manager re-runs the effect after the policy's backoff while
  /// the attempt budget lasts, then terminalizes with this error. A
  /// returned `Err` never re-arms; this variant is the only re-arm
  /// path an effect controls.
  Retry(Error),
}

impl EffectOutcome {
  pub(crate) fn new(output: TaskOutput) -> Self {
    Self::Done {
      output,
      secret: None,
    }
  }

  /// The credential effects' outcome: the observation carries the
  /// generation's expiry; the secret rides the consumed-once slot. The
  /// issue and rotate effects share this one shape: their distinct
  /// kind tags (and so their distinct events) live at the admission
  /// sites, never in the outcome.
  pub(crate) fn credential(issued: IssuedMergeCredential) -> Result<Self> {
    Ok(Self::Done {
      output: encode_credential(issued.expires_at())?,
      secret: Some(issued),
    })
  }
}

/// One attempt's invocation context: the 1-based attempt index plus,
/// from the second attempt on, the previous attempt's typed terminal
/// error (the custom-kind reconcilers read it through
/// [`crate::ReconcileContext`]).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct AttemptContext {
  pub(crate) attempt: u32,
  pub(crate) last_error: Option<TaskError>,
}

/// One admitted task's effect: a factory called once per attempt with the
/// node-shared operation handles the manager owns. The verb admissions
/// build these closures over the verb bodies; the effect body is a
/// `reconcile_*` function in [`super::task_effects`].
pub(crate) type TaskEffect = Arc<
  dyn Fn(
      Arc<super::task_effects::OperationDeps>,
      AttemptContext,
    ) -> BoxFuture<'static, Result<EffectOutcome>>
    + Send
    + Sync,
>;

/// The payload the coalescing rules compare. A coalescing kind carries
/// its whole verb input here (including the endpoint for Connect)
/// so a coalesced submission can never join an in-flight task whose
/// intent differs from its own.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum TaskPayload {
  /// No coalescing subject: the kind never coalesces.
  None,
  /// The peer to remove.
  Peer(NodeId),
  /// The full dial intent for Connect: the endpoint plus the dialed
  /// peer. The endpoint is part of the compared payload: a coalesced
  /// submission may join an in-flight dial only when it targets the
  /// same endpoint, never silently smuggle a different one.
  PeerDial { endpoint: Endpoint, peer: NodeId },
}

/// One admitted task's immutable intent: the kind plus the payload the
/// coalescing rules compare. Coalescing is keyed on kind + subject and
/// accepts a coalesced submission only when the whole spec equals the
/// in-flight one, so a coalesced retry can never smuggle a different
/// intent silently.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct TaskSpec {
  kind: TaskKind,
  payload: TaskPayload,
}

impl TaskSpec {
  pub(crate) fn new(kind: TaskKind, payload: TaskPayload) -> Self {
    Self { kind, payload }
  }

  pub(crate) fn kind(&self) -> &TaskKind {
    &self.kind
  }

  /// Validates the spec shape against the kind's admission-resolved
  /// registration policy: a coalescing kind must carry the payload shape
  /// its declared rule names (only crate-internal wiring builds specs,
  /// so a miss is the typed internal invariant, never caller data).
  pub(crate) fn check_shape(&self, policy: &TaskReconcilePolicy) -> Result<()> {
    let carried = match policy.coalescing {
      Coalescing::None => true,
      Coalescing::PeerDial => matches!(self.payload, TaskPayload::PeerDial { .. }),
      Coalescing::Peer => matches!(self.payload, TaskPayload::Peer(_)),
    };
    if carried {
      Ok(())
    } else {
      Err(Error::internal("task coalescing subject"))
    }
  }

  /// The coalescing subject, when the kind's declared rule coalesces:
  /// derived from the admission-resolved policy (a kind whose rule is
  /// [`Coalescing::None`] never coalesces, whatever its payload).
  pub(crate) fn coalesce_key(&self, policy: &TaskReconcilePolicy) -> Option<NodeId> {
    match policy.coalescing {
      Coalescing::None => None,
      Coalescing::PeerDial => match &self.payload {
        TaskPayload::PeerDial { peer, .. } => Some(peer.clone()),
        _ => None,
      },
      Coalescing::Peer => match &self.payload {
        TaskPayload::Peer(subject) => Some(subject.clone()),
        _ => None,
      },
    }
  }
}

/// One submission through the bounded admission channel: the spec, the
/// effect, and the admission reply.
pub(crate) struct Submission {
  pub(crate) spec: TaskSpec,
  pub(crate) effect: TaskEffect,
  pub(crate) reply: oneshot::Sender<Result<TaskId>>,
  /// The submitting effect's class, only if it occupies a slot on this node.
  pub(crate) from_class: Option<SlotClass>,
}

/// The caller's submission half over the manager: the bounded admission
/// channel plus the shared observation surface carried by every task
/// handle.
#[derive(Clone)]
pub(crate) struct TaskClient {
  submit: mpsc::Sender<Submission>,
  pub(crate) observer: TaskObserver,
}

impl fmt::Debug for TaskClient {
  fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
    formatter
      .debug_struct("TaskClient")
      .field("observer", &self.observer)
      .finish_non_exhaustive()
  }
}

impl TaskClient {
  /// Submits one task and awaits its admission: pure validation and
  /// hooks have already run caller-side; this is id composition, the
  /// nested-submit refusal, the dedup/coalescing check, the per-class
  /// backlog bound, the `Pending` publication, and the first reconcile
  /// spawn. No IO ever runs on this path.
  pub(crate) async fn submit(&self, spec: TaskSpec, effect: TaskEffect) -> Result<TaskId> {
    let (reply, response) = oneshot::channel();
    self
      .submit
      .send(Submission {
        spec,
        effect,
        reply,
        from_class: self.observer.table.running_class(),
      })
      .await
      .map_err(|_| Error::shutting_down("task admission"))?;
    response
      .await
      .map_err(|_| Error::shutting_down("task admission"))?
  }
}

/// The supervisor's half: the cancel watch (begin_shutdown) and the
/// manager's join handle (drain awaits the journaled kinds).
pub(crate) struct TaskManagerHandle {
  cancel: watch::Sender<bool>,
  task: tokio::task::JoinHandle<()>,
}

impl TaskManagerHandle {
  /// Closes admissions (subsequent submissions fail typed) and
  /// broadcasts the cancel watch: cancellable kinds exit immediately,
  /// the journaled kinds keep running to their terminal phase.
  pub(crate) fn begin_shutdown(&self) {
    let _ = self.cancel.send(true);
  }

  /// Awaits the manager's exit: every spawned worker has settled
  /// (cancelled, or terminal for the journaled kinds) before this
  /// resolves.
  pub(crate) async fn drain(self) {
    let _ = self.task.await;
  }
}

/// Everything the manager machinery itself needs: the entropy source,
/// the wall clock, the node-shared operation handles every effect reads,
/// and the leave plane's signal.
pub(crate) struct TaskManagerDeps {
  pub(crate) entropy: Arc<dyn Entropy>,
  pub(crate) clock: Arc<dyn WallClock>,
  /// The node-shared operation handles: every effect reads them, and the
  /// manager owns the only long-lived reference (a node handle keeps just
  /// the submit half, so holding a handle never keeps the metadata store
  /// locked past shutdown).
  pub(crate) operations: Arc<super::task_effects::OperationDeps>,
  /// The leave plane's signal to the supervisor
  /// ([`super::supervisor::spawn_runtime`] owns the receiving end). The
  /// manager sends the success once the leave task's terminal publication
  /// landed, which is what starts the `ActiveLeave` shutdown; the leave
  /// effect sends the fatal failure of a teardown that already began.
  pub(crate) leave_signal: mpsc::Sender<super::lifecycle::LeaveSignal>,
}

/// The per-incarnation state shared with every worker future.
struct ManagerShared {
  table: TaskTable,
  /// The node's entropy source: task admission draws one fresh task id
  /// per admitted task.
  entropy: Arc<dyn Entropy>,
  clock: Arc<dyn WallClock>,
  /// The node-shared operation handles every effect reads.
  operations: Arc<super::task_effects::OperationDeps>,
  /// The leave plane's signal, sent once the leave task terminalized
  /// with success (the supervisor owns the receiver and answers with the
  /// active-leave shutdown).
  leave_signal: mpsc::Sender<super::lifecycle::LeaveSignal>,
  /// The two execution-slot channels, one per slot class: the worker's
  /// permit draw is class-routed so local work never queues behind a
  /// dial.
  slots: ReconcileChannels,
  /// The bounded observation lanes the action-hook observations run
  /// on (see [`crate::task::ObservationLanes`]): every transition's
  /// hooks are scheduled onto the task's pinned lane, so one task's
  /// observations still run in transition order while running wholly
  /// off the execution slots and the attempt body. A wedged hook parks
  /// its lane, further observations on that lane drop with a warn once
  /// its inbox fills. The manager owns and joins the runners separately.
  observations: ObservationScheduler,
}

impl ManagerShared {
  /// The typed event hub: every phase transition emits its
  /// [`crate::TaskChanged`] through it.
  fn events(&self) -> &Arc<EventHub> {
    self.operations.events()
  }

  /// The node-local extension registry: the source of the registered
  /// action hooks, the resource hooks, and the custom-kind reconcilers.
  fn extensions(&self) -> &Arc<ExtensionRegistry> {
    self.operations.extensions()
  }
}

impl ManagerShared {
  /// Publishes one `Running` record (the running re-emission at each
  /// retry wake rides the attempt counter) plus its transition
  /// observation. Returns whether the entry was live; a missing entry
  /// (evicted) needs no further work.
  fn publish_running(&self, id: &TaskId, kind: &TaskKind, attempt: u32) -> bool {
    let previous = self.table.update(id, |record| {
      record.started.get_or_insert_with(|| self.clock.now());
      record.phase = TaskPhase::Running;
      record.attempts = attempt;
    });
    match previous {
      Ok(Some(from)) => {
        self.observe(id, kind, from, TaskPhase::Running);
        true
      }
      Ok(None) | Err(_) => false,
    }
  }

  /// Publishes the terminal success with its payloads and its transition
  /// observation. Publish before the worker reports completion, but
  /// never let a late observer undo an already successful effect.
  fn publish_success(
    &self, id: &TaskId, kind: &TaskKind, output: TaskOutput, secret: Option<IssuedMergeCredential>,
  ) {
    let finished = self.clock.now();
    let previous = self
      .table
      .update(id, |record| record.succeed(finished, output, secret));
    if let Ok(Some(from)) = previous {
      self.observe(id, kind, from, TaskPhase::Succeeded);
    }
  }

  /// Publishes the terminal failure with its typed error and its
  /// transition observation.
  fn publish_failure(&self, id: &TaskId, kind: &TaskKind, error: Error) {
    if let Some(from) = self.record_failure(id, error) {
      self.observe(id, kind, from, TaskPhase::Failed);
    }
  }

  /// Publishes the terminal failure of an attempt that panicked. The
  /// failure *is* uncontained user code, so the transition is emitted
  /// but the hooks are not run: hooks never observe a failure their own
  /// panic caused. The table publication itself is crate code, so
  /// nothing a panicking effect could do remains on this path.
  fn publish_panicked(&self, id: &TaskId, kind: &TaskKind, error: Error) {
    if let Some(from) = self.record_failure(id, error) {
      self.events().emit(TaskChanged::new(
        id.clone(),
        kind.clone(),
        TaskPhase::Failed,
      ));
      tracing::warn!(
        task = %id,
        from = ?from,
        "task failed after a panicking reconcile attempt"
      );
    } else {
      // The entry already terminalized, and terminality is monotone, so
      // the published phase stands.
      tracing::warn!(
        task = %id,
        "a reconcile attempt panicked after the task terminalized"
      );
    }
  }

  /// The table half of a terminal failure: the typed error, the finish
  /// instant, and the phase the entry held before. `None` when the entry
  /// is gone, or already terminal: no phase transition ever leaves a
  /// terminal state, so a failure publication never overwrites one.
  fn record_failure(&self, id: &TaskId, error: Error) -> Option<TaskPhase> {
    let failure = TaskError::from_error(error);
    let finished = self.clock.now();
    self
      .table
      .update(id, |record| {
        record.phase = TaskPhase::Failed;
        record.error = Some(failure);
        record.finished = Some(finished);
      })
      .ok()
      .flatten()
  }

  /// The transition observation, in the design's order: the typed event
  /// first (synchronously on the publication path, so the event stream
  /// is the table's own transition order), then the registered action
  /// hooks, in canonical tag order, scheduled onto the task's pinned
  /// observation lane. The observation runs off the execution slots and
  /// off the attempt body, so a wedged or panicking hook can never hold
  /// a slot, delay the worker's terminal report, or (through it) the
  /// leave shutdown. Lane pinning keeps one task's hooks in transition
  /// order while different tasks never observe through each other.
  fn observe(&self, id: &TaskId, kind: &TaskKind, from: TaskPhase, to: TaskPhase) {
    self
      .events()
      .emit(TaskChanged::new(id.clone(), kind.clone(), to));
    let hooks = self.extensions().action_hooks();
    if hooks.is_empty() {
      return;
    }
    let transition = TaskTransition::new(id.clone(), kind.clone(), from, to);
    self.observations.schedule(
      id.as_str(),
      "action hook observation",
      Box::pin(async move {
        notify_action_hooks(&hooks, &transition).await;
      }),
    );
  }
}

/// Spawns the task manager. Admission draws one fresh task id per
/// admitted task from the node entropy source.
pub(crate) fn spawn_task_manager(deps: TaskManagerDeps) -> (TaskClient, TaskManagerHandle) {
  let (submit, submissions) = mpsc::channel(TASK_CHANNEL_CAPACITY);
  let (cancel, cancel_rx) = watch::channel(false);
  let table = TaskTable::new();
  let observer = TaskObserver {
    table: table.clone(),
    stop: cancel_rx.clone(),
  };
  // The execution-slot budgets ride the node configuration carried by
  // the operation planes.
  let planes = deps.operations.planes();
  let slots = ReconcileChannels::new(
    planes.config.task_reconcile_local_slots(),
    planes.config.task_reconcile_network_slots(),
    planes.config.task_reconcile_extension_slots(),
    planes.config.task_reconcile_controller_slots(),
  );
  let observations = ObservationLanes::new();
  let shared = Arc::new(ManagerShared {
    table,
    entropy: deps.entropy,
    clock: deps.clock,
    operations: Arc::clone(&deps.operations),
    leave_signal: deps.leave_signal,
    slots,
    observations: observations.scheduler(),
  });
  // The bounded observation lanes' scheduling half joins the operation
  // deps here, before any effect can run, so the resource-write
  // effects schedule their post-commit observations onto the same
  // lanes this manager owns and aborts at drain. The manager keeps the
  // runner handles: the lanes die with the incarnation, never with the
  // operation deps' lifetime.
  shared
    .operations
    .install_observation_lanes(observations.scheduler());
  let (reports_tx, reports_rx) = mpsc::unbounded_channel();
  let manager = run_manager(
    shared,
    submissions,
    reports_tx,
    reports_rx,
    cancel.clone(),
    cancel_rx,
  );
  let task = tokio::spawn(async move {
    manager.await;
    observations.shutdown().await;
  });
  (
    TaskClient { submit, observer },
    TaskManagerHandle { cancel, task },
  )
}

/// One scheduled retry wake.
struct RetryTicket {
  id: TaskId,
  kind: TaskKind,
  policy: TaskReconcilePolicy,
  effect: TaskEffect,
  attempt: u32,
  last_error: Option<TaskError>,
}

/// One worker's completion report to the manager loop. Sent as the
/// worker's last action; the terminal publications themselves already
/// ran inside the worker's own future.
enum WorkerReport {
  /// Terminal history may already be evicted when the manager receives
  /// this report. The worker owns the successful leave decision.
  Terminal {
    id: TaskId,
    leave_signal: Option<LeaveSignal>,
  },
  /// The attempt failed retryably; re-spawn after the delay.
  Retry {
    id: TaskId,
    kind: TaskKind,
    policy: TaskReconcilePolicy,
    effect: TaskEffect,
    attempt: u32,
    last_error: Option<TaskError>,
    delay: Duration,
  },
  /// Shutdown cancelled a cancellable kind mid-flight; the task stays
  /// non-terminal and the table dies with the runtime.
  Cancelled,
}

/// A [`tokio::task::JoinHandle`] that aborts its task on drop: the
/// shutdown cancel path drops the guard when its select branch loses, so
/// no detached attempt task outlives its worker. (`JoinHandle` is
/// `Unpin`, so the delegation needs no pin projection.)
struct AbortOnDrop<T>(tokio::task::JoinHandle<T>);

impl<T> Drop for AbortOnDrop<T> {
  fn drop(&mut self) {
    self.0.abort();
  }
}

impl<T> Future for AbortOnDrop<T> {
  type Output = Result<T, tokio::task::JoinError>;

  fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
    Pin::new(&mut self.0).poll(cx)
  }
}

/// The select-loop event: handlers carry plain data so no arm's future
/// borrows state a handler needs (the mutation happens after the
/// select, with every borrow released).
enum LoopEvent {
  Submission(Option<Submission>),
  RetryWake,
  Report(Option<WorkerReport>),
  Cancel,
}

/// The manager loop: admission, the retry schedule, worker reports,
/// and the shutdown drain.
async fn run_manager(
  shared: Arc<ManagerShared>, mut submissions: mpsc::Receiver<Submission>,
  reports_tx: mpsc::UnboundedSender<WorkerReport>,
  mut reports: mpsc::UnboundedReceiver<WorkerReport>, cancel: watch::Sender<bool>,
  cancel_watch: watch::Receiver<bool>,
) {
  // A dedicated listener clone backs the select arm; the manager's own
  // sender clone lets the dropped-client path run the same shutdown
  // sequence as an explicit begin_shutdown.
  let mut cancel_listener = cancel_watch.clone();
  let mut retry_timer: Pin<Box<Sleep>> = Box::pin(tokio::time::sleep(RETRY_TIMER_IDLE));
  // The per-incarnation admission counter: ordinal order == admission order.
  let mut counter: u64 = 0;
  // The retry schedule: deadline to due tickets (one shared timer at
  // the earliest deadline).
  let mut retries: BTreeMap<Instant, Vec<RetryTicket>> = BTreeMap::new();
  // Coalescing bookkeeping over non-terminal tasks: kind + subject.
  let mut coalescing: BTreeMap<(TaskKind, NodeId), (TaskId, TaskSpec)> = BTreeMap::new();
  // Leave exclusivity: one admitted leave per incarnation (the node
  // shuts down after it anyway).
  let mut leave_task: Option<TaskId> = None;
  let mut outstanding: usize = 0;
  let mut draining = false;
  loop {
    let event = tokio::select! {
      submission = submissions.recv(), if !draining => LoopEvent::Submission(submission),
      _ = &mut retry_timer, if !draining && !retries.is_empty() => LoopEvent::RetryWake,
      report = reports.recv(), if outstanding > 0 => LoopEvent::Report(report),
      _ = cancel_listener.changed(), if !draining => LoopEvent::Cancel,
    };
    match event {
      LoopEvent::Submission(Some(submission)) => {
        admit(
          &shared,
          &mut counter,
          &mut coalescing,
          &mut leave_task,
          &cancel_watch,
          submission,
          &reports_tx,
          &mut outstanding,
        );
      }
      LoopEvent::Submission(None) => {
        // Every client dropped: run the same stop sequence as an
        // explicit begin_shutdown, then exit with the workers.
        draining = true;
        let _ = cancel.send(true);
      }
      LoopEvent::RetryWake => {
        let now = Instant::now();
        let due_keys: Vec<Instant> = retries
          .range(..=now)
          .map(|(deadline, _)| *deadline)
          .collect();
        for key in due_keys {
          let Some(tickets) = retries.remove(&key) else {
            continue;
          };
          for ticket in tickets {
            spawn_worker(
              &shared,
              &cancel_watch,
              &reports_tx,
              &mut outstanding,
              ticket.id,
              ticket.kind,
              ticket.policy,
              ticket.effect,
              ticket.attempt,
              ticket.last_error,
            );
          }
        }
      }
      LoopEvent::Report(Some(report)) => {
        outstanding -= 1;
        match report {
          WorkerReport::Terminal { id, leave_signal } => {
            coalescing.retain(|_, (in_flight, _)| in_flight != &id);
            // No observation bookkeeping runs here: the lanes pin a
            // task's observations by id, so the terminal publication's
            // observation (already scheduled) is the task's last, and
            // nothing outlives the task on the manager's side.
            //
            // Only a failure before teardown can be retried. Keep the
            // slot through the gap before the supervisor handles shutdown.
            if leave_task.as_ref() == Some(&id)
              && leave_signal.is_none()
              && !shared.operations.planes().network_stopped()
            {
              leave_task = None;
            }
            if let Some(signal) = leave_signal {
              // The channel is capacity-one and a leave is
              // once-per-incarnation, so a refused send only means the
              // supervisor is already shutting down.
              let _ = shared.leave_signal.try_send(signal);
            }
            shared
              .table
              .retain_terminal_history(TASK_TERMINAL_HISTORY, TASK_CONTROLLER_HISTORY);
          }
          WorkerReport::Retry {
            id,
            kind,
            policy,
            effect,
            attempt,
            last_error,
            delay,
          } => {
            // Only cancellable kinds retry; during the drain the wake is
            // dropped and the task stays non-terminal, exactly like a
            // mid-flight cancel.
            if !draining {
              retries
                .entry(Instant::now() + delay)
                .or_default()
                .push(RetryTicket {
                  id,
                  kind,
                  policy,
                  effect,
                  attempt,
                  last_error,
                });
            }
          }
          WorkerReport::Cancelled => {}
        }
      }
      LoopEvent::Report(None) => {
        // Unreachable while outstanding > 0 (each live worker holds a
        // report sender); diagnosed here.
        tracing::error!("task worker report channel closed with workers outstanding");
      }
      LoopEvent::Cancel => {
        draining = true;
        submissions.close();
        retries.clear();
      }
    }
    rearm_retry_timer(&mut retry_timer, &retries);
    if draining && outstanding == 0 {
      break;
    }
  }
}

/// The admission bookkeeping: shutdown gate, spec shape, coalescing,
/// leave exclusivity, the per-class backlog bound, id composition, the
/// `Pending` publication, and the first reconcile spawn. The admission
/// reply always resolves: a dropped reply means the caller went away.
#[allow(clippy::too_many_arguments)]
fn admit(
  shared: &Arc<ManagerShared>, counter: &mut u64,
  coalescing: &mut BTreeMap<(TaskKind, NodeId), (TaskId, TaskSpec)>,
  leave_task: &mut Option<TaskId>, cancel_watch: &watch::Receiver<bool>, submission: Submission,
  reports: &mpsc::UnboundedSender<WorkerReport>, outstanding: &mut usize,
) {
  let Submission {
    spec,
    effect,
    reply,
    from_class,
  } = submission;
  let result = admit_inner(
    shared,
    counter,
    coalescing,
    leave_task,
    cancel_watch,
    &spec,
    effect,
    from_class,
    reports,
    outstanding,
  );
  let _ = reply.send(result);
}

#[allow(clippy::too_many_arguments)]
fn admit_inner(
  shared: &Arc<ManagerShared>, counter: &mut u64,
  coalescing: &mut BTreeMap<(TaskKind, NodeId), (TaskId, TaskSpec)>,
  leave_task: &mut Option<TaskId>, cancel_watch: &watch::Receiver<bool>, spec: &TaskSpec,
  effect: TaskEffect, from_class: Option<SlotClass>, reports: &mpsc::UnboundedSender<WorkerReport>,
  outstanding: &mut usize,
) -> Result<TaskId> {
  if *cancel_watch.borrow() {
    return Err(Error::shutting_down("task admission"));
  }
  let kind = spec.kind().clone();
  // The execution policy rides the kind's registration (the core verbs
  // declare theirs in `register_default`, a caller kind at its own
  // registration). A kind without one cannot be admitted: the public
  // submit refuses unregistered kinds and the node builder always runs
  // `register_default`, so a miss here is an internal invariant.
  let policy = shared
    .extensions()
    .task_reconciler_policy(&kind)
    .ok_or_else(|| Error::internal("task policy"))?;
  // The spec shape is validated against the resolved policy's own
  // coalescing rule: a coalescing kind must carry the payload shape its
  // registration declares, so a new coalescing verb can never ship with
  // a shape check its policy does not name.
  spec.check_shape(&policy)?;
  // The nested-submit refusal: a submission made from inside an effect
  // of the same slot class would await a task of its own bounded
  // channel: the one recursive wait that can self-deadlock on the
  // class's budget, so it is refused typed.
  if from_class == Some(policy.slot_class) {
    return Err(Error::conflict("nested task submit"));
  }
  // Coalescing: kind + subject, accepted only when the whole spec
  // equals the in-flight one. A task's terminal publication (which
  // wakes every `wait`) lands inside its attempt body, before this
  // loop processes the worker's terminal report, so the bookkeeping
  // can still name a task the table already shows terminal. The table
  // is the phase's single truth: a terminal candidate is no longer in
  // flight, and its stale entry is dropped in favor of a fresh
  // admission.
  let in_flight = |id: &TaskId| {
    shared
      .table
      .status(id)
      .is_some_and(|status| !status.phase().is_terminal())
  };
  if let Some(subject) = spec.coalesce_key(&policy) {
    let key = (kind.clone(), subject);
    if let Some((existing, in_flight_spec)) = coalescing.get(&key).cloned() {
      if in_flight(&existing) {
        // A same-subject, same-intent submission joins the in-flight
        // task; a different intent conflicts while it runs.
        if in_flight_spec == *spec {
          return Ok(existing);
        }
        return Err(Error::conflict("task in flight"));
      }
      coalescing.remove(&key);
    }
  }
  // Leave exclusivity: the first admitted leave owns the active-leave
  // signal until its terminal report, so a second leave (concurrent, or
  // a retry inside the window between the first leave's terminal
  // publication and that report) is refused and never replaces the
  // first. Only a failure before network teardown releases the slot.
  if kind == TaskKind::LEAVE && leave_task.is_some() {
    return Err(Error::conflict("leave in progress"));
  }
  // The per-class backlog bound: admission itself is refused once the
  // class holds its budget of non-terminal entries, so slow effects
  // plus a stream of distinct intents can never accumulate unbounded
  // admitted work. The bound is per class: a stalled dial backlog
  // never consumes the local write budget.
  if shared.table.non_terminal_count(policy.slot_class) >= TASK_RECONCILE_BACKLOG {
    return Err(Error::overloaded("task admission"));
  }
  let next = *counter;
  *counter = next
    .checked_add(1)
    .ok_or_else(|| Error::resource_exhausted("task admission"))?;
  let ordinal = TaskOrdinal::new(next);
  let mut attempts = 0;
  let id = loop {
    let id = TaskId::generate(shared.entropy.as_ref())?;
    if shared
      .table
      .insert_pending(&id, ordinal, kind.clone(), policy, shared.clock.now())
    {
      break id;
    }
    attempts += 1;
    if attempts >= 4 {
      return Err(Error::internal("task admission"));
    }
  };
  // The admission transition is an event only: the action hooks first
  // observe at `Running`, because no caller code ever runs on the
  // manager task (the admission is crate-side bookkeeping).
  shared.events().emit(TaskChanged::new(
    id.clone(),
    kind.clone(),
    TaskPhase::Pending,
  ));
  if let Some(subject) = spec.coalesce_key(&policy) {
    coalescing.insert((kind.clone(), subject), (id.clone(), spec.clone()));
  }
  if kind == TaskKind::LEAVE {
    *leave_task = Some(id.clone());
  }
  spawn_worker(
    shared,
    cancel_watch,
    reports,
    outstanding,
    id.clone(),
    kind,
    policy,
    effect,
    1,
    None,
  );
  Ok(id)
}

/// One running reconcile attempt: pure crate code around the
/// caller-supplied effect (which runs as its own spawned task, so a
/// panicking effect aborts that task only).
struct Worker {
  shared: Arc<ManagerShared>,
  reports: mpsc::UnboundedSender<WorkerReport>,
  id: TaskId,
  kind: TaskKind,
  /// The execution policy admission resolved from the kind's
  /// registration: the slot channel this worker draws from and whether
  /// the shutdown drain awaits the effect.
  policy: TaskReconcilePolicy,
  effect: TaskEffect,
  attempt: u32,
  /// The previous attempt's typed error, handed to the effect from the
  /// second attempt on.
  last_error: Option<TaskError>,
  cancel: watch::Receiver<bool>,
}

impl Worker {
  async fn run(self) {
    // The report is the worker's last action: keep a sender clone
    // because the attempt consumes the worker.
    let reports = self.reports.clone();
    let report = self.run_attempt().await;
    let _ = reports.send(report);
  }

  async fn run_attempt(mut self) -> WorkerReport {
    let cancellable = cancellable(&self.policy);
    if cancellable && *self.cancel.borrow() {
      return WorkerReport::Cancelled;
    }
    // The permit gate, drawn from the kind's registered slot channel: a
    // cancellable kind releases its queue slot on shutdown, never waiting
    // out the concurrency bound.
    let slots = self.shared.slots.for_class(self.policy.slot_class);
    let permit = if cancellable {
      tokio::select! {
        biased;
        _ = self.cancel.changed() => return WorkerReport::Cancelled,
        permit = slots.acquire() => permit,
      }
    } else {
      slots.acquire().await
    };
    let _permit = match permit {
      Ok(permit) => permit,
      Err(_) => {
        self.shared.publish_failure(
          &self.id,
          &self.kind,
          Error::internal("task reconcile permit"),
        );
        return WorkerReport::Terminal {
          id: self.id,
          leave_signal: None,
        };
      }
    };
    // Shutdown can land between polling the watch and taking the slot.
    if cancellable && *self.cancel.borrow() {
      return WorkerReport::Cancelled;
    }
    // The leave effect is irreversible. Its decision must outlive both
    // history eviction and a panic after success in the spawned body.
    let leave_signal = (self.kind == TaskKind::LEAVE).then(|| Arc::new(OnceLock::new()));
    // The whole attempt body (the `Running` publication, the effect,
    // and the terminal publication) runs as its own spawned task, so
    // a panic anywhere in it (including inside caller-registered
    // reconciler code) surfaces as the aborted join handled below, and
    // the worker always reports back to the manager. The transition
    // observations (event plus action hooks) do not run here: the event
    // is emitted synchronously on the publication path and the hooks
    // are scheduled on the bounded observation lanes, so the body
    // settles, and the permit releases, without waiting on any
    // observer. The abort-on-drop guard cancels the body when the
    // shutdown cancel wins the select.
    let mut body = AbortOnDrop(tokio::spawn(
      Attempt {
        shared: Arc::clone(&self.shared),
        leave_signal: leave_signal.clone(),
        id: self.id.clone(),
        kind: self.kind.clone(),
        policy: self.policy,
        effect: self.effect.clone(),
        attempt: AttemptContext {
          attempt: self.attempt,
          last_error: self.last_error,
        },
      }
      .run(cancellable.then(|| self.cancel.clone())),
    ));
    let joined = if cancellable {
      tokio::select! {
        joined = &mut body => joined,
        _ = self.cancel.changed() => {
          // Abort the body first (the guard's own semantics), then await
          // the aborted join: the body's resources (any store handles it
          // reached through the shared operation planes) are released
          // before this worker reports, so the shutdown drain never
          // resolves while effect-held state is still live, and aborting
          // before the await means a wedged effect still releases its
          // slot.
          body.0.abort();
          let _ = (&mut body).await;
          return WorkerReport::Cancelled;
        }
      }
    } else {
      body.await
    };
    match joined {
      Ok(AttemptOutcome::Cancelled) => return WorkerReport::Cancelled,
      Ok(AttemptOutcome::Terminal) => {}
      Ok(AttemptOutcome::Retry { delay, last_error }) => {
        return WorkerReport::Retry {
          id: self.id,
          kind: self.kind,
          policy: self.policy,
          effect: self.effect,
          // The wake runs the next attempt: the ticket carries the
          // incremented index, so the budget is spent monotonically and
          // the backoff schedule is keyed on the failed attempt.
          attempt: self.attempt + 1,
          last_error,
          delay,
        };
      }
      Err(join_error) => {
        // The attempt body panicked (or was aborted from outside, which
        // nothing does): the typed internal terminal failure through the
        // task's own publication path.
        let failure = if join_error.is_panic() {
          Error::internal("reconciler panicked")
        } else {
          Error::internal("reconciler cancelled")
        };
        // A provider panic after leave fenced the network must not strand
        // the node running. Never replace a success already recorded.
        if let Some(signal) = &leave_signal
          && self.shared.operations.planes().network_stopped()
        {
          let _ = signal.set(LeaveSignal::Fatal(failure.kind()));
        }
        self.shared.publish_panicked(&self.id, &self.kind, failure);
      }
    }
    WorkerReport::Terminal {
      id: self.id,
      leave_signal: leave_signal.and_then(|signal| signal.get().copied()),
    }
  }
}

/// One attempt body, run as its own spawned task (see
/// [`Worker::run_attempt`]).
enum AttemptOutcome {
  /// Shutdown preceded the body's first poll.
  Cancelled,
  /// The task terminalized.
  Terminal,
  /// The attempt failed retryably; the manager re-arms the delay.
  Retry {
    delay: Duration,
    last_error: Option<TaskError>,
  },
}

struct Attempt {
  shared: Arc<ManagerShared>,
  leave_signal: Option<Arc<OnceLock<LeaveSignal>>>,
  id: TaskId,
  kind: TaskKind,
  policy: TaskReconcilePolicy,
  effect: TaskEffect,
  attempt: AttemptContext,
}

impl Attempt {
  async fn run(self, cancel: Option<watch::Receiver<bool>>) -> AttemptOutcome {
    // This first-poll check is the start boundary: the spawned body may
    // run before the worker can abort it. Draining kinds have no watch.
    if cancel.is_some_and(|stop| *stop.borrow()) {
      return AttemptOutcome::Cancelled;
    }
    if !self
      .shared
      .publish_running(&self.id, &self.kind, self.attempt.attempt)
    {
      // The entry is gone (evicted terminal history) or its lock is
      // poisoned: there is no state left to publish onto.
      return AttemptOutcome::Terminal;
    }
    let attempt = self.attempt.attempt;
    let outcome = self
      .shared
      .table
      .run_in_slot(
        self.policy.slot_class,
        (self.effect)(Arc::clone(&self.shared.operations), self.attempt),
      )
      .await;
    match outcome {
      Ok(EffectOutcome::Done { output, secret }) => {
        if let Some(signal) = self.leave_signal {
          let _ = signal.set(LeaveSignal::Complete);
        }
        self
          .shared
          .publish_success(&self.id, &self.kind, output, secret);
        AttemptOutcome::Terminal
      }
      Ok(EffectOutcome::Retry(error)) => {
        // The explicit re-arm decision: the schedule's budget bounds it,
        // and the carried error rides the next attempt's context. The
        // error's kind is not classified here: the decision itself is
        // the re-arm request.
        let schedule = retry_policy(self.policy.retry_class);
        if attempt < schedule.max_attempts {
          AttemptOutcome::Retry {
            delay: schedule.backoff(attempt),
            last_error: Some(TaskError::from_error(error)),
          }
        } else {
          self.shared.publish_failure(&self.id, &self.kind, error);
          AttemptOutcome::Terminal
        }
      }
      Err(error) => {
        // A returned error is terminal unless the kind's own policy
        // classifies it retryable (the network dials' convergence
        // transients); the extension kinds never retry an `Err`.
        let schedule = retry_policy(self.policy.retry_class);
        if attempt < schedule.max_attempts && self.policy.retry_class.retryable(error.kind()) {
          AttemptOutcome::Retry {
            delay: schedule.backoff(attempt),
            last_error: Some(TaskError::from_error(error)),
          }
        } else {
          self.shared.publish_failure(&self.id, &self.kind, error);
          AttemptOutcome::Terminal
        }
      }
    }
  }
}

#[allow(clippy::too_many_arguments)]
fn spawn_worker(
  shared: &Arc<ManagerShared>, cancel_watch: &watch::Receiver<bool>,
  reports: &mpsc::UnboundedSender<WorkerReport>, outstanding: &mut usize, id: TaskId,
  kind: TaskKind, policy: TaskReconcilePolicy, effect: TaskEffect, attempt: u32,
  last_error: Option<TaskError>,
) {
  *outstanding += 1;
  let worker = Worker {
    shared: Arc::clone(shared),
    reports: reports.clone(),
    id,
    kind,
    policy,
    effect,
    attempt,
    last_error,
    cancel: cancel_watch.clone(),
  };
  tokio::spawn(worker.run());
}

/// Rearms the shared retry timer to the earliest pending deadline (or
/// the far-future idle when the schedule is empty).
fn rearm_retry_timer(timer: &mut Pin<Box<Sleep>>, retries: &BTreeMap<Instant, Vec<RetryTicket>>) {
  match retries.keys().next() {
    Some(deadline) => timer.as_mut().reset(*deadline),
    None => timer.as_mut().reset(Instant::now() + RETRY_TIMER_IDLE),
  }
}

#[cfg(test)]
mod tests {
  use std::{
    collections::VecDeque,
    sync::{
      Arc, Mutex,
      atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
  };

  use tokio::sync::{Notify, mpsc, watch};

  use super::{
    EffectOutcome, TaskClient, TaskEffect, TaskManagerDeps, TaskPayload, TaskSpec,
    spawn_task_manager,
  };
  use crate::{
    ActionHook, BoxFuture, Error, ErrorKind, ExtensionRegistry, MergeView, NodeId, QualifiedTag,
    ReconcileDecision, Result, TaskId, TaskKind, TaskOutput, TaskPhase, TaskTransition,
    identity::testing::SequenceEntropy,
    runtime::{LifecycleSnapshot, RuntimeClient},
    task::Task,
    time::HostWallClock,
  };

  /// Builds real operation handles over a fresh in-memory identity (the
  /// production construction path through the supervisor's test
  /// fixture): the manager tests run the exact production planes.
  /// `extensions` is installed before the
  /// default pass, the same order the node builder applies. Returns the
  /// operation handles plus the registry Arc they carry (one instance
  /// serves both the manager and a node handle built over it).
  async fn test_operations(
    extensions: ExtensionRegistry,
  ) -> (
    Arc<super::super::task_effects::OperationDeps>,
    Arc<ExtensionRegistry>,
  ) {
    let factory = Arc::new(crate::storage::contract::ReferenceFactory::new(
      crate::storage::contract::required_capabilities(),
    ));
    let fixture = crate::runtime::supervisor::test_support::runtime_fixture_over(
      factory as Arc<dyn crate::provider::StorageFactory>,
      crate::NodeConfig::new(),
      move |registry| *registry = extensions,
    )
    .await;
    let operations = fixture.dependencies.operations.expect("operation handles");
    let extensions = Arc::clone(&fixture.dependencies.extensions);
    (operations, extensions)
  }

  async fn deps_with(extensions: ExtensionRegistry) -> TaskManagerDeps {
    // The leave signal's receiver is the supervisor's in production; the
    // manager tests never admit a leave effect that sends it.
    let (leave_signal, _leave_signals) = mpsc::channel(1);
    let (operations, _extensions) = test_operations(extensions).await;
    TaskManagerDeps {
      entropy: Arc::new(SequenceEntropy::default()),
      clock: Arc::new(HostWallClock),
      operations,
      leave_signal,
    }
  }

  async fn deps() -> TaskManagerDeps {
    deps_with(ExtensionRegistry::new()).await
  }

  #[tokio::test]
  async fn leave_report_survives_eviction_and_a_panicking_terminal_event_waker() {
    use std::task::{Context, Wake, Waker};

    // Event delivery wakes subscribers synchronously after publication
    // but before the attempt returns. Force eviction and a panic there.
    struct EvictOnWake(super::TaskTable);
    impl Wake for EvictOnWake {
      fn wake(self: Arc<Self>) {
        self.0.retain_terminal_history(0, 0);
        panic!("scripted late observer panic");
      }
    }

    let (leave_signal, mut signals) = mpsc::channel(1);
    let deps = TaskManagerDeps {
      leave_signal,
      ..deps().await
    };
    let mut events = deps
      .operations
      .events()
      .subscribe::<crate::TaskChanged>(Default::default());
    let (client, _manager) = spawn_task_manager(deps);
    let release = Arc::new(Notify::new());
    let gate = release.clone();
    let id = client
      .submit(
        TaskSpec::new(TaskKind::LEAVE, TaskPayload::None),
        Arc::new(move |_, _| {
          let gate = gate.clone();
          Box::pin(async move {
            gate.notified().await;
            let outcome = crate::LeaveOutcome::new(node('a'), node('b'));
            Ok(EffectOutcome::new(crate::identity::leave::encode_leave(
              &outcome,
            )?))
          })
        }),
      )
      .await
      .expect("admission");
    events.recv().await.expect("pending");
    events.recv().await.expect("running");
    let waker = Waker::from(Arc::new(EvictOnWake(client.observer.table.clone())));
    let mut event = std::pin::pin!(events.recv());
    assert!(
      event
        .as_mut()
        .poll(&mut Context::from_waker(&waker))
        .is_pending()
    );
    release.notify_one();
    assert_eq!(
      tokio::time::timeout(Duration::from_secs(5), signals.recv())
        .await
        .expect("leave signal"),
      Some(super::LeaveSignal::Complete)
    );
    assert!(client.observer.table.view(&id).is_none());
  }

  /// An action hook that panics only on the terminal success transition.
  #[derive(Debug)]
  struct PanicOnSucceededHook;

  impl ActionHook for PanicOnSucceededHook {
    fn on_transition<'a>(&'a self, transition: &'a TaskTransition) -> BoxFuture<'a, Result<()>> {
      Box::pin(async move {
        assert_ne!(transition.to(), TaskPhase::Succeeded, "scripted hook panic");
        Ok(())
      })
    }
  }

  #[tokio::test]
  async fn a_leave_that_succeeded_still_signals_the_shutdown_when_a_late_hook_panics() {
    let mut extensions = ExtensionRegistry::new();
    extensions
      .register_action_hook(
        QualifiedTag::parse("example.com/hooks/late-boom").expect("tag"),
        Arc::new(PanicOnSucceededHook),
      )
      .expect("registration");
    let (leave_signal, mut leave_signals) = mpsc::channel(1);
    let (operations, _extensions) = test_operations(extensions).await;
    let deps = TaskManagerDeps {
      entropy: Arc::new(SequenceEntropy::default()),
      clock: Arc::new(HostWallClock),
      operations,
      leave_signal,
    };
    let (client, _manager) = spawn_task_manager(deps);
    let id = client
      .submit(
        TaskSpec::new(TaskKind::LEAVE, TaskPayload::None),
        ok_effect(
          crate::identity::leave::encode_leave(&crate::LeaveOutcome::new(node('a'), node('b')))
            .expect("leave output"),
        ),
      )
      .await
      .expect("admission");
    // The leave effect succeeded and published `Succeeded`; the hook
    // panicking while observing that terminal transition is contained
    // in the observation task and never rides the attempt body. The
    // successful report drives the active-leave signal.
    handle::<crate::LeaveOutcome>(&client, &id, TaskKind::LEAVE)
      .wait()
      .await
      .expect("the terminal success stands");
    assert_eq!(
      tokio::time::timeout(Duration::from_secs(5), leave_signals.recv())
        .await
        .expect("the leave signal fires"),
      Some(super::super::lifecycle::LeaveSignal::Complete)
    );
  }

  /// An action hook that never settles while holding a guard whose
  /// drop flips `alive` false: the test can observe exactly when the
  /// wedged observation's state is released.
  #[derive(Debug)]
  struct GuardedWedgingHook {
    started: tokio::sync::Notify,
    release: Mutex<std::sync::mpsc::Receiver<()>>,
    alive: Arc<AtomicBool>,
  }

  impl ActionHook for GuardedWedgingHook {
    fn on_transition<'a>(&'a self, _transition: &'a TaskTransition) -> BoxFuture<'a, Result<()>> {
      let alive = Arc::clone(&self.alive);
      Box::pin(async move {
        struct Held(Arc<AtomicBool>);
        impl Drop for Held {
          fn drop(&mut self) {
            self.0.store(false, Ordering::SeqCst);
          }
        }
        let _held = Held(alive);
        // Cancellation cannot interrupt an in-progress poll. Keep this
        // one running across shutdown until the test releases it.
        self.started.notify_one();
        tokio::task::block_in_place(|| {
          self
            .release
            .lock()
            .unwrap()
            .recv_timeout(Duration::from_secs(5))
            .unwrap()
        });
        let () = std::future::pending().await;
        Ok(())
      })
    }
  }

  /// The shutdown contract: the bounded observation lanes are the
  /// manager's own state. Its drain must cancel and join the runner
  /// even if an observation never settles.
  #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
  async fn a_wedged_action_hook_is_cancelled_at_shutdown() {
    let (release, receiver) = std::sync::mpsc::channel();
    let alive = Arc::new(AtomicBool::new(true));
    let hook = Arc::new(GuardedWedgingHook {
      started: tokio::sync::Notify::new(),
      release: Mutex::new(receiver),
      alive: Arc::clone(&alive),
    });
    let mut extensions = ExtensionRegistry::new();
    extensions
      .register_action_hook(
        QualifiedTag::parse("example.com/hooks/wedged-guard").expect("tag"),
        hook.clone(),
      )
      .expect("registration");
    let (client, manager) = spawn_task_manager(deps_with(extensions).await);
    let id = client
      .submit(
        TaskSpec::new(TaskKind::SYNC_ROUND, TaskPayload::None),
        ok_effect(unit_output()),
      )
      .await
      .expect("admission");
    handle::<()>(&client, &id, TaskKind::SYNC_ROUND)
      .wait()
      .await
      .expect("the wedged hook never delays the task");
    // The wedged observation must actually be running (parking a
    // lane's runner) before the shutdown is worth anything.
    tokio::time::timeout(Duration::from_secs(5), hook.started.notified())
      .await
      .unwrap();
    manager.begin_shutdown();
    let mut drain = std::pin::pin!(manager.drain());
    assert!(
      tokio::time::timeout(Duration::from_millis(100), &mut drain)
        .await
        .is_err()
    );
    assert!(alive.load(Ordering::SeqCst));
    release.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(5), drain)
      .await
      .expect("the drain must complete despite the wedged observer");
    // The drain resolves and, with it, the wedged observation is
    // cancelled: its held state is dropped, so it cannot outlive the
    // incarnation.
    assert!(
      !alive.load(Ordering::SeqCst),
      "the wedged observation outlived the incarnation"
    );
  }

  /// An action hook that is slow exactly on the `Running` transition
  /// and instant on the terminal one, recording what it observed.
  #[derive(Debug)]
  struct SlowOnRunningHook {
    calls: Arc<Mutex<Vec<(TaskId, TaskPhase)>>>,
  }

  impl ActionHook for SlowOnRunningHook {
    fn on_transition<'a>(&'a self, transition: &'a TaskTransition) -> BoxFuture<'a, Result<()>> {
      let calls = Arc::clone(&self.calls);
      let id = transition.id().clone();
      let to = transition.to();
      let slow = to == TaskPhase::Running;
      Box::pin(async move {
        if slow {
          tokio::time::sleep(Duration::from_millis(50)).await;
        }
        calls.lock().expect("hook calls").push((id, to));
        Ok(())
      })
    }
  }

  /// The ordering contract on the lane design: one task's
  /// observations are pinned to one lane's FIFO, so a slow `Running`
  /// observation is always followed, never overtaken, by the task's
  /// own terminal observation. Per-observation lane choice would let
  /// the instant terminal observation overtake the slow one; predecessor
  /// chains preserve order but accumulate unbounded
  /// detached work behind a wedged hook.
  #[tokio::test]
  async fn one_tasks_transition_observations_stay_in_order_on_their_lane() {
    let calls = Arc::new(Mutex::new(Vec::new()));
    let mut extensions = ExtensionRegistry::new();
    extensions
      .register_action_hook(
        QualifiedTag::parse("example.com/hooks/slow-running").expect("tag"),
        Arc::new(SlowOnRunningHook {
          calls: Arc::clone(&calls),
        }),
      )
      .expect("registration");
    let (client, _manager) = spawn_task_manager(deps_with(extensions).await);
    let count = 8;
    let mut ids = Vec::with_capacity(count);
    for _ in 0..count {
      let id = client
        .submit(
          TaskSpec::new(TaskKind::SYNC_ROUND, TaskPayload::None),
          ok_effect(unit_output()),
        )
        .await
        .expect("admission");
      handle::<()>(&client, &id, TaskKind::SYNC_ROUND)
        .wait()
        .await
        .expect("terminal");
      ids.push(id);
    }
    // Every task contributes exactly two observations (`Running`, then
    // `Succeeded`; `Pending` is an event only).
    let expected = count * 2;
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    loop {
      let recorded = calls.lock().expect("hook calls").len();
      if recorded == expected {
        break;
      }
      assert!(
        std::time::Instant::now() < deadline,
        "the observations never completed: {recorded} of {expected}"
      );
      tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let recorded = calls.lock().expect("hook calls").clone();
    for id in &ids {
      let phases: Vec<TaskPhase> = recorded
        .iter()
        .filter(|(observed, _)| observed == id)
        .map(|(_, phase)| *phase)
        .collect();
      assert_eq!(
        phases,
        vec![TaskPhase::Running, TaskPhase::Succeeded],
        "task {id} observed out of transition order"
      );
    }
  }

  /// The extension-reconciler contract: an extension reconciler is the one
  /// effect class that routinely awaits other admitted tasks through its
  /// public handle. A two-channel split (local plus extension) would
  /// draw from the local channel, so with one local slot already held it
  /// would take the last remaining slot and its child write could never
  /// start: the workflow would deadlock on the very capacity its own
  /// child needed. The extension channel breaks the cycle: the workflow
  /// draws its own class, and the child takes the local slot the workflow
  /// no longer occupies.
  #[tokio::test]
  async fn an_extension_workflow_never_occupies_the_local_channel_its_children_need() {
    // The workflow kind needs a registration so admission resolves its
    // extension policy; the test drives the effect directly, so the
    // registered reconciler never runs.
    let kind_tag = QualifiedTag::parse("example.com/tasks/v1/child-write").expect("tag");
    let mut extensions = ExtensionRegistry::new();
    extensions
      .register_task_reconciler(kind_tag.clone(), RecordingReconciler::new(Vec::new()))
      .expect("registration");
    let (client, _manager) = spawn_task_manager(deps_with(extensions).await);
    // One wedged core local task pins one of the local channel's two
    // default slots: exactly one slot remains for the workflow's child.
    let wedged = client
      .submit(
        TaskSpec::new(TaskKind::SYNC_ROUND, TaskPayload::None),
        wedged_effect(),
      )
      .await
      .expect("admission");
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while !client
      .observer
      .table
      .status(&wedged)
      .is_some_and(|status| status.phase() == TaskPhase::Running)
    {
      assert!(
        std::time::Instant::now() < deadline,
        "the wedged local task never started"
      );
      tokio::time::sleep(Duration::from_millis(5)).await;
    }
    // The extension effect submits a core local child through the same
    // manager and awaits its terminal phase: under the shared local
    // class the workflow itself held the last local slot, so this
    // await never resolved.
    let workflow_client = client.clone();
    let effect: TaskEffect = Arc::new(move |_deps, _attempt| {
      let client = workflow_client.clone();
      Box::pin(async move {
        let child = client
          .submit(
            TaskSpec::new(TaskKind::SYNC_ROUND, TaskPayload::None),
            ok_effect(unit_output()),
          )
          .await?;
        Task::<()>::from_parts(child, TaskKind::SYNC_ROUND, client.observer.clone())
          .wait()
          .await?;
        Ok(EffectOutcome::new(custom_output()))
      })
    });
    let kind = TaskKind::from(kind_tag);
    let id = client
      .submit(TaskSpec::new(kind.clone(), TaskPayload::None), effect)
      .await
      .expect("admission");
    tokio::time::timeout(
      Duration::from_secs(5),
      handle::<()>(&client, &id, kind).wait(),
    )
    .await
    .expect("the extension workflow must not deadlock on the local channel")
    .expect("terminal");
  }

  /// The admission-bounding contract: a manager that admits unboundedly
  /// (the submission channel bounding only in-flight messages, with each
  /// admission inserting a `Pending` entry and spawning a worker before
  /// that worker ever draws an execution slot) lets a slow effect plus a
  /// stream of distinct intents accumulate non-terminal work without
  /// bound. The per-class backlog bound refuses typed once a class
  /// holds its budget, and the budgets are isolated: a saturated local
  /// backlog never consumes the network budget.
  #[tokio::test]
  async fn the_non_terminal_backlog_is_bounded_per_class_with_typed_overload() {
    let (client, _manager) = spawn_task_manager(deps().await);
    // Distinct-intent wedged local tasks fill the local backlog: the
    // two default local slots wedge and the rest wait as non-terminal
    // `Pending` entries.
    for _ in 0..super::TASK_RECONCILE_BACKLOG {
      client
        .submit(
          TaskSpec::new(TaskKind::SYNC_ROUND, TaskPayload::None),
          wedged_effect(),
        )
        .await
        .expect("admission below the bound");
    }
    let refused = client
      .submit(
        TaskSpec::new(TaskKind::SYNC_ROUND, TaskPayload::None),
        wedged_effect(),
      )
      .await
      .expect_err("the local backlog is full");
    assert_eq!(refused.kind(), ErrorKind::Overloaded);
    assert_eq!(refused.context(), "task admission");
    // The class's non-terminal count sits exactly at the bound (the
    // memory-related count is capped), and the sibling classes carry
    // their own budgets.
    assert_eq!(
      client
        .observer
        .table
        .non_terminal_count(super::SlotClass::Local),
      super::TASK_RECONCILE_BACKLOG
    );
    assert_eq!(
      client
        .observer
        .table
        .non_terminal_count(super::SlotClass::Extension),
      0
    );
    // The network budget is separate: a dial still admits and runs to
    // its terminal phase while the local backlog is saturated.
    let dial = client
      .submit(
        TaskSpec::new(TaskKind::MERGE, TaskPayload::None),
        ok_effect(crate::identity::merge::encode_join(&merge_view()).expect("merge output")),
      )
      .await
      .expect("the network backlog is a separate budget");
    handle::<MergeView>(&client, &dial, TaskKind::MERGE)
      .wait()
      .await
      .expect("dial terminal");
  }

  /// The mirror isolation of the backlog budgets: a saturated network
  /// backlog (a stalled effect plane of wedged dials) refuses further
  /// dials typed but never blocks the core local writes.
  #[tokio::test]
  async fn a_saturated_network_backlog_never_blocks_local_admission() {
    let (client, _manager) = spawn_task_manager(deps().await);
    for _ in 0..super::TASK_RECONCILE_BACKLOG {
      client
        .submit(
          TaskSpec::new(TaskKind::MERGE, TaskPayload::None),
          wedged_effect(),
        )
        .await
        .expect("admission below the bound");
    }
    let refused = client
      .submit(
        TaskSpec::new(TaskKind::MERGE, TaskPayload::None),
        wedged_effect(),
      )
      .await
      .expect_err("the network backlog is full");
    assert_eq!(refused.kind(), ErrorKind::Overloaded);
    // A core local write still admits and completes: one class's
    // saturated backlog budget never consumes another's.
    let local = client
      .submit(
        TaskSpec::new(TaskKind::SYNC_ROUND, TaskPayload::None),
        ok_effect(unit_output()),
      )
      .await
      .expect("local admission");
    handle::<()>(&client, &local, TaskKind::SYNC_ROUND)
      .wait()
      .await
      .expect("local terminal");
  }

  fn node(suffix: char) -> NodeId {
    NodeId::parse(&format!("node-00000000000000000000{suffix}")).expect("node id")
  }

  fn merge_view() -> MergeView {
    MergeView::new(node('a'), node('b'))
  }

  fn handle<T: crate::task::TaskResult>(
    client: &TaskClient, id: &TaskId, kind: TaskKind,
  ) -> Task<T> {
    Task::from_parts(id.clone(), kind, client.observer.clone())
  }

  /// An effect that always succeeds with one output.
  fn ok_effect(output: TaskOutput) -> TaskEffect {
    Arc::new(move |_deps, _attempt| {
      let output = output.clone();
      Box::pin(async move { Ok(EffectOutcome::new(output)) })
    })
  }

  /// One unit kind's success payload: the kind's canonical empty result.
  fn unit_output() -> TaskOutput {
    crate::task::encode_unit().expect("unit output")
  }

  /// One caller-defined kind's success payload: the reconciler's own
  /// bytes, which the crate never encodes.
  fn custom_output() -> TaskOutput {
    TaskOutput::new(Arc::from([]))
  }

  /// An effect that never settles (a wedged effect under test).
  fn wedged_effect() -> TaskEffect {
    Arc::new(|_deps, _attempt| Box::pin(std::future::pending()))
  }

  /// A scripted effect: one queued step per attempt (the last step
  /// repeats for attempts past the script), recording every attempt
  /// number it was invoked with.
  enum Step {
    Ok(TaskOutput),
    Fail(ErrorKind, &'static str),
  }

  struct Scripted {
    steps: Mutex<VecDeque<Step>>,
    attempts: Mutex<Vec<u32>>,
  }

  impl Scripted {
    fn new(steps: Vec<Step>) -> Arc<Self> {
      Arc::new(Self {
        steps: Mutex::new(steps.into()),
        attempts: Mutex::new(Vec::new()),
      })
    }

    fn effect(self: &Arc<Self>) -> TaskEffect {
      let scripted = Arc::clone(self);
      Arc::new(move |_deps, context| {
        let scripted = Arc::clone(&scripted);
        Box::pin(async move {
          scripted
            .attempts
            .lock()
            .expect("attempts")
            .push(context.attempt);
          let mut steps = scripted.steps.lock().expect("steps");
          let step = match steps.len() {
            0 => Step::Ok(unit_output()),
            1 => match &steps[0] {
              Step::Ok(output) => Step::Ok(output.clone()),
              Step::Fail(kind, context) => Step::Fail(*kind, context),
            },
            _ => steps.pop_front().expect("scripted step"),
          };
          match step {
            Step::Ok(output) => Ok(EffectOutcome::new(output)),
            Step::Fail(kind, context) => Err(Error::from_parts(kind, context)),
          }
        })
      })
    }

    fn attempts(&self) -> Vec<u32> {
      self.attempts.lock().expect("attempts").clone()
    }
  }

  #[tokio::test]
  async fn terminal_dial_failures_never_retry() {
    let (client, _manager) = spawn_task_manager(deps().await);
    let scripted = Scripted::new(vec![Step::Fail(
      ErrorKind::AuthenticationFailed,
      "member handshake",
    )]);
    let id = client
      .submit(
        TaskSpec::new(TaskKind::MERGE, TaskPayload::None),
        scripted.effect(),
      )
      .await
      .expect("admission");
    let error = handle::<MergeView>(&client, &id, TaskKind::MERGE)
      .wait()
      .await
      .expect_err("terminal dial contract");
    assert_eq!(error.kind(), ErrorKind::AuthenticationFailed);
    let status = handle::<MergeView>(&client, &id, TaskKind::MERGE)
      .status()
      .expect("live task status");
    assert_eq!(status.attempts(), 1);
    assert_eq!(scripted.attempts(), vec![1]);
  }

  #[tokio::test]
  async fn once_kinds_never_retry() {
    let (client, _manager) = spawn_task_manager(deps().await);
    let scripted = Scripted::new(vec![Step::Fail(ErrorKind::NotFound, "anything")]);
    let id = client
      .submit(
        TaskSpec::new(TaskKind::SYNC_ROUND, TaskPayload::None),
        scripted.effect(),
      )
      .await
      .expect("admission");
    let error = handle::<()>(&client, &id, TaskKind::SYNC_ROUND)
      .wait()
      .await
      .expect_err("once policy");
    assert_eq!(error.kind(), ErrorKind::NotFound);
    assert_eq!(scripted.attempts(), vec![1]);
  }

  #[tokio::test]
  async fn final_cas_conflicts_terminalize_after_one_attempt() {
    let (client, _manager) = spawn_task_manager(deps().await);
    // The resource effects return a lost CAS (the caller's expected
    // version no longer matches the register) as a final Conflict: the
    // bounded register-race retry lives inside the effect
    // (`with_commit_race_retry`), so the manager never re-runs it.
    let scripted = Scripted::new(vec![Step::Fail(ErrorKind::Conflict, "resource version")]);
    let id = client
      .submit(
        TaskSpec::new(TaskKind::PUT_RESOURCE, TaskPayload::None),
        scripted.effect(),
      )
      .await
      .expect("admission");
    let error = handle::<crate::ResourceMutationView>(&client, &id, TaskKind::PUT_RESOURCE)
      .wait()
      .await
      .expect_err("final CAS conflict");
    assert_eq!(error.kind(), ErrorKind::Conflict);
    assert_eq!(error.context(), "resource version");
    let status = handle::<crate::ResourceMutationView>(&client, &id, TaskKind::PUT_RESOURCE)
      .status()
      .expect("live task status");
    assert_eq!(status.attempts(), 1, "never retried at the manager level");
    assert_eq!(scripted.attempts(), vec![1]);
  }

  #[tokio::test]
  async fn remove_coalesces_only_for_the_same_peer() {
    let (client, _manager) = spawn_task_manager(deps().await);
    let remove = |peer| TaskSpec::new(TaskKind::REMOVE, TaskPayload::Peer(peer));
    let spec = remove(node('p'));
    // The first effect terminalizes only when released, so the join's
    // in-flight window is deterministic.
    let release = Arc::new(Notify::new());
    let gate = release.clone();
    let first = client
      .submit(
        spec.clone(),
        Arc::new(move |_deps, _attempt| {
          let gate = gate.clone();
          Box::pin(async move {
            gate.notified().await;
            Ok(EffectOutcome::new(unit_output()))
          })
        }),
      )
      .await
      .expect("admission");
    let joined = client
      .submit(spec, wedged_effect())
      .await
      .expect("coalesced admission");
    assert_eq!(first, joined);
    let other = client
      .submit(remove(node('q')), ok_effect(unit_output()))
      .await
      .expect("different peer admitted independently");
    assert_ne!(first, other);

    release.notify_one();
    handle::<()>(&client, &joined, TaskKind::REMOVE)
      .wait()
      .await
      .expect("the joined retry resolves the first task's terminal");
  }

  #[tokio::test]
  async fn leave_is_exclusive_while_in_flight() {
    let (client, _manager) = spawn_task_manager(deps().await);
    // A gated leave: terminalizes only when released, so the exclusivity
    // window is deterministic. `Notify::notify_one` stores its permit, so
    // the release is not lost to a gate that has not subscribed yet.
    let release = Arc::new(Notify::new());
    let gate = release.clone();
    let first = client
      .submit(
        TaskSpec::new(TaskKind::LEAVE, TaskPayload::None),
        Arc::new(move |_deps, _attempt| {
          let gate = gate.clone();
          Box::pin(async move {
            gate.notified().await;
            Err(Error::from_parts(
              ErrorKind::NotReady,
              "scripted leave failure",
            ))
          })
        }),
      )
      .await
      .expect("admission");
    let conflict = client
      .submit(
        TaskSpec::new(TaskKind::LEAVE, TaskPayload::None),
        wedged_effect(),
      )
      .await
      .expect_err("leave exclusivity");
    assert_eq!(conflict.kind(), ErrorKind::Conflict);
    assert_eq!(conflict.context(), "leave in progress");
    // Release the gated leave to its typed failure (the `ONCE` policy
    // never retries it): the exclusivity slot clears with the manager's
    // terminal report (not with the table's terminal publication, which
    // lands inside the attempt body), so the re-issue is admitted once
    // that report landed. A successful leave shuts the node down, so only
    // the failed leave has a re-issue path at all.
    release.notify_one();
    handle::<crate::LeaveOutcome>(&client, &first, TaskKind::LEAVE)
      .wait()
      .await
      .expect_err("scripted leave failure");
    let reissued = tokio::time::timeout(Duration::from_secs(5), async {
      loop {
        match client
          .submit(
            TaskSpec::new(TaskKind::LEAVE, TaskPayload::None),
            wedged_effect(),
          )
          .await
        {
          Ok(id) => return id,
          Err(error) => {
            assert_eq!(error.kind(), ErrorKind::Conflict);
            tokio::time::sleep(Duration::from_millis(5)).await;
          }
        }
      }
    })
    .await
    .expect("the exclusivity slot clears with the terminal report");
    assert_ne!(first, reissued);
  }

  /// A second leave admitted in the window before the first leave's
  /// terminal report is refused, so the first leave's own success still
  /// reaches the supervisor's active-leave signal.
  #[tokio::test]
  async fn a_second_leave_before_the_first_terminal_report_is_refused_and_the_first_still_signals()
  {
    let (leave_signal, mut leave_signals) = mpsc::channel(1);
    let (operations, _extensions) = test_operations(ExtensionRegistry::new()).await;
    let deps = TaskManagerDeps {
      entropy: Arc::new(SequenceEntropy::default()),
      clock: Arc::new(HostWallClock),
      operations,
      leave_signal,
    };
    let (client, _manager) = spawn_task_manager(deps);
    // A gated leave: it holds the exclusivity slot until released, so the
    // window before its terminal report is deterministic.
    let release = Arc::new(Notify::new());
    let gate = release.clone();
    let first = client
      .submit(
        TaskSpec::new(TaskKind::LEAVE, TaskPayload::None),
        Arc::new(move |_deps, _attempt| {
          let gate = gate.clone();
          Box::pin(async move {
            gate.notified().await;
            Ok(EffectOutcome::new(
              crate::identity::leave::encode_leave(&crate::LeaveOutcome::new(node('a'), node('b')))
                .expect("leave output"),
            ))
          })
        }),
      )
      .await
      .expect("admission");
    let refused = client
      .submit(
        TaskSpec::new(TaskKind::LEAVE, TaskPayload::None),
        wedged_effect(),
      )
      .await
      .expect_err("a second leave is refused while one is in flight");
    assert_eq!(refused.kind(), ErrorKind::Conflict);
    assert_eq!(refused.context(), "leave in progress");
    // The first leave's success still signals the active-leave shutdown:
    // the signal belongs to its completion report, never the slot's id.
    release.notify_one();
    handle::<crate::LeaveOutcome>(&client, &first, TaskKind::LEAVE)
      .wait()
      .await
      .expect("the first leave succeeds");
    assert_eq!(
      tokio::time::timeout(Duration::from_secs(5), leave_signals.recv())
        .await
        .expect("the leave signal fires"),
      Some(super::super::lifecycle::LeaveSignal::Complete)
    );
    let refused = client
      .submit(
        TaskSpec::new(TaskKind::LEAVE, TaskPayload::None),
        wedged_effect(),
      )
      .await
      .expect_err("a completed leave still owns the slot until shutdown");
    assert_eq!(refused.kind(), ErrorKind::Conflict);
  }

  async fn pending_worker() -> (
    super::Worker,
    watch::Sender<bool>,
    Arc<Scripted>,
    super::ObservationLanes,
  ) {
    let deps = deps().await;
    let observations = super::ObservationLanes::new();
    let shared = Arc::new(super::ManagerShared {
      table: super::TaskTable::new(),
      entropy: deps.entropy,
      clock: deps.clock,
      operations: deps.operations,
      leave_signal: deps.leave_signal,
      slots: super::ReconcileChannels::new(1, 1, 1, 1),
      observations: observations.scheduler(),
    });
    let kind = TaskKind::SYNC_ROUND;
    let policy = shared
      .extensions()
      .task_reconciler_policy(&kind)
      .expect("policy");
    let id = TaskId::generate(shared.entropy.as_ref()).expect("id");
    assert!(shared.table.insert_pending(
      &id,
      super::TaskOrdinal::new(0),
      kind.clone(),
      policy,
      shared.clock.now(),
    ));
    let (stop, cancel) = watch::channel(false);
    let scripted = Scripted::new(vec![]);
    let worker = super::Worker {
      shared,
      reports: mpsc::unbounded_channel().0,
      id,
      kind,
      policy,
      effect: scripted.effect(),
      attempt: 1,
      last_error: None,
      cancel,
    };
    (worker, stop, scripted, observations)
  }

  #[tokio::test]
  async fn shutdown_beats_a_simultaneously_available_permit() {
    use std::task::{Context, Poll, Waker};

    let (worker, stop, _, observations) = pending_worker().await;
    let slots = worker.shared.slots.local.clone();
    let permit = slots.acquire().await.expect("only slot");
    let mut run = std::pin::pin!(worker.run_attempt());
    let mut cx = Context::from_waker(Waker::noop());
    assert!(run.as_mut().poll(&mut cx).is_pending());
    stop.send(true).expect("shutdown");
    drop(permit);
    // Spawning even an immediately aborted body would require a join.
    assert!(matches!(
      run.as_mut().poll(&mut cx),
      Poll::Ready(super::WorkerReport::Cancelled)
    ));
    observations.shutdown().await;
  }

  struct WorkerWake(mpsc::UnboundedSender<()>);
  impl std::task::Wake for WorkerWake {
    fn wake(self: Arc<Self>) {
      let _ = self.0.send(());
    }
  }

  #[tokio::test]
  async fn shutdown_before_the_first_body_poll_keeps_a_queued_attempt_pending() {
    use std::task::{Context, Waker};

    let (worker, stop, scripted, observations) = pending_worker().await;
    let table = worker.shared.table.clone();
    let id = worker.id.clone();
    let slots = worker.shared.slots.local.clone();
    let permit = slots.acquire().await.expect("only slot");
    let mut run = std::pin::pin!(worker.run_attempt());
    let mut cx = Context::from_waker(Waker::noop());
    assert!(run.as_mut().poll(&mut cx).is_pending());
    drop(permit);
    // On this current-thread runtime, the worker spawns the body but it
    // cannot be polled until the test yields. Park the worker until the
    // join wakes it so abort cannot mask a late start.
    let (wake, mut wakes) = mpsc::unbounded_channel();
    let waker = Waker::from(Arc::new(WorkerWake(wake)));
    let mut cx = Context::from_waker(&waker);
    assert!(run.as_mut().poll(&mut cx).is_pending());
    stop.send(true).expect("shutdown");
    wakes.try_recv().expect("cancel wake");
    tokio::time::timeout(Duration::from_secs(5), wakes.recv())
      .await
      .expect("body join wake")
      .expect("worker wake");
    let report = run.await;
    let phase = table.status(&id).expect("status").phase();
    assert_eq!((phase, scripted.attempts()), (TaskPhase::Pending, vec![]));
    assert!(matches!(report, super::WorkerReport::Cancelled));
    observations.shutdown().await;
  }

  #[tokio::test]
  async fn shutdown_cancels_cancellable_kinds_and_awaits_the_journaled_ones() {
    let (client, manager) = spawn_task_manager(deps().await);
    // Hold both local slots. The wedged effect owns the sender until
    // its future is dropped, independently of the task's public status.
    let (started, mut running) = mpsc::unbounded_channel();
    let wedged = client
      .submit(
        TaskSpec::new(TaskKind::SYNC_ROUND, TaskPayload::None),
        Arc::new(move |_, _| {
          let started = started.clone();
          Box::pin(async move {
            let (_held, dropped) = tokio::sync::oneshot::channel::<()>();
            started.send(dropped).expect("started");
            std::future::pending().await
          })
        }),
      )
      .await
      .expect("admission");
    // A journaled kind whose effect completes only when released.
    let release = Arc::new(Notify::new());
    let gate = release.clone();
    let ready = Arc::new(Notify::new());
    let started = ready.clone();
    let journaled_effect: TaskEffect = Arc::new(move |_deps, _attempt| {
      let gate = gate.clone();
      let started = started.clone();
      Box::pin(async move {
        started.notify_one();
        gate.notified().await;
        Ok(EffectOutcome::new(unit_output()))
      })
    });
    let journaled = client
      .submit(
        TaskSpec::new(TaskKind::RESOLVE_FROZEN_JOURNAL, TaskPayload::None),
        journaled_effect,
      )
      .await
      .expect("admission");

    let (_, dropped) = tokio::time::timeout(Duration::from_secs(5), async {
      tokio::join!(ready.notified(), running.recv())
    })
    .await
    .expect("both local slots occupied");
    let mut dropped = dropped.expect("wedged effect started");
    let queued = client
      .submit(
        TaskSpec::new(TaskKind::SYNC_ROUND, TaskPayload::None),
        ok_effect(unit_output()),
      )
      .await
      .expect("queued admission");
    let mut waits =
      [&wedged, &queued].map(|id| Box::pin(handle::<()>(&client, id, TaskKind::SYNC_ROUND).wait()));
    let wakes = waits.each_mut().map(|wait| {
      let (tx, rx) = mpsc::unbounded_channel();
      let waker = std::task::Waker::from(Arc::new(WorkerWake(tx)));
      assert!(
        wait
          .as_mut()
          .poll(&mut std::task::Context::from_waker(&waker))
          .is_pending()
      );
      rx
    });
    manager.begin_shutdown();
    for (wait, mut wake) in waits.into_iter().zip(wakes) {
      tokio::time::timeout(Duration::from_secs(5), wake.recv())
        .await
        .expect("shutdown wake")
        .expect("waiter notified");
      let error = tokio::time::timeout(Duration::from_secs(5), wait)
        .await
        .expect("shutdown wakes waiters")
        .expect_err("cancelled");
      assert_eq!(error.kind(), ErrorKind::ShuttingDown);
    }
    assert_eq!(
      handle::<()>(&client, &wedged, TaskKind::SYNC_ROUND)
        .status()
        .expect("live task status")
        .phase(),
      TaskPhase::Running
    );

    // The drain does not complete until the journaled kind settles.
    let (drained, drained_rx) = tokio::sync::oneshot::channel::<()>();
    let drain = tokio::spawn(async move {
      manager.drain().await;
      let _ = drained.send(());
    });
    tokio::time::timeout(Duration::from_millis(50), drained_rx)
      .await
      .expect_err("the drain must wait for the journaled kind");
    release.notify_waiters();
    handle::<()>(&client, &journaled, TaskKind::RESOLVE_FROZEN_JOURNAL)
      .wait()
      .await
      .expect("journaled terminal");
    tokio::time::timeout(Duration::from_secs(5), drain)
      .await
      .expect("drain completes")
      .expect("drain join");
    assert_eq!(
      dropped.try_recv(),
      Err(tokio::sync::oneshot::error::TryRecvError::Closed)
    );
    let status = client.observer.table.status(&queued).expect("queued");
    assert_eq!(status.phase(), TaskPhase::Pending);
  }

  #[tokio::test]
  async fn the_local_slot_channel_bounds_simultaneous_effects() {
    let (client, _manager) = spawn_task_manager(deps().await);
    let live = Arc::new(AtomicUsize::new(0));
    let peak = Arc::new(AtomicUsize::new(0));
    let mut ids = Vec::new();
    for index in 0..8 {
      let live = live.clone();
      let peak = peak.clone();
      let effect: TaskEffect = Arc::new(move |_deps, _attempt| {
        let live = live.clone();
        let peak = peak.clone();
        Box::pin(async move {
          let now = live.fetch_add(1, Ordering::SeqCst) + 1;
          peak.fetch_max(now, Ordering::SeqCst);
          tokio::time::sleep(Duration::from_millis(20)).await;
          live.fetch_sub(1, Ordering::SeqCst);
          Ok(EffectOutcome::new(unit_output()))
        })
      });
      let id = client
        .submit(
          TaskSpec::new(TaskKind::SYNC_ROUND, TaskPayload::None),
          effect,
        )
        .await
        .expect("admission");
      ids.push((id, index));
    }
    for (id, _index) in ids {
      handle::<()>(&client, &id, TaskKind::SYNC_ROUND)
        .wait()
        .await
        .expect("terminal");
      let status = handle::<()>(&client, &id, TaskKind::SYNC_ROUND)
        .status()
        .expect("live task status");
      assert_eq!(status.phase(), TaskPhase::Succeeded);
    }
    // SyncRound draws from the local channel, whose default budget is
    // two permits (the network dials own the other channel).
    assert!(
      peak.load(Ordering::SeqCst) <= 2,
      "peak simultaneous local effects: {}",
      peak.load(Ordering::SeqCst)
    );
  }

  #[tokio::test]
  async fn dropping_every_client_stops_the_manager() {
    let (client, manager) = spawn_task_manager(deps().await);
    let wedged = client
      .submit(
        TaskSpec::new(TaskKind::SYNC_ROUND, TaskPayload::None),
        wedged_effect(),
      )
      .await
      .expect("admission");
    let observer = client.observer.clone();
    drop(client);
    // The dropped-client path runs the same stop sequence: the cancel
    // watch fires, the cancellable wedged task releases (staying
    // non-terminal), and the manager exits.
    let mut stopped = observer.stop.clone();
    tokio::time::timeout(Duration::from_secs(5), stopped.changed())
      .await
      .expect("cancel signal")
      .expect("stop watch live");
    assert!(*stopped.borrow());
    let error = Task::<()>::from_parts(wedged, TaskKind::SYNC_ROUND, observer)
      .wait()
      .await
      .expect_err("stopped manager");
    assert_eq!(error.kind(), ErrorKind::ShuttingDown);
    manager.drain().await;
  }

  #[test]
  fn the_retry_policies_are_bounded_and_exponential() {
    use crate::task::RetryClass;
    let network = super::retry_policy(RetryClass::Network);
    assert_eq!(network.max_attempts, 4);
    assert_eq!(network.backoff(1), Duration::from_millis(100));
    assert_eq!(network.backoff(2), Duration::from_millis(400));
    assert_eq!(network.backoff(3), Duration::from_millis(1_600));
    assert_eq!(network.backoff(4), Duration::from_millis(6_400));
    assert_eq!(network.backoff(5), Duration::from_secs(10), "capped");
    // Resource writes share the once policy: the commit-race retry
    // lives inside the effects, and a final lost-CAS Conflict never
    // re-runs at the manager level.
    assert_eq!(super::retry_policy(RetryClass::Once).max_attempts, 1);
    let once = super::retry_policy(RetryClass::Once);
    assert_eq!(once.backoff(1), Duration::ZERO);
    // A caller-defined kind takes the extension policy: the reconciler
    // owns the semantics, the manager owns the bound.
    assert_eq!(super::retry_policy(RetryClass::Extension).max_attempts, 4);
  }

  /// The handle's expected kind is checked against the stored payload's
  /// kind: a drift between the two is the typed internal error, never a
  /// caller-visible decode of the wrong shape.
  #[tokio::test]
  async fn a_handle_of_the_wrong_kind_is_the_typed_internal_error() {
    let (client, _manager) = spawn_task_manager(deps().await);
    let id = client
      .submit(
        TaskSpec::new(TaskKind::SYNC_ROUND, TaskPayload::None),
        ok_effect(unit_output()),
      )
      .await
      .expect("admission");
    // The task succeeded as a sync round; a handle admitted for a merge
    // decodes the stored bytes under the merge verb's payload shape, and
    // the mismatch surfaces as the typed internal decode failure.
    let error = handle::<MergeView>(&client, &id, TaskKind::MERGE)
      .wait()
      .await
      .expect_err("kind mismatch");
    assert_eq!(error.kind(), ErrorKind::Internal);
    assert_eq!(error.context(), "task output decode");
    // The contract holds for the right handle: the mismatch never
    // poisoned the entry.
    handle::<()>(&client, &id, TaskKind::SYNC_ROUND)
      .wait()
      .await
      .expect("the matching handle resolves");
  }

  /// One recorded reconciler call: the attempt index plus the previous
  /// attempt's typed error kind.
  type ReconcileCall = (u32, Option<ErrorKind>);

  /// A reconciler that records every attempt's call and decides through
  /// a scripted queue of decisions.
  #[derive(Debug)]
  struct RecordingReconciler {
    calls: Arc<Mutex<Vec<ReconcileCall>>>,
    decisions: Mutex<VecDeque<ReconcileDecision>>, // pop_front per call, repeat last
  }

  impl RecordingReconciler {
    fn new(decisions: Vec<ReconcileDecision>) -> Arc<Self> {
      Arc::new(Self {
        calls: Arc::new(Mutex::new(Vec::new())),
        decisions: Mutex::new(decisions.into()),
      })
    }
  }

  impl crate::TaskReconciler for RecordingReconciler {
    fn reconcile<'a>(
      &'a self, context: crate::ReconcileContext,
    ) -> BoxFuture<'a, Result<ReconcileDecision>> {
      Box::pin(async move {
        self.calls.lock().expect("reconciler calls").push((
          context.attempt(),
          context.last_error().map(|error| error.kind()),
        ));
        let mut decisions = self.decisions.lock().expect("decisions");
        let decision = decisions
          .pop_front()
          .unwrap_or(ReconcileDecision::Succeeded);
        // The scripted decision is returned verbatim: the decision
        // semantics live in the submit effect, which this test drives
        // through the real `tasks().submit` surface.
        Ok(decision)
      })
    }
  }

  /// Builds a running-status runtime client plus its node handle over
  /// the test manager, so the accessor test drives the real public
  /// surface (`node.tasks()`) against the real manager machinery: one
  /// registry instance serves both the handle (the reconciler lookup)
  /// and the manager (the hook source).
  async fn handle_over_manager(extensions: ExtensionRegistry) -> (TaskClient, crate::Tasks) {
    let (operations, extensions) = test_operations(extensions).await;
    let (leave_signal, _leave_signals) = mpsc::channel(1);
    let deps = TaskManagerDeps {
      entropy: Arc::new(SequenceEntropy::default()),
      clock: Arc::new(HostWallClock),
      operations,
      leave_signal,
    };
    let (client, _manager) = spawn_task_manager(deps);
    let (control_tx, _control_rx) = mpsc::channel(32);
    let (_state_tx, state_rx) = watch::channel(LifecycleSnapshot::running());
    let (packet_tx, _packet_rx) = mpsc::channel(super::TASK_CHANNEL_CAPACITY);
    let runtime = RuntimeClient::new(
      control_tx,
      state_rx,
      Default::default(),
      crate::NodeConfig::new().route_capacity(),
      packet_tx,
      Some(client.clone()),
    );
    let (_revision_tx, revision_rx) = watch::channel(0_u64);
    let handle = crate::NodeHandle::new(
      runtime,
      Arc::new(SequenceEntropy::default()),
      extensions,
      Arc::new(crate::node::EventHub::new()),
      crate::node::MemberRevision::new(revision_rx),
    );
    (client, handle.tasks())
  }

  #[tokio::test]
  async fn subscribed_waiters_keep_the_view_and_one_credential_claim_after_eviction() {
    use futures_util::FutureExt;

    let (client, tasks) = handle_over_manager(ExtensionRegistry::new()).await;
    let release = Arc::new(Notify::new());
    let gate = release.clone();
    let id = client
      .submit(
        TaskSpec::new(TaskKind::ISSUE_CREDENTIAL, TaskPayload::None),
        Arc::new(move |_, _| {
          let gate = gate.clone();
          Box::pin(async move {
            gate.notified().await;
            let issued = crate::identity::credential::MergeCredentialIssuer::new().issue(
              &SequenceEntropy::default(),
              std::time::SystemTime::UNIX_EPOCH,
            )?;
            EffectOutcome::credential(issued)
          })
        }),
      )
      .await
      .expect("admission");
    let typed = || handle::<crate::IssuedMergeCredential>(&client, &id, TaskKind::ISSUE_CREDENTIAL);
    let late = typed();
    let mut first = std::pin::pin!(typed().wait());
    let mut second = std::pin::pin!(typed().wait());
    let mut view = std::pin::pin!(tasks.wait(id.clone()));
    assert!(first.as_mut().now_or_never().is_none());
    assert!(second.as_mut().now_or_never().is_none());
    assert!(view.as_mut().now_or_never().is_none());

    // A newer task finishes first. Do not poll the subscribers again
    // until the slow task has already fallen out of the history window.
    let newer = client
      .submit(
        TaskSpec::new(TaskKind::SYNC_ROUND, TaskPayload::None),
        ok_effect(unit_output()),
      )
      .await
      .expect("newer admission");
    handle::<()>(&client, &newer, TaskKind::SYNC_ROUND)
      .wait()
      .await
      .expect("newer success");
    release.notify_one();
    client
      .observer
      .await_terminal(&id)
      .await
      .expect("publication");
    client.observer.table.retain_terminal_history(1, 0);
    assert!(tasks.get(newer).await.expect("get").is_some());
    assert!(late.status().is_none());
    assert_eq!(
      late.wait().await.expect_err("evicted").kind(),
      ErrorKind::NotFound
    );
    assert_eq!(
      tasks.wait(id).await.expect_err("evicted").kind(),
      ErrorKind::NotFound
    );

    let view = view.await.expect("subscribed view");
    let issued = first.await.expect("one credential");
    let expiry = super::encode_credential(issued.expires_at()).expect("expiry");
    assert_eq!(view.output(), Some(&expiry));
    assert_eq!(
      second.await.expect_err("already claimed").kind(),
      ErrorKind::InvalidInput
    );
  }

  fn custom_labels() -> crate::LabelSet {
    crate::LabelSet::new()
      .insert(
        crate::LabelKey::parse("example.com/labels/lane").expect("key"),
        crate::LabelValue::parse("one").expect("value"),
      )
      .expect("labels")
  }

  #[tokio::test]
  async fn custom_kinds_submit_get_list_and_wait_through_the_accessor() {
    let mut extensions = ExtensionRegistry::new();
    let kind = crate::QualifiedTag::parse("example.com/tasks/v1/rotate-secret").expect("tag");
    extensions
      .register_task_reconciler(kind.clone(), RecordingReconciler::new(Vec::new()))
      .expect("registration");
    let (_client, tasks) = handle_over_manager(extensions).await;

    // The builtin domain is reserved and an unregistered kind is
    // unsupported: both refuse at admission, typed.
    let builtin = crate::CustomTaskSpec::new(
      crate::QualifiedTag::parse("radiata.woooo.tech/tasks/v1/record").expect("tag"),
      crate::LabelSet::new(),
    );
    assert_eq!(
      tasks
        .submit(builtin)
        .await
        .expect_err("reserved domain")
        .kind(),
      ErrorKind::Unsupported
    );
    let unregistered = crate::CustomTaskSpec::new(
      crate::QualifiedTag::parse("example.com/tasks/v1/other").expect("tag"),
      crate::LabelSet::new(),
    );
    assert_eq!(
      tasks
        .submit(unregistered)
        .await
        .expect_err("unregistered kind")
        .kind(),
      ErrorKind::Unsupported
    );

    // The registered kind submits, terminalizes, and stays observable
    // through get/list/wait: the wait is value-based, so a wait after
    // the terminal view still resolves immediately.
    let spec = crate::CustomTaskSpec::new(kind.clone(), custom_labels());
    let task = tasks.submit(spec).await.expect("custom admission");
    assert_eq!(task.kind(), &TaskKind::from(kind.clone()));
    let id = task.id().clone();
    task.wait().await.expect("custom terminal");
    let view = tasks.wait(id.clone()).await.expect("terminal view");
    assert_eq!(view.phase(), TaskPhase::Succeeded);
    assert_eq!(view.kind(), &TaskKind::from(kind));
    assert_eq!(view.attempts(), 1);
    let got = tasks
      .get(id.clone())
      .await
      .expect("get")
      .expect("live entry");
    assert_eq!(got.id(), &id);
    let page = tasks
      .list(crate::PageSpec::first(8).expect("page"))
      .await
      .expect("list");
    assert!(page.items().iter().any(|view| view.id() == &id));
  }
}
