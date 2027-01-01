//! The task entity: the admitted-operation model behind the declarative
//! verb surface. A task is the *observation* of one admitted mutating
//! intent: a printable ordered id, a kind tag (a core verb's constant,
//! or a caller-registered tag under the caller's own domain), a phase
//! machine with typed error and encoded output payloads, and the
//! cloneable caller handle [`Task`] over the shared in-memory task
//! table.
//!
//! The table is deliberately in-memory: durable desired state remains
//! exactly each effect's existing durable footprint (leave intent,
//! resource candidates, leave records). A crash loses only
//! the observation of intent, never more state than the synchronous
//! verb would have lost.

use std::{
  borrow::Cow,
  collections::{BTreeMap, hash_map::DefaultHasher},
  fmt::{self, Debug, Display, Formatter},
  hash::{Hash, Hasher},
  marker::PhantomData,
  panic::AssertUnwindSafe,
  sync::{Arc, Mutex, MutexGuard},
  time::SystemTime,
};

use futures_util::FutureExt;
use tokio::sync::{mpsc, watch};

use crate::{
  BoxFuture, Error, ErrorKind, IssuedMergeCredential, LabelSet, LeaveOutcome, ListenerView,
  MemberView, MergeView, NodeHandle, NodeId, PageCursor, PageSpec, QualifiedTag,
  ReceiptRetentionReport, RecoveryView, ResourceMutationView, ResourceView, ResourceWrite, Result,
  TriggerResource,
  identity::id::{Id, IdFamily, IdGenerator, Sealed},
  paging::{finish_page, page_keys},
  task::output::{decode, encode},
  view::page_view,
};

pub struct TaskFamily;
impl Sealed for TaskFamily {}
impl IdFamily for TaskFamily {
  const GENERATOR: IdGenerator = IdGenerator::new("TaskId", "task", "task id");
}
pub type TaskId = Id<TaskFamily>;

/// One admitted operation's phase changed. Emitted on every transition,
/// after the task table and its per-task status watch have published:
/// `Pending` at admission, `Running` at the first reconcile spawn and
/// at each retry wake, and once when the task terminalizes.
///
/// Transient like every node event, and the streaming view of the task
/// surface: a lagging subscriber re-reads through
/// [`NodeHandle::tasks`](crate::NodeHandle::tasks).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TaskChanged {
  task: TaskId,
  kind: TaskKind,
  phase: TaskPhase,
}

impl TaskChanged {
  /// The task that changed.
  pub const fn task(&self) -> &TaskId {
    &self.task
  }

  /// The changed task's kind (immutable for the task's lifetime).
  pub const fn kind(&self) -> &TaskKind {
    &self.kind
  }

  /// The phase the task now holds.
  pub const fn phase(&self) -> TaskPhase {
    self.phase
  }

  pub(crate) const fn new(task: TaskId, kind: TaskKind, phase: TaskPhase) -> Self {
    Self { task, kind, phase }
  }
}

impl crate::operation::private::Sealed for TaskChanged {}

impl crate::operation::Event for TaskChanged {}

/// The canonical-CBOR payloads behind [`TaskOutput`].
pub(crate) mod output;

/// The tag identifying one admitted task's kind: a canonical qualified
/// tag. The core verbs are the associated constants under the builtin
/// domain; a caller-registered kind is any tag under a caller-owned
/// domain, exactly the registration key of the caller's reconciler.
/// The tag *is* the identity, so a caller-defined kind needs no crate
/// change to exist.
#[derive(Clone, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct TaskKind(QualifiedTag);

impl TaskKind {
  pub(crate) const fn from_static(tag: &'static str) -> Self {
    Self(QualifiedTag::from_static(tag))
  }

  /// Parses one kind tag: any canonical qualified tag. A tag outside the
  /// core set is a caller-defined kind and must live under a caller-owned
  /// domain to be registrable (see
  /// [`ExtensionRegistry::register_task_reconciler`](crate::ExtensionRegistry::register_task_reconciler)).
  pub fn parse(value: &str) -> Result<Self> {
    Ok(Self(QualifiedTag::parse(value)?))
  }

  /// The canonical tag text.
  pub fn as_str(&self) -> &str {
    self.0.as_str()
  }

  /// The kind's qualified tag.
  pub const fn tag(&self) -> &QualifiedTag {
    &self.0
  }
}

impl From<QualifiedTag> for TaskKind {
  fn from(tag: QualifiedTag) -> Self {
    Self(tag)
  }
}

impl Display for TaskKind {
  fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
    formatter.write_str(self.as_str())
  }
}

impl Debug for TaskKind {
  fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
    formatter
      .debug_tuple("TaskKind")
      .field(&self.as_str())
      .finish()
  }
}

/// The retry classification behind a kind's bounded schedule: which
/// typed error categories may retry. The taxonomy is the crate's own
/// verbatim: e.g. an unspread binding (`NotFound`) is a retryable
/// convergence state for a network dial, while
/// `AuthenticationFailed`/`NotTrusted` are the documented terminal dial
/// contract. Declared per kind on the reconciler registration channel
/// (see [`builtin_task_policies`]); the manager derives the schedule from
/// the admission-resolved record, never from the tag.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum RetryClass {
  /// Join/connect dials: convergence and transport transients retry.
  Network,
  /// Caller-registered custom kinds: a returned `Err` never re-arms the
  /// schedule (the reconciler's explicit `Retry` decision is the only
  /// re-arm path; see the manager's `EffectOutcome::Retry`), so the
  /// class itself treats every error as terminal.
  Extension,
  /// Everything else: one attempt, no retry.
  Once,
}

impl RetryClass {
  /// Whether a returned error of this kind may re-arm the schedule
  /// under this class.
  pub(crate) const fn retryable(self, kind: ErrorKind) -> bool {
    match self {
      RetryClass::Network => matches!(
        kind,
        ErrorKind::NotFound
          | ErrorKind::NotReady
          | ErrorKind::Io
          | ErrorKind::Overloaded
          | ErrorKind::RouteUnavailable
          | ErrorKind::StreamInterrupted
      ),
      RetryClass::Extension | RetryClass::Once => false,
    }
  }
}

/// The coalescing rule a kind's registration declares: whether one
/// subject's in-flight task admits later same-intent submissions, and
/// which payload shape carries that subject. Declared per kind on the
/// reconciler registration channel (see [`builtin_task_policies`]); the
/// manager derives the admission shape check and the coalescing key
/// from the resolved record, never from the tag.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Coalescing {
  /// The kind never coalesces: every admission is a fresh task.
  None,
  /// Coalesces on the dialed peer; the payload is the whole dial intent
  /// (the manager's `TaskPayload::PeerDial`), so a coalesced submission
  /// may only join a dial to the same endpoint.
  PeerDial,
  /// Coalesces on the acted-on peer (the manager's
  /// `TaskPayload::Peer`).
  Peer,
}

/// Which of the task manager's execution-slot channels a kind draws
/// from. Each class keeps its own budget so one class's wedged work can
/// never starve the operations whose latency the caller owns.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum SlotClass {
  /// Join and connect dials: bounded by the configured dial deadline
  /// (seconds), so they are the only core kinds that can pin a slot
  /// for a transport-observable span.
  Network,
  /// The core's own node-local work (resource writes, credentials,
  /// leave, recovery, retention, sync, listener and metadata
  /// maintenance): effects whose latency is this node's own.
  Local,
  /// Caller-registered extension workflows: their own channel, because
  /// an extension reconciler is the one effect class that routinely
  /// awaits *other* admitted tasks through its public handle: drawing
  /// from the local channel would let a workflow occupy the very
  /// capacity its child writes need (with one local slot, the first
  /// such workflow deadlocks on itself). Same-class recursive waiting
  /// is refused, not merely discouraged: a submission made from inside
  /// an effect of the same class is a typed admission refusal (the
  /// nested-submit refusal), because awaiting a task of one's own
  /// bounded channel can self-deadlock on that budget.
  Extension,
  /// The core's own controllers (the retention sweeps, the
  /// checkpoint-gated tombstone collection, the trigger evaluation
  /// pass): their own channel so a slow or backed-up controller never
  /// consumes the caller-owned local or dial budgets. The bounded
  /// terminal history retains their completed runs, so every controller
  /// pass stays an observable task record.
  Controller,
}

/// The execution policy a task kind's registration declares: the slot
/// class its effect draws from, whether the shutdown drain awaits it to
/// terminality, the retry classification its schedule rides, and the
/// coalescing rule its admission applies. The policy rides the
/// reconciler registration (the core verbs declare theirs through the
/// same channel in
/// [`ExtensionRegistry::register_default`](crate::ExtensionRegistry::register_default),
/// see [`builtin_task_policies`]); it is never derived from the tag being
/// a core verb. Every per-kind behavior the manager dispatches on (slot
/// routing, the shutdown drain, the retry schedule, and the coalescing
/// shape/key) reads this one admission-resolved record.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct TaskReconcilePolicy {
  /// The execution-slot channel the kind's effect draws from (see
  /// [`SlotClass`]). The core budgets live in
  /// [`NodeConfig::with_task_reconcile_slots`](crate::NodeConfig::with_task_reconcile_slots);
  /// the extension channel's budget lives in
  /// [`NodeConfig::with_task_reconcile_extension_slots`](crate::NodeConfig::with_task_reconcile_extension_slots).
  pub(crate) slot_class: SlotClass,
  /// Whether the kind's effect is awaited to its terminal phase during
  /// node shutdown: the journaled/store-atomic kinds whose outcome must
  /// settle before teardown completes. Every other kind's effect is
  /// cancelled on the manager's cancel watch and may exit mid-flight,
  /// leaving the task non-terminal for the process.
  pub(crate) drains_on_shutdown: bool,
  /// The retry classification the kind's bounded schedule rides (see
  /// [`RetryClass`]).
  pub(crate) retry_class: RetryClass,
  /// The coalescing rule the kind's admission applies (see
  /// [`Coalescing`]).
  pub(crate) coalescing: Coalescing,
}

impl TaskReconcilePolicy {
  pub(crate) const fn new(
    slot_class: SlotClass, drains_on_shutdown: bool, retry_class: RetryClass,
    coalescing: Coalescing,
  ) -> Self {
    Self {
      slot_class,
      drains_on_shutdown,
      retry_class,
      coalescing,
    }
  }

  /// The extension policy every caller-registered kind declares: its
  /// own slot channel, cancelled on shutdown, with the reconciler-owned
  /// retry semantics and no coalescing.
  pub(crate) const EXTENSION: Self = Self {
    slot_class: SlotClass::Extension,
    drains_on_shutdown: false,
    retry_class: RetryClass::Extension,
    coalescing: Coalescing::None,
  };
}

/// Declares one module's core task kinds: each verb's tag constant, its
/// public `TaskKind` constant, and its declared execution policy, plus
/// the module's `TASK_KINDS` slice that the task catalog composes.
macro_rules! declare_core_tasks {
  ($($kind:ident, $tag:ident, $text:literal, $slot:ident, $drain:literal, $retry:ident, $coalesce:ident);+ $(;)?) => {
    $(
      pub(crate) const $tag: &str = $text;
      impl $crate::task::TaskKind {
        pub const $kind: Self = Self::from_static($tag);
      }
    )+
    pub(crate) const TASK_KINDS: &[($crate::task::TaskKind, $crate::task::TaskReconcilePolicy)] = &[
      $(($crate::task::TaskKind::$kind, $crate::task::TaskReconcilePolicy::new(
        $crate::task::SlotClass::$slot,
        $drain,
        $crate::task::RetryClass::$retry,
        $crate::task::Coalescing::$coalesce,
      ))),+
    ];
  };
}

pub(crate) use declare_core_tasks;

/// Every core verb's declared execution policy: composed from the
/// domain-owned `TASK_KINDS` declarations, installed onto the reconciler
/// registration channel by `register_default`. A caller kind never
/// appears here: its registration declares
/// [`TaskReconcilePolicy::EXTENSION`].
pub(crate) fn builtin_task_policies() -> impl Iterator<Item = (TaskKind, TaskReconcilePolicy)> {
  [
    crate::identity::credential::TASK_KINDS,
    crate::identity::cleanup::TASK_KINDS,
    crate::identity::leave::TASK_KINDS,
    crate::identity::merge::TASK_KINDS,
    crate::membership::TASK_KINDS,
    crate::membership::sync::TASK_KINDS,
    crate::resource::retention::TASK_KINDS,
    crate::resource::store::TASK_KINDS,
    crate::runtime::listeners::TASK_KINDS,
    crate::runtime::recovery::TASK_KINDS,
    crate::session::TASK_KINDS,
    crate::storage::pending::TASK_KINDS,
    crate::storage::receipt::TASK_KINDS,
    crate::trigger::TASK_KINDS,
  ]
  .into_iter()
  .flatten()
  .cloned()
}

/// The task phase machine. `Succeeded` and `Failed` are terminal; no
/// transition ever leaves a terminal state.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
#[non_exhaustive]
pub enum TaskPhase {
  Pending,
  Running,
  Succeeded,
  Failed,
}

impl TaskPhase {
  /// Whether no further transition can occur. Terminal phases carry
  /// the task's final output or error.
  pub const fn is_terminal(self) -> bool {
    matches!(self, TaskPhase::Succeeded | TaskPhase::Failed)
  }
}

/// One task's typed failure surface: the effect's terminal error as
/// the stable kind plus its full-detail context.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TaskError {
  kind: ErrorKind,
  context: Cow<'static, str>,
}

impl TaskError {
  /// Projects one error onto the terminal-failure surface: the stable
  /// kind plus its full-detail context. Also the constructor for the
  /// explicit [`ReconcileDecision::Failed`] decision.
  pub fn from_error(error: Error) -> Self {
    let (kind, context) = error.into_parts();
    Self { kind, context }
  }

  /// The stable, secret-safe error category.
  pub const fn kind(&self) -> ErrorKind {
    self.kind
  }

  /// The error context: the same dynamic surface the crate's [`Error`]
  /// carries. It may name the offending value: the crate reports full
  /// detail, and redaction is an upper layer's policy (cryptographic
  /// secret hygiene is a separate rule).
  pub fn as_str(&self) -> &str {
    &self.context
  }

  pub(crate) fn into_error(self) -> Error {
    Error::from_parts(self.kind, self.context)
  }
}

/// One task's terminal success payload: the opaque payload bytes, stored
/// on the task so late `wait()` callers can read the outcome after the
/// fact from the bounded terminal history.
///
/// A core verb's payload is its result in the crate's canonical CBOR
/// encoding; a caller-defined kind's payload is exactly the bytes its
/// reconciler returned. The typed form of a core result is recovered
/// through [`Task::wait`], which decodes the payload under the kind the
/// handle was admitted for; the repeatedly readable view exposes the
/// bytes. The credential kinds' payload carries the
/// [`CredentialIssued`](crate::CredentialIssued) observation only, and the
/// secret is collected once
/// through the typed handle (see [`CredentialIssued`](crate::CredentialIssued)).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TaskOutput {
  bytes: Arc<[u8]>,
}

impl TaskOutput {
  /// The opaque payload bytes.
  pub fn bytes(&self) -> &[u8] {
    &self.bytes
  }

  pub(crate) fn new(bytes: Arc<[u8]>) -> Self {
    Self { bytes }
  }
}

/// One admitted operation's observation: the task's identity, kind tag,
/// and phase, its attempt count, and its terminal error and payload.
///
/// The payload is the kind tag plus the opaque bytes the task
/// terminalized with: a core verb's result in the crate's canonical CBOR
/// encoding, or a caller-defined kind's own bytes. The typed form of a
/// core result comes from [`Task::wait`](crate::Task::wait); this
/// repeatedly readable surface carries the encoded payload.
///
/// The credential kinds' payloads carry the issued generation's expiry
/// observation only: the secret itself is handed to the first
/// [`Task::wait`](crate::Task::wait) caller and never enters this
/// repeatedly readable surface.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TaskView {
  id: TaskId,
  kind: TaskKind,
  phase: TaskPhase,
  attempts: u32,
  ordinal: TaskOrdinal,
  created: SystemTime,
  started: Option<SystemTime>,
  finished: Option<SystemTime>,
  error: Option<TaskError>,
  output: Option<TaskOutput>,
}

impl TaskView {
  /// The task's identity.
  pub const fn id(&self) -> &TaskId {
    &self.id
  }

  /// The admitted kind: a core verb's [`TaskKind`](TaskKind)
  /// constant, or a caller-registered tag.
  pub const fn kind(&self) -> &TaskKind {
    &self.kind
  }

  /// The current phase. `Succeeded` and `Failed` are terminal.
  pub const fn phase(&self) -> TaskPhase {
    self.phase
  }

  /// The number of reconcile attempts spent (1 once running).
  pub const fn attempts(&self) -> u32 {
    self.attempts
  }

  /// The monotonic admission ordinal: the authoritative creation order
  /// within this node incarnation (independent of the id and wall clock).
  pub const fn ordinal(&self) -> TaskOrdinal {
    self.ordinal
  }

  /// The host wall clock at admission (observability only).
  pub const fn created(&self) -> SystemTime {
    self.created
  }

  /// The host wall clock at the first reconcile spawn, once one ran
  /// (observability only).
  pub const fn started(&self) -> Option<SystemTime> {
    self.started
  }

  /// The host wall clock at the terminal transition, once one happened
  /// (observability only).
  pub const fn finished(&self) -> Option<SystemTime> {
    self.finished
  }

  /// The typed terminal failure, when the task failed.
  pub fn error(&self) -> Option<TaskError> {
    self.error.clone()
  }

  /// The succeeded task's output: the payload bytes. For the credential
  /// kinds the payload is the issued generation's expiry observation
  /// only: see [`TaskView`].
  pub const fn output(&self) -> Option<&TaskOutput> {
    self.output.as_ref()
  }
}

page_view!(
  /// One bounded page of task observations, in admission ordinal order
  /// (newest last).
  TaskPage,
  TaskView
);

/// The cheap status snapshot: the live phase, the attempt count, and
/// the terminal error once one exists.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TaskStatus {
  phase: TaskPhase,
  attempts: u32,
  error: Option<TaskError>,
}

impl TaskStatus {
  pub(crate) const fn new(phase: TaskPhase, attempts: u32, error: Option<TaskError>) -> Self {
    Self {
      phase,
      attempts,
      error,
    }
  }

  pub const fn phase(&self) -> TaskPhase {
    self.phase
  }

  /// The number of reconcile attempts spent so far (1 once running).
  pub const fn attempts(&self) -> u32 {
    self.attempts
  }

  /// The typed terminal error; `None` while non-terminal or succeeded.
  pub fn error(&self) -> Option<TaskError> {
    self.error.clone()
  }
}

/// A task's admission ordinal: the monotonic creation order within one
/// node incarnation. Ordinal order is admission order; it is independent
/// of the task's identity and wall-clock timestamps.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct TaskOrdinal(u64);

impl TaskOrdinal {
  pub(crate) const fn new(value: u64) -> Self {
    Self(value)
  }

  /// The ordinal's numeric value within its node incarnation.
  pub const fn as_u64(self) -> u64 {
    self.0
  }
}

/// A subscription owns the last published outcome even after eviction.
/// Only the private record shares the one-shot credential, never its views.
#[derive(Clone)]
pub(crate) struct TaskStatusRecord {
  kind: TaskKind,
  output: Option<TaskOutput>,
  secret: Option<Arc<Mutex<Option<IssuedMergeCredential>>>>,
  pub(crate) phase: TaskPhase,
  pub(crate) attempts: u32,
  pub(crate) error: Option<TaskError>,
  /// The monotonic admission ordinal: the authoritative creation order.
  pub(crate) ordinal: TaskOrdinal,
  /// Host wall clock at admission (observability only).
  pub(crate) created: SystemTime,
  /// Host wall clock at the first reconcile spawn (observability only).
  pub(crate) started: Option<SystemTime>,
  /// Host wall clock at the terminal transition (observability only).
  pub(crate) finished: Option<SystemTime>,
}

impl TaskStatusRecord {
  fn pending(kind: TaskKind, ordinal: TaskOrdinal, created: SystemTime) -> Self {
    Self {
      kind,
      output: None,
      secret: None,
      phase: TaskPhase::Pending,
      attempts: 0,
      error: None,
      ordinal,
      created,
      started: None,
      finished: None,
    }
  }

  pub(crate) fn succeed(
    &mut self, finished: SystemTime, output: TaskOutput, secret: Option<IssuedMergeCredential>,
  ) {
    self.phase = TaskPhase::Succeeded;
    self.finished = Some(finished);
    self.output = Some(output);
    self.secret = secret.map(|issued| Arc::new(Mutex::new(Some(issued))));
  }

  fn status(&self) -> TaskStatus {
    TaskStatus::new(self.phase, self.attempts, self.error.clone())
  }

  pub(crate) fn view(&self, id: TaskId) -> TaskView {
    TaskView {
      id,
      kind: self.kind.clone(),
      phase: self.phase,
      attempts: self.attempts,
      ordinal: self.ordinal,
      created: self.created,
      started: self.started,
      finished: self.finished,
      error: self.error.clone(),
      output: self.output.clone(),
    }
  }
}

/// One task-table entry: the admission-resolved policy and the watch
/// that publishes each transition together with its payload.
struct TaskEntry {
  policy: TaskReconcilePolicy,
  status: watch::Sender<TaskStatusRecord>,
}

impl Debug for TaskEntry {
  fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
    let record = self.status.borrow();
    formatter
      .debug_struct("TaskEntry")
      .field("kind", &record.kind)
      .field("status", &record.status())
      .finish_non_exhaustive()
  }
}

/// The shared in-memory task table: id-indexed for point reads and
/// ordinal-ordered for paging and eviction, readable without a runtime
/// round trip, and mutated only by the task manager's admission and
/// reconcile futures.
#[derive(Clone, Debug, Default)]
pub(crate) struct TaskTable {
  inner: Arc<Mutex<TaskTableInner>>,
}

#[derive(Debug, Default)]
struct TaskTableInner {
  entries: BTreeMap<TaskId, TaskEntry>,
  order: BTreeMap<TaskOrdinal, TaskId>,
}

// Each manager has one table and one set of slot budgets. Equal class
// names on distinct nodes (or incarnations) do not identify the same pool.
tokio::task_local! {
  static RUNNING_EFFECT: (TaskTable, SlotClass);
}

impl TaskTable {
  pub(crate) async fn run_in_slot<F: Future>(&self, class: SlotClass, effect: F) -> F::Output {
    RUNNING_EFFECT.scope((self.clone(), class), effect).await
  }

  pub(crate) fn running_class(&self) -> Option<SlotClass> {
    RUNNING_EFFECT
      .try_with(|(table, class)| Arc::ptr_eq(&self.inner, &table.inner).then_some(*class))
      .ok()
      .flatten()
  }

  pub(crate) fn new() -> Self {
    Self::default()
  }

  fn lock(&self) -> Result<MutexGuard<'_, TaskTableInner>, Error> {
    self.inner.lock().map_err(|_| Error::poisoned("task table"))
  }

  /// Inserts one admitted task's `Pending` entry, carrying the
  /// execution policy admission resolved from the kind's registration
  /// (the single resolution point: every later consumer (the slot
  /// channel, the shutdown drain, the wait arbitration) reads the
  /// entry, never the registry) and its monotonic admission ordinal.
  /// `false` when the id or ordinal already exists (an admission
  /// invariant violation, never a caller path).
  pub(crate) fn insert_pending(
    &self, id: &TaskId, ordinal: TaskOrdinal, kind: TaskKind, policy: TaskReconcilePolicy,
    created: SystemTime,
  ) -> bool {
    let Ok(mut inner) = self.lock() else {
      return false;
    };
    if inner.entries.contains_key(id) || inner.order.contains_key(&ordinal) {
      return false;
    }
    let (status, _) = watch::channel(TaskStatusRecord::pending(kind, ordinal, created));
    inner
      .entries
      .insert(id.clone(), TaskEntry { policy, status });
    inner.order.insert(ordinal, id.clone());
    true
  }

  /// Capture the wait policy and subscribe under the same history lookup.
  fn subscribe(&self, id: &TaskId) -> Result<(watch::Receiver<TaskStatusRecord>, bool)> {
    let inner = self.lock()?;
    let entry = inner
      .entries
      .get(id)
      .ok_or_else(|| Error::not_found("task"))?;
    // The target may have been submitted by an unrelated caller. The
    // submission guard alone cannot prevent waiting on our own pool.
    if self.running_class() == Some(entry.policy.slot_class)
      && !entry.status.borrow().phase.is_terminal()
    {
      return Err(Error::conflict("nested task wait"));
    }
    Ok((entry.status.subscribe(), entry.policy.drains_on_shutdown))
  }

  /// The current cheap status of one task.
  pub(crate) fn status(&self, id: &TaskId) -> Option<TaskStatus> {
    let inner = self.lock().ok()?;
    Some(inner.entries.get(id)?.status.borrow().status())
  }

  /// One task's full observation view (the never-secret surface: the
  /// consumed-once credential slot is deliberately unread here), when
  /// the id is live or inside the bounded terminal history.
  pub(crate) fn view(&self, id: &TaskId) -> Option<TaskView> {
    self.lock().ok().and_then(|inner| {
      inner
        .entries
        .get(id)
        .map(|entry| entry.status.borrow().view(id.clone()))
    })
  }

  /// Pages the task views in admission ordinal order (newest last),
  /// keyset-paginated on the ordinal like every other view.
  pub(crate) fn page_views(&self, page: PageSpec) -> Result<TaskPage> {
    use std::ops::Bound::{Excluded, Unbounded};
    let inner = self.lock()?;
    let cursor = page.cursor().map(PageCursor::as_bytes);
    let start = cursor
      .and_then(|bytes| <[u8; 8]>::try_from(bytes).ok())
      .map(|bytes| TaskOrdinal::new(u64::from_be_bytes(bytes)));
    let entries = inner
      .order
      .range((start.map_or(Unbounded, Excluded), Unbounded))
      .filter_map(|(ordinal, id)| {
        Some((ordinal.as_u64().to_be_bytes(), (id, inner.entries.get(id)?)))
      });
    let paged = page_keys(entries, cursor, page.limit(), |(id, entry)| {
      entry.status.borrow().view(id.clone())
    });
    finish_page(paged, TaskPage::new)
  }

  /// Returns the previous phase, or `None` for a missing or terminal task.
  /// Clone only the sender under the table lock: watch can synchronously
  /// wake a waiter that reads this table. Only terminal tasks can be
  /// evicted, so checking terminality under the watch write lock also
  /// protects a retained sender from overwriting an evicted outcome.
  pub(crate) fn update(
    &self, id: &TaskId, mutate: impl FnOnce(&mut TaskStatusRecord),
  ) -> Result<Option<TaskPhase>> {
    let status = {
      let inner = self.lock()?;
      let Some(entry) = inner.entries.get(id) else {
        return Ok(None);
      };
      entry.status.clone()
    };
    let mut previous = None;
    status.send_if_modified(|record| {
      if record.phase.is_terminal() {
        return false;
      }
      previous = Some(record.phase);
      mutate(record);
      true
    });
    Ok(previous)
  }

  /// Whether any non-terminal (admitted, unsettled) task of `kind` is
  /// live: the controller submissions' overlap check, so a cadence owner
  /// whose previous pass still holds a slot skips the new pass. Terminal
  /// entries never count.
  pub(crate) fn has_non_terminal(&self, kind: &TaskKind) -> bool {
    self.lock().is_ok_and(|inner| {
      inner.entries.values().any(|entry| {
        let record = entry.status.borrow();
        &record.kind == kind && !record.phase.is_terminal()
      })
    })
  }

  /// Evicts oldest-terminal entries beyond `keep` (the bounded
  /// terminal history). Only existing subscriptions can then retain
  /// the outcome. Admission ordinal order is creation order, so the
  /// first terminal entries encountered are the oldest; non-terminal
  /// entries are never evicted. Called by the manager's retention pass
  /// after each terminal transition.
  pub(crate) fn retain_terminal_history(&self, keep: usize, controller_keep: usize) {
    let Ok(mut inner) = self.lock() else {
      return;
    };
    // Controller runs recur on the runtime cadence, so they get their
    // own small history window: without the split, five terminal
    // controller records per tick would evict the user-facing verb
    // tasks from the observation surface within minutes.
    let is_terminal_controller =
      |entry: &TaskEntry| entry.policy.slot_class == SlotClass::Controller;
    let verb_excess = inner
      .entries
      .values()
      .filter(|entry| {
        let terminal = entry.status.borrow().phase.is_terminal();
        terminal && !is_terminal_controller(entry)
      })
      .count()
      .saturating_sub(keep);
    let controller_excess = inner
      .entries
      .values()
      .filter(|entry| {
        let terminal = entry.status.borrow().phase.is_terminal();
        terminal && is_terminal_controller(entry)
      })
      .count()
      .saturating_sub(controller_keep);
    if verb_excess == 0 && controller_excess == 0 {
      return;
    }
    let mut verb_evicted = Vec::with_capacity(verb_excess);
    let mut controller_evicted = Vec::with_capacity(controller_excess);
    for (ordinal, id) in &inner.order {
      if verb_evicted.len() >= verb_excess && controller_evicted.len() >= controller_excess {
        break;
      }
      let Some(entry) = inner.entries.get(id) else {
        continue;
      };
      if !entry.status.borrow().phase.is_terminal() {
        continue;
      }
      if is_terminal_controller(entry) {
        if controller_evicted.len() < controller_excess {
          controller_evicted.push((*ordinal, id.clone()));
        }
      } else if verb_evicted.len() < verb_excess {
        verb_evicted.push((*ordinal, id.clone()));
      }
    }
    for (ordinal, id) in verb_evicted.into_iter().chain(controller_evicted) {
      inner.order.remove(&ordinal);
      inner.entries.remove(&id);
    }
  }

  /// The number of live non-terminal entries of one slot class: the
  /// manager's admission bound counts these (a class whose non-terminal
  /// count reaches its bound refuses further admissions typed), so slow
  /// effects plus a stream of distinct intents can never accumulate
  /// unbounded admitted work: entries, captured effects, and waiting
  /// workers are each bounded by it. Terminal entries (the bounded
  /// history) never count: they are observations, not work.
  pub(crate) fn non_terminal_count(&self, class: SlotClass) -> usize {
    self.lock().map_or(0, |inner| {
      inner
        .entries
        .values()
        .filter(|entry| {
          entry.policy.slot_class == class && !entry.status.borrow().phase.is_terminal()
        })
        .count()
    })
  }
}

/// The caller's observation half over the shared task table: the table
/// plus the manager's stop signal, carried by every [`Task`] handle.
/// The submission half lives with the manager
/// (`runtime::task_manager::TaskClient`).
#[derive(Clone, Debug)]
pub(crate) struct TaskObserver {
  pub(crate) table: TaskTable,
  /// The manager's stop signal: `true` once the manager stopped
  /// admitting and reconciling (node shutdown).
  pub(crate) stop: watch::Receiver<bool>,
}

impl TaskObserver {
  /// The watch/shutdown arbitration every wait composes (the typed
  /// [`Task::wait`] and the node api's id-based wait): resolves with the
  /// terminal status record once the id terminalizes (value-based: an
  /// already-terminal id resolves immediately, so there is no
  /// missed-transition race), and with the typed shutdown failure
  /// once the manager's terminal publication can no longer arrive
  /// (the status watch closed, or the stop signal reached a kind the
  /// shutdown drain does not await: read off the admission-resolved
  /// registration policy). A kind the drain awaits to
  /// terminality (the journaled leave and frozen-journal resolution)
  /// still resolves with its real outcome: the manager publishes it
  /// before the drain completes.
  pub(crate) async fn await_terminal(&self, id: &TaskId) -> Result<TaskStatusRecord> {
    let (mut status, drains) = self.table.subscribe(id)?;
    let mut stop = self.stop.clone();
    loop {
      let record = status.borrow().clone();
      if record.phase.is_terminal() {
        return Ok(record);
      }
      // The task will never terminalize once either watch closes, or
      // once the stop signal reaches a kind the drain does not await.
      let stopped = tokio::select! {
        changed = status.changed() => changed.is_err(),
        changed = stop.changed() => changed.is_err() || !drains,
      };
      if stopped {
        // The terminal publication can land in the same wake as the
        // stop signal (the manager publishes before it stops), so the
        // outcome is still read before the typed shutdown failure.
        let record = status.borrow().clone();
        if record.phase.is_terminal() {
          return Ok(record);
        }
        return Err(Error::shutting_down("task wait"));
      }
    }
  }
}

/// The sealed bound behind every typed task handle: it maps a stored
/// [`TaskOutput`] payload to the verb's historical return type, once per
/// verb output, and only this crate can implement it.
mod private {
  pub(crate) trait Sealed {}
}

pub(crate) trait TaskResult: private::Sealed + Sized + Send + 'static {
  /// Builds the verb's success value from the stored output, decoded
  /// under the kind the handle was admitted for (a kind outside that
  /// verb's set is the typed internal mismatch). The `secret` slot is
  /// the consumed-once credential payload: the first collector receives
  /// `Some`, every later caller `None` (a typed invalid-input error for
  /// the credential kinds, ignored by the rest).
  fn from_output(
    kind: &TaskKind, output: TaskOutput, secret: Option<IssuedMergeCredential>,
  ) -> Result<Self>;
}

/// The mismatch error for every wrong-kind mapping: the handle's type
/// and the task's kind drifted, which only a crate bug can cause.
const OUTPUT_MISMATCH: &str = "task output";

/// One impl row per verb return type: the kinds whose payload the type
/// decodes (matched against the handle's admitted kind) plus the payload
/// decoder. The unit result and the credential kinds' consumed-once
/// secret slot have their own impls below.
macro_rules! task_result {
  ($($ty:ty => [$($kind:ident)|+] via $decode:path),+ $(,)?) => { $(
    impl TaskResult for $ty {
      fn from_output(
        kind: &TaskKind, output: TaskOutput, _secret: Option<IssuedMergeCredential>,
      ) -> Result<Self> {
        if [$(TaskKind::$kind),+].contains(kind) {
          $decode(output.bytes())
        } else {
          Err(Error::internal(OUTPUT_MISMATCH))
        }
      }
    }
    impl private::Sealed for $ty {}
  )+ };
}

task_result!(
  MergeView => [MERGE] via crate::identity::merge::decode_join,
  LeaveOutcome => [LEAVE] via crate::identity::leave::decode_leave,
  NodeId => [CONNECT] via crate::session::decode_connect,
  i64 => [ISSUE_CLEANUP_CHECKPOINT] via crate::identity::cleanup::decode_checkpoint,
  ListenerView => [LISTEN] via crate::runtime::listeners::decode_listen,
  ResourceMutationView => [PUT_RESOURCE | DELETE_RESOURCE] via crate::resource::decode_resource_mutation,
  MemberView => [PATCH_NODE_METADATA] via crate::membership::decode_member,
  RecoveryView => [START_RECOVERY] via crate::runtime::recovery::decode_recovery,
  ReceiptRetentionReport => [APPLY_RECEIPT_RETENTION] via crate::storage::receipt::decode_receipt_retention,
);

/// One unit result: the kinds whose success carries no observation.
pub(crate) fn encode_unit() -> Result<TaskOutput> {
  encode(&())
}

pub(crate) fn decode_unit(bytes: &[u8]) -> Result<()> {
  decode(bytes)
}

impl TaskResult for () {
  fn from_output(
    kind: &TaskKind, output: TaskOutput, _secret: Option<IssuedMergeCredential>,
  ) -> Result<Self> {
    let unit = [
      TaskKind::REMOVE,
      TaskKind::RESOLVE_FROZEN_JOURNAL,
      TaskKind::STOP_LISTENER,
      TaskKind::SYNC_ROUND,
      TaskKind::RESOURCE_REMOVAL_RETENTION,
      TaskKind::RECEIPT_RETENTION,
      TaskKind::TOMBSTONE_COLLECTION,
      TaskKind::TRIGGER_EVALUATION,
      TaskKind::REGISTER_TRIGGER,
      TaskKind::REMOVE_TRIGGER,
    ];
    if unit.contains(kind) {
      decode_unit(output.bytes())
    } else if builtin_task_policies().any(|(core, _)| &core == kind) {
      Err(Error::internal(OUTPUT_MISMATCH))
    } else {
      // A caller-defined kind's payload is the reconciler's own bytes:
      // the crate decodes nothing out of it.
      Ok(())
    }
  }
}

impl TaskResult for IssuedMergeCredential {
  fn from_output(
    kind: &TaskKind, output: TaskOutput, secret: Option<IssuedMergeCredential>,
  ) -> Result<Self> {
    if kind == &TaskKind::ISSUE_CREDENTIAL || kind == &TaskKind::ROTATE_CREDENTIAL {
      // The payload is the non-secret expiry observation; decoding it
      // pins that the stored bytes are the shape this kind owns.
      crate::identity::credential::decode_credential(output.bytes())?;
      secret.ok_or_else(|| Error::invalid_input("task output already collected"))
    } else {
      Err(Error::internal(OUTPUT_MISMATCH))
    }
  }
}

impl private::Sealed for () {}
impl private::Sealed for IssuedMergeCredential {}

/// One admitted operation: the caller's proof of acceptance and its
/// observation surface. Cheap to clone; `wait` consumes.
///
/// The value-based wait contract: an already-terminal task resolves
/// immediately (no missed-transition race), and a non-terminal task
/// fails with [`ErrorKind::ShuttingDown`] once the node stops before
/// the effect settles. For the credential kinds the *first* `wait()`
/// collects the issued secret; later waits (and the status views)
/// observe only the expiry, so an issued credential is handed out once.
#[derive(Clone, Debug)]
pub struct Task<T> {
  id: TaskId,
  kind: TaskKind,
  observer: TaskObserver,
  _output: PhantomData<fn() -> T>,
}

impl<T> Task<T> {
  pub(crate) fn from_parts(id: TaskId, kind: TaskKind, observer: TaskObserver) -> Self {
    Self {
      id,
      kind,
      observer,
      _output: PhantomData,
    }
  }

  pub fn id(&self) -> &TaskId {
    &self.id
  }

  /// The admitted task's kind (captured at admission; coalesced
  /// submissions share it by construction).
  pub fn kind(&self) -> &TaskKind {
    &self.kind
  }

  /// The current status snapshot, read locally from the shared table
  /// without a runtime round trip.
  ///
  /// `None` means the id left the live table and the bounded terminal
  /// history. Eviction does not affect already subscribed waiters.
  pub fn status(&self) -> Option<TaskStatus> {
    self.observer.table.status(&self.id)
  }
}

#[allow(private_bounds)]
impl<T: TaskResult> Task<T> {
  /// Resolves when the task reaches a terminal phase: `Ok(T)` on
  /// `Succeeded`, the typed effect error on `Failed`, and
  /// [`ErrorKind::ShuttingDown`] if the node stops before the effect
  /// settles. A kind the shutdown drain awaits to terminality (the
  /// journaled leave and frozen-journal resolution) still resolves with
  /// its real outcome: the manager publishes it before the drain
  /// completes. The first poll subscribes to the result. Eviction before
  /// subscription returns [`ErrorKind::NotFound`]; later eviction has no
  /// effect on this wait. The first poll returns [`ErrorKind::Conflict`]
  /// inside a reconciler if the unfinished task uses its own execution pool.
  pub async fn wait(self) -> Result<T> {
    let record = self.observer.await_terminal(&self.id).await?;
    match record.phase {
      TaskPhase::Succeeded => {
        let output = record
          .output
          .ok_or_else(|| Error::internal(OUTPUT_MISMATCH))?;
        let secret = match record.secret {
          Some(slot) => slot
            .lock()
            .map_err(|_| Error::poisoned("task credential"))?
            .take(),
          None => None,
        };
        T::from_output(&self.kind, output, secret)
      }
      TaskPhase::Failed => Err(
        record
          .error
          .map_or_else(|| Error::internal("task failure"), TaskError::into_error),
      ),
      TaskPhase::Pending | TaskPhase::Running => Err(Error::internal("task terminal phase")),
    }
  }
}

/// Admission-time and post-commit observation hooks for resource writes.
///
/// Hooks registered through
/// [`ExtensionRegistry::register_resource_hook`](crate::ExtensionRegistry::register_resource_hook)
/// run in canonical tag order. `validate` and `mutate` run on the
/// caller's admission path, before any IO; they must not block, because
/// a slow or waiting hook stalls the caller's `put().await`. `observed`
/// runs on the node's bounded observation lanes after this node's own
/// commit lands, off the write task's execution slot.
pub trait ResourceHook: Debug + Send + Sync + 'static {
  /// Rejects a write at admission, before any IO runs. The first
  /// rejection in tag order wins and the verb fails typed with it.
  fn validate(&self, _write: &ResourceWrite) -> Result<()> {
    Ok(())
  }

  /// Defaults or normalizes the write at admission; the hooks compose
  /// left to right in canonical tag order, and the composed result is
  /// the intent the effect attempts to commit. The original write and
  /// the final result must each fit the record size limit; intermediate
  /// results are not encoded.
  fn mutate(&self, write: ResourceWrite) -> Result<ResourceWrite> {
    Ok(write)
  }

  /// Fires after this node's own commit lands: the local observation of
  /// the put or delete. Cluster visibility is observable through
  /// [`crate::ResourceChanged`], which reports both local commits and
  /// the peer-converged records the reconcile plane applies; its
  /// [`origin`](crate::ResourceChanged::origin) distinguishes the two
  /// and its [`removal`](crate::ResourceChanged::removal) says whether
  /// the winner is a removal. The observation runs on the node's
  /// bounded observation lanes (a crate-private facility), off the
  /// write task's execution slot. Observations for one name run in
  /// enqueue order; a full lane drops new observations with a warning.
  /// Scheduling does not await the observer, so errors and panics are
  /// diagnostics and never reverse a commit.
  fn observed<'a>(&'a self, _view: &'a ResourceView) -> BoxFuture<'a, Result<()>> {
    Box::pin(async { Ok(()) })
  }
}

/// Observer over one task's phase transitions.
///
/// Hooks registered through
/// [`ExtensionRegistry::register_action_hook`](crate::ExtensionRegistry::register_action_hook)
/// run in canonical tag order on bounded lanes shared with other tasks
/// and resource observers. Accepted observations for one task run in
/// transition order. A slow hook can delay other observations on its
/// lane; a full lane drops new observations with a warning. Task results
/// never wait for observers. Shutdown cancels pending observations and
/// waits for the runners to exit, so hooks must yield promptly.
/// Unlike [`ResourceHook::validate`] and [`ResourceHook::mutate`], these
/// hooks cannot reject an operation: errors and panics are diagnostics
/// and never change the task result.
pub trait ActionHook: Debug + Send + Sync + 'static {
  fn on_transition<'a>(&'a self, _transition: &'a TaskTransition) -> BoxFuture<'a, Result<()>> {
    Box::pin(async { Ok(()) })
  }
}

/// One observed phase transition of one task.
pub struct TaskTransition {
  id: TaskId,
  kind: TaskKind,
  from: TaskPhase,
  to: TaskPhase,
}

impl TaskTransition {
  /// The task that transitioned.
  pub const fn id(&self) -> &TaskId {
    &self.id
  }

  /// The task's kind (immutable for its lifetime).
  pub const fn kind(&self) -> &TaskKind {
    &self.kind
  }

  /// The phase the task held before this transition.
  pub const fn from(&self) -> TaskPhase {
    self.from
  }

  /// The phase the task holds now.
  pub const fn to(&self) -> TaskPhase {
    self.to
  }

  pub(crate) const fn new(id: TaskId, kind: TaskKind, from: TaskPhase, to: TaskPhase) -> Self {
    Self { id, kind, from, to }
  }
}

impl Debug for TaskTransition {
  fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
    formatter
      .debug_struct("TaskTransition")
      .field("id", &self.id)
      .field("kind", &self.kind)
      .field("from", &self.from)
      .field("to", &self.to)
      .finish()
  }
}

/// Runs one transition's action hooks sequentially in canonical tag
/// order (the registry's own order). Called from one of the node's
/// [`ObservationLanes`] runners, never on the manager task and never on
/// an execution slot: a hook error is a warn diagnostic, and a hook
/// panic is contained right here (also a warn diagnostic). An observer
/// can never fail, retry, wedge, or delay the task it observes.
pub(crate) async fn notify_action_hooks(
  hooks: &[Arc<dyn ActionHook>], transition: &TaskTransition,
) {
  for hook in hooks {
    // A hook can panic while constructing its future, before the first poll.
    match AssertUnwindSafe(async { hook.on_transition(transition).await })
      .catch_unwind()
      .await
    {
      Ok(Ok(())) => {}
      Ok(Err(error)) => tracing::warn!(kind = ?error.kind(), "action hook failed"),
      Err(_panic) => tracing::warn!(
        task = %transition.id(),
        "action hook panicked while observing a transition"
      ),
    }
  }
}

/// How many observations may run their hooks concurrently: one
/// spawned runner task per lane. Observations are diagnostics-grade
/// caller code that must never delay a task, so the budget is the
/// facility's own (deliberately small, independent of the execution
/// slot budgets), and a wedged hook parks at most one lane.
pub(crate) const TASK_OBSERVATION_LANES: usize = 4;

/// Each lane's inbox depth: the queued-observation bound. A lane whose
/// runner is wedged accumulates at most this many queued observations;
/// the next one is dropped with a warn (the explicit overload
/// behavior: observations are best-effort diagnostics that are never
/// load-bearing work), so caller hook code can never accumulate
/// unbounded parked tasks.
pub(crate) const TASK_OBSERVATION_INBOX: usize = 32;

/// One scheduled observation: the diagnostics label, the subject the
/// observation belongs to (the task id, or the resource name), and the
/// boxed observer work.
struct Observation {
  label: &'static str,
  subject: String,
  observation: BoxFuture<'static, ()>,
}

/// The node's bounded facility for running observer code (the action
/// hooks behind task transitions and the resource hooks behind
/// committed writes). The manager owns one `ObservationLanes` per
/// incarnation: a fixed set of lanes, each one spawned runner task over
/// a bounded inbox, and dropping it aborts every runner, so a wedged
/// observation is cancelled at shutdown and never outlives the
/// incarnation as detached work. The shareable half is the
/// [`ObservationScheduler`] clone the manager hands to the operation
/// deps, so the resource-write effects schedule onto the same lanes.
/// One observation's lane is a deterministic function of its subject
/// (the task id, or the resource name), and each lane is consumed by
/// exactly one runner. Accepted observations for one subject run in
/// enqueue order without per-subject bookkeeping or detached predecessor
/// chains.
pub(crate) struct ObservationLanes {
  scheduler: ObservationScheduler,
  runners: tokio::task::JoinSet<()>,
}

impl ObservationLanes {
  /// Spawns the lanes' runner tasks. The returned value keeps every
  /// runner handle, so its drop is the shutdown cancellation point.
  pub(crate) fn new() -> Self {
    let mut inboxes = Vec::with_capacity(TASK_OBSERVATION_LANES);
    let mut runners = tokio::task::JoinSet::new();
    for _ in 0..TASK_OBSERVATION_LANES {
      let (inbox, mut received) = mpsc::channel::<Observation>(TASK_OBSERVATION_INBOX);
      runners.spawn(async move {
        while let Some(observation) = received.recv().await {
          // Panics are the scheduled work's own to contain
          // (`notify_action_hooks` and `notify_resource_observers`
          // catch each hook); this is the backstop of the generic
          // facility, so a panicking observation still never takes the
          // lane down.
          if let Err(_panic) = AssertUnwindSafe(observation.observation)
            .catch_unwind()
            .await
          {
            tracing::warn!(
              observation = observation.label,
              subject = %observation.subject,
              "an observation panicked and was contained"
            );
          }
        }
      });
      inboxes.push(inbox);
    }
    Self {
      scheduler: ObservationScheduler {
        inboxes: Arc::new(inboxes),
      },
      runners,
    }
  }

  /// The shareable scheduling half: a clone carrying no runner
  /// handles, so holding it never pins the runners' lifetime.
  pub(crate) fn scheduler(&self) -> ObservationScheduler {
    self.scheduler.clone()
  }

  /// Cancel all observations and wait for their futures to be dropped.
  /// JoinSet also aborts the runners if the manager itself is cancelled.
  pub(crate) async fn shutdown(mut self) {
    self.runners.shutdown().await;
  }
}

/// The scheduling half of the [`ObservationLanes`]: the clone the
/// manager installs on the operation deps, so effects (the
/// resource-write commits) schedule their observations onto the same
/// bounded lanes the manager owns and cancels.
#[derive(Clone)]
pub(crate) struct ObservationScheduler {
  inboxes: Arc<Vec<mpsc::Sender<Observation>>>,
}

impl ObservationScheduler {
  /// Schedules one observation on its subject's pinned lane.
  /// Scheduling never blocks and never fails the caller: a full inbox
  /// drops the observation with a warn (the explicit overload behavior:
  /// the observation is diagnostics, and the task it belongs to has
  /// already moved on), and a closed inbox only means the lanes are
  /// already shutting down.
  pub(crate) fn schedule(
    &self, pin: &str, label: &'static str, observation: BoxFuture<'static, ()>,
  ) {
    match self.inboxes[lane_of(pin)].try_send(Observation {
      label,
      subject: pin.to_owned(),
      observation,
    }) {
      Ok(()) => {}
      Err(mpsc::error::TrySendError::Full(_)) => tracing::warn!(
        observation = label,
        subject = pin,
        "the observation lane's inbox is full; dropping the observation"
      ),
      Err(mpsc::error::TrySendError::Closed(_)) => tracing::debug!(
        observation = label,
        subject = pin,
        "the observation lanes are shutting down; dropping the observation"
      ),
    }
  }
}

/// The lane one subject's observations run on: a deterministic function
/// of the pin string (the task id, or the resource name), so every
/// observation of one subject lands on the same lane's FIFO in order,
/// with no per-subject assignment map and no predecessor chains.
fn lane_of(pin: &str) -> usize {
  let mut hasher = DefaultHasher::new();
  pin.hash(&mut hasher);
  (hasher.finish() % TASK_OBSERVATION_LANES as u64) as usize
}

/// Runs one write's admission hooks on the caller's task, in canonical
/// tag order: every `validate` runs first (the first rejection wins and
/// fails the verb with that error), then the `mutate`s compose
/// left-to-right, so the composed result is the intent the effect stores.
/// A panic in a hook aborts the caller's future only: the node is
/// unaffected (the same isolation class as any panicking caller code).
pub(crate) fn apply_resource_hooks(
  hooks: &[Arc<dyn ResourceHook>], mut write: ResourceWrite,
) -> Result<ResourceWrite> {
  for hook in hooks {
    hook.validate(&write)?;
  }
  for hook in hooks {
    write = hook.mutate(write)?;
  }
  Ok(write)
}

/// Schedules one write's post-commit observations on the node's
/// bounded observation lanes: each write's hooks run sequentially in
/// canonical tag order inside one lane runner, pinned to the resource
/// so accepted observations for one resource keep their enqueue order.
/// The write task never waits for observer code. Errors and panics are
/// logged; a wedged observer stalls its lane, whose full inbox drops
/// new observations with a warning. Shutdown aborts the runners.
pub(crate) fn notify_resource_observers(
  lanes: &ObservationScheduler, hooks: &[Arc<dyn ResourceHook>], view: &ResourceView,
) {
  if hooks.is_empty() {
    return;
  }
  let hooks = hooks.to_vec();
  let view = view.clone();
  // Take the lane key before moving the view into the observation.
  let pin = view.name().as_str().to_owned();
  lanes.schedule(
    &pin,
    "resource hook observation",
    Box::pin(async move {
      for hook in hooks {
        match AssertUnwindSafe(async { hook.observed(&view).await })
          .catch_unwind()
          .await
        {
          Ok(Ok(())) => {}
          Ok(Err(error)) => tracing::warn!(kind = ?error.kind(), "resource hook failed"),
          Err(_panic) => tracing::warn!(
            resource = %view.name(),
            "resource hook panicked while observing the commit"
          ),
        }
      }
    }),
  );
}

/// One reconciler registration record: the reconciler itself (the core
/// verbs declare policy-only records: their effects are the runtime's
/// own closures, never registered reconcilers) plus the execution
/// policy the registration declares.
pub(crate) struct TaskReconcilerRegistration {
  pub(crate) reconciler: Option<Arc<dyn TaskReconciler>>,
  pub(crate) policy: TaskReconcilePolicy,
}

/// The effect registered for a caller-owned task kind through
/// [`ExtensionRegistry::register_task_reconciler`](crate::ExtensionRegistry::register_task_reconciler).
///
/// An attempt can await core operations and tasks on other nodes. Directly
/// submitting another extension task on this node, or waiting for one that
/// has not finished, returns [`ErrorKind::Conflict`]: both tasks need the
/// same bounded execution pool. Already-terminal results remain readable.
/// The check runs on the first poll in the attempt's Tokio task. It does
/// not follow an already-polled future or an independently spawned task.
/// Avoid dependencies that lead back to a slot you still hold.
pub trait TaskReconciler: Debug + Send + Sync + 'static {
  /// Produces the effect for one attempt. `Ok(Succeeded)` completes the
  /// task with an empty output payload, `Ok(SucceededWithOutput)`
  /// completes it with the caller's opaque bytes, `Ok(Retry)` re-arms
  /// the bounded retry schedule without progress, and `Ok(Failed)` or
  /// `Err` terminalizes the task as failed with that error. The crate
  /// never re-runs a failed attempt on its own; retrying a failed
  /// effect is the caller's logic to re-submit.
  fn reconcile<'a>(&'a self, ctx: ReconcileContext) -> BoxFuture<'a, Result<ReconcileDecision>>;
}

/// What one reconcile attempt decided.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum ReconcileDecision {
  /// The effect completed: the task terminalizes `Succeeded` with an
  /// empty output payload.
  Succeeded,
  /// The effect completed with the caller's opaque output payload: the
  /// bytes become the task's [`TaskOutput`] payload verbatim, observable
  /// through [`TaskView::output`](crate::TaskView::output).
  SucceededWithOutput(Vec<u8>),
  /// The effect made no progress: re-arm the bounded retry schedule.
  /// The only decision that retries an attempt: an error or a `Failed`
  /// decision terminalizes the task.
  Retry,
  /// The effect decided to fail: the task terminalizes `Failed` with
  /// the carried error, exactly like a returned `Err`, as an explicit
  /// terminal decision.
  Failed(TaskError),
}

/// The owned context of one reconcile attempt.
///
/// The handle is the ordinary public node surface: reads, watches,
/// `send`, `open_stream`. A custom kind is a caller workflow over the
/// crate's public contract, never privileged core access (no store, no
/// sessions, no supervisor internals).
#[derive(Clone)]
pub struct ReconcileContext {
  handle: NodeHandle,
  spec: CustomTaskSpec,
  attempt: u32,
  last_error: Option<TaskError>,
}

impl ReconcileContext {
  /// The ordinary public node surface this attempt reconciles through.
  /// For manual and triggered tasks alike, this handle and its clones
  /// can query the running node but cannot initiate [`NodeHandle::shutdown`]
  /// or keep the node running after the last external handle drops. A
  /// query that needs a full node command queue returns
  /// [`ErrorKind::Overloaded`] rather than holding the node open for capacity.
  pub const fn handle(&self) -> &NodeHandle {
    &self.handle
  }

  /// The caller's submission this attempt belongs to.
  pub const fn spec(&self) -> &CustomTaskSpec {
    &self.spec
  }

  /// The 1-based reconcile attempt number of this context.
  pub const fn attempt(&self) -> u32 {
    self.attempt
  }

  /// The typed error of the previous attempt, once one failed.
  pub fn last_error(&self) -> Option<TaskError> {
    self.last_error.clone()
  }

  pub(crate) const fn new(
    handle: NodeHandle, spec: CustomTaskSpec, attempt: u32, last_error: Option<TaskError>,
  ) -> Self {
    Self {
      handle,
      spec,
      attempt,
      last_error,
    }
  }
}

impl Debug for ReconcileContext {
  fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
    formatter
      .debug_struct("ReconcileContext")
      .field("spec", &self.spec)
      .field("attempt", &self.attempt)
      .field("last_error", &self.last_error)
      .field("handle", &"NodeHandle")
      .finish()
  }
}

/// One caller-registered custom task submission: the kind tag (the
/// registry key of the caller's [`TaskReconciler`]) plus the caller's
/// labels.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CustomTaskSpec {
  kind: QualifiedTag,
  labels: LabelSet,
  resource_change: Option<Arc<TriggerResource>>,
}

impl CustomTaskSpec {
  /// Builds a manual submission without a triggering resource.
  pub fn new(kind: QualifiedTag, labels: LabelSet) -> Self {
    Self {
      kind,
      labels,
      resource_change: None,
    }
  }

  pub(crate) fn triggered(
    kind: QualifiedTag, resource_change: Option<Arc<TriggerResource>>,
  ) -> Self {
    Self {
      kind,
      labels: LabelSet::new(),
      resource_change,
    }
  }

  /// The change that matched the event trigger, unchanged across retries.
  /// Time triggers and specs built with [`Self::new`] have none.
  ///
  /// For latest-state reconciliation, re-read the name through
  /// [`crate::Resources::get`] and recheck any selector: the resource may
  /// already have changed, disappeared or been recreated. Live events can
  /// be missed or skipped on overlap. The application can use a periodic
  /// task to reconcile the whole set, including previously applied names
  /// that no longer match; the runtime does not replay missed fires.
  pub fn resource_change(&self) -> Option<&TriggerResource> {
    self.resource_change.as_deref()
  }

  pub const fn kind(&self) -> &QualifiedTag {
    &self.kind
  }

  pub const fn labels(&self) -> &LabelSet {
    &self.labels
  }
}

#[cfg(test)]
mod tests {
  use std::{
    sync::{
      Arc,
      atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::{Duration, SystemTime},
  };

  use super::{
    ActionHook, ObservationLanes, ResourceHook, RetryClass, SlotClass, TASK_OBSERVATION_INBOX,
    TaskKind, TaskOrdinal, TaskPhase, TaskReconcilePolicy, TaskTable, TaskTransition,
    builtin_task_policies, lane_of, notify_action_hooks, notify_resource_observers,
  };
  use crate::{ErrorKind, NodeId, PageSpec, Result, TaskId};

  #[test]
  fn builtin_task_policies_have_unique_tags_and_compatible_retry_and_drain_rules() {
    let mut kinds = std::collections::BTreeSet::new();
    for (kind, policy) in builtin_task_policies() {
      assert_eq!(TaskKind::parse(kind.as_str()).expect("parse"), kind);
      assert!(kinds.insert(kind.clone()), "duplicate policy for {kind}");
      assert_eq!(
        policy.retry_class == RetryClass::Network,
        policy.slot_class == SlotClass::Network
      );
      // Shutdown discards scheduled retries, so drained effects must
      // reach a terminal decision in their first attempt.
      if policy.drains_on_shutdown {
        assert_eq!(policy.retry_class, RetryClass::Once);
      }
    }
  }

  struct Harness {
    table: TaskTable,
    next: u64,
  }

  impl Harness {
    fn new() -> Self {
      Self {
        table: TaskTable::new(),
        next: 1,
      }
    }

    fn admit(&mut self, kind: TaskKind) -> TaskId {
      let ordinal = TaskOrdinal::new(self.next);
      let id = TaskId::from_value(u128::from(self.next)).expect("id");
      self.next += 1;
      assert!(self.table.insert_pending(
        &id,
        ordinal,
        kind,
        super::TaskReconcilePolicy::EXTENSION,
        SystemTime::UNIX_EPOCH
      ));
      id
    }
  }

  fn node(suffix: char) -> NodeId {
    let text = format!("node-00000000000000000000{suffix}");
    NodeId::parse(&text).expect("node id")
  }

  /// The observation-lane regression at the facility level: a wedged
  /// observation parks its lane's runner, the lane's inbox bounds how much
  /// further work may queue behind it, the next observation is dropped with the
  /// overload diagnostic, and dropping the lanes aborts the parked
  /// runner, so wedged observer code is cancelled at shutdown and never
  /// survives as detached work.
  #[tokio::test]
  async fn observation_lanes_bound_a_parked_lane_drop_on_overflow_and_abort_on_drop() {
    // Two ids pinned to the same lane: with 64 ids over the lane count
    // the pigeonhole principle guarantees a pair.
    let ids: Vec<TaskId> = (0..64)
      .map(|counter| TaskId::from_value(counter).expect("id"))
      .collect();
    let (parker, queued) = ids
      .iter()
      .enumerate()
      .find_map(|(index, id)| {
        ids[..index]
          .iter()
          .find(|other| lane_of(other.as_str()) == lane_of(id.as_str()))
          .map(|other| (other.clone(), id.clone()))
      })
      .expect("two ids share a lane");

    let lanes = ObservationLanes::new();
    // Park the shared lane's runner: this observation sets `started`,
    // then never settles, holding the alive guard until it is dropped.
    let started = Arc::new(AtomicBool::new(false));
    let alive = Arc::new(AtomicBool::new(true));
    let wedge_started = Arc::clone(&started);
    let wedge_alive = Arc::clone(&alive);
    struct Held(Arc<AtomicBool>);
    impl Drop for Held {
      fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
      }
    }
    lanes.scheduler.schedule(
      parker.as_str(),
      "wedging observation",
      Box::pin(async move {
        wedge_started.store(true, Ordering::SeqCst);
        let _held = Held(wedge_alive);
        let () = std::future::pending().await;
      }),
    );
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while !started.load(Ordering::SeqCst) {
      assert!(
        std::time::Instant::now() < deadline,
        "the wedging observation never started"
      );
      tokio::time::sleep(Duration::from_millis(5)).await;
    }

    // Fill the parked lane's inbox with instant observations for the
    // mate: they queue behind the wedged one, never running.
    let queued_ran = Arc::new(AtomicUsize::new(0));
    for _ in 0..TASK_OBSERVATION_INBOX {
      let ran = Arc::clone(&queued_ran);
      lanes.scheduler.schedule(
        queued.as_str(),
        "queued observation",
        Box::pin(async move {
          ran.fetch_add(1, Ordering::SeqCst);
        }),
      );
    }
    // The next observation is the explicit overload behavior: the
    // runner is parked, the inbox is full, so the observation is
    // dropped with a warn.
    let overflow_ran = Arc::new(AtomicBool::new(false));
    let overflow = Arc::clone(&overflow_ran);
    lanes.scheduler.schedule(
      queued.as_str(),
      "overflow observation",
      Box::pin(async move {
        overflow.store(true, Ordering::SeqCst);
      }),
    );
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(
      !overflow_ran.load(Ordering::SeqCst),
      "the overflow observation was dropped, never queued"
    );
    assert_eq!(
      queued_ran.load(Ordering::SeqCst),
      0,
      "the parked runner never reached the queued observations"
    );

    // Shutdown cancellation: dropping the facility aborts the parked
    // runner, which drops the wedged observation's state. Under the
    // old detached-spawn design the wedged observation survived the
    // facility (and the whole incarnation) forever.
    drop(lanes);
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while alive.load(Ordering::SeqCst) {
      assert!(
        std::time::Instant::now() < deadline,
        "the wedged observation outlived the observation lanes"
      );
      tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(!overflow_ran.load(Ordering::SeqCst));
  }

  #[derive(Debug)]
  struct PanickingHook;

  impl ActionHook for PanickingHook {
    fn on_transition<'a>(&'a self, _: &'a TaskTransition) -> crate::BoxFuture<'a, Result<()>> {
      panic!("before returning the transition future")
    }
  }

  impl ResourceHook for PanickingHook {
    fn observed<'a>(&'a self, _: &'a crate::ResourceView) -> crate::BoxFuture<'a, Result<()>> {
      panic!("before returning the observation future")
    }
  }

  #[tokio::test]
  async fn notify_action_hooks_continues_after_a_synchronous_panic() {
    #[derive(Debug, Default)]
    struct RecordingHook(AtomicBool);

    impl ActionHook for RecordingHook {
      fn on_transition<'a>(&'a self, _: &'a TaskTransition) -> crate::BoxFuture<'a, Result<()>> {
        Box::pin(async move {
          self.0.store(true, Ordering::SeqCst);
          Ok(())
        })
      }
    }

    let recorder = Arc::new(RecordingHook::default());
    let transition = TaskTransition::new(
      TaskId::from_value(1).expect("id"),
      TaskKind::SYNC_ROUND,
      TaskPhase::Pending,
      TaskPhase::Running,
    );
    notify_action_hooks(&[Arc::new(PanickingHook), recorder.clone()], &transition).await;
    assert!(recorder.0.load(Ordering::SeqCst));
  }

  /// The resource-observer half: awaiting
  /// [`notify_resource_observers`] only schedules onto the lanes (the
  /// write task never waits on observer code), and one resource's
  /// observations keep their commit order on the resource's pinned
  /// lane even when an earlier observer panics synchronously.
  #[tokio::test]
  async fn notify_resource_observers_preserves_commit_order_after_a_synchronous_panic() {
    #[derive(Debug)]
    struct RecordingHook {
      calls: Arc<std::sync::Mutex<Vec<String>>>,
    }

    impl ResourceHook for RecordingHook {
      fn observed<'a>(&'a self, view: &'a crate::ResourceView) -> crate::BoxFuture<'a, Result<()>> {
        Box::pin(async move {
          self
            .calls
            .lock()
            .expect("hook calls")
            .push(view.labels().uri().as_str().to_owned());
          Ok(())
        })
      }
    }

    let name = crate::ResourceName::parse("radiata.woooo.tech/resources/hook-001").expect("name");
    let commit = |uri: &str| {
      crate::ResourceView::new(
        name.clone(),
        crate::ResourceLabels::new(
          crate::LabelValue::parse("document").expect("type"),
          crate::ResourceUri::parse(uri).expect("uri"),
        ),
        crate::ResourceVersion::from_parts(
          SystemTime::UNIX_EPOCH,
          node('a'),
          false,
          crate::Digest::from_bytes([1; 32]),
        ),
      )
    };
    let first = commit("file:///commit-one");
    let second = commit("file:///commit-two");
    let calls = Arc::new(std::sync::Mutex::new(Vec::new()));
    let hooks: [Arc<dyn ResourceHook>; 2] = [
      Arc::new(PanickingHook),
      Arc::new(RecordingHook {
        calls: Arc::clone(&calls),
      }),
    ];

    let lanes = ObservationLanes::new();
    notify_resource_observers(&lanes.scheduler(), &hooks, &first);
    notify_resource_observers(&lanes.scheduler(), &hooks, &second);
    // The calls only scheduled observations: on this test's
    // single-threaded runtime the lane runners have not been polled,
    // so neither observation has run: the write task moved on.
    assert!(
      calls.lock().expect("hook calls").is_empty(),
      "scheduling awaited an observer"
    );

    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while calls.lock().expect("hook calls").len() < 2 {
      assert!(
        std::time::Instant::now() < deadline,
        "the scheduled observations never ran"
      );
      tokio::time::sleep(Duration::from_millis(5)).await;
    }
    // Both commits of the one resource landed on its pinned lane, so
    // the hooks observed them in commit order.
    assert_eq!(
      *calls.lock().expect("hook calls"),
      vec![
        "file:///commit-one".to_owned(),
        "file:///commit-two".to_owned()
      ]
    );
  }

  #[test]
  fn task_wait_wakes_outside_the_table_lock() {
    use std::task::{Context, Wake, Waker};

    struct CheckOnWake(TaskTable, AtomicBool);
    impl Wake for CheckOnWake {
      fn wake(self: Arc<Self>) {
        assert!(self.0.inner.try_lock().is_ok(), "table locked during wake");
        self.1.store(true, Ordering::Relaxed);
      }
    }

    let mut harness = Harness::new();
    let id = harness.admit(TaskKind::SYNC_ROUND);
    let (_stop, stop) = tokio::sync::watch::channel(false);
    let observer = super::TaskObserver {
      table: harness.table,
      stop,
    };
    let probe = Arc::new(CheckOnWake(observer.table.clone(), AtomicBool::new(false)));
    let waker = Waker::from(probe.clone());
    let mut wait = std::pin::pin!(observer.await_terminal(&id));
    assert!(
      wait
        .as_mut()
        .poll(&mut Context::from_waker(&waker))
        .is_pending()
    );

    let from = observer
      .table
      .update(&id, |record| record.phase = TaskPhase::Succeeded)
      .expect("update");
    assert_eq!(from, Some(TaskPhase::Pending));
    assert!(probe.1.load(Ordering::Relaxed));
  }

  #[test]
  fn late_task_update_preserves_terminal_outcome_without_notifying_again() {
    let mut harness = Harness::new();
    let id = harness.admit(TaskKind::SYNC_ROUND);
    let table = harness.table;
    table
      .update(&id, |record| record.phase = TaskPhase::Succeeded)
      .expect("success");
    let (status, _) = table.subscribe(&id).expect("subscribe");
    let from = table
      .update(&id, |record| record.phase = TaskPhase::Failed)
      .expect("late failure");
    assert_eq!(from, None);
    assert_eq!(status.borrow().phase, TaskPhase::Succeeded);
    assert!(!status.has_changed().expect("watch open"));
  }

  /// Paging and terminal-history eviction follow the admission ordinal,
  /// not the id's lexicographic order: ids are opaque identities.
  #[test]
  fn table_order_follows_ordinals_not_id_lexicographic_order() {
    let table = TaskTable::new();
    let older = TaskId::parse("task-zzzzzzzzzzzzzzzzzzzzz").expect("older id");
    let newer = TaskId::parse("task-000000000000000000001").expect("newer id");
    assert!(older > newer, "the fixture pins reversed id order");
    assert!(table.insert_pending(
      &older,
      TaskOrdinal::new(0),
      TaskKind::SYNC_ROUND,
      TaskReconcilePolicy::EXTENSION,
      SystemTime::UNIX_EPOCH,
    ));
    assert!(table.insert_pending(
      &newer,
      TaskOrdinal::new(1),
      TaskKind::SYNC_ROUND,
      TaskReconcilePolicy::EXTENSION,
      SystemTime::UNIX_EPOCH,
    ));

    let page = table
      .page_views(PageSpec::first(8).expect("page spec"))
      .expect("page views");
    let items = page.items();
    assert_eq!(items.len(), 2);
    assert_eq!(items[0].id(), &older);
    assert_eq!(items[1].id(), &newer);
    assert!(items[0].ordinal() < items[1].ordinal());
    let first = table.page_views(PageSpec::first(1).unwrap()).unwrap();
    assert_eq!(first.items(), &items[..1]);
    let cursor = first.next().unwrap().clone();
    assert_eq!(cursor.as_bytes(), 0_u64.to_be_bytes());
    let last = table
      .page_views(PageSpec::after(cursor, 1).unwrap())
      .unwrap();
    assert_eq!(last.items(), &items[1..]);
    assert!(last.next().is_none());

    for id in [&older, &newer] {
      table
        .update(id, |record| record.phase = TaskPhase::Succeeded)
        .expect("update")
        .expect("present entry");
    }
    table.retain_terminal_history(1, 32);
    assert!(table.view(&older).is_none(), "the older ordinal is evicted");
    assert!(table.view(&newer).is_some(), "the newer ordinal survives");
  }

  /// A table whose lock was poisoned reports the typed internal error:
  /// the read never invents "no tasks" out of a broken table.
  #[test]
  fn page_views_reports_a_poisoned_table_instead_of_an_empty_page() {
    let mut harness = Harness::new();
    harness.admit(TaskKind::SYNC_ROUND);
    let poisoner = harness.table.clone();
    // Panicking while holding the guard poisons the shared table.
    let _ = std::thread::spawn(move || {
      let _guard = poisoner.lock().expect("task table guard");
      panic!("poison the task table");
    })
    .join();

    let error = harness
      .table
      .page_views(PageSpec::first(8).expect("page spec"))
      .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Internal);
    assert_eq!(error.context(), "task table");
  }
}
