//! The tick-driven retention sweeps: resource removal evidence,
//! anchored receipts, the collected identity
//! tombstones, and the trigger evaluation pass. Every pass is bounded by
//! the host wall clock (or by its own record batch), tolerates failure as
//! a warning (the next tick retries), and touches core metadata only.
//!
//! On an incarnation with a task manager (production always), each pass
//! runs as a core-owned controller task on the
//! `CustomTaskSpec`/`TaskReconciler` machinery: its own slot class (see
//! [`crate::task::SlotClass::Controller`]), a bounded observable task record
//! per pass, and the shutdown drain honors the declared policy (the controllers
//! are idempotent observations, so they declare cancellable and the next tick
//! retries). Both routes call the same engine function behind the same
//! gate, so the swept and retained sets are identical. A fixture-built
//! supervisor without a manager runs the same bodies inline.

use std::{sync::Arc, time::Duration};

use super::{supervisor::TickState, task_effects::OperationDeps};
use crate::{
  Error, ErrorKind, Result, TaskKind,
  identity::{cleanup, sweep},
  membership::sync::member_changed,
  resource::retention as resource_retention,
  storage::MetadataStore,
  task::TaskPhase,
  time::HostWallClock,
  trigger::evaluate_pass,
};

/// Target a refresh every second, independently of the recovery cadence.
/// Periodic passes still share controller slots with retention and wait
/// for completion, so this is not a bound on installation latency.
pub(super) const TRIGGER_EVALUATION_SCHEDULE: &str = "{*}-{*}-{*}T{*}:{*}:{*}Z";

/// Runs the trigger evaluation worker: one `sched`-driven task that
/// refreshes the event-trigger cache and synchronizes the time-trigger
/// table. Finish the initial load attempt before starting the cadence:
/// a slow startup snapshot must never overwrite a later pass.
pub(super) async fn run_trigger_evaluation_worker(state: Arc<TickState>) {
  let shutdown = state.shutdown.clone();
  state.load_triggers().await;
  super::cadence::run(TRIGGER_EVALUATION_SCHEDULE, shutdown, move || {
    let state = Arc::clone(&state);
    async move { state.trigger_evaluation_sweep().await }
  })
  .await;
}

/// Runs one controller pass through the task machinery: skip while the
/// previous pass of the kind still holds a slot (the overlap policy:
/// skip, never queue), admit the controller task, and await its terminal
/// phase so the tick's own sequencing holds on both routes. A
/// failed pass is a warn; the next tick retries.
async fn run_controller_task(tasks: &super::task_manager::TaskClient, kind: TaskKind) {
  if tasks.observer.table.has_non_terminal(&kind) {
    return;
  }
  let admission = super::task_effects::admit_core_controller(tasks, kind.clone()).await;
  let task = match admission {
    Ok(task) => task,
    Err(error) => {
      log_controller_error(&kind, "admission failed", &error);
      return;
    }
  };
  let record = tasks.observer.await_terminal(task.id()).await;
  match record {
    Ok(record) if record.phase == TaskPhase::Failed => {
      let context = record
        .error
        .map(|error| error.as_str().to_owned())
        .unwrap_or_default();
      tracing::warn!(task = %kind, context, "controller pass failed");
    }
    Ok(_) => {}
    Err(error) => log_controller_error(&kind, "controller wait failed", &error),
  }
}

fn log_controller_error(kind: &TaskKind, message: &'static str, error: &Error) {
  if error.kind() == ErrorKind::ShuttingDown {
    tracing::debug!(task = %kind, kind = ?error.kind(), message);
  } else {
    tracing::warn!(task = %kind, kind = ?error.kind(), message);
  }
}

/// Reuse the configured recovery frequency, not its execution queue.
/// A sweep waiting for a controller slot must not park recovery dials.
pub(super) async fn run_retention_worker(state: Arc<TickState>) {
  let schedule = state.config().recovery_schedule().to_owned();
  super::cadence::run(&schedule, state.shutdown.clone(), move || {
    let state = state.clone();
    async move { state.retention_pass().await }
  })
  .await;
}

impl TickState {
  pub(super) async fn retention_pass(&self) {
    self.resource_removal_sweep().await;
    self.receipt_retention_sweep().await;
    self.collected_tombstone_sweep().await;
  }

  /// One host-wall-clock retention pass over the resource removal
  /// evidence: expired and excess removal records leave
  /// by exact conditional deletes that never dereference a resource URI
  /// or touch caller data; live resource metadata is never evicted. The
  /// window and cap are the caller's configured policy, the same window
  /// the reconcile plane reads as its reclaimed-knowledge basis.
  pub(super) async fn resource_removal_sweep(&self) {
    if let Some(tasks) = self.tasks() {
      run_controller_task(tasks, TaskKind::RESOURCE_REMOVAL_RETENTION).await;
      return;
    }
    if let Err(error) = sweep_resource_removals(
      self.context().store(),
      self.config().resource_removal_retention(),
      self.config().resource_removal_cap(),
    )
    .await
    {
      tracing::warn!(kind = ?error.kind(), "resource removal sweep failed");
    }
  }

  /// One host-wall-clock retention pass over the anchored receipts: every
  /// receipt past its configured retention deadline is forgotten through
  /// the cleanup state machine, so the `receipt_retention` knob has an
  /// automatic driver alongside the explicit command. A failure (store
  /// outage, frozen reconciliation) never panics the tick: it surfaces as
  /// a warning and the next bounded pass retries.
  pub(super) async fn receipt_retention_sweep(&self) {
    if let Some(tasks) = self.tasks() {
      run_controller_task(tasks, TaskKind::RECEIPT_RETENTION).await;
      return;
    }
    if let Err(error) = sweep_receipts(self.context().store()).await {
      tracing::warn!(kind = ?error.kind(), "receipt retention sweep failed");
    }
  }

  /// One bounded GC pass collects leave records at or before the local
  /// watermark with their matching bindings and descriptors. The checkpoint is
  /// the pass's gate: a node that never issued or received one has no
  /// eligible watermark, so the sweep stays off the tick entirely. The
  /// pass itself is bounded by its record
  /// batch; a failure (store outage, frozen slot) surfaces as a warning
  /// and the next tick retries.
  pub(super) async fn collected_tombstone_sweep(&self) {
    if let Some(tasks) = self.tasks() {
      run_controller_task(tasks, TaskKind::TOMBSTONE_COLLECTION).await;
      return;
    }
    if let Err(error) = sweep_collected_tombstones(&self.operations).await {
      tracing::warn!(kind = ?error.kind(), "tombstone gc sweep failed");
    }
  }

  async fn trigger_evaluation_sweep(&self) {
    if let Some(tasks) = self.tasks() {
      run_controller_task(tasks, TaskKind::TRIGGER_EVALUATION).await;
    } else {
      self.load_triggers().await;
    }
  }

  /// Startup and fixtures refresh directly; periodic passes run as
  /// observable controller tasks on a node with a manager.
  async fn load_triggers(&self) {
    if let Err(error) = evaluate_pass(self.context().store(), self.operations.triggers()).await {
      tracing::warn!(kind = ?error.kind(), "trigger evaluation pass failed");
    }
  }
}

/// The resource-removal-retention engine, shared by the controller effect
/// and the inline fixture path.
pub(super) async fn sweep_resource_removals(
  store: &MetadataStore, retention: Duration, cap: usize,
) -> Result<()> {
  resource_retention::sweep_removed(store, &HostWallClock, retention, cap)
    .await
    .map(|_| ())
}

/// The receipt-retention engine, shared by the controller effect and the
/// inline fixture path.
pub(super) async fn sweep_receipts(store: &MetadataStore) -> Result<()> {
  store.apply_receipt_retention().await.map(|_| ())
}

/// The checkpoint-gated tombstone-collection engine, shared by the
/// controller effect and the inline fixture path: without an eligible
/// watermark the pass is a no-op (the gate), with one the bounded sweep
/// engine collects.
pub(super) async fn sweep_collected_tombstones(deps: &OperationDeps) -> Result<()> {
  let planes = deps.planes();
  let store = planes.context.store();
  if let Some(watermark) = cleanup::latest_checkpoint_millis(store).await? {
    sweep::collect_checkpoint_watermark_with_retirements(
      store,
      planes.entropy.as_ref(),
      watermark,
      |node| {
        deps.extensions().routing().graph().forget_origin(&node);
        member_changed(deps.events(), &planes.member_revision, node);
      },
    )
    .await?;
  }
  Ok(())
}
