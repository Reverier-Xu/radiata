use std::sync::{Arc, atomic::AtomicUsize};

use super::{
  super::task_manager::{EffectOutcome, TaskClient, TaskEffect, TaskPayload, TaskSpec},
  OperationDeps,
};
use crate::{
  Error, ReceiptRetentionReport, Result, Task, TaskKind,
  storage::receipt::encode_receipt_retention, task::encode_unit, trigger::evaluate_pass,
};

/// Admits one on-demand receipt-retention pass. The effect runs the
/// same idempotent pass the recovery tick runs on its sweep cadence.
///
/// Admission-time failures are the pure shape checks only (a stopped
/// node); the frozen-store refusal is effect-time and surfaces on the
/// task's `wait`.
pub(crate) async fn apply_receipt_retention(
  tasks: &TaskClient,
) -> Result<Task<ReceiptRetentionReport>> {
  let effect: TaskEffect = Arc::new(|deps, _attempt| {
    Box::pin(async move { reconcile_apply_receipt_retention(deps).await })
  });
  let id = tasks
    .submit(
      TaskSpec::new(TaskKind::APPLY_RECEIPT_RETENTION, TaskPayload::None),
      effect,
    )
    .await?;
  Ok(Task::from_parts(
    id,
    TaskKind::APPLY_RECEIPT_RETENTION,
    tasks.observer.clone(),
  ))
}

/// The receipt-retention effect: the idempotent on-demand pass. The
/// unknown-outcome freeze blocks the pass: a pending unknown may still
/// reference its receipt, and cleanup reports a conflict.
async fn reconcile_apply_receipt_retention(deps: Arc<OperationDeps>) -> Result<EffectOutcome> {
  let planes = deps.planes();
  planes.context.require_unblocked()?;
  let report = planes.context.store().apply_receipt_retention().await?;
  Ok(EffectOutcome::new(encode_receipt_retention(&report)?))
}

/// Admits one core-owned controller pass (the retention sweeps, the
/// checkpoint-gated tombstone collection, the trigger evaluation pass).
/// The effect closes over the kind and dispatches to the same engine
/// body the tick's inline path runs, so the swept/retained sets are
/// identical whichever path the incarnation takes. The pass draws from
/// the controller slot class (its own budget) and declares one attempt,
/// no coalescing, and a cancellable shutdown: the cadence owner skips
/// overlapping passes and the next tick retries a failed one.
pub(crate) async fn admit_core_controller(tasks: &TaskClient, kind: TaskKind) -> Result<Task<()>> {
  let effect_kind = kind.clone();
  let effect: TaskEffect = Arc::new(move |deps, _attempt| {
    let kind = effect_kind.clone();
    Box::pin(async move { reconcile_core_controller(deps, kind).await })
  });
  let id = tasks
    .submit(TaskSpec::new(kind.clone(), TaskPayload::None), effect)
    .await?;
  Ok(Task::from_parts(id, kind, tasks.observer.clone()))
}

/// One controller pass's effect: dispatch to the shared engine body for
/// the kind. A failed engine call is the task's typed terminal failure
/// (observable through the task surface), never a silent drop; a no-op
/// gate (e.g. no eligible cleanup-checkpoint watermark) is a success.
async fn reconcile_core_controller(
  deps: Arc<OperationDeps>, kind: TaskKind,
) -> Result<EffectOutcome> {
  let outcome = if kind == TaskKind::TRACE_RETENTION {
    let limits = deps.planes().config.trace_metadata_limits();
    super::super::retention::sweep_trace_records(
      deps.planes().context.store(),
      deps.planes().entropy.as_ref(),
      trace_live_records(deps.as_ref())?,
      limits.terminal(),
      limits.retention(),
    )
    .await
  } else if kind == TaskKind::RESOURCE_REMOVAL_RETENTION {
    super::super::retention::sweep_resource_removals(
      deps.planes().context.store(),
      deps.planes().config.resource_removal_retention(),
      deps.planes().config.resource_removal_cap(),
    )
    .await
  } else if kind == TaskKind::RECEIPT_RETENTION {
    super::super::retention::sweep_receipts(deps.planes().context.store()).await
  } else if kind == TaskKind::TOMBSTONE_COLLECTION {
    super::super::retention::sweep_collected_tombstones(
      deps.planes().context.store(),
      deps.planes().entropy.as_ref(),
    )
    .await
  } else if kind == TaskKind::TRIGGER_EVALUATION {
    evaluate_pass(deps.planes().context.store(), deps.triggers()).await
  } else {
    return Err(Error::internal("controller kind"));
  };
  match outcome {
    Ok(()) => Ok(EffectOutcome::new(encode_unit()?)),
    Err(error) => {
      tracing::warn!(task = %kind, kind = ?error.kind(), "controller pass failed");
      Err(error)
    }
  }
}

/// The trace sink's live-record counter: the one the retention sweep
/// decrements (the same counter the observability view reads). The sink
/// is born with the packet context on every production incarnation.
fn trace_live_records(deps: &OperationDeps) -> Result<&AtomicUsize> {
  deps
    .planes()
    .packet
    .trace_sink()
    .map(|sink| sink.live_records().as_ref())
    .ok_or_else(|| Error::internal("trace sink"))
}
