use std::sync::Arc;

use super::super::task_manager::{EffectOutcome, TaskClient, TaskEffect, TaskPayload, TaskSpec};
use crate::{
  Result, Task, TaskKind,
  task::encode_unit,
  trigger::{TriggerRow, put_trigger_row, remove_trigger_row},
};

/// Admits one trigger declaration registration: the caller-built row
/// (the facade has already validated the pattern frame and the target
/// reconciler) persists durably through the core-verb entry: a
/// replace-with-monotone-watermark write whose commit verdict is
/// fail-closed (see `crate::trigger::put_trigger_row`). One
/// attempt, no coalescing, cancellable: the caller re-drives a typed
/// failure.
pub(crate) async fn register_trigger(tasks: &TaskClient, row: TriggerRow) -> Result<Task<()>> {
  let effect: TaskEffect = Arc::new(move |deps, _attempt| {
    let row = row.clone();
    Box::pin(async move {
      put_trigger_row(
        deps.planes().context.store(),
        deps.planes().entropy.as_ref(),
        &row,
      )
      .await?;
      Ok(EffectOutcome::new(encode_unit()?))
    })
  });
  let id = tasks
    .submit(
      TaskSpec::new(TaskKind::REGISTER_TRIGGER, TaskPayload::None),
      effect,
    )
    .await?;
  Ok(Task::from_parts(
    id,
    TaskKind::REGISTER_TRIGGER,
    tasks.observer.clone(),
  ))
}

/// Admits one trigger declaration removal by name. Idempotent: an
/// absent name succeeds, and so does a removal whose conditional
/// commit loses a race to a concurrent removal; a name that keeps
/// being re-registered under the removal re-drives bounded in the
/// store write and then fails typed (see
/// `crate::trigger::remove_trigger_row`).
pub(crate) async fn remove_trigger(tasks: &TaskClient, name: String) -> Result<Task<()>> {
  let effect: TaskEffect = Arc::new(move |deps, _attempt| {
    let name = name.clone();
    Box::pin(async move {
      remove_trigger_row(
        deps.planes().context.store(),
        deps.planes().entropy.as_ref(),
        &name,
      )
      .await?;
      Ok(EffectOutcome::new(encode_unit()?))
    })
  });
  let id = tasks
    .submit(
      TaskSpec::new(TaskKind::REMOVE_TRIGGER, TaskPayload::None),
      effect,
    )
    .await?;
  Ok(Task::from_parts(
    id,
    TaskKind::REMOVE_TRIGGER,
    tasks.observer.clone(),
  ))
}
