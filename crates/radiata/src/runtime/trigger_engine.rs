//! The trigger dispatch engine: one long-lived task that is the single
//! dispatch point for trigger fires. It drives the shared `sched` task
//! table (sleeping until the soonest registered time-trigger window,
//! then firing the due tick), drains the bounded fire queue the table's
//! callbacks enqueue into, and matches the live resource-change stream
//! against the event-trigger cache the evaluation pass refreshes,
//! reusing the emit-side predicate evaluation (one matching path, never
//! a second one). Each fire admits its target through the
//! ordinary public task surface (`node.tasks().submit`), with the
//! declared overlap policy: a fire whose target already has a live
//! (non-terminal) run for the same trigger is skipped, never queued.
//!
//! Shutdown: the engine observes the incarnation's shutdown signal and
//! exits; it is one task for the node's lifetime (bounded accounting),
//! never one per fire. The `sched` runs it spawned (empty callback
//! futures) are aborted and awaited with it.
//!
//! Event-trigger delivery follows the transient change-stream contract:
//! a lagged engine warns and moves on (the predicate is a pure function
//! of the event, so there is nothing to replay), while time triggers'
//! durability rides the declaration rows: the `sched` table is rebuilt
//! from them on every incarnation, and a window missed while the node
//! was down is skipped, never replayed.

use std::{collections::BTreeMap, sync::Arc, time::Duration};

use tokio::{sync::mpsc, task::JoinSet};

use super::task_effects::OperationDeps;
use crate::{
  CustomTaskSpec, NodeHandle, ResourceChanged, TaskId, TriggerFired, TriggerResource,
  node::{EventOptions, EventReceive},
  task::TaskTable,
  trigger::{self, TriggerFire},
};

/// The engine's overlap bookkeeping: one live target run per trigger.
type InFlight = BTreeMap<String, TaskId>;

fn overlaps(in_flight: &mut InFlight, name: &str, table: &TaskTable) -> bool {
  let live = |id: &TaskId| {
    table
      .status(id)
      .is_some_and(|status| !status.phase().is_terminal())
  };
  if in_flight.len() >= trigger::TRIGGER_ROW_CAP {
    // Deleted names may never fire again. Keep only live runs (bounded
    // by task admission), including those whose names might be reused.
    in_flight.retain(|_, id| live(id));
    in_flight.contains_key(name)
  } else {
    in_flight.get(name).is_some_and(live)
  }
}

/// Runs the engine until the incarnation shuts down (or the fire
/// queue's senders are all gone). Before the loop, one evaluation pass
/// loads the event-trigger cache and the `sched` time-trigger table
/// immediately (the table's callbacks enqueue into the queue this loop
/// drains); a startup failure is a warn, and the next controller pass
/// refreshes both halves anyway.
pub(super) async fn run_trigger_engine(
  deps: Arc<OperationDeps>, tasks: super::task_manager::TaskClient, handle: NodeHandle,
  mut fires: mpsc::Receiver<TriggerFire>, mut shutdown: tokio::sync::watch::Receiver<()>,
) {
  if let Err(error) = trigger::evaluate_pass(deps.planes().context.store(), deps.triggers()).await {
    tracing::warn!(kind = ?error.kind(), "the trigger engine's startup pass failed");
  }
  let mut events = deps
    .events()
    .subscribe::<ResourceChanged>(EventOptions::new());
  let mut in_flight = InFlight::new();
  let mut runs = JoinSet::new();
  loop {
    // Reap finished sched runs so the set stays bounded, then compute
    // the soonest pending window from the current table.
    while let Some(result) = runs.try_join_next() {
      if let Err(error) = result {
        tracing::warn!(%error, "a scheduled trigger run failed");
      }
    }
    let now = trigger::timestamp_now();
    let next = deps.triggers().next_fire(now);
    let wait = next.map(|at| trigger::wait_until(now, at));
    tokio::select! {
      _ = shutdown.changed() => break,
      // The evaluation pass changed the table: recompute the next
      // instant so the loop never sleeps on a stale one.
      _ = deps.triggers().changed() => {}
      _ = tokio::time::sleep(wait.unwrap_or(Duration::ZERO)), if next.is_some() => {
        let Some(scheduled_at) = next else {
          continue;
        };
        let started_at = trigger::timestamp_now();
        for run in deps.triggers().fire_due(scheduled_at, started_at) {
          runs.spawn(run);
        }
      }
      fire = fires.recv() => {
        let Some(fire) = fire else {
          break;
        };
        dispatch_fire(&deps, &tasks, &handle, &mut in_flight, fire).await;
      }
      received = events.recv() => {
        match received {
          Ok(EventReceive::Item(event)) => {
            dispatch_event(&deps, &tasks, &handle, &mut in_flight, &event).await;
          }
          Ok(EventReceive::Lagged { missed }) => {
            tracing::warn!(missed, "the trigger engine lagged the change stream");
          }
          // recv never yields Empty (that is try_recv's poll-level
          // pending); the arm documents the contract.
          Ok(EventReceive::Empty) => {}
          // The engine holds an operation-deps clone (an event-hub
          // owner) for its whole lifetime, so the subscription only
          // closes with the incarnation.
          Ok(EventReceive::Closed) => break,
          Err(error) => {
            tracing::warn!(kind = ?error.kind(), "the trigger engine's subscription failed");
            break;
          }
        }
      }
    }
  }
  // The scheduled runs are empty callback futures; shutting the set
  // down only clears the table's in-flight flags.
  runs.shutdown().await;
}

/// Matches one live resource change against the cached event triggers:
/// the emit-side evaluation (`SubscriptionPredicate::admits_resource`),
/// the same conjunction the hub applies to watch subscribers.
async fn dispatch_event(
  deps: &Arc<OperationDeps>, tasks: &super::task_manager::TaskClient, handle: &NodeHandle,
  in_flight: &mut InFlight, event: &ResourceChanged,
) {
  tracing::trace!(
    node = %deps.planes().context.identity().node(),
    resource = %event.resource(),
    version = ?event.version(),
    origin = ?event.origin(),
    "trigger engine observed resource change"
  );
  let mut change = None;
  for (name, trigger) in deps.triggers().event_rows() {
    if trigger
      .predicate
      .admits_resource(event.resource(), event.labels())
    {
      dispatch_fire(
        deps,
        tasks,
        handle,
        in_flight,
        TriggerFire {
          trigger: name,
          resource_change: Some(Arc::clone(
            change.get_or_insert_with(|| Arc::new(TriggerResource::from_event(event))),
          )),
          target: trigger.target,
        },
      )
      .await;
    } else {
      tracing::trace!(
        node = %deps.planes().context.identity().node(),
        trigger = %name,
        resource = %event.resource(),
        version = ?event.version(),
        "resource change did not match trigger"
      );
    }
  }
}

/// Dispatches one fire: the overlap policy is skip (a live run for the
/// same trigger skips the fire), and the target admits through the
/// ordinary public task surface. `TriggerFired` is emitted once per
/// admitted run: a skipped or refused fire emits nothing.
async fn dispatch_fire(
  deps: &Arc<OperationDeps>, tasks: &super::task_manager::TaskClient, handle: &NodeHandle,
  in_flight: &mut InFlight, fire: TriggerFire,
) {
  if overlaps(in_flight, &fire.trigger, &tasks.observer.table) {
    tracing::debug!(
      node = %deps.planes().context.identity().node(),
      trigger = %fire.trigger,
      resource_change = ?fire.resource_change,
      "trigger fire skipped: the target is already in flight"
    );
    return;
  }
  match handle
    .tasks()
    .submit(CustomTaskSpec::triggered(
      fire.target.clone(),
      fire.resource_change.clone(),
    ))
    .await
  {
    Ok(task) => {
      in_flight.insert(fire.trigger.clone(), task.id().clone());
      tracing::debug!(
        node = %deps.planes().context.identity().node(),
        trigger = %fire.trigger,
        resource_change = ?fire.resource_change,
        task = %task.id(),
        "trigger target admitted"
      );
      deps
        .events()
        .emit(TriggerFired::new(fire, task.id().clone()));
    }
    Err(error) => {
      tracing::warn!(
        node = %deps.planes().context.identity().node(),
        trigger = %fire.trigger,
        target = %fire.target,
        resource_change = ?fire.resource_change,
        kind = ?error.kind(),
        "trigger target admission failed"
      );
    }
  }
}

#[cfg(test)]
mod tests {
  use std::time::SystemTime;

  use super::*;
  use crate::{
    TaskKind, TaskOrdinal, TaskPhase, identity::testing::SequenceEntropy, task::TaskReconcilePolicy,
  };

  #[test]
  fn name_churn_reclaims_finished_runs_but_preserves_live_overlap() {
    let table = TaskTable::new();
    let mut in_flight = InFlight::new();
    let entropy = SequenceEntropy::default();
    for index in 0..trigger::TRIGGER_ROW_CAP * 2 {
      let name = format!("trigger-{index}");
      assert!(!overlaps(&mut in_flight, &name, &table));
      let id = TaskId::generate(&entropy).unwrap();
      assert!(table.insert_pending(
        &id,
        TaskOrdinal::new(index as u64),
        TaskKind::SYNC_ROUND,
        TaskReconcilePolicy::EXTENSION,
        SystemTime::UNIX_EPOCH,
      ));
      if index != 0 {
        table
          .update(&id, |entry| {
            entry
              .status
              .send_modify(|record| record.phase = TaskPhase::Succeeded);
          })
          .unwrap()
          .unwrap();
      }
      in_flight.insert(name, id);
      assert!(in_flight.len() <= trigger::TRIGGER_ROW_CAP);
    }
    assert!(overlaps(&mut in_flight, "trigger-0", &table));
    assert!(!overlaps(&mut in_flight, "trigger-1", &table));
  }
}
