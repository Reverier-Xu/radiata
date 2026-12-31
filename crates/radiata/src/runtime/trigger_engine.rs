//! The trigger dispatch engine: one long-lived task that is the single
//! dispatch point for trigger fires. It drives the shared `sched` task
//! table (sleeping until the soonest registered time-trigger window,
//! then admitting the due batch), and matches the live resource-change stream
//! against the event-trigger cache the evaluation pass refreshes,
//! reusing the emit-side predicate evaluation (one matching path, never
//! a second one). Each fire admits its target through the
//! ordinary public task surface (`node.tasks().submit`), with the
//! declared overlap policy: a fire whose target already has a live
//! (non-terminal) run for the same trigger is skipped, never queued.
//!
//! Shutdown: the engine observes the incarnation's shutdown signal and
//! exits; it is one task for the node's lifetime (bounded accounting),
//! never one per fire.
//!
//! Event-trigger delivery follows the transient change-stream contract:
//! a lagged engine warns and moves on (the predicate is a pure function
//! of the event, so there is nothing to replay), while time triggers'
//! durability rides the declaration rows: the `sched` table is rebuilt
//! from them on every incarnation, and a window missed while the node
//! was down is skipped, never replayed.

use std::{collections::BTreeMap, sync::Arc};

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

/// The evaluation worker owns both startup and periodic refreshes. This
/// engine only dispatches from the installed table and the live stream.
pub(super) async fn run_trigger_engine(
  deps: Arc<OperationDeps>, tasks: super::task_manager::TaskClient, handle: NodeHandle,
  mut shutdown: tokio::sync::watch::Receiver<()>,
) {
  let mut events = deps
    .events()
    .subscribe::<ResourceChanged>(EventOptions::new());
  let mut in_flight = InFlight::new();
  loop {
    tokio::select! {
      _ = shutdown.changed() => break,
      // The evaluation pass changed the table: recompute the next
      // instant so the loop never sleeps on a stale one.
      _ = deps.triggers().changed() => {}
      fires = wait_for_time_batch(deps.triggers()) => {
        for fire in fires {
          dispatch_fire(&deps, &tasks, &handle, &mut in_flight, fire).await;
        }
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
}

/// Only advance the table once the timer wins. A refresh or an event
/// can cancel this wait without consuming a pending window.
fn wait_for_time_batch(state: &trigger::TriggerState) -> impl Future<Output = Vec<TriggerFire>> {
  let now = trigger::timestamp_now();
  let timer = state
    .next_fire(now)
    .map(|at| (at, tokio::time::sleep(trigger::wait_until(now, at))));
  async move {
    let Some((scheduled_at, sleep)) = timer else {
      return std::future::pending().await;
    };
    sleep.await;
    state.fire_due(scheduled_at, trigger::timestamp_now())
  }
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
  use std::time::{Duration, SystemTime};

  use super::*;
  use crate::{
    TaskKind, TaskOrdinal, TaskPhase, identity::testing::SequenceEntropy, task::TaskReconcilePolicy,
  };

  #[tokio::test]
  async fn delayed_dispatch_skips_the_stale_batch_then_resumes_once() {
    let store = crate::storage::MetadataStore::open(
      &crate::identity::testing::fresh_reference().1,
      Duration::from_secs(30),
    )
    .await
    .unwrap();
    let state = trigger::TriggerState::default();
    let row = trigger::prepare_time_trigger(
      "tick",
      "{*}-{*}-{*}T{*}:{*}:{*}Z",
      crate::QualifiedTag::parse("example.org/tasks/probe").unwrap(),
    )
    .unwrap();
    trigger::put_trigger_row(&store, &SequenceEntropy::default(), &row)
      .await
      .unwrap();
    trigger::evaluate_pass(&store, &state).await.unwrap();

    // Arm the engine timer, then withhold polls across several actual
    // wall-clock windows. Advancing Tokio time would not advance sched.
    let scheduled = state.next_fire(trigger::timestamp_now()).unwrap();
    let delayed = wait_for_time_batch(&state);
    let resume = sched::Timestamp::from_millisecond(scheduled.as_millisecond() + 3_000).unwrap();
    let resumed = tokio::time::timeout(Duration::from_secs(10), async {
      loop {
        let now = trigger::timestamp_now();
        if now >= resume {
          break now;
        }
        tokio::time::sleep(trigger::wait_until(now, resume)).await;
      }
    })
    .await
    .unwrap();
    assert!(delayed.await.is_empty());
    assert!(state.next_fire(resumed).unwrap() > resumed);

    let batch = tokio::time::timeout(Duration::from_secs(10), async {
      loop {
        let fires = wait_for_time_batch(&state).await;
        if !fires.is_empty() {
          break fires;
        }
      }
    })
    .await
    .unwrap();
    assert_eq!(batch.len(), 1);
    assert_eq!(batch[0].trigger, "tick");
  }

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
          .update(&id, |record| record.phase = TaskPhase::Succeeded)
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
