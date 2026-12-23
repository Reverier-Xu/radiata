use std::sync::Arc;

use super::{
  super::task_manager::{EffectOutcome, TaskClient, TaskEffect, TaskPayload, TaskSpec},
  OperationDeps, ensure_self_descriptor,
};
use crate::{
  Error, ErrorKind, ResourceMutationView, ResourceName, ResourceOrigin, ResourceVersion,
  ResourceWrite, Result, Task, TaskKind,
  extension_registry::ExtensionRegistry,
  resource::{self, ResourceRecord, encode_resource_mutation, store as resource_store},
  task::{apply_resource_hooks, notify_resource_observers},
};

/// Admits one resource write intent as a candidate record
/// (`PutResource`): `put` passes `None` (last-writer-wins) and
/// `put_expected` passes the compare-and-swap precondition. The effect
/// stamps and commits the record in one conditional transaction.
///
/// Admission-time failures are the pure shape checks (a stopped node, a
/// malformed write, a resource hook's rejection) plus the hook-composed
/// write; the frozen-store refusal, the CAS loss, and every commit
/// failure are effect-time and surface on the task's [`Task::wait`] (a
/// lost CAS as [`ErrorKind::Conflict`]).
pub(crate) async fn put_resource(
  extensions: &ExtensionRegistry, tasks: &TaskClient, write: ResourceWrite,
  expected: Option<ResourceVersion>,
) -> Result<Task<ResourceMutationView>> {
  resource::check_write_shape(write.name(), write.labels())?;
  let write = apply_resource_hooks(&extensions.resource_hooks(), write)?;
  // The write intent is a single-use value (no `Clone`), so the effect
  // owns it through an `Arc` every retry attempt reborrows.
  let write = Arc::new(write);
  let effect: TaskEffect = Arc::new(move |deps, _attempt| {
    let write = Arc::clone(&write);
    let expected = expected.clone();
    Box::pin(async move { reconcile_put_resource(deps, write, expected).await })
  });
  let payload = TaskPayload::None;
  let id = tasks
    .submit(TaskSpec::new(TaskKind::PUT_RESOURCE, payload), effect)
    .await?;
  Ok(Task::from_parts(
    id,
    TaskKind::PUT_RESOURCE,
    tasks.observer.clone(),
  ))
}

/// The put effect: stamp the host wall-clock
/// tuple and commit the whole record in one conditional transaction under
/// the shared bounded commit-race retry. A committed winner emits exactly
/// one [`crate::ResourceChanged`] after durability; an accepted but
/// superseded candidate emits nothing, and an indeterminate commit
/// reports `CommitUnknown` without an event. The resource hooks'
/// `observed` fires on the accepted record after this node's own commit
/// lands, before the task terminalizes.
async fn reconcile_put_resource(
  deps: Arc<OperationDeps>, write: Arc<ResourceWrite>, expected: Option<ResourceVersion>,
) -> Result<EffectOutcome> {
  let planes = deps.planes();
  planes.context.require_unblocked()?;
  ensure_self_descriptor(&deps).await?;
  let context = Arc::clone(&planes.context);
  let writer = context.identity().node().clone();
  let labels = write.labels().clone();
  // Shared reborrows so the retry closure can capture by reference and
  // stay callable (FnMut) across attempts.
  let write = &write;
  let labels = &labels;
  let writer = &writer;
  let expected = &expected;
  let events = deps.events();
  let context = &context;
  let committed = super::super::resources::with_commit_race_retry("resource put", || {
    Box::pin(async move {
      // The caller's expected version is the only authority on which
      // register state the write may replace. This pre-check is the
      // early bail; the authoritative re-verification runs inside the
      // commit's own snapshot (`commit_expected_record`), so the
      // precondition cannot race away: a register that moved past the
      // expected version refuses the write, so a tuple winner never
      // silently overwrites it. A mismatch is final and never
      // retried; the CAS race guard below covers only the
      // snapshot-commit window and re-runs this check per attempt.
      if let Some(expected) = expected {
        let stored = resource_store::read_record(context.store(), write.name())
          .await?
          .ok_or_else(|| Error::not_found("resource"))?;
        if !expected.matches_record(&stored) {
          return Ok(super::super::resources::CommitRace::Final(Err(
            Error::conflict("resource version"),
          )));
        }
      }
      let timestamp_millis =
        super::super::resources::issue_write_stamp(&planes.resource_write_clock);
      let record = ResourceRecord::new(
        write.name().clone(),
        labels.resource_type().clone(),
        labels.uri().clone(),
        labels.custom_labels().clone(),
        timestamp_millis,
        writer.clone(),
        0,
        false,
      )?;
      let accepted = resource::select::resource_view(&record);
      match resource_store::commit_expected_record(
        context.store(),
        planes.entropy.as_ref(),
        &record,
        expected.as_ref(),
      )
      .await
      {
        // A lost register race is the only retryable outcome; every
        // other error inside the attempt is final.
        Err(error) if error.kind() == ErrorKind::Conflict => {
          Ok(super::super::resources::CommitRace::Raced(error))
        }
        Err(error) => Err(error),
        Ok(outcome) => Ok(super::super::resources::CommitRace::Final(Ok((
          accepted,
          record.name().clone(),
          record.removed(),
          outcome,
        )))),
      }
    })
  })
  .await?;
  let (accepted, name, removal, outcome) = committed;
  // A preconditioned write that lost the tuple can no longer be
  // replacing the expected version: the register moved past it, so the
  // precondition surfaces as an explicit conflict.
  let superseded = if expected.is_some() {
    None
  } else {
    Some(ResourceMutationView::new(accepted.clone(), false))
  };
  let view = super::super::resources::resource_mutation_outcome(
    events,
    &name,
    ResourceOrigin::Local,
    removal,
    outcome,
    ResourceMutationView::new(accepted.clone(), true),
    superseded,
  )?;
  notify_resource_observers(
    deps.observation_lanes()?,
    &deps.extensions().resource_hooks(),
    view.accepted(),
  )
  .await;
  Ok(EffectOutcome::new(encode_resource_mutation(&view)?))
}

/// Admits one resource removal (`RemoveResource`): the removal commits
/// only when the locally stored winner still equals `expected` exactly
/// and the removal strictly wins the tuple.
///
/// Admission-time failures are the pure shape checks only (a stopped
/// node); the frozen-store refusal, the stale-observation conflict, and
/// every commit failure are effect-time and surface on the task's
/// [`Task::wait`].
pub(crate) async fn delete_resource(
  tasks: &TaskClient, name: ResourceName, expected: ResourceVersion,
) -> Result<Task<ResourceMutationView>> {
  let effect: TaskEffect = Arc::new(move |deps, _attempt| {
    let name = name.clone();
    let expected = expected.clone();
    Box::pin(async move { reconcile_delete_resource(deps, name, expected).await })
  });
  let payload = TaskPayload::None;
  let id = tasks
    .submit(TaskSpec::new(TaskKind::DELETE_RESOURCE, payload), effect)
    .await?;
  Ok(Task::from_parts(
    id,
    TaskKind::DELETE_RESOURCE,
    tasks.observer.clone(),
  ))
}

/// The removal effect: remove only when the stored
/// winner still equals the caller's observed version exactly and the
/// removal strictly wins the tuple. The removal record carries the
/// winner's labels (removal evidence stays comparable), and the effect
/// touches core metadata only: the resource URI is never followed and
/// no caller object is deleted. The resource hooks' `observed` fires on
/// the removal record after this node's own commit lands.
async fn reconcile_delete_resource(
  deps: Arc<OperationDeps>, name: ResourceName, expected: ResourceVersion,
) -> Result<EffectOutcome> {
  let planes = deps.planes();
  planes.context.require_unblocked()?;
  ensure_self_descriptor(&deps).await?;
  let context = Arc::clone(&planes.context);
  let writer = context.identity().node().clone();
  // The snapshot-exact CAS can lose a race against a concurrent internal
  // committer, so the observation and commit re-run within a bounded
  // retry; the caller's `expected` stays the only authority on which
  // register state the removal may replace.
  // Shared reborrows so the retry closure can capture by reference and
  // stay callable (FnMut) across attempts; the outer `name` is cloned
  // per attempt and re-bound to the helper's result afterwards.
  let writer = &writer;
  let expected = &expected;
  let events = deps.events();
  let context = &context;
  let name = &name;
  let view = super::super::resources::with_commit_race_retry("resource removal", || {
    Box::pin(async move {
      let store = context.store();
      let stored = resource_store::read_record(store, name)
        .await?
        .ok_or_else(|| Error::not_found("resource"))?;
      if !expected.matches_record(&stored) {
        // A stale observation never becomes a newer wall-clock winner:
        // the caller's expected version is final, never retried.
        return Ok(super::super::resources::CommitRace::Final(Err(
          Error::conflict("resource version"),
        )));
      }
      if stored.removed() {
        // The exact removal already won: idempotent, no new transition
        // (and no event: only a fresh install emits).
        return Ok(super::super::resources::CommitRace::Final(Ok(
          ResourceMutationView::new(resource::select::resource_view(&stored), true),
        )));
      }
      // The removal rides the same monotonic issue clock as a put, so a
      // writer removing its own fresh record always outranks it, and a
      // rolled-back host clock cannot issue a stale-looking stamp.
      let timestamp_millis =
        super::super::resources::issue_write_stamp(&planes.resource_write_clock);
      // A synced record may legally carry the maximum rank; a saturated
      // register cannot host a further removal and fails closed, never
      // wrapping the rank order.
      let removal_rank = stored
        .removal_rank()
        .checked_add(1)
        .ok_or_else(|| Error::conflict("resource removal rank"))?;
      // The removal record is built exactly like a put's (`removed =
      // true`): one canonical encode, one digest.
      let removal = ResourceRecord::new(
        name.clone(),
        stored.resource_type().clone(),
        stored.resource_uri().clone(),
        stored.labels().clone(),
        timestamp_millis,
        writer.clone(),
        removal_rank,
        true,
      )?;
      if !removal.wins_over(&stored) {
        // A rolled-back host clock cannot pose as a newer winner: the
        // removal is refused and the live record stays.
        return Ok(super::super::resources::CommitRace::Final(Err(
          Error::conflict("resource removal clock"),
        )));
      }
      match resource_store::commit_removal(store, planes.entropy.as_ref(), &removal, &stored).await
      {
        // A lost register race is the only retryable outcome.
        Err(error) if error.kind() == ErrorKind::Conflict => {
          Ok(super::super::resources::CommitRace::Raced(error))
        }
        Err(error) => Err(error),
        Ok(outcome) => {
          // A committed removal emits exactly one event after
          // durability; the raced/moved/indeterminate arms below never
          // reach the emit as successes. A removal has no accepted-
          // loser report: a register move conflicts.
          Ok(super::super::resources::CommitRace::Final(
            super::super::resources::resource_mutation_outcome(
              events,
              name,
              ResourceOrigin::Local,
              removal.removed(),
              outcome,
              ResourceMutationView::new(resource::select::resource_view(&removal), true),
              None,
            ),
          ))
        }
      }
    })
  })
  .await?;
  notify_resource_observers(
    deps.observation_lanes()?,
    &deps.extensions().resource_hooks(),
    view.accepted(),
  )
  .await;
  Ok(EffectOutcome::new(encode_resource_mutation(&view)?))
}
