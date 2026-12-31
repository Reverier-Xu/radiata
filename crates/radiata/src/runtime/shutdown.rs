//! The node's one shutdown sequence: the shared teardown every exit
//! path (explicit, fatal, and active-leave) runs after the supervisor's
//! control loop stops serving arms.

use std::time::Duration;

use tokio::{
  sync::{mpsc, oneshot},
  task::JoinSet,
};

use super::supervisor::{CONTROL_CAPACITY, LifecyclePublisher, RuntimeDependencies};
use crate::{
  ErrorKind, RouteChanged, ShutdownOutcome, ShutdownReason,
  packet::observe::TARGET,
  routing::table::shutdown_routes,
  runtime::{Control, LifecycleSnapshot},
  session::stream::retire_all_sessions,
};

/// The bounded cooperative window the drained connection tasks get at
/// shutdown before only the stragglers are aborted: the graceful
/// signal was already broadcast, so an in-flight consumer drain (a
/// fully received control payload mid persist-and-emit) finishes its
/// apply, while a task that never settles can hold the shutdown reply
/// no longer than this bound. Handles already aborted upstream (the
/// anti-entropy driver and the tick workers) resolve
/// immediately, so a quiet node's shutdown stays prompt.
pub(super) const CONNECTION_TASK_SHUTDOWN_GRACE: Duration = Duration::from_secs(3);

/// The shutdown sequence shared by the explicit, fatal, and active-leave
/// exits: the control channel closes, the task manager drains (the
/// journaled kinds run to their terminal phase), the runtime's own task
/// set tears down, and every queued shutdown reply answers with the one
/// reason.
pub(super) async fn finish_shutdown(
  mut control: mpsc::Receiver<Control>, mut tasks: JoinSet<()>,
  mut dependencies: RuntimeDependencies, mut drained: Vec<tokio::task::JoinHandle<()>>,
  lifecycle: &mut LifecyclePublisher, first_reply: Option<oneshot::Sender<ShutdownOutcome>>,
  reason: ShutdownReason,
) {
  // Also covers early startup failure, before a supervisor exists.
  // Stop handoffs before waiting on any journaled operation. A pending
  // accept may still be needed to acknowledge a provider's close.
  if let Some(operations) = &dependencies.operations {
    let _ = operations.planes().shutdown.send(());
  }
  lifecycle.publish(LifecycleSnapshot::shutting_down());
  control.close();
  if let Err(error) = retire_all_sessions(&dependencies.sessions, |_| {}) {
    tracing::warn!(kind = ?error.kind(), "session table teardown failed");
  }

  // The task manager goes first: it stops admitting, releases every
  // cancellable effect, and awaits the journaled kinds (leave,
  // frozen-journal resolution) to their terminal phase. Only then does the
  // node's own task set shut down: the effects still need the storage and
  // session machinery this teardown releases.
  if let Some(manager) = dependencies.task_manager.take() {
    manager.begin_shutdown();
    manager.drain().await;
  }

  // A journaled leave may need a pending accept to acknowledge close.
  // Only after drain can we abort remaining loops without racing leave
  // or missing a listener published by an in-flight effect.
  super::listeners::shutdown_listeners(&dependencies.listeners).await;

  let mut queued_replies = Vec::with_capacity(CONTROL_CAPACITY);
  while let Ok(Control::Shutdown { reply }) = control.try_recv() {
    queued_replies.push(reply);
  }
  tasks.shutdown().await;
  // Join the aborted tick workers before taking their dials. Only a
  // tracked task can now add another handle (a dial handing off a kept
  // session). Join each generation before taking its children: an empty
  // registry then means no producer is left, not just a quiet instant.
  let deadline = tokio::time::Instant::now() + CONNECTION_TASK_SHUTDOWN_GRACE;
  loop {
    for mut handle in drained {
      if tokio::time::timeout_at(deadline, &mut handle)
        .await
        .is_err()
      {
        handle.abort();
        let _ = handle.await;
      }
    }
    drained = std::mem::take(
      &mut *dependencies
        .connection_tasks
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner),
    );
    if drained.is_empty() {
      break;
    }
  }
  // No pump or session can start another consumer. Their admitted work
  // has the remainder of the same grace window; even on timeout, join
  // aborted consumers before crossing the storage barrier.
  if let Some(operations) = &dependencies.operations {
    let mut consumers = std::mem::take(
      &mut *operations
        .planes()
        .packet
        .consumers
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner),
    );
    if tokio::time::timeout_at(deadline, async {
      while consumers.join_next().await.is_some() {}
    })
    .await
    .is_err()
    {
      consumers.shutdown().await;
    }
  }
  // A registered route may have lost its handoff or its pump. Wait for
  // session readers too, so a late downstream failure takes precedence.
  for route in shutdown_routes(&dependencies.routes) {
    tracing::info!(target: TARGET, trace_id = %route.trace_id(),
      node = dependencies.context.as_ref().map(|context| context.identity().node().as_str()),
      role = "source", destination = route.selected_node().map(crate::NodeId::as_str),
      stage = "terminal", phase = "shutdown", result = "failed", error = ?ErrorKind::ShuttingDown,
      bytes = route.bytes_forwarded(), "outbound cancelled at shutdown");
    dependencies
      .events
      .emit(RouteChanged::new(route.handle().clone()));
  }
  // The storage execution completion barrier:
  // every runtime plane is torn down above, so no new execution can
  // start; the storage flush now resolves only when every detached
  // execution the node spawned has ended (committed, failed, or rolled
  // back) and every snapshot execution has released its handle, commit
  // and read alike, so the shutdown reply returns only once no
  // in-flight execution still holds the database. A still-live read
  // would otherwise pin the file lock past
  // the reply and restarts would race it. Like the task manager's journaled
  // drain, the wait is deliberately unbounded: it awaits durability
  // obligations, not cancellable effects. A flush failure is diagnosed
  // and teardown continues, because the reply itself must still answer.
  if let Some(context) = dependencies.context.as_ref()
    && let Err(error) = context.store().provider().flush().await
  {
    tracing::warn!(
      kind = ?error.kind(),
      "storage execution completion barrier failed at shutdown"
    );
  }
  // The terminal route events are already buffered. Release both sets of
  // senders before `stop` wakes observers, even if handles retain the hub.
  dependencies.events.close().await;
  drop(control);
  drop(dependencies);

  let reason = lifecycle.stop(reason);
  if let Some(reply) = first_reply {
    let _ = reply.send(ShutdownOutcome::new(reason));
  }
  for reply in queued_replies {
    let _ = reply.send(ShutdownOutcome::new(reason));
  }
}
