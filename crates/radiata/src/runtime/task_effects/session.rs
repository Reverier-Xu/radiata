use std::sync::Arc;

use super::{
  super::{
    dial::dial_member,
    task_manager::{EffectOutcome, TaskClient, TaskEffect, TaskPayload, TaskSpec},
  },
  OperationDeps,
};
use crate::{
  Endpoint, Error, NodeId, Result, SessionChanged, Task, TaskKind,
  extension_registry::ExtensionRegistry,
  session::{
    encode_connect,
    stream::{DialClass, retire_session},
  },
  task::encode_unit,
  transport::registry::Transport,
};

/// Admits one member re-connect: key trust only, no join credential. The
/// effect dials and keeps the session open.
///
/// Admission-time failures are the pure shape checks: the transport
/// selector must resolve in the registry. The dial and member-mode
/// handshake failures are effect-time and surface on the task's
/// [`Task::wait`], with the documented dial contract's retry
/// classification.
pub(crate) async fn connect(
  extensions: &ExtensionRegistry, tasks: &TaskClient, receiver: Endpoint, peer: NodeId,
) -> Result<Task<NodeId>> {
  let transport = extensions.resolve_transport(&receiver.selector())?;
  // The endpoint rides the payload, not just the effect closure: a
  // coalesced submission joins the in-flight dial only when the whole
  // intent (endpoint and peer) equals the in-flight one: a different
  // endpoint for the same peer conflicts.
  let payload = TaskPayload::PeerDial {
    endpoint: receiver.clone(),
    peer: peer.clone(),
  };
  let effect: TaskEffect = Arc::new(move |deps, _attempt| {
    let transport = Arc::clone(&transport);
    let receiver = receiver.clone();
    let peer = peer.clone();
    Box::pin(async move { reconcile_connect(deps, transport, receiver, peer).await })
  });
  let id = tasks
    .submit(TaskSpec::new(TaskKind::CONNECT, payload), effect)
    .await?;
  Ok(Task::from_parts(
    id,
    TaskKind::CONNECT,
    tasks.observer.clone(),
  ))
}

/// The member reconnect effect: one key-trust dial that keeps the session
/// open.
async fn reconcile_connect(
  deps: Arc<OperationDeps>, transport: Arc<dyn Transport>, receiver: Endpoint, peer: NodeId,
) -> Result<EffectOutcome> {
  let planes = deps.planes();
  planes.context.require_unblocked()?;
  let authenticated = dial_member(
    transport,
    planes.driver.clone(),
    planes.sessions.clone(),
    Arc::clone(&planes.packet),
    planes.shutdown_rx.clone(),
    Arc::clone(&planes.connection_tasks),
    receiver,
    &peer,
    DialClass::Caller,
    planes.config.dial_deadline(),
  )
  .await?;
  super::kick_self_descriptor_publication(&deps);
  Ok(EffectOutcome::new(encode_connect(&authenticated)?))
}

/// Admits one session teardown for one peer. The effect closes the
/// session now; the peer's membership is untouched.
///
/// Admission keeps only the shutdown gate; the teardown itself is
/// idempotent (a peer with no session is not an error), so the task's
/// [`Task::wait`] fails only with a session-table failure.
pub(crate) async fn disconnect(tasks: &TaskClient, peer: NodeId) -> Result<Task<()>> {
  let payload = TaskPayload::Peer(peer.clone());
  let effect: TaskEffect = Arc::new(move |deps, _attempt| {
    let peer = peer.clone();
    Box::pin(async move { reconcile_disconnect(deps, peer).await })
  });
  let id = tasks
    .submit(TaskSpec::new(TaskKind::DISCONNECT, payload), effect)
    .await?;
  Ok(Task::from_parts(
    id,
    TaskKind::DISCONNECT,
    tasks.observer.clone(),
  ))
}

/// The disconnect effect: tear the peer's session down and emit the
/// session change.
async fn reconcile_disconnect(deps: Arc<OperationDeps>, peer: NodeId) -> Result<EffectOutcome> {
  let planes = deps.planes();
  retire_session(&planes.sessions, &peer)?;
  deps.events().emit(SessionChanged::new(peer));
  Ok(EffectOutcome::new(encode_unit()?))
}

/// Admits one immediate anti-entropy round. The effect forwards the
/// round request to the sync driver (the cursor owner) and resolves
/// when the round finishes: the driver-side round the wall-clock tick
/// also schedules.
///
/// Admission-time failures are the pure shape checks only (a stopped
/// node); a driver that stopped first surfaces as the task's typed
/// [`crate::ErrorKind::ShuttingDown`].
pub(crate) async fn sync_round(tasks: &TaskClient) -> Result<Task<()>> {
  let effect: TaskEffect =
    Arc::new(|deps, _attempt| Box::pin(async move { reconcile_sync_round(deps).await }));
  let id = tasks
    .submit(
      TaskSpec::new(TaskKind::SYNC_ROUND, TaskPayload::None),
      effect,
    )
    .await?;
  Ok(Task::from_parts(
    id,
    TaskKind::SYNC_ROUND,
    tasks.observer.clone(),
  ))
}

/// The sync-round effect: forward one round request to the sync driver
/// and resolve when the round finishes. The round still executes in
/// the driver (the cursor owner), exactly like the wall-clock tick.
async fn reconcile_sync_round(deps: Arc<OperationDeps>) -> Result<EffectOutcome> {
  let planes = deps.planes();
  let (round, round_rx) = tokio::sync::oneshot::channel();
  if planes.sync_round_requests.send(round).await.is_err() {
    return Err(Error::shutting_down("sync round"));
  }
  round_rx
    .await
    .map_err(|_| Error::shutting_down("sync round"))??;
  Ok(EffectOutcome::new(encode_unit()?))
}
