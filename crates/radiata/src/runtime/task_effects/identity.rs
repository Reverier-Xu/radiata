use std::{collections::BTreeSet, sync::Arc};

use super::{
  super::{
    dial::{connect_with_deadline, keep_outbound_session},
    recovery::departed_exclusions,
    supervisor::ListenerRegistry,
    task_manager::{EffectOutcome, TaskClient, TaskEffect, TaskPayload, TaskSpec},
  },
  EffectPlanes, OperationDeps, track_connection_task,
};
use crate::{
  ConnectivityStatus, DeclareInterruptedTransactionUncommitted, Endpoint, Error, ErrorKind,
  IdentityReplaced, IssuedMergeCredential, LeaveOutcome, ListenerId, MemberChanged, MemberStatus,
  MemberView, MergeView, NodeId, NodeMetadataPatch, NodeRevoked, PublicKey,
  ReplaceIdentityAndDeleteOldCoreMetadata, Result, RevokeOutcome, SessionChanged, Task, TaskKind,
  TransactionId,
  audit::{DialInitiator, dial_settled, dial_started},
  extension_registry::ExtensionRegistry,
  identity::{
    cleanup::{encode_checkpoint, issue_checkpoint, persist_cleanup_record, sign_cleanup_record},
    credential::MergeCredential,
    leave::{encode_leave, journal_leave, run_leave},
    merge::encode_join,
    records::TerminalInstall,
    revocation::{
      encode_revoke, purge_revocation_record, revoke_trusted_binding, sign_revocation_record,
    },
  },
  membership::{
    apply_metadata_patch, descriptor_namespace, encode_member, member_view,
    page::decode_stored_row,
    store as membership_store,
    sync::{PublishedEndpoints, announce_leave},
  },
  protocol::credential::CredentialSecret,
  session::stream::{DialClass, retire_all_sessions, retire_session_deferred},
  task::encode_unit,
  time::now,
  transport::registry::Transport,
};

/// Admits one join: the receiver's listen endpoint plus the live join
/// credential it issued. The effect dials, merges, and keeps the session
/// open.
///
/// Admission-time failures are the pure shape checks: the transport
/// selector must resolve in the registry. The dial, the merge handshake,
/// and the frozen-store refusal are effect-time and surface on the task's
/// [`Task::wait`].
pub(crate) async fn join(
  extensions: &ExtensionRegistry, tasks: &TaskClient, receiver: Endpoint,
  credential: MergeCredential,
) -> Result<Task<MergeView>> {
  let transport = extensions.resolve_transport(&receiver.selector())?;
  // The credential is deliberately not `Clone`; the effect needs it on
  // every retry attempt, so it is shared.
  let credential = Arc::new(credential);
  let effect: TaskEffect = Arc::new(move |deps, _attempt| {
    let transport = Arc::clone(&transport);
    let receiver = receiver.clone();
    let credential = Arc::clone(&credential);
    Box::pin(async move { reconcile_join(deps, transport, receiver, credential).await })
  });
  let id = tasks
    .submit(TaskSpec::new(TaskKind::JOIN, TaskPayload::None), effect)
    .await?;
  Ok(Task::from_parts(id, TaskKind::JOIN, tasks.observer.clone()))
}

/// The join effect: dial under the configured deadline, merge with the
/// presented credential, and keep the session open.
async fn reconcile_join(
  deps: Arc<OperationDeps>, transport: Arc<dyn Transport>, receiver: Endpoint,
  credential: Arc<MergeCredential>,
) -> Result<EffectOutcome> {
  let planes = deps.planes();
  planes.context.require_unblocked()?;
  // The join dial's peer identity is the receiver endpoint: the peer node
  // id is only learned after the merge, so both audit lines carry the
  // endpoint to name one identity from start to settle.
  let peer = receiver.to_string();
  dial_started(&peer, DialInitiator::Caller);
  let result = async {
    let mut connection =
      connect_with_deadline(&transport, receiver.clone(), planes.config.dial_deadline()).await?;
    let hint = connection
      .merge_hint()
      .cloned()
      .ok_or_else(|| Error::authentication_failed("join hint"))?;
    let secret = CredentialSecret::from_credential(&credential);
    let (session, view) = planes.driver.merge(&mut connection, &hint, secret).await?;
    // Keep the merge session open so both sides can stream packets over it.
    // The view returns only after the session table registers the entry, so
    // the caller's first packet cannot race registration.
    let connection_tasks = Arc::clone(&planes.connection_tasks);
    keep_outbound_session(
      connection,
      session,
      Arc::clone(&planes.packet),
      planes.sessions.clone(),
      planes.shutdown_rx.clone(),
      receiver,
      DialClass::Caller,
      |session_task| track_connection_task(&connection_tasks, session_task),
    )
    .await?;
    // A joiner need not bind a listener or read its own member page.
    // Publish after session admission without delaying the committed join.
    super::kick_self_descriptor_publication(&deps);
    Ok(EffectOutcome::new(encode_join(&view)?))
  }
  .await;
  dial_settled(&peer, DialInitiator::Caller, result.is_ok());
  result
}

/// Admits one revocation of an exact subject binding. The effect signs and
/// commits the tombstone, closes the subject's sessions, and announces the
/// revocation.
///
/// Admission-time failures are the pure shape checks only (a stopped
/// node); the frozen-store refusal, the self-subject refusal, and the
/// expected-key pin are effect-time and surface on the task's
/// [`Task::wait`].
pub(crate) async fn revoke(
  tasks: &TaskClient, subject: NodeId, expected_key: PublicKey,
) -> Result<Task<RevokeOutcome>> {
  // The pinned key rides the payload, not just the effect closure: a
  // coalesced submission joins the in-flight revoke only when it pins
  // the same key: a different key for the same subject conflicts, since
  // the effect checks only the first caller's comparand.
  let payload = TaskPayload::Revoke {
    subject: subject.clone(),
    expected_key: expected_key.clone(),
  };
  let effect: TaskEffect = Arc::new(move |deps, _attempt| {
    let subject = subject.clone();
    let expected_key = expected_key.clone();
    Box::pin(async move { reconcile_revoke(deps, subject, expected_key).await })
  });
  let id = tasks
    .submit(TaskSpec::new(TaskKind::REVOKE, payload), effect)
    .await?;
  Ok(Task::from_parts(
    id,
    TaskKind::REVOKE,
    tasks.observer.clone(),
  ))
}

/// The revoke effect: sign the tombstone against the pinned expected key,
/// commit it, then close the exact identity's sessions and announce the
/// revocation (skipped when the binding was already revoked: the record
/// is permanent until an explicit local purge).
async fn reconcile_revoke(
  deps: Arc<OperationDeps>, subject: NodeId, expected_key: PublicKey,
) -> Result<EffectOutcome> {
  let planes = deps.planes();
  planes.context.require_unblocked()?;
  let context = &planes.context;
  if &subject == context.identity().node() {
    // Self-removal is the explicit leave path, never a self-revoke.
    return Err(Error::invalid_input("revoke subject"));
  }
  // The tombstone is issuer-signed and converges through the sync plane:
  // any member may expel a compromised binding cluster-wide, and the
  // record is permanent until an explicit local purge.
  let record = sign_revocation_record(context, context.keys(), &subject, &expected_key).await?;
  // The shared authorization boundary: the
  // durable commit, the ledger record, and the session retirement run as
  // ONE exclusive section against session publication. A handshake whose
  // admission predated this revoke either published before the section
  // ran (the retirement below removes it) or re-checks the ledger after
  // the section and refuses to publish: the revoked identity never
  // survives as a fresh session either way. The section is short and
  // touches no network negotiation.
  let mut revoked = planes.packet.authorization_boundary().section().await;
  let outcome = revoke_trusted_binding(context.store(), planes.entropy.as_ref(), &record).await?;
  revoked.record(&subject);
  let transition = outcome.transition();
  // The execution plane is independent of the evidence verdict: a revoked
  // identity must never keep a live session, so the exact identity's
  // sessions retire on every outcome (retiring an already-retired peer is
  // a no-op). Redial is impossible by construction: the revoked binding
  // is gone, so neither recovery candidates nor an inbound handshake can
  // admit this identity again, and a finishing handshake is refused at
  // the publication gate above.
  let retired = retire_session_deferred(&planes.sessions, &subject)?;
  drop(revoked);
  retired.report();
  if transition.changed_authorization() {
    deps.events().emit(SessionChanged::new(subject.clone()));
    deps.events().emit(NodeRevoked::new(subject.clone()));
  }
  Ok(EffectOutcome::new(encode_revoke(&RevokeOutcome::new(
    subject,
    !transition.changed_authorization(),
  ))?))
}

/// Admits one local revocation-record purge. The effect deletes the
/// record; the purge is local-only and idempotent.
///
/// Admission-time failures are the pure shape checks only (a stopped
/// node); the frozen-store refusal is effect-time and surfaces on the
/// task's [`Task::wait`].
pub(crate) async fn purge_revocation(tasks: &TaskClient, subject: NodeId) -> Result<Task<()>> {
  let payload = TaskPayload::Peer(subject.clone());
  let effect: TaskEffect = Arc::new(move |deps, _attempt| {
    let subject = subject.clone();
    Box::pin(async move { reconcile_purge_revocation(deps, subject).await })
  });
  let id = tasks
    .submit(TaskSpec::new(TaskKind::PURGE_REVOCATION, payload), effect)
    .await?;
  Ok(Task::from_parts(
    id,
    TaskKind::PURGE_REVOCATION,
    tasks.observer.clone(),
  ))
}

/// The purge effect: clear the local revocation record (local-only,
/// idempotent, deliberate).
async fn reconcile_purge_revocation(
  deps: Arc<OperationDeps>, subject: NodeId,
) -> Result<EffectOutcome> {
  let planes = deps.planes();
  planes.context.require_unblocked()?;
  // The purge crosses the same authorization boundary as the revoke: the
  // ledger forgets the subject in the same section as the durable clear,
  // so a post-purge reconnection in this incarnation is never refused by
  // a stale ledger entry.
  let mut revoked = planes.packet.authorization_boundary().section().await;
  purge_revocation_record(planes.context.store(), planes.entropy.as_ref(), &subject).await?;
  revoked.forget(&subject);
  drop(revoked);
  Ok(EffectOutcome::new(encode_unit()?))
}

/// Admits one convergent issuer-signed cleanup tombstone for a
/// decommissioned node. The effect signs and persists the record.
///
/// Admission-time failures are the pure shape checks only (a stopped
/// node); the frozen-store refusal and the self-subject refusal are
/// effect-time and surface on the task's [`Task::wait`].
pub(crate) async fn cleanup(tasks: &TaskClient, subject: NodeId) -> Result<Task<()>> {
  let payload = TaskPayload::Peer(subject.clone());
  let effect: TaskEffect = Arc::new(move |deps, _attempt| {
    let subject = subject.clone();
    Box::pin(async move { reconcile_cleanup(deps, subject).await })
  });
  let id = tasks
    .submit(TaskSpec::new(TaskKind::CLEANUP, payload), effect)
    .await?;
  Ok(Task::from_parts(
    id,
    TaskKind::CLEANUP,
    tasks.observer.clone(),
  ))
}

/// The cleanup effect: sign and persist one convergent cleanup tombstone,
/// then announce the member change.
async fn reconcile_cleanup(deps: Arc<OperationDeps>, subject: NodeId) -> Result<EffectOutcome> {
  let planes = deps.planes();
  planes.context.require_unblocked()?;
  let context = &planes.context;
  if &subject == context.identity().node() {
    // Self-removal is the explicit leave path, never a self-cleanup.
    return Err(Error::invalid_input("cleanup subject"));
  }
  let record = sign_cleanup_record(context, context.keys(), &subject).await?;
  let install = persist_cleanup_record(context.store(), planes.entropy.as_ref(), &record).await?;
  // An exact replay or a legitimate losing record changed nothing: the
  // member set may be notified only for a real install.
  if install == TerminalInstall::Installed {
    deps.events().emit(MemberChanged::new(subject));
    planes.member_revision.bump();
  }
  Ok(EffectOutcome::new(encode_unit()?))
}

/// Admits one cleanup checkpoint GC epoch. The effect enforces the
/// convergence precondition (every non-terminal member connected) and
/// persists the watermark.
///
/// Admission-time failures are the pure shape checks only (a stopped
/// node); the frozen-store refusal and the member-connectivity
/// precondition are effect-time and surface on the task's [`Task::wait`]
/// (the precondition as [`crate::ErrorKind::NotReady`]).
pub(crate) async fn issue_cleanup_checkpoint(tasks: &TaskClient) -> Result<Task<i64>> {
  let effect: TaskEffect = Arc::new(|deps, _attempt| {
    Box::pin(async move { reconcile_issue_cleanup_checkpoint(deps).await })
  });
  let id = tasks
    .submit(
      TaskSpec::new(TaskKind::ISSUE_CLEANUP_CHECKPOINT, TaskPayload::None),
      effect,
    )
    .await?;
  Ok(Task::from_parts(
    id,
    TaskKind::ISSUE_CLEANUP_CHECKPOINT,
    tasks.observer.clone(),
  ))
}

/// The checkpoint effect: enforce the convergence precondition, then
/// start the new GC epoch at the current wall clock.
async fn reconcile_issue_cleanup_checkpoint(deps: Arc<OperationDeps>) -> Result<EffectOutcome> {
  let planes = deps.planes();
  planes.context.require_unblocked()?;
  require_members_connected(planes).await?;
  let watermark = issue_checkpoint(&planes.context, planes.entropy.as_ref()).await?;
  Ok(EffectOutcome::new(encode_checkpoint(watermark)?))
}

/// The checkpoint issue precondition: every known member other than self
/// whose removal record is not terminal (left or cleaned) must hold at
/// least one live authenticated session: the crate's own any-one-route
/// connectivity contract. A non-terminal member is still owed tombstone
/// deliveries, so an epoch issued while it is unreachable could collect
/// records it has not received yet; a member with a terminal removal
/// record is exactly what the epoch may collect and never blocks. A
/// singleton cluster passes trivially (no other member).
async fn require_members_connected(planes: &EffectPlanes) -> Result<()> {
  // Snapshot the live-session peers under the lock, then release it
  // before any await so the effect future stays `Send`.
  let live: BTreeSet<NodeId> = planes
    .sessions
    .lock()
    .map_err(|_| Error::poisoned("session table"))?
    .iter()
    .filter(|(_, entry)| entry.alive())
    .map(|(peer, _)| peer.clone())
    .collect();
  let store = planes.context.store();
  let snapshot = store.snapshot().await?;
  let departed = departed_exclusions(&planes.exclusion_cache, snapshot.as_ref()).await?;
  let namespace = descriptor_namespace()?;
  let mut scan = snapshot.scan_from(&namespace, &[], None).await?;
  let mut unreachable = 0_usize;
  while let Some(entry) = scan.next().await? {
    let descriptor = match decode_stored_row(entry.value().as_bytes()) {
      Ok(descriptor) => descriptor,
      // An unsupported version may identify a member still owed deliveries.
      // Never advance the GC watermark on an incomplete membership set.
      Err(error) if error.kind() == ErrorKind::UnsupportedSchema => return Err(error),
      // Keep the recovery scan's best-effort policy for corrupt entries.
      Err(error) => {
        tracing::debug!(kind = ?error.kind(), "checkpoint guard skipped an undecodable descriptor");
        continue;
      }
    };
    let node = descriptor.node();
    if node == planes.context.identity().node() || departed.status(node) != MemberStatus::Active {
      continue;
    }
    if !live.contains(node) {
      unreachable += 1;
    }
  }
  if unreachable > 0 {
    tracing::debug!(
      unreachable,
      "cleanup checkpoint refused: non-terminal members without a live session"
    );
    return Err(Error::not_ready("cleanup checkpoint"));
  }
  Ok(())
}

/// Admits one operator-acknowledged frozen-journal resolution. The effect
/// re-checks the durable evidence and resolves the frozen pending journal
/// in one atomic transaction.
///
/// Admission-time failures are the pure shape checks (a stopped node, a
/// missing acknowledgement marker); the store's evidence verdict on the
/// declaration is effect-time and surfaces on the task's [`Task::wait`].
pub(crate) async fn resolve_frozen_journal(
  tasks: &TaskClient, acknowledgement: DeclareInterruptedTransactionUncommitted,
) -> Result<Task<()>> {
  // The acknowledgement is a proof-of-construction marker: only the
  // deliberate constructor produces it.
  if !acknowledgement.is_acknowledged() {
    return Err(Error::invalid_input("frozen journal acknowledgement"));
  }
  let effect: TaskEffect = Arc::new(|deps, _attempt| {
    Box::pin(async move { reconcile_resolve_frozen_journal(deps).await })
  });
  let id = tasks
    .submit(
      TaskSpec::new(TaskKind::RESOLVE_FROZEN_JOURNAL, TaskPayload::None),
      effect,
    )
    .await?;
  Ok(Task::from_parts(
    id,
    TaskKind::RESOLVE_FROZEN_JOURNAL,
    tasks.observer.clone(),
  ))
}

/// The frozen-journal resolution effect: resolve the store's frozen
/// pending journal as uncommitted and unfreeze the store. The store's
/// blocked state is this operation's precondition, so the
/// `require_unblocked` gate that refuses admission-sensitive effects
/// while frozen deliberately does not apply here. The effect deliberately
/// does not queue on the store's writer exclusion: on a frozen store the
/// background anti-entropy writers park inside that exclusion on the
/// commit-slot refusal and would starve the operator resolution forever.
async fn reconcile_resolve_frozen_journal(deps: Arc<OperationDeps>) -> Result<EffectOutcome> {
  let planes = deps.planes();
  let operation = TransactionId::generate(planes.entropy.as_ref())?;
  planes
    .context
    .store()
    .resolve_frozen_journal_uncommitted(operation)
    .await?;
  Ok(EffectOutcome::new(encode_unit()?))
}

/// Admits one owner-only metadata patch for this node's own descriptor.
/// The effect applies the patch at a strictly higher revision than
/// `expected_revision` and returns the updated member view.
///
/// Admission-time failures are the pure shape checks only (a stopped
/// node); the revision compare-and-swap and the frozen-store refusal are
/// effect-time and surface on the task's [`Task::wait`] (a stale or
/// same-revision expectation as [`ErrorKind::Conflict`]).
pub(crate) async fn patch_metadata(
  tasks: &TaskClient, expected_revision: u64, patch: NodeMetadataPatch,
) -> Result<Task<MemberView>> {
  let effect: TaskEffect = Arc::new(move |deps, _attempt| {
    let patch = patch.clone();
    Box::pin(async move { reconcile_patch_metadata(deps, expected_revision, patch).await })
  });
  let payload = TaskPayload::None;
  let id = tasks
    .submit(
      TaskSpec::new(TaskKind::PATCH_NODE_METADATA, payload),
      effect,
    )
    .await?;
  Ok(Task::from_parts(
    id,
    TaskKind::PATCH_NODE_METADATA,
    tasks.observer.clone(),
  ))
}

/// The metadata-patch effect: replace this
/// node's own descriptor's endpoint candidates and capability labels at
/// a strictly higher revision than `expected_revision`, commit it, and
/// emit the paired member change and revision bump.
async fn reconcile_patch_metadata(
  deps: Arc<OperationDeps>, expected_revision: u64, patch: NodeMetadataPatch,
) -> Result<EffectOutcome> {
  let planes = deps.planes();
  planes.context.require_unblocked()?;
  let context = Arc::clone(&planes.context);
  let local = context.identity().node().clone();
  let store = context.store();
  let current = membership_store::read_descriptor(store, &local)
    .await?
    .ok_or_else(|| Error::not_ready("local descriptor"))?;
  if current.revision() != expected_revision {
    return Err(Error::conflict("node metadata revision"));
  }
  let updated = apply_metadata_patch(&current, patch)?;
  // A result codec failure must not turn a committed patch into a failed task.
  let view = member_view(&updated, ConnectivityStatus::Connected)?;
  let output = encode_member(&view)?;
  membership_store::store_descriptor(store, planes.entropy.as_ref(), &updated).await?;
  deps.events().emit(MemberChanged::new(local));
  planes.member_revision.bump();
  Ok(EffectOutcome::new(output))
}

/// Admits one non-rotating issue of the live join credential
/// generation. The effect issues (or creates) the generation and hands
/// the secret to the first [`Task::wait`] caller only.
///
/// Admission-time failures are the pure shape checks only (a stopped
/// node); the frozen-store refusal is effect-time and surfaces on the
/// task's `wait`. The issued secret is deliberately once-only: a later
/// `wait` on the same task fails typed, and the status views carry the
/// generation's expiry alone.
pub(crate) async fn issue_merge_credential(
  tasks: &TaskClient,
) -> Result<Task<IssuedMergeCredential>> {
  let effect: TaskEffect =
    Arc::new(|deps, _attempt| Box::pin(async move { reconcile_credential(deps, false).await }));
  let id = tasks
    .submit(
      TaskSpec::new(TaskKind::ISSUE_CREDENTIAL, TaskPayload::None),
      effect,
    )
    .await?;
  Ok(Task::from_parts(
    id,
    TaskKind::ISSUE_CREDENTIAL,
    tasks.observer.clone(),
  ))
}

/// Admits one rotation of the live join credential generation. The
/// effect replaces the generation (the revocation/upgrade step) and
/// hands the replacement secret to the first [`Task::wait`] caller only.
///
/// Admission-time failures are the pure shape checks only (a stopped
/// node); the frozen-store refusal is effect-time and surfaces on the
/// task's `wait`. The replacement secret is deliberately once-only: a
/// later `wait` on the same task fails typed, and the status views carry
/// the generation's expiry alone.
pub(crate) async fn rotate_merge_credential(
  tasks: &TaskClient,
) -> Result<Task<IssuedMergeCredential>> {
  let effect: TaskEffect =
    Arc::new(|deps, _attempt| Box::pin(async move { reconcile_credential(deps, true).await }));
  let id = tasks
    .submit(
      TaskSpec::new(TaskKind::ROTATE_CREDENTIAL, TaskPayload::None),
      effect,
    )
    .await?;
  Ok(Task::from_parts(
    id,
    TaskKind::ROTATE_CREDENTIAL,
    tasks.observer.clone(),
  ))
}

/// The credential effect: issue (or rotate) the live join credential
/// generation through the session driver's one issuer. The secret rides
/// the consumed-once slot: the task's observation carries the expiry,
/// and exactly the first `wait` collects the credential.
async fn reconcile_credential(deps: Arc<OperationDeps>, rotate: bool) -> Result<EffectOutcome> {
  let planes = deps.planes();
  planes.context.require_unblocked()?;
  let mut issuer = planes
    .driver
    .issuer()
    .lock()
    .map_err(|_| Error::poisoned("join credential issuer"))?;
  let issued = if rotate {
    issuer.rotate(planes.entropy.as_ref(), now())?
  } else {
    issuer.issue(planes.entropy.as_ref(), now())?
  };
  EffectOutcome::credential(issued)
}

/// Admits one acknowledged active leave. The effect journals the intent,
/// announces the leave, tears the network down, replaces the identity,
/// wipes the old core metadata, and deletes the old key; the node then
/// shuts down with the active-leave reason.
///
/// Admission-time failures are the pure shape checks (a stopped node, a
/// missing acknowledgement marker, a second leave while one is admitted,
/// reported as [`ErrorKind::Conflict`]). Only a failure before teardown
/// releases the leave slot. The frozen-store refusal and
/// every journal/teardown failure are effect-time and surface on the task's
/// [`Task::wait`]. A failure after the network teardown began also shuts
/// the node down with [`crate::ShutdownReason::Fatal`]: it has no
/// listeners and no sessions left to serve with.
pub(crate) async fn leave(
  tasks: &TaskClient, acknowledgement: ReplaceIdentityAndDeleteOldCoreMetadata,
) -> Result<Task<LeaveOutcome>> {
  // The acknowledgement is a proof-of-construction marker: only the
  // deliberate constructor produces it.
  if !acknowledgement.is_acknowledged() {
    return Err(Error::invalid_input("leave acknowledgement"));
  }
  let effect: TaskEffect =
    Arc::new(|deps, _attempt| Box::pin(async move { reconcile_leave(deps).await }));
  let id = tasks
    .submit(TaskSpec::new(TaskKind::LEAVE, TaskPayload::None), effect)
    .await?;
  Ok(Task::from_parts(
    id,
    TaskKind::LEAVE,
    tasks.observer.clone(),
  ))
}

/// The leave effect: crash-retryable ordering: journal the intent and the
/// signed record before any network effect, announce with the journaled
/// record, tear the network down, then rotate. A crash anywhere before
/// rotation resumes at startup with the same journaled record, so the
/// leave is never forgotten and never diverges from what peers may
/// already hold. A receipt-less budget expires into the documented
/// silent leave, which the cleanup path covers. The task's terminal
/// publication lands before the manager signals the supervisor's
/// active-leave shutdown. A failure before the network teardown
/// (journal, announcement) is the caller's to retry and leaves the node
/// running; a failure once the teardown began reports the fatal shutdown
/// itself, because the node has no listeners and no sessions left to
/// serve with.
async fn reconcile_leave(deps: Arc<OperationDeps>) -> Result<EffectOutcome> {
  let planes = deps.planes();
  planes.context.require_unblocked()?;
  let context = &planes.context;
  let journaled = journal_leave(context, context.keys(), planes.entropy.as_ref()).await?;
  announce_leave(
    context,
    &planes.entropy,
    &journaled.record,
    &planes.sessions,
    &planes.leave_applied,
  )
  .await?;

  let former = journaled.intent.former_node().clone();
  let replacement = journaled.intent.replacement_node().clone();
  let output = encode_leave(&LeaveOutcome::new(former.clone(), replacement.clone()))?;

  // Only now is leave irreversible. Publishers check this watch under
  // their registry lock: either they see shutdown or the teardown below
  // sees their entry. The manager's journaled leave runs independently
  // of the network shutdown watch.
  let _ = planes.shutdown.send(());
  let teardown = async {
    let listener_ids: Vec<ListenerId> = planes
      .listeners
      .lock()
      .map_err(|_| Error::poisoned("listener registry"))?
      .keys()
      .cloned()
      .collect();
    for listener in listener_ids {
      stop_listener_for_leave(&planes.listeners, &planes.published_endpoints, &listener).await?;
    }
    retire_all_sessions(&planes.sessions)?;

    run_leave(
      context.store(),
      context.keys(),
      planes.entropy.as_ref(),
      &journaled.stored,
      &journaled.intent,
    )
    .await
  }
  .await;
  if let Err(error) = teardown {
    // The node cannot keep running with every listener and session down:
    // the signal drives `finish_shutdown` with the failure's kind. The
    // channel is capacity-one, so a refused send only means a signal
    // already started the shutdown.
    let _ = planes
      .leave_signal
      .try_send(super::super::lifecycle::LeaveSignal::Fatal(error.kind()));
    return Err(error);
  }
  deps
    .events()
    .emit(IdentityReplaced::new(former, replacement));
  Ok(EffectOutcome::new(output))
}

/// Stops one listener for the leave teardown. The stop-listener effect
/// reports an unknown listener as [`crate::ErrorKind::NotFound`], but for
/// the leave an already-removed listener is already down: a concurrent
/// stop that won the race must not fail the leave after it tore the rest
/// of the network down.
async fn stop_listener_for_leave(
  listeners: &ListenerRegistry, published_endpoints: &PublishedEndpoints, listener: &ListenerId,
) -> Result<()> {
  match super::super::listeners::stop_listener(listeners, published_endpoints, listener).await {
    Ok(()) => Ok(()),
    Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
    Err(error) => Err(error),
  }
}

#[cfg(test)]
mod checkpoint_tests {
  use std::sync::Arc;

  use crate::{
    ErrorKind, LabelSet, StoreKey,
    identity::{
      cleanup::latest_checkpoint_millis, testing::inject_entry, value::encode_tagged_bytes,
    },
    membership::{NODE_DESCRIPTOR_SCHEMA, descriptor_namespace},
    protocol::{CONTROL_CBOR_LIMITS, encode_canonical},
    runtime::supervisor::test_support::{
      member_id, member_key, reference_and_config, runtime_fixture_over,
    },
    storage::{RowEnvelope, RowVersion},
  };

  #[tokio::test]
  async fn offline_member_with_v1_descriptor_blocks_checkpoint_without_writing_an_epoch() {
    let (factory, config) = reference_and_config();
    let fixture = runtime_fixture_over(factory.clone(), config, |_| {}).await;
    let deps = fixture.dependencies.operations.unwrap();
    let store = deps.planes().context.store();
    let peer = member_id(42);
    let public_key = member_key(42);
    // Record v1 ended after the protocol version, before capability labels.
    let payload = encode_canonical(
      &(
        NODE_DESCRIPTOR_SCHEMA,
        1_u16,
        peer.as_str(),
        minicbor::bytes::ByteVec::from(encode_tagged_bytes(
          public_key.algorithm(),
          public_key.as_bytes(),
        )),
        vec!["wss://offline:9000"],
        1_u64,
        1_u16,
      ),
      CONTROL_CBOR_LIMITS,
    )
    .unwrap();
    let namespace = descriptor_namespace().unwrap();
    let key = StoreKey::new(Arc::from(peer.as_str().as_bytes()));
    let value = RowEnvelope::seal_versioned(
      &namespace,
      &key,
      RowVersion::record_revision(1),
      &LabelSet::new(),
      Arc::from(payload),
    )
    .unwrap();
    inject_entry(&factory, (namespace, key), value.as_bytes().to_vec());

    let result = super::reconcile_issue_cleanup_checkpoint(Arc::clone(&deps)).await;
    assert_eq!(latest_checkpoint_millis(store).await.unwrap(), None);
    assert!(matches!(result, Err(error) if error.kind() == ErrorKind::UnsupportedSchema));
  }
}

#[cfg(test)]
mod leave_teardown_tests {
  use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
  };

  use crate::{
    ErrorKind, NodeConfig,
    runtime::{
      ListenerId,
      supervisor::{
        ListenerRegistry,
        test_support::{RuntimeFixture, reference_and_config, runtime_fixture_over},
      },
    },
  };

  /// The leave teardown is idempotent per listener: a listener a
  /// concurrent stop already removed is already down, so the leave
  /// continues with the rest of the teardown. The stop-listener effect
  /// still reports the same absence typed, so the tolerance stays the
  /// leave's own.
  #[tokio::test]
  async fn an_already_removed_listener_does_not_fail_the_leave_teardown() {
    let listeners: ListenerRegistry = Arc::new(Mutex::new(BTreeMap::new()));
    let published = super::PublishedEndpoints::default();
    let listener = ListenerId::parse("listener-000000000000000000001").expect("listener id");
    assert_eq!(
      super::super::super::listeners::stop_listener(&listeners, &published, &listener)
        .await
        .expect_err("the stop-listener effect reports an unknown listener")
        .kind(),
      ErrorKind::NotFound
    );
    super::stop_listener_for_leave(&listeners, &published, &listener)
      .await
      .expect("an already-removed listener is already down");
  }

  #[tokio::test]
  async fn failed_leave_announcement_does_not_fence_network_publication() {
    let (factory, config) = reference_and_config();
    let mut fixture = runtime_fixture_over(factory, config, |_| {}).await;
    let deps = fixture.dependencies.operations.unwrap();
    let sessions = fixture.sessions;
    let _ = std::thread::spawn(move || {
      let _guard = sessions.lock().unwrap();
      panic!("poison the announcement's peer lookup");
    })
    .join();
    let Err(error) = super::reconcile_leave(Arc::clone(&deps)).await else {
      panic!("the announcement must fail");
    };
    assert_eq!(error.context(), "session table");
    assert!(!deps.planes().shutdown_rx.has_changed().unwrap());
    assert!(fixture.leave_signals.try_recv().is_err());
  }

  /// The tolerance is narrow: only the idempotent `NotFound` is skipped.
  /// A real teardown failure still fails the leave, and, once the
  /// teardown began, reports the fatal shutdown, and the node never stays
  /// silently `Running` with every listener and session down.
  #[tokio::test]
  async fn a_leave_whose_teardown_fails_reports_the_fatal_shutdown() {
    let reference = Arc::new(crate::storage::contract::ReferenceFactory::new(
      crate::storage::contract::required_capabilities(),
    ));
    let RuntimeFixture {
      dependencies,
      mut leave_signals,
      ..
    } = runtime_fixture_over(
      reference as Arc<dyn crate::provider::StorageFactory>,
      NodeConfig::new(),
      |_| {},
    )
    .await;
    let deps = dependencies.operations.clone().expect("operation handles");
    let listeners = Arc::clone(&deps.planes().listeners);
    let _ = std::thread::spawn(move || {
      let _guard = listeners.lock().expect("listener registry guard");
      panic!("poison the listener registry");
    })
    .join();

    let error = match super::reconcile_leave(deps).await {
      Ok(_) => panic!("a poisoned listener registry must fail the leave teardown"),
      Err(error) => error,
    };
    assert_eq!(error.kind(), ErrorKind::Internal);
    assert_eq!(error.context(), "listener registry");
    assert_eq!(
      leave_signals.try_recv(),
      Ok(super::super::super::lifecycle::LeaveSignal::Fatal(
        ErrorKind::Internal
      )),
      "the post-teardown failure must report the fatal shutdown"
    );
  }
}
