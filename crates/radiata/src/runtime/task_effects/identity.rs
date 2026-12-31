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
  DeclareInterruptedTransactionUncommitted, Endpoint, Error, ErrorKind, IdentityReplaced,
  IssuedMergeCredential, LeaveOutcome, ListenerId, MemberView, MergeView, NodeId,
  NodeMetadataPatch, ReplaceIdentityAndDeleteOldCoreMetadata, Result, Task, TaskKind,
  TransactionId,
  audit::{DialInitiator, dial_settled, dial_started},
  extension_registry::ExtensionRegistry,
  identity::{
    cleanup::{encode_checkpoint, issue_checked_checkpoint},
    credential::MergeCredential,
    leave::{
      encode_leave, is_left_in, journal_leave, persist_leave_record_under, run_leave,
      sign_removal_record,
    },
    merge::encode_join,
    trust::store::trusted_bindings_in,
  },
  membership::{
    apply_metadata_patch, descriptor_namespace, encode_member, observed_member,
    page::decode_stored_row,
    store as membership_store,
    sync::{PublishedEndpoints, announce_leave, member_changed},
    tombstone::leave_installed,
  },
  protocol::credential::CredentialSecret,
  session::stream::{DialClass, retire_all_sessions},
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
    let mut connection = connect_with_deadline(
      &receiver,
      planes.config.dial_deadline(),
      transport.connect(receiver.clone()),
    )
    .await?;
    let hint = connection
      .merge_hint()
      .cloned()
      .ok_or_else(|| Error::authentication_failed("join hint"))?;
    let secret = CredentialSecret::from_credential(&credential);
    let (session, view, readmitted) = planes.driver.merge(&mut connection, &hint, secret).await?;
    if readmitted {
      member_changed(deps.events(), &planes.member_revision, view.node().clone());
    }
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

/// Signs a leave record for another member without erasing its local data.
/// The frozen-store and self-removal checks run on the admitted task.
pub(crate) async fn remove(tasks: &TaskClient, subject: NodeId) -> Result<Task<()>> {
  let payload = TaskPayload::Peer(subject.clone());
  let effect: TaskEffect = Arc::new(move |deps, _attempt| {
    let subject = subject.clone();
    Box::pin(async move { reconcile_remove(deps, subject).await })
  });
  let id = tasks
    .submit(TaskSpec::new(TaskKind::REMOVE, payload), effect)
    .await?;
  Ok(Task::from_parts(
    id,
    TaskKind::REMOVE,
    tasks.observer.clone(),
  ))
}

async fn reconcile_remove(deps: Arc<OperationDeps>, subject: NodeId) -> Result<EffectOutcome> {
  let planes = deps.planes();
  planes.context.require_unblocked()?;
  let context = &planes.context;
  let record = sign_removal_record(context, context.keys(), &subject).await?;
  let permit = context.store().write_permit().await?;
  let install =
    persist_leave_record_under(&permit, context.store(), planes.entropy.as_ref(), &record).await?;
  if install == crate::identity::leave::TerminalInstall::Collected {
    return Err(Error::not_ready(
      "remove timestamp at or before cleanup checkpoint",
    ));
  }
  leave_installed(
    &planes.sessions,
    deps.events(),
    &planes.member_revision,
    context.identity().node(),
    &subject,
    install,
  )?;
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
  let snapshot = planes.context.store().snapshot().await?;
  require_members_connected(planes, snapshot.as_ref()).await?;
  let watermark =
    issue_checked_checkpoint(&planes.context, planes.entropy.as_ref(), snapshot).await?;
  Ok(EffectOutcome::new(encode_checkpoint(watermark)?))
}

/// Every active member other than self must have a live authenticated
/// session. An unreachable member could miss leave records collected under
/// the new epoch. Departed members never block collection.
async fn require_members_connected(
  planes: &EffectPlanes, snapshot: &dyn crate::provider::StoreSnapshot,
) -> Result<()> {
  // Joining commits a binding before publishing a descriptor. Replication
  // may deliver the two in either order. Check both on one revision.
  let departed = departed_exclusions(&planes.exclusion_cache, snapshot).await?;
  let mut known: BTreeSet<_> = trusted_bindings_in(snapshot).await?.into_keys().collect();
  let namespace = descriptor_namespace()?;
  let mut scan = snapshot.scan_from(&namespace, &[], None).await?;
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
    known.insert(descriptor.node().clone());
  }
  known.remove(planes.context.identity().node());
  // A retained binding for a departed member is verification evidence
  // only. A live session is a point-in-time observation, not a GC ack.
  for peer in crate::sync_common::alive_peers(&planes.sessions)? {
    known.remove(&peer);
  }
  let unreachable = known.difference(&departed).count();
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
  let permit = store.write_permit().await?;
  let snapshot = store.snapshot().await?;
  let current = membership_store::read_descriptor_in(snapshot.as_ref(), &local)
    .await?
    .ok_or_else(|| Error::not_ready("local descriptor"))?;
  if current.revision() != expected_revision {
    return Err(Error::conflict("node metadata revision"));
  }
  let updated = apply_metadata_patch(&current, patch)?;
  // The owner has no self-session. Read departure and encode the result
  // before committing so neither failure can mask a successful patch.
  let left = is_left_in(snapshot.as_ref(), &local).await?;
  let output = encode_member(&observed_member(&updated, false, left)?)?;
  membership_store::store_descriptor_under(
    &permit,
    store,
    planes.entropy.as_ref(),
    snapshot,
    &updated,
  )
  .await?;
  drop(permit);
  member_changed(deps.events(), &planes.member_revision, local);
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
/// effect replaces the generation and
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
/// silent leave, which another member can record with `remove`. The task's
/// terminal publication lands before the manager signals the supervisor's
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
    // The active leave is already shutting down. As in ordinary shutdown,
    // this final drain does not publish session changes on a stopped node.
    retire_all_sessions(&planes.sessions, |_| {})?;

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
mod patch_tests {
  use std::sync::Arc;

  use super::{EffectOutcome, reconcile_patch_metadata};
  use crate::{
    ConnectivityStatus, Endpoint, EventOptions, EventReceive, MemberChanged, MemberStatus,
    NodeMetadataPatch, PageSpec,
    identity::{
      leave::{persist_leave_record, sign_leave_record},
      lifecycle::ensure_self_binding,
    },
    membership::decode_member,
    runtime::{
      supervisor::test_support::{reference_and_config, supervisor_over},
      task_effects::ensure_self_descriptor,
    },
  };

  #[tokio::test]
  async fn patch_metadata_matches_member_reads_after_each_change() {
    let (factory, config) = reference_and_config();
    let (supervisor, entropy, _) = supervisor_over(factory, config).await;
    let deps = supervisor.dependencies.operations.as_ref().unwrap();
    let context = &deps.planes().context;
    let local = context.identity().node();
    ensure_self_binding(context, entropy.as_ref())
      .await
      .unwrap();
    ensure_self_descriptor(deps).await.unwrap();
    let mut changes = deps
      .events()
      .subscribe::<MemberChanged>(EventOptions::new());
    let revisions = deps.planes().member_revision.subscribe();
    let endpoint = Endpoint::parse("wss://127.0.0.1:9443").unwrap();
    let add = NodeMetadataPatch::new()
      .add_endpoint(endpoint.clone())
      .unwrap();
    let remove = NodeMetadataPatch::new().remove_endpoint(endpoint).unwrap();
    let mut revision = 1;
    for status in [MemberStatus::Active, MemberStatus::Left] {
      if status == MemberStatus::Left {
        let record = sign_leave_record(context, context.keys()).await.unwrap();
        persist_leave_record(context.store(), entropy.as_ref(), &record)
          .await
          .unwrap();
      }
      for (patch, connectivity) in [
        (&add, ConnectivityStatus::Reachable),
        (&remove, ConnectivityStatus::Unknown),
      ] {
        let before = revisions.current();
        let EffectOutcome::Done { output, .. } =
          reconcile_patch_metadata(Arc::clone(deps), revision, patch.clone())
            .await
            .unwrap()
        else {
          panic!("patch must complete");
        };
        let updated = decode_member(output.bytes()).unwrap();
        assert!(
          matches!(changes.try_recv().unwrap(), EventReceive::Item(change) if change.node_id() == local)
        );
        assert_eq!(revisions.current(), before + 1);
        assert_eq!(updated.status(), status);
        assert_eq!(updated.connectivity(), connectivity);
        revision += 1;
        assert_eq!(updated.owner_revision(), revision);
        assert_eq!(
          supervisor.member(local.clone()).await.unwrap().as_ref(),
          Some(&updated)
        );
        let page = supervisor
          .page_members(PageSpec::first(8).unwrap())
          .await
          .unwrap();
        assert_eq!(page.items(), &[updated]);
      }
    }
    assert!(matches!(changes.try_recv().unwrap(), EventReceive::Empty));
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
  async fn checkpoint_includes_a_joined_member_before_its_first_descriptor() {
    use crate::{
      identity::{
        credential::GenerationId,
        lifecycle::ensure_self_binding,
        merge::{MergeId, MergeProposal, commit_merge},
        trust::store::{retained_key, trusted_binding},
      },
      runtime::supervisor::test_support::insert_live_session,
      session::stream::DialClass,
    };
    let (factory, config) = reference_and_config();
    let fixture = runtime_fixture_over(factory, config, |_| {}).await;
    let deps = fixture.dependencies.operations.unwrap();
    let planes = deps.planes();
    let context = &planes.context;
    let store = context.store();
    let entropy = planes.entropy.as_ref();
    ensure_self_binding(context, entropy).await.unwrap();
    let checked = store.snapshot().await.unwrap();
    super::require_members_connected(planes, checked.as_ref())
      .await
      .unwrap();
    let peer = member_id(42);
    let proposal = MergeProposal::new(
      peer.clone(),
      member_key(42),
      GenerationId::generate(entropy).unwrap(),
      MergeId::generate(entropy).unwrap(),
    );
    commit_merge(context, context.keys(), entropy, &proposal)
      .await
      .unwrap();
    assert_eq!(trusted_binding(store, &peer).await.unwrap(), member_key(42));
    assert!(
      crate::membership::store::read_descriptor(store, &peer)
        .await
        .unwrap()
        .is_none()
    );
    assert!(!planes.sessions.lock().unwrap().contains_key(&peer));
    assert_eq!(
      super::issue_checked_checkpoint(context, entropy, checked)
        .await
        .unwrap_err()
        .kind(),
      ErrorKind::Conflict
    );
    let issue = || super::reconcile_issue_cleanup_checkpoint(Arc::clone(&deps));
    let result = issue().await;
    assert_eq!(latest_checkpoint_millis(store).await.unwrap(), None);
    assert!(matches!(result, Err(error) if error.kind() == ErrorKind::NotReady));

    insert_live_session(&planes.sessions, peer.clone(), entropy, DialClass::Caller);
    super::require_members_connected(planes, store.snapshot().await.unwrap().as_ref())
      .await
      .unwrap();
    use crate::identity::cleanup::{CleanupCheckpoint, persist_checkpoint};
    let watermark = persist_checkpoint(store, entropy, &CleanupCheckpoint::new(1, peer.clone()))
      .await
      .unwrap();
    planes.sessions.lock().unwrap().clear();
    assert!(matches!(issue().await, Err(error) if error.kind() == ErrorKind::NotReady));
    assert_eq!(
      latest_checkpoint_millis(store).await.unwrap(),
      Some(watermark)
    );
    // A retained key is no longer an active member once Leave is installed.
    super::reconcile_remove(Arc::clone(&deps), peer.clone())
      .await
      .unwrap();
    assert_eq!(
      retained_key(store.snapshot().await.unwrap().as_ref(), &peer)
        .await
        .unwrap(),
      member_key(42)
    );
    assert_eq!(
      trusted_binding(store, &peer).await.unwrap_err().kind(),
      ErrorKind::NotTrusted
    );
    issue().await.unwrap();
  }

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

  #[tokio::test]
  async fn removal_covered_by_the_checkpoint_cannot_report_success() {
    use crate::identity::{
      cleanup::{CleanupCheckpoint, persist_checkpoint},
      leave::is_left,
      testing::{node, scripted_public_key},
      trust::store::adopt_binding,
    };
    let (factory, config) = reference_and_config();
    let fixture = runtime_fixture_over(factory, config, |_| {}).await;
    let deps = fixture.dependencies.operations.unwrap();
    let planes = deps.planes();
    let store = planes.context.store();
    let subject = node(81);
    let entropy = planes.entropy.as_ref();
    adopt_binding(store, entropy, &subject, &scripted_public_key(81))
      .await
      .unwrap();
    persist_checkpoint(store, entropy, &CleanupCheckpoint::new(i64::MAX, node(82)))
      .await
      .unwrap();
    let result = super::reconcile_remove(Arc::clone(&deps), subject.clone()).await;
    assert!(matches!(result, Err(error) if error.kind() == ErrorKind::NotReady));
    assert!(!is_left(store, &subject).await.unwrap());
  }

  #[tokio::test]
  async fn remove_cannot_bypass_the_local_leave_acknowledgement() {
    let (factory, config) = reference_and_config();
    let fixture = runtime_fixture_over(factory, config, |_| {}).await;
    let deps = fixture.dependencies.operations.unwrap();
    let context = &deps.planes().context;
    let local = context.identity().node();
    let result = super::reconcile_remove(Arc::clone(&deps), local.clone()).await;
    assert!(matches!(result, Err(error) if error.kind() == ErrorKind::InvalidInput));
    assert!(
      !crate::identity::leave::is_left(context.store(), local)
        .await
        .unwrap()
    );
    assert!(!deps.planes().shutdown_rx.has_changed().unwrap());
  }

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
