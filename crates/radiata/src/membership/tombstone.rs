//! Signed leaves and the cleanup checkpoint. Both delivery paths use the
//! identity store's binding, signature, watermark and winner checks. Only
//! a leaver's direct announcement gets an application receipt.

use std::sync::Arc;

use super::sync::{MEMBERSHIP_SYNC_PROTOCOL, SyncPayload, member_changed};
use crate::{
  Error, ErrorKind, NodeId, ProtocolTag, Result, SessionChanged,
  api::{BoxFuture, Entropy},
  audit::leave_record_persisted,
  identity::{
    cleanup::{
      CHECKPOINT_KEY, CleanupCheckpoint, checkpoint_key, latest_checkpoint_millis,
      latest_checkpoint_millis_in, persist_checkpoint,
    },
    leave::{LeaveRecord, TerminalInstall, persist_leave_record, persist_leave_record_under},
  },
  node::{EventHub, MemberRevisionSignal},
  provider::StoreSnapshot,
  reconcile::{
    lane::{Lane, LaneContext, LaneOutcome, LaneRows},
    wire::{LaneId, TombstoneKind},
  },
  runtime::RuntimeClient,
  session::stream::{SessionTable, retire_all_sessions, retire_session},
  storage::{MetadataStore, families::namespace as storage_namespace},
  sync_common::{delivered_within_bound, send_payload},
};

/// Scan, receive, prune and derived-view repair must agree on which
/// leaves the watermark covers. The checkpoint itself is never collected.
pub(crate) fn collected_row(checkpoint: Option<i64>, key: &[u8], content: &[u8]) -> bool {
  key.first() == Some(&TombstoneKind::Leave.prefix())
    && checkpoint.is_some_and(|watermark| {
      LeaveRecord::decode(content).is_ok_and(|record| record.timestamp_millis() <= watermark)
    })
}

fn notify_leave(
  events: &Arc<EventHub>, revision: &MemberRevisionSignal, subject: &NodeId,
  install: TerminalInstall,
) {
  if install == TerminalInstall::Installed {
    leave_record_persisted(subject.as_str());
    member_changed(events, revision, subject.clone());
  }
}

/// Local removal and reconciliation retire sessions after the durable
/// install, even on replay. Replacing proof does not change membership.
pub(crate) fn leave_installed(
  sessions: &SessionTable, events: &Arc<EventHub>, revision: &MemberRevisionSignal, local: &NodeId,
  subject: &NodeId, install: TerminalInstall,
) -> Result<()> {
  if install == TerminalInstall::Collected {
    return Ok(());
  }
  if local == subject {
    retire_all_sessions(sessions, |peer| events.emit(SessionChanged::new(peer)))?;
  } else if retire_session(sessions, subject)? {
    events.emit(SessionChanged::new(subject.clone()));
  }
  notify_leave(events, revision, subject, install);
  Ok(())
}

/// A direct announcement is only for the authenticated leaver itself.
/// Keep its session open for the receipt body: the leaver tears the
/// session down after receiving the receipt or exhausting its budget.
pub(super) async fn apply_announcement(
  store: &MetadataStore, entropy: &Arc<dyn Entropy>, events: &Arc<EventHub>,
  revision: &MemberRevisionSignal, record: &LeaveRecord, source: &NodeId, runtime: &RuntimeClient,
) -> Result<()> {
  if source != record.node() || source != record.issuer() {
    return Err(Error::not_trusted("leave announcement source"));
  }
  let install = persist_leave_record(store, entropy.as_ref(), record)
    .await
    .inspect_err(|error| {
      tracing::debug!(node = %source, kind = ?error.kind(), "leave record persist failed");
    })?;
  // During a freeze even an exact replay may be the unconfirmed write.
  if install == TerminalInstall::Collected
    || (install == TerminalInstall::Unchanged && store.is_blocked()?)
  {
    return Ok(());
  }
  notify_leave(events, revision, source, install);
  let receipt = SyncPayload::LeaveApplied {
    node: source.clone(),
  }
  .encode()?;
  let protocol = ProtocolTag::parse(MEMBERSHIP_SYNC_PROTOCOL)?;
  // Receipt admission is diagnostic only. Do not block the incoming pump.
  match send_payload(runtime, entropy, source, &protocol, &receipt).await {
    Ok(ack) => {
      let peer = source.clone();
      tokio::spawn(async move {
        if !delivered_within_bound(ack).await {
          tracing::debug!(peer = %peer.as_str(), "leave applied receipt not admitted");
        }
      });
    }
    Err(error) => {
      tracing::debug!(kind = ?error.kind(), "leave applied receipt skipped");
    }
  }
  Ok(())
}

/// Decode and attribute each row independently. A malformed or wrongly
/// addressed record cannot become valid on a later repair pass.
enum TombstoneRow {
  Leave(LeaveRecord),
  Checkpoint(CleanupCheckpoint),
}

fn decode_tombstone_row(key: &[u8], content: &[u8]) -> Option<TombstoneRow> {
  let (&prefix, subject) = key.split_first()?;
  match TombstoneKind::from_prefix(prefix)? {
    TombstoneKind::Leave => {
      let record = LeaveRecord::decode(content).ok()?;
      (record.node().as_str().as_bytes() == subject).then_some(TombstoneRow::Leave(record))
    }
    TombstoneKind::Checkpoint if subject == CHECKPOINT_KEY.as_bytes() => {
      CleanupCheckpoint::decode(content)
        .ok()
        .map(TombstoneRow::Checkpoint)
    }
    TombstoneKind::Checkpoint => None,
  }
}

#[derive(Debug)]
pub(crate) struct TombstonesLane;

impl TombstonesLane {
  pub(crate) const NAMESPACES: [&str; 2] = [
    TombstoneKind::Leave.namespace_tag(),
    TombstoneKind::Checkpoint.namespace_tag(),
  ];

  pub(crate) const CODE: u8 = 4;
}

impl Lane for TombstonesLane {
  fn id(&self) -> LaneId {
    LaneId::Tombstones
  }

  fn scan<'a>(&self, snapshot: &'a dyn StoreSnapshot) -> BoxFuture<'a, Result<LaneRows>> {
    Box::pin(async move {
      let checkpoint = latest_checkpoint_millis_in(snapshot).await?;
      let mut rows = LaneRows::new();
      for kind in TombstoneKind::ALL {
        let namespace = storage_namespace(kind.namespace_tag())?;
        if kind == TombstoneKind::Checkpoint {
          let key = checkpoint_key();
          if let Some(value) = snapshot.get(&namespace, &key).await?
            && let Some(content) = kind.content(key.as_bytes(), value.as_bytes())
          {
            rows.push((kind.row_key(key.as_bytes()), content));
          }
          continue;
        }
        let mut scan = snapshot.scan(&namespace, &[]).await?;
        while let Some(entry) = scan.next().await? {
          let key = entry.key().as_bytes();
          let Some(content) = kind.content(key, entry.value().as_bytes()) else {
            tracing::debug!(key = %String::from_utf8_lossy(key), "reconcile lane scan skipped an undecodable row");
            continue;
          };
          let row_key = kind.row_key(key);
          if !collected_row(checkpoint, &row_key, &content) {
            rows.push((row_key, content));
          }
        }
      }
      Ok(rows)
    })
  }

  fn retry_failed_delivery(&self) -> bool {
    true
  }

  fn receive<'a>(
    &self, store: &'a MetadataStore, rows: &'a mut LaneRows,
  ) -> BoxFuture<'a, Result<()>> {
    Box::pin(async move {
      let checkpoint = latest_checkpoint_millis(store).await?;
      rows.retain(|(key, content)| !collected_row(checkpoint, key, content));
      Ok(())
    })
  }

  fn apply<'a>(
    &self, lane: &'a LaneContext<'a>, rows: &'a LaneRows, _source: Option<&'a NodeId>,
    _runtime: Option<&'a RuntimeClient>, sessions: &'a SessionTable,
  ) -> BoxFuture<'a, Result<LaneOutcome>> {
    Box::pin(async move {
      let store = lane.identity.store();
      let entropy = lane.entropy.as_ref();
      let mut refused = LaneRows::new();
      let mut deferred = LaneRows::new();
      for (key, content) in rows {
        let record = match decode_tombstone_row(key, content) {
          Some(TombstoneRow::Leave(record)) => record,
          Some(TombstoneRow::Checkpoint(checkpoint)) => {
            persist_checkpoint(store, entropy, &checkpoint).await?;
            continue;
          }
          None => {
            tracing::debug!(kind = ?key.first(), "reconcile tombstone row malformed or misattributed");
            refused.push((key.clone(), content.clone()));
            continue;
          }
        };
        let permit = store.write_permit().await?;
        match persist_leave_record_under(&permit, store, entropy, &record).await {
          // A checkpoint can land after receive filtering, even earlier
          // in this batch. Never put a collected leave back in the engine.
          Ok(TerminalInstall::Collected) => refused.push((key.clone(), content.clone())),
          Ok(TerminalInstall::Unchanged) if store.is_blocked()? => {
            refused.push((key.clone(), content.clone()));
          }
          Ok(install) => leave_installed(
            sessions,
            lane.events,
            lane.revision,
            lane.identity.identity().node(),
            record.node(),
            install,
          )?,
          // A missing binding can heal on the next pass. A self-signed
          // leave already carries its verification key, so even before
          // binding convergence a bad signature is a decided refusal.
          Err(error) if error.kind() == ErrorKind::NotFound => {
            if record.node() == record.issuer()
              && record
                .verify_with(record.public_key(), store.crypto())
                .is_err()
            {
              tracing::warn!(node = %record.node(), "reconcile leave row signature refused");
              refused.push((key.clone(), content.clone()));
            } else {
              tracing::debug!(node = %record.node(), "reconcile leave row awaiting binding");
              deferred.push((key.clone(), content.clone()));
            }
          }
          Err(error) if error.kind() == ErrorKind::NotTrusted => {
            tracing::warn!(node = %record.node(), kind = ?error.kind(), "reconcile leave row refused");
            refused.push((key.clone(), content.clone()));
          }
          Err(error) => return Err(error),
        }
      }
      Ok(LaneOutcome { refused, deferred })
    })
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::{
    EventOptions, MemberChanged, PublicKey, ReconcileOutcome,
    identity::{
      leave::{LEAVE_RECORD_DOMAIN, is_left, known_leave_records},
      lifecycle::{LocalIdentityContext, ensure_self_binding},
      signature::signature_message,
      testing::{
        CommitFault, FaultingFactory, ScriptedKeys, SequenceEntropy, fresh_reference, open_context,
        scripted_public_key, scripted_signing,
      },
      trust::store::adopt_binding,
    },
    session::stream::test_entry,
  };

  fn node_at(seed: u64) -> NodeId {
    NodeId::parse(&format!("node-{seed:021}")).unwrap()
  }

  fn signed_leave(
    subject: &NodeId, key: &PublicKey, issuer: &NodeId, signer: u64, stamp: i64,
  ) -> LeaveRecord {
    let body = LeaveRecord::encode_signed_body(subject, key, issuer, stamp).unwrap();
    let signature = scripted_signing(signer).sign(&signature_message(LEAVE_RECORD_DOMAIN, &body));
    LeaveRecord::new(
      subject.clone(),
      key.clone(),
      issuer.clone(),
      stamp,
      signature,
    )
  }

  fn row(record: &LeaveRecord) -> (Vec<u8>, Vec<u8>) {
    (
      TombstoneKind::Leave.row_key(record.node().as_str().as_bytes()),
      record.encode().unwrap(),
    )
  }

  fn drained_events<E: crate::Event>(subscription: &mut crate::EventSubscription<E>) -> Vec<E> {
    let mut drained = Vec::new();
    loop {
      match subscription.try_recv().unwrap() {
        crate::EventReceive::Item(item) => drained.push(item),
        crate::EventReceive::Empty | crate::EventReceive::Closed => return drained,
        crate::EventReceive::Lagged { .. } => panic!("test subscription lagged"),
      }
    }
  }

  #[tokio::test]
  async fn replayed_leave_record_confirms_again_without_notifying_twice() {
    for fault in [
      CommitFault::Pass,
      CommitFault::UnknownApplied,
      CommitFault::ErrorUnknownApplied,
    ] {
      check_leave_install(fault, None, Ok(())).await;
    }
  }

  #[tokio::test]
  async fn unconfirmed_leave_sends_neither_receipt_nor_notification() {
    check_leave_install(CommitFault::PureAborted, None, Err(ErrorKind::Conflict)).await;
    check_leave_install(
      CommitFault::UnknownNotApplied,
      None,
      Err(ErrorKind::Conflict),
    )
    .await;
    check_leave_install(
      CommitFault::UnknownApplied,
      Some(ReconcileOutcome::Unknown),
      Err(ErrorKind::CommitUnknown),
    )
    .await;
    check_leave_install(
      CommitFault::UnknownApplied,
      Some(ReconcileOutcome::DigestConflict),
      Err(ErrorKind::StorageCorrupt),
    )
    .await;
  }

  async fn check_leave_install(
    fault: CommitFault, reconcile: Option<ReconcileOutcome>, expected: Result<(), ErrorKind>,
  ) {
    use futures_util::StreamExt as _;

    let (reference, _) = fresh_reference();
    let faults = FaultingFactory::new(&reference, vec![]);
    let factory = faults.as_factory();
    let keys = ScriptedKeys::full_at(9_800);
    let entropy = Arc::new(SequenceEntropy::default());
    let context = open_context(&factory, &keys, &entropy).await.unwrap();
    let store = context.store();
    let entropy: Arc<dyn Entropy> = entropy;
    let leaver = node_at(9_810);
    let key = scripted_public_key(9_811);
    adopt_binding(store, entropy.as_ref(), &leaver, &key)
      .await
      .unwrap();
    let record = signed_leave(&leaver, &key, &leaver, 9_811, 1_000);
    let events = Arc::new(EventHub::new());
    let mut member_events = events.subscribe::<MemberChanged>(EventOptions::new());
    let (revision_tx, revision_rx) = tokio::sync::watch::channel(0_u64);
    let revision = MemberRevisionSignal::new(revision_tx);
    let (packet, mut receipts) = tokio::sync::mpsc::channel(2);
    let runtime = RuntimeClient::routing_only(packet, crate::routing::RouteTable::default(), 2);

    let epoch = store.register_epoch();
    let commits = faults.committed_ops().len();
    faults.push_commit_fault(fault);
    if let Some(outcome) = reconcile {
      faults.push_reconcile_fault(outcome);
    }
    let deliver = || {
      apply_announcement(
        store, &entropy, &events, &revision, &record, &leaver, &runtime,
      )
    };
    // Index invalidation is not an acknowledgment. Uncertainty forces
    // a rescan even if reconciliation later proves the write aborted;
    // confirmation of a late commit forces another. Replays add none.
    let rescans = match (fault, expected) {
      (CommitFault::PureAborted, _) => 0,
      (CommitFault::Pass, _) | (_, Err(_)) => 1,
      _ => 2,
    };
    for expected_events in [1, 0] {
      let result = deliver().await;
      assert_eq!(result.map_err(|error| error.kind()), expected, "{fault:?}");
      let changes = store.dirty_namespaces_since(epoch);
      assert_eq!(changes.epoch, epoch + rescans);
      if rescans == 0 {
        assert!(changes.namespaces.is_empty());
      } else {
        assert_eq!(
          changes.namespaces,
          [storage_namespace(TombstoneKind::Leave.namespace_tag()).unwrap()].into()
        );
      }
      assert_eq!(
        faults.committed_ops().len(),
        commits + 1,
        "never repeat the write"
      );
      if let Err(kind) = expected {
        assert!(receipts.is_empty());
        if kind != ErrorKind::Conflict {
          assert!(store.is_blocked().unwrap());
          deliver().await.unwrap();
          assert!(store.is_blocked().unwrap());
          assert!(
            receipts.is_empty(),
            "replay acknowledged a still-frozen install"
          );
          assert_eq!(faults.committed_ops().len(), commits + 1);
        }
        assert!(drained_events(&mut member_events).is_empty());
        assert_eq!(*revision_rx.borrow(), 0);
        assert_eq!(store.register_epoch(), epoch + rescans);
        return;
      }
      let mut receipt = receipts.try_recv().expect("each delivery gets a receipt");
      assert!(matches!(receipt.target, crate::StreamTarget::Exact(peer) if peer == leaver));
      let chunk = receipt.body.as_mut().next().await.unwrap().unwrap();
      assert_eq!(
        SyncPayload::decode(&chunk).unwrap(),
        SyncPayload::LeaveApplied {
          node: leaver.clone()
        }
      );
      assert_eq!(drained_events(&mut member_events).len(), expected_events);
      assert_eq!(*revision_rx.borrow(), 1);
    }
  }

  struct Receiver {
    context: Arc<LocalIdentityContext>,
    entropy: Arc<dyn Entropy>,
    events: Arc<EventHub>,
    revision: MemberRevisionSignal,
    revisions: tokio::sync::watch::Receiver<u64>,
    sessions: SessionTable,
  }

  impl Receiver {
    async fn new() -> Self {
      let (_, factory) = fresh_reference();
      let entropy = Arc::new(SequenceEntropy::default());
      let context = open_context(&factory, &ScriptedKeys::full_at(9_900), &entropy)
        .await
        .unwrap();
      ensure_self_binding(&context, entropy.as_ref())
        .await
        .unwrap();
      let (tx, revisions) = tokio::sync::watch::channel(0_u64);
      Self {
        context: Arc::new(context),
        entropy,
        events: Arc::new(EventHub::new()),
        revision: MemberRevisionSignal::new(tx),
        revisions,
        sessions: SessionTable::default(),
      }
    }

    async fn bind(&self, node: &NodeId, key: &PublicKey) {
      adopt_binding(self.context.store(), self.entropy.as_ref(), node, key)
        .await
        .unwrap();
    }

    async fn apply(&self, rows: &LaneRows) -> LaneRows {
      let lane = LaneContext {
        identity: &self.context,
        entropy: &self.entropy,
        events: &self.events,
        revision: &self.revision,
        resource_removal_retention: crate::resource::retention::RESOURCE_REMOVAL_RETENTION,
      };
      let (packet, receipts) = tokio::sync::mpsc::channel(2);
      let runtime = RuntimeClient::routing_only(packet, crate::routing::RouteTable::default(), 2);
      let outcome = TombstonesLane
        .apply(
          &lane,
          rows,
          Some(&node_at(9_999)),
          Some(&runtime),
          &self.sessions,
        )
        .await
        .unwrap();
      assert!(
        receipts.is_empty(),
        "reconciliation never sends leave receipts"
      );
      outcome.refused
    }
  }

  #[tokio::test]
  async fn leave_replays_retire_live_sessions_but_only_first_install_changes_membership() {
    let receiver = Receiver::new().await;
    let subject = node_at(9_910);
    let key = scripted_public_key(9_911);
    let issuer = node_at(9_920);
    receiver.bind(&subject, &key).await;
    receiver.bind(&issuer, &scripted_public_key(9_921)).await;
    let initial = signed_leave(&subject, &key, &issuer, 9_921, 9_000);
    let winner = signed_leave(&subject, &key, &issuer, 9_921, 5_000);
    let mut members = receiver
      .events
      .subscribe::<MemberChanged>(EventOptions::new());
    let mut sessions = receiver
      .events
      .subscribe::<SessionChanged>(EventOptions::new());
    for (record, connected, changed) in [
      (&initial, true, true),
      (&initial, false, false),
      (&winner, true, false),
      (&winner, true, false),
      (&initial, false, false),
    ] {
      let (entry, _frames) = test_entry(receiver.entropy.as_ref());
      if connected {
        receiver
          .sessions
          .lock()
          .unwrap()
          .insert(subject.clone(), entry.clone());
      }
      assert!(receiver.apply(&vec![row(record)]).await.is_empty());
      assert!(receiver.sessions.lock().unwrap().is_empty());
      let retired = drained_events(&mut sessions);
      assert_eq!(retired.len(), usize::from(connected));
      if connected {
        assert!(!entry.alive());
        assert_eq!(retired[0].peer(), &subject);
      }
      let changes = drained_events(&mut members);
      assert_eq!(changes.len(), usize::from(changed));
      if changed {
        assert_eq!(changes[0].node_id(), &subject);
      }
      assert_eq!(*receiver.revisions.borrow(), 1);
    }
    assert_eq!(
      known_leave_records(receiver.context.store(), 64)
        .await
        .unwrap(),
      vec![winner]
    );
  }

  #[tokio::test]
  async fn removal_of_the_local_identity_retires_every_session_without_replacing_it() {
    let receiver = Receiver::new().await;
    let identity = receiver.context.identity();
    let local = identity.node().clone();
    let issuer = node_at(9_950);
    receiver.bind(&issuer, &scripted_public_key(9_951)).await;
    let record = signed_leave(&local, identity.public_key(), &issuer, 9_951, 1_000);
    let mut sessions = receiver
      .events
      .subscribe::<SessionChanged>(EventOptions::new());
    let (first, _frames) = test_entry(receiver.entropy.as_ref());
    let (second, _more_frames) = test_entry(receiver.entropy.as_ref());
    receiver
      .sessions
      .lock()
      .unwrap()
      .extend([(issuer, first.clone()), (node_at(9_952), second.clone())]);
    let permit = receiver.context.store().write_permit().await.unwrap();
    let rows = vec![row(&record)];
    let mut apply = std::pin::pin!(receiver.apply(&rows));
    assert!(futures_util::poll!(&mut apply).is_pending());
    assert!(first.alive() && second.alive());
    assert!(drained_events(&mut sessions).is_empty());
    assert_eq!(*receiver.revisions.borrow(), 0);
    drop(permit);
    assert!(apply.await.is_empty());
    assert!(receiver.sessions.lock().unwrap().is_empty());
    assert!(!first.alive() && !second.alive());
    let retired = drained_events(&mut sessions);
    let mut peers: Vec<_> = retired.iter().map(SessionChanged::peer).collect();
    peers.sort_unstable();
    assert_eq!(peers, [&node_at(9_950), &node_at(9_952)]);
    assert!(receiver.apply(&rows).await.is_empty());
    assert!(drained_events(&mut sessions).is_empty());
    assert_eq!(receiver.context.identity().node(), &local);
    assert!(is_left(receiver.context.store(), &local).await.unwrap());
    assert_eq!(*receiver.revisions.borrow(), 1);
  }

  #[tokio::test]
  async fn missing_subject_or_issuer_binding_defers_install_without_refusing_the_row() {
    for subject_first in [true, false] {
      let receiver = Receiver::new().await;
      let subject = node_at(9_910);
      let key = scripted_public_key(9_911);
      let issuer = node_at(9_920);
      let issuer_key = scripted_public_key(9_921);
      let rows = vec![row(&signed_leave(&subject, &key, &issuer, 9_921, 1_000))];
      let (first, second) = if subject_first {
        ((&subject, &key), (&issuer, &issuer_key))
      } else {
        ((&issuer, &issuer_key), (&subject, &key))
      };
      let (entry, _frames) = test_entry(receiver.entropy.as_ref());
      receiver
        .sessions
        .lock()
        .unwrap()
        .insert(subject.clone(), entry.clone());
      receiver.bind(first.0, first.1).await;
      assert!(receiver.apply(&rows).await.is_empty());
      assert!(!is_left(receiver.context.store(), &subject).await.unwrap());
      assert!(entry.alive());
      assert_eq!(*receiver.revisions.borrow(), 0);
      receiver.bind(second.0, second.1).await;
      assert!(receiver.apply(&rows).await.is_empty());
      assert!(is_left(receiver.context.store(), &subject).await.unwrap());
      assert!(!entry.alive());
      assert_eq!(*receiver.revisions.borrow(), 1);
    }
  }

  #[tokio::test]
  async fn malformed_misattributed_and_untrusted_rows_are_refused_without_aborting_the_batch() {
    let receiver = Receiver::new().await;
    let subject = node_at(9_510);
    let key = scripted_public_key(9_511);
    let issuer = node_at(9_520);
    receiver.bind(&subject, &key).await;
    receiver.bind(&issuer, &scripted_public_key(9_521)).await;
    let (entry, _frames) = test_entry(receiver.entropy.as_ref());
    receiver
      .sessions
      .lock()
      .unwrap()
      .insert(subject.clone(), entry.clone());
    let wrong_key = scripted_public_key(9_599);
    let (row_key, valid) = row(&signed_leave(&subject, &key, &issuer, 9_521, 5_000));
    let unbound = node_at(9_530);
    let mut rows = vec![
      (Vec::new(), valid.clone()),
      (vec![0xFF], valid.clone()),
      (row_key, vec![0x00]),
      (
        TombstoneKind::Leave.row_key(issuer.as_str().as_bytes()),
        valid,
      ),
      (
        TombstoneKind::Checkpoint.row_key(b"wrong"),
        CleanupCheckpoint::new(5_000, issuer.clone())
          .encode()
          .unwrap(),
      ),
      (
        TombstoneKind::Checkpoint.row_key(CHECKPOINT_KEY.as_bytes()),
        vec![0x00],
      ),
      row(&signed_leave(&subject, &wrong_key, &issuer, 9_521, 1_000)),
      row(&signed_leave(&subject, &key, &issuer, 9_599, 1_000)),
      row(&signed_leave(&unbound, &key, &unbound, 9_599, 1_000)),
    ];
    let expected_refused = rows.clone();
    rows.push(row(&signed_leave(
      &issuer,
      &scripted_public_key(9_521),
      &issuer,
      9_521,
      1_000,
    )));
    assert_eq!(receiver.apply(&rows).await, expected_refused);
    assert!(entry.alive());
    assert!(!is_left(receiver.context.store(), &subject).await.unwrap());
    assert!(is_left(receiver.context.store(), &issuer).await.unwrap());
    assert_eq!(*receiver.revisions.borrow(), 1);
  }

  #[tokio::test]
  async fn checkpoint_covers_old_leaves_even_when_it_lands_inside_the_same_batch() {
    let receiver = Receiver::new().await;
    let subject = node_at(9_610);
    let key = scripted_public_key(9_611);
    receiver.bind(&subject, &key).await;
    let (entry, _frames) = test_entry(receiver.entropy.as_ref());
    receiver
      .sessions
      .lock()
      .unwrap()
      .insert(subject.clone(), entry.clone());
    let checkpoint = |stamp| {
      (
        TombstoneKind::Checkpoint.row_key(CHECKPOINT_KEY.as_bytes()),
        CleanupCheckpoint::new(stamp, node_at(9_620))
          .encode()
          .unwrap(),
      )
    };
    let covered = signed_leave(&subject, &key, &subject, 9_611, 5_000);
    let old = row(&covered);
    let newer = row(&signed_leave(&subject, &key, &subject, 9_611, 5_001));
    let rows = vec![checkpoint(5_000), checkpoint(4_999), old.clone()];
    assert_eq!(receiver.apply(&rows).await, vec![old.clone()]);
    let store = receiver.context.store();
    assert_eq!(latest_checkpoint_millis(store).await.unwrap(), Some(5_000));
    let (packet, receipts) = tokio::sync::mpsc::channel(1);
    let runtime = RuntimeClient::routing_only(packet, crate::routing::RouteTable::default(), 1);
    apply_announcement(
      store,
      &receiver.entropy,
      &receiver.events,
      &receiver.revision,
      &covered,
      &subject,
      &runtime,
    )
    .await
    .unwrap();
    assert!(receipts.is_empty());
    assert!(!is_left(store, &subject).await.unwrap());
    assert!(entry.alive());
    assert_eq!(*receiver.revisions.borrow(), 0);
    let mut incoming = vec![old, newer.clone(), checkpoint(5_000)];
    TombstonesLane.receive(store, &mut incoming).await.unwrap();
    assert_eq!(incoming, vec![newer, checkpoint(5_000)]);
    assert!(receiver.apply(&incoming).await.is_empty());
    assert!(!entry.alive());
    let snapshot = store.snapshot().await.unwrap();
    assert_eq!(
      TombstonesLane.scan(snapshot.as_ref()).await.unwrap(),
      incoming
    );
  }
}
