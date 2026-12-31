//! Membership maintenance and leave announcements over authenticated sessions.
//!
//! The membership sync protocol carries owner-signed leave records and
//! receipts for their durable application. Maintenance publishes the local
//! descriptor; the reconciliation plane distributes descriptors, trust
//! bindings, resources and tombstones.

use std::{
  fmt::{Debug, Formatter},
  str,
  sync::{Arc, Mutex, MutexGuard, Weak},
  time::Duration,
};

use minicbor::bytes::ByteVec;

use crate::{
  Endpoint, Error, FeatureTag, IncomingStream, MemberChanged, NodeId, ProtocolTag, Result,
  api::{BoxFuture, Entropy},
  audit::{leave_announcement_skipped, leave_announcement_started},
  extension_registry::{PacketConsumer, ProtocolDefinition},
  identity::{leave::LeaveRecord, lifecycle::LocalIdentityContext},
  membership::{store, tombstone},
  node::{EventHub, MemberRevisionSignal},
  protocol::feature::DATA_MESSAGES,
  runtime::RuntimeClient,
  session::stream::SessionTable,
  sync_common::{
    alive_peers, decode_kinded_sync_envelope, drain_body, encode_sync_envelope, send_pumped_payload,
  },
};

/// The canonical protocol tag of the membership sync stream.
pub(crate) const MEMBERSHIP_SYNC_PROTOCOL: &str = "radiata.woooo.tech/protocols/v1/membership-sync";

crate::task::declare_core_tasks! {
  SYNC_ROUND, TASK_SYNC_ROUND_TAG, "radiata.woooo.tech/tasks/sync-round", Local, false, Once, None;
}

/// The wire schema of one sync payload.
pub(crate) const SYNC_PAYLOAD_SCHEMA: &str =
  "radiata.woooo.tech/schemas/v1/membership-sync-payload";

/// The closed set of membership sync payload kinds: this protocol
/// carries the interactive leave plane only: the owner-signed leave
/// announcement and its applied receipt. Every anti-entropy lane
/// (descriptors, trust, resources, tombstones) rides the reconciliation
/// plane (`crate::reconcile::plane`).
///
/// The codes are frozen wire contract. The typed kind keeps them in this
/// protocol's own namespace: the same numbers mean unrelated record
/// families in the tombstone lane's row keys.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum SyncKind {
  /// An encoded owner-signed leave announcement
  /// ([`LeaveRecord`]).
  Leave,
  /// A leave-applied receipt: the applying peer confirms one leave
  /// record persisted. Peers that do not send it leave the announcement
  /// on its documented bounded-degradation path.
  LeaveApplied,
}

impl SyncKind {
  /// The immutable wire code of the kind.
  pub(crate) const fn code(self) -> u8 {
    match self {
      Self::Leave => 3,
      Self::LeaveApplied => 7,
    }
  }

  /// Resolves a wire code to a kind; unknown codes are `None` and fail
  /// closed at the decode boundary.
  pub(crate) const fn from_code(code: u8) -> Option<Self> {
    match code {
      3 => Some(Self::Leave),
      7 => Some(Self::LeaveApplied),
      _ => None,
    }
  }
}

/// One sync payload: one encoded signed removal tombstone, or the
/// leave-applied receipt.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum SyncPayload {
  /// An encoded [`LeaveRecord`].
  Leave(ByteVec),
  /// The applying peer's receipt for one leave record, addressed to the
  /// leaver. A hint only: never re-forwarded and never stored.
  LeaveApplied { node: NodeId },
}

impl SyncPayload {
  pub(crate) fn encode(&self) -> Result<Vec<u8>> {
    let (kind, payload) = match self {
      Self::Leave(encoded) => (SyncKind::Leave, encoded.clone()),
      Self::LeaveApplied { node } => (
        SyncKind::LeaveApplied,
        ByteVec::from(node.as_str().as_bytes().to_vec()),
      ),
    };
    encode_sync_envelope(SYNC_PAYLOAD_SCHEMA, Some(kind.code()), payload)
  }

  /// Decodes one payload, rejecting unknown schemas and kinds and any
  /// non-canonical encoding (fail closed).
  pub(crate) fn decode(bytes: &[u8]) -> Result<Self> {
    let (kind, payload) = decode_kinded_sync_envelope(
      bytes,
      SYNC_PAYLOAD_SCHEMA,
      "membership sync payload canonical form",
      "membership sync payload schema",
    )?;
    let kind = SyncKind::from_code(kind)
      .ok_or_else(|| Error::invalid_input("membership sync payload kind"))?;
    match kind {
      SyncKind::Leave => Ok(Self::Leave(payload)),
      SyncKind::LeaveApplied => Ok(Self::LeaveApplied {
        node: NodeId::parse(
          str::from_utf8(payload.as_ref())
            .map_err(|_| Error::invalid_input("membership sync payload kind"))?,
        )?,
      }),
    }
  }
}

/// Receives leave announcements and applied receipts over authenticated
/// sessions.
pub(crate) struct MembershipSyncConsumer {
  // Held weakly so the registry shared with a live node handle never pins
  // the node's metadata store after shutdown; a packet arriving after the
  // runtime dropped is rejected as shutting down.
  context: Weak<LocalIdentityContext>,
  entropy: Arc<dyn Entropy>,
  events: Arc<EventHub>,
  revision: MemberRevisionSignal,
  leave_applied: LeaveAppliedSignal,
}

impl Debug for MembershipSyncConsumer {
  fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
    formatter.write_str("MembershipSyncConsumer(..)")
  }
}

impl MembershipSyncConsumer {
  pub(crate) fn new(
    context: Arc<LocalIdentityContext>, entropy: Arc<dyn Entropy>, events: Arc<EventHub>,
    revision: MemberRevisionSignal, leave_applied: LeaveAppliedSignal,
  ) -> Self {
    Self {
      context: Arc::downgrade(&context),
      entropy,
      events,
      revision,
      leave_applied,
    }
  }
}

impl PacketConsumer for MembershipSyncConsumer {
  fn accept<'a>(&'a self, mut packet: IncomingStream) -> BoxFuture<'a, Result<()>> {
    Box::pin(async move {
      let source = packet.source().clone();
      let runtime = packet.reply_runtime();
      let bytes = drain_body(packet.body(), "membership sync body").await?;
      let payload = SyncPayload::decode(&bytes)?;
      let context = self
        .context
        .upgrade()
        .ok_or_else(|| Error::shutting_down("membership sync"))?;
      accept_payload(
        &context,
        self.entropy.clone(),
        &self.events,
        &self.revision,
        &self.leave_applied,
        &runtime,
        &source,
        &payload,
      )
      .await
    })
  }
}

/// Emits the paired member-set change notification: the transient event
/// for live subscribers plus the persistent revision bump for watch-based
/// observers. The bump trails the persist, so a released watcher is
/// guaranteed the change is durable and query-visible. Shared with the
/// reconciliation plane so both install paths bump exactly once.
pub(crate) fn member_changed(
  events: &Arc<EventHub>, revision: &MemberRevisionSignal, node: NodeId,
) {
  events.emit(MemberChanged::new(node));
  revision.bump();
}

/// Wakes [`announce_leave`] when a peer reports applying this node's leave
/// record.
#[derive(Clone, Debug, Default)]
pub(crate) struct LeaveAppliedSignal {
  notify: Arc<tokio::sync::Notify>,
}

impl LeaveAppliedSignal {
  pub(crate) fn new() -> Self {
    Self {
      notify: Arc::new(tokio::sync::Notify::new()),
    }
  }

  pub(crate) fn bump(&self) {
    self.notify.notify_one();
  }

  fn wait(&self) -> tokio::sync::futures::Notified<'_> {
    self.notify.notified()
  }
}

/// The bounded wait for the first peer to confirm durable installation.
const LEAVE_APPLIED_WAIT: Duration = Duration::from_secs(5);

/// A fresh budget for draining the outbound pumps, even when no peer
/// confirmed application before the receipt deadline.
const LEAVE_FLUSH_WAIT: Duration = Duration::from_secs(5);

/// The leave-plane announcement: injects the
/// owner-signed leave record into every connected session and waits at
/// most [`LEAVE_APPLIED_WAIT`] for the first durable-install receipt,
/// then [`LEAVE_FLUSH_WAIT`] for the outbound pumps to finish queuing
/// the record bodies. The caller owns the record, signed
/// exactly once and journaled before this call, so re-drives cannot
/// diverge from what peers already hold. A timeout degrades to the
/// documented silent leave, which another member can resolve by removal.
pub(crate) async fn announce_leave(
  context: &LocalIdentityContext, entropy: &Arc<dyn Entropy>, record: &LeaveRecord,
  sessions: &SessionTable, leave_applied: &LeaveAppliedSignal,
) -> Result<()> {
  if record.node() != context.identity().node() || record.issuer() != record.node() {
    return Err(Error::not_trusted("leave announcement source"));
  }
  let peers = alive_peers(sessions)?;
  if peers.is_empty() {
    // The documented silent-leave degradation, made audible: without
    // this line a silent leave is indistinguishable from a lost log
    // line.
    leave_announcement_skipped();
    return Ok(());
  }
  leave_announcement_started(peers.len());
  let protocol = ProtocolTag::parse(MEMBERSHIP_SYNC_PROTOCOL)?;
  let encoded = SyncPayload::Leave(minicbor::bytes::ByteVec::from(record.encode()?)).encode()?;
  // Arm before any pump can trigger a receipt. Keeping the wait local
  // unregisters it on setup failure, early return or cancellation.
  let applied = leave_applied.wait();
  tokio::pin!(applied);
  applied.as_mut().enable();
  let local = context.identity().node().clone();
  let mut pumps = Vec::new();
  for peer in peers {
    let entry = sessions
      .lock()
      .map_err(|_| Error::poisoned("session table"))?
      .get(&peer)
      .cloned()
      .filter(|entry| entry.alive());
    // A peer without a live session is skipped: the bounded wait covers
    // the rest, and a lost announcement degrades to a silent leave.
    let Some(entry) = entry else {
      continue;
    };
    pumps.push(send_pumped_payload(
      entry, &local, entropy, &peer, &protocol, &encoded,
    )?);
  }
  if pumps.is_empty() {
    // Every alive-peer entry died between the table read and the pump
    // setup: the same silent-leave degradation as above.
    leave_announcement_skipped();
    return Ok(());
  }
  // Admission precedes the body. Retiring the session on that ACK can
  // interrupt the leave before even one peer has persisted it.
  if tokio::time::timeout(LEAVE_APPLIED_WAIT, applied)
    .await
    .is_err()
  {
    tracing::warn!("leave proceeding without a confirmed peer install");
  } else {
    tracing::debug!("leave application confirmed by a peer");
  }
  let flush_deadline = tokio::time::Instant::now() + LEAVE_FLUSH_WAIT;
  for pump in pumps {
    let _ = tokio::time::timeout_at(flush_deadline, pump).await;
  }
  Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn accept_payload(
  context: &Arc<LocalIdentityContext>, entropy: Arc<dyn Entropy>, events: &Arc<EventHub>,
  revision: &MemberRevisionSignal, leave_applied: &LeaveAppliedSignal, runtime: &RuntimeClient,
  source: &NodeId, payload: &SyncPayload,
) -> Result<()> {
  let store = context.store();
  match payload {
    SyncPayload::Leave(encoded) => {
      let record = LeaveRecord::decode(encoded.as_ref())?;
      tombstone::apply_announcement(store, &entropy, events, revision, &record, source, runtime)
        .await?;
    }
    SyncPayload::LeaveApplied { node } => {
      // A receipt is a hint addressed to the record's subject only:
      // fail-open for every other receiver, and never a trust decision.
      if *node != *context.identity().node() {
        return Ok(());
      }
      leave_applied.bump();
    }
  }
  Ok(())
}

/// The protocol definition that gates the sync stream on authenticated
/// sessions: owned by the data-messages feature both sides select.
pub(crate) fn sync_protocol_definition() -> Result<ProtocolDefinition> {
  Ok(ProtocolDefinition::new(
    ProtocolTag::parse(MEMBERSHIP_SYNC_PROTOCOL)?,
    FeatureTag::parse(DATA_MESSAGES)?,
  ))
}

#[derive(Default)]
pub(crate) struct PublishedEndpoints {
  state: Mutex<EndpointPublication>,
  publishing: tokio::sync::Mutex<()>,
}

#[derive(Default)]
struct EndpointPublication {
  /// `None` preserves advisory endpoints. The last stop leaves `Some([])`
  /// until the withdrawal is durably observed.
  candidates: Option<Arc<Vec<Endpoint>>>,
  /// Suppress lazy kicks only; maintenance still repairs descriptor drift.
  ensured: bool,
}

impl PublishedEndpoints {
  fn state(&self) -> Result<MutexGuard<'_, EndpointPublication>> {
    self
      .state
      .lock()
      .map_err(|_| Error::poisoned("published endpoints"))
  }

  pub(crate) fn add(&self, endpoint: &Endpoint) -> Result<()> {
    let mut state = self.state()?;
    let endpoints = state.candidates.get_or_insert_default();
    if !endpoints.contains(endpoint) {
      Arc::make_mut(endpoints).push(endpoint.clone());
      state.ensured = false;
    }
    Ok(())
  }

  pub(crate) fn remove(&self, endpoint: &Endpoint) -> Result<()> {
    let mut state = self.state()?;
    if let Some(endpoints) = state.candidates.as_mut()
      && let Some(index) = endpoints.iter().position(|candidate| candidate == endpoint)
    {
      Arc::make_mut(endpoints).remove(index);
      state.ensured = false;
    }
    Ok(())
  }

  pub(crate) fn snapshot(&self) -> Result<Option<Arc<Vec<Endpoint>>>> {
    Ok(self.state()?.candidates.clone())
  }

  pub(crate) fn needs_publication(&self) -> bool {
    !self.state().is_ok_and(|state| state.ensured)
  }

  /// Serialize the snapshot through commit, not listener updates or reads.
  /// Otherwise an older bind can land after an empty withdrawal that saw
  /// nothing to rewrite, with no further nonempty tick to correct it.
  pub(crate) async fn publish(
    &self, context: &Arc<LocalIdentityContext>, entropy: &Arc<dyn Entropy>, events: &Arc<EventHub>,
    revision: &MemberRevisionSignal,
  ) -> Result<()> {
    let _publishing = self.publishing.lock().await;
    let endpoints = {
      let state = self.state()?;
      // A retry must not consume a pending publication just because an
      // unresolved commit's bytes have become visible to readers.
      if !state.ensured {
        context.require_unblocked()?;
      }
      state.candidates.clone()
    };
    ensure_local_descriptor(
      context,
      entropy,
      endpoints.as_deref().map(Vec::as_slice),
      events,
      revision,
    )
    .await?;
    // A rebind followed by another stop owns a distinct empty snapshot.
    // Only acknowledge the intent sampled before the commit.
    let mut state = self.state()?;
    match (&state.candidates, &endpoints) {
      (None, None) => {}
      (Some(current), Some(snapshot)) if Arc::ptr_eq(current, snapshot) => {
        if snapshot.is_empty() {
          state.candidates = None;
        }
      }
      _ => return Ok(()),
    }
    state.ensured = true;
    Ok(())
  }
}

/// Ensures the local descriptor exists (revision 1) with the given
/// endpoint candidates, so the anti-entropy tick can page it. The
/// read-decide-rewrite and its race recovery live in the unified
/// register persist path
/// ([`crate::membership::store::ensure_local_descriptor`]); this wrapper
/// adds the member-set reporting: an install or an endpoint change
/// advances the store's descriptor revision (a member-set change), so the
/// paired member-set notification fires here: the transient
/// [`crate::MemberChanged`] event plus the persistent revision bump,
/// keeping the revision counter's one-to-one promise.
async fn ensure_local_descriptor(
  context: &Arc<LocalIdentityContext>, entropy: &Arc<dyn Entropy>, endpoints: Option<&[Endpoint]>,
  events: &Arc<EventHub>, revision: &MemberRevisionSignal,
) -> Result<()> {
  let node = context.identity().node().clone();
  let changed = store::ensure_local_descriptor(
    context.store(),
    entropy.as_ref(),
    &node,
    context.identity().public_key(),
    endpoints,
  )
  .await?;
  if changed {
    member_changed(events, revision, node);
  }
  Ok(())
}

/// One membership maintenance tick: publish the local descriptor. The
/// anti-entropy itself rides the reconciliation plane (every lane:
/// descriptors, trust, resources, tombstones); this tick is only the local
/// store maintenance whose writes then drive the plane's epoch-rescan
/// triggers. The identity-tombstone GC is not membership work: it rides
/// the recovery worker's retention sweeps (`runtime/retention.rs`), gated
/// on the cleanup checkpoint.
///
/// Keep startup quiescent for fault-injecting providers. Listener binds
/// publish eagerly; successful outbound sessions and member queries
/// schedule publication even without a listener.
pub(crate) async fn membership_maintenance_tick(
  context: &Arc<LocalIdentityContext>, entropy: &Arc<dyn Entropy>,
  local_endpoints: &PublishedEndpoints, events: &Arc<EventHub>, revision: &MemberRevisionSignal,
) -> Result<()> {
  // Do not create an empty descriptor just because a startup tick fired.
  if local_endpoints.snapshot()?.is_some() {
    local_endpoints
      .publish(context, entropy, events, revision)
      .await?;
  }
  Ok(())
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::session::stream::SessionTable;

  /// The payload kind registry is closed: known kinds round-trip, and
  /// every unknown code fails closed at the decode boundary.
  #[test]
  fn sync_kinds_round_trip_and_unknown_codes_fail_closed() {
    let known = [SyncKind::Leave, SyncKind::LeaveApplied];
    for kind in known {
      assert_eq!(SyncKind::from_code(kind.code()), Some(kind));
    }
    let unknown = (0..=u8::MAX)
      .find(|code| SyncKind::from_code(*code).is_none())
      .unwrap();
    for code in 0..=u8::MAX {
      if known.iter().any(|kind| kind.code() == code) {
        continue;
      }
      assert_eq!(SyncKind::from_code(code), None);
    }

    // The same unknown code inside a well-formed envelope is a typed
    // invalid-input rejection, never a silently dropped payload.
    let envelope = crate::sync_common::encode_sync_envelope(
      SYNC_PAYLOAD_SCHEMA,
      Some(unknown),
      ByteVec::from(node(1).as_str().as_bytes().to_vec()),
    )
    .unwrap();
    let error = SyncPayload::decode(&envelope).unwrap_err();
    assert_eq!(error.kind(), crate::ErrorKind::InvalidInput);
  }

  fn node(seed: u8) -> NodeId {
    NodeId::parse(&format!("node-{seed:021}")).unwrap()
  }

  fn node_at(seed: u64) -> NodeId {
    NodeId::parse(&format!("node-{seed:021}")).unwrap()
  }

  fn key_at(value: u64) -> crate::PublicKey {
    crate::identity::testing::scripted_public_key(value)
  }

  /// The leave-applied receipt carries one subject only: the applying
  /// peer sends it to the record's leaver, and the leaver's consumer
  /// consumes it exactly when the subject is the local node. The signal
  /// itself is permit-based: one bump releases exactly one waiter.
  #[tokio::test]
  async fn leave_applied_signal_releases_one_waiter_per_bump() {
    use std::time::Duration;

    let signal = LeaveAppliedSignal::default();
    signal.bump();
    // A stored permit resolves the first wait immediately.
    tokio::time::timeout(Duration::from_millis(50), signal.wait())
      .await
      .expect("the stored permit resolves the first wait");
    // Without a fresh bump the next wait parks.
    assert!(
      tokio::time::timeout(Duration::from_millis(50), signal.wait())
        .await
        .is_err(),
      "without a fresh bump the next wait parks"
    );
  }

  #[tokio::test(start_paused = true)]
  async fn announce_leave_waits_for_application_not_admission_and_degrades_on_timeout() {
    use tokio::time::{Instant, timeout};

    use crate::{
      identity::{
        leave::sign_leave_record,
        testing::{ScriptedKeys, SequenceEntropy, fresh_reference, open_context},
      },
      packet::wire::{self, EndReason},
      protocol::CONTROL_CBOR_LIMITS,
      routing::forward::PendingAck,
    };

    let (_, factory) = fresh_reference();
    let keys = ScriptedKeys::full();
    let entropy = Arc::new(SequenceEntropy::default());
    let context = open_context(&factory, &keys, &entropy).await.unwrap();
    let record = sign_leave_record(&context, &keys.as_provider())
      .await
      .unwrap();
    let entropy: Arc<dyn Entropy> = entropy;
    for receipt in [true, false] {
      let sessions = SessionTable::default();
      let (entry, mut frames) = crate::session::stream::test_entry(entropy.as_ref());
      sessions.lock().unwrap().insert(node(2), entry.clone());
      let signal = LeaveAppliedSignal::new();
      let start = Instant::now();
      let mut announce = std::pin::pin!(announce_leave(
        &context, &entropy, &record, &sessions, &signal
      ));
      assert!(futures_util::poll!(&mut announce).is_pending());
      timeout(Duration::from_secs(1), async {
        let open =
          wire::decode_open(&frames.recv().await.unwrap().body, CONTROL_CBOR_LIMITS).unwrap();
        let Some(PendingAck::Wait { notify, .. }) = entry.pending_acks.take(&open.trace_id) else {
          panic!("leave admission waiter missing");
        };
        notify.send(Ok(std::time::UNIX_EPOCH)).unwrap();
        let chunk =
          wire::decode_chunk(&frames.recv().await.unwrap().body, CONTROL_CBOR_LIMITS).unwrap();
        assert_eq!(
          SyncPayload::decode(&chunk.bytes).unwrap(),
          SyncPayload::Leave(record.encode().unwrap().into())
        );
        let end =
          wire::decode_end(&frames.recv().await.unwrap().body, CONTROL_CBOR_LIMITS).unwrap();
        assert_eq!(end.reason, EndReason::Completed);
      })
      .await
      .expect("admitted leave body did not finish");
      assert!(
        timeout(Duration::from_secs(1), &mut announce)
          .await
          .is_err(),
        "admission is not durable application"
      );
      if receipt {
        signal.bump();
      }
      timeout(Duration::from_secs(5), announce)
        .await
        .unwrap()
        .unwrap();
      assert_eq!(
        start.elapsed(),
        if receipt {
          Duration::from_secs(1)
        } else {
          LEAVE_APPLIED_WAIT
        }
      );
    }
  }

  #[tokio::test]
  async fn announce_leave_drops_receipt_waiter_on_pump_setup_failure() {
    use crate::identity::{
      leave::sign_leave_record,
      testing::{ScriptedKeys, SequenceEntropy, fresh_reference, open_context},
    };

    #[derive(Debug)]
    struct FailingEntropy;

    impl Entropy for FailingEntropy {
      fn fill(&self, _output: &mut [u8]) -> Result<()> {
        Err(Error::provider(
          crate::ProviderErrorKind::Io,
          crate::ProviderErrorContext::Entropy,
        ))
      }
    }

    let (_, factory) = fresh_reference();
    let keys = ScriptedKeys::full();
    let entropy = Arc::new(SequenceEntropy::default());
    let context = open_context(&factory, &keys, &entropy).await.unwrap();
    let record = sign_leave_record(&context, &keys.as_provider())
      .await
      .unwrap();
    let sessions = SessionTable::default();
    let (entry, _rx) = crate::session::stream::test_entry(entropy.as_ref());
    sessions.lock().unwrap().insert(node(2), entry);
    let signal = LeaveAppliedSignal::new();
    // Trace ID generation fails after the receipt wait has been armed.
    let failing: Arc<dyn Entropy> = Arc::new(FailingEntropy);
    announce_leave(&context, &failing, &record, &sessions, &signal)
      .await
      .expect_err("pump setup must propagate the entropy error");
    assert_eq!(Arc::strong_count(&signal.notify), 1, "no detached waiter");
  }

  /// The local descriptor's endpoint rewrite must carry the descriptor's
  /// existing capability labels. A rewrite that rebuilds the descriptor
  /// without them publishes an empty label set at a higher revision, and
  /// that loss then propagates to every peer through sync. Both drift
  /// directions (a listener added, a listener removed) are pinned; the
  /// documented rollback of a patched-but-unlistened endpoint is pinned by
  /// the integration test in `tests/membership_sync.rs`.
  #[tokio::test]
  async fn endpoint_rewrites_carry_the_existing_labels() {
    use crate::identity::{
      lifecycle,
      testing::{ScriptedKeys, SequenceEntropy, fresh_reference},
    };

    let (_reference, factory) = fresh_reference();
    let factory: Arc<dyn crate::provider::StorageFactory> = factory;
    let keys = ScriptedKeys::full_at(9_600);
    let entropy: Arc<dyn Entropy> = Arc::new(SequenceEntropy::default());
    let context = Arc::new(
      lifecycle::open_local_identity(
        &factory,
        Some(&keys.as_provider()),
        entropy.as_ref(),
        std::time::Duration::from_secs(10),
      )
      .await
      .unwrap(),
    );
    let events = Arc::new(crate::node::EventHub::new());
    let (revision_tx, _revision_rx) = tokio::sync::watch::channel(0_u64);
    let revision = crate::node::MemberRevisionSignal::new(revision_tx);
    let one = crate::Endpoint::parse("wss://one.example:9000").unwrap();
    let two = crate::Endpoint::parse("wss://two.example:9000").unwrap();
    let tier = crate::LabelKey::parse("example.org/labels/tier").unwrap();
    let gold = crate::LabelValue::parse("gold").unwrap();
    let read_current = |context: Arc<crate::identity::lifecycle::LocalIdentityContext>| async move {
      crate::membership::store::read_descriptor(context.store(), context.identity().node())
        .await
        .unwrap()
        .unwrap()
    };

    let listeners = PublishedEndpoints::default();
    let tick = || membership_maintenance_tick(&context, &entropy, &listeners, &events, &revision);
    tick().await.unwrap();
    assert!(
      store::read_descriptor(context.store(), context.identity().node())
        .await
        .unwrap()
        .is_none()
    );

    // First publication: revision 1, no labels. Maintenance also settles
    // lazy publication, and a duplicate binding does not invalidate it.
    assert!(listeners.needs_publication());
    listeners.add(&one).unwrap();
    tick().await.unwrap();
    assert!(!listeners.needs_publication());
    listeners.add(&one).unwrap();
    assert!(!listeners.needs_publication());
    assert_eq!(read_current(Arc::clone(&context)).await.revision(), 1);

    // The owner patches capability labels at revision 2.
    let current = read_current(Arc::clone(&context)).await;
    let patched = crate::membership::apply_metadata_patch(
      &current,
      crate::NodeMetadataPatch::new()
        .set_capability(tier.clone(), gold.clone())
        .unwrap(),
    )
    .unwrap();
    crate::membership::store::store_descriptor(context.store(), entropy.as_ref(), &patched)
      .await
      .unwrap();

    // Listener drift rewrites the endpoint set (a listener was added):
    // the rewrite must carry the patched labels.
    listeners.add(&two).unwrap();
    tick().await.unwrap();
    let grown = read_current(Arc::clone(&context)).await;
    assert_eq!(grown.revision(), 3);
    assert_eq!(grown.endpoints(), &[one.clone(), two.clone()][..]);
    assert_eq!(grown.labels().get(&tier), Some(&gold));

    // The shrink side (the listener was removed) preserves them too.
    listeners.remove(&two).unwrap();
    tick().await.unwrap();
    let shrunk = read_current(Arc::clone(&context)).await;
    assert_eq!(shrunk.revision(), 4);
    assert_eq!(shrunk.endpoints(), &[one.clone()][..]);
    assert_eq!(shrunk.labels().get(&tier), Some(&gold));

    // An in-flight withdrawal cannot acknowledge a later bind/stop pair.
    listeners.remove(&one).unwrap();
    assert!(listeners.needs_publication());
    let permit = context.store().write_permit().await.unwrap();
    let mut withdrawal = std::pin::pin!(tick());
    assert!(futures_util::poll!(&mut withdrawal).is_pending());
    listeners.add(&two).unwrap();
    listeners.remove(&two).unwrap();
    drop(permit);
    withdrawal.await.unwrap();
    assert!(listeners.needs_publication());
    assert!(listeners.snapshot().unwrap().is_some());
    tick().await.unwrap();
    assert!(!listeners.needs_publication());
    assert!(listeners.snapshot().unwrap().is_none());
    let withdrawn = read_current(Arc::clone(&context)).await;
    assert_eq!(withdrawn.revision(), 5);
    assert!(withdrawn.endpoints().is_empty());
    assert_eq!(withdrawn.labels().get(&tier), Some(&gold));

    // A new advisory endpoint set after withdrawal is not another stop.
    let advisory = crate::membership::apply_metadata_patch(
      &withdrawn,
      crate::NodeMetadataPatch::new().add_endpoint(two).unwrap(),
    )
    .unwrap();
    store::store_descriptor(context.store(), entropy.as_ref(), &advisory)
      .await
      .unwrap();
    tick().await.unwrap();
    listeners
      .publish(&context, &entropy, &events, &revision)
      .await
      .unwrap();
    assert_eq!(read_current(Arc::clone(&context)).await, advisory);
  }

  /// A stop must not acknowledge the old empty descriptor while a tick
  /// that already sampled the listener is waiting to commit its address.
  #[tokio::test]
  async fn withdrawal_waits_for_an_in_flight_listener_rewrite() {
    use crate::identity::testing::{ScriptedKeys, SequenceEntropy, fresh_reference, open_context};

    let (_, factory) = fresh_reference();
    let entropy = Arc::new(SequenceEntropy::default());
    let context = Arc::new(
      open_context(&factory, &ScriptedKeys::full(), &entropy)
        .await
        .unwrap(),
    );
    let entropy: Arc<dyn Entropy> = entropy;
    let events = Arc::new(EventHub::new());
    let (tx, rx) = tokio::sync::watch::channel(0_u64);
    let revision = MemberRevisionSignal::new(tx);
    let listeners = PublishedEndpoints::default();
    let publish = || listeners.publish(&context, &entropy, &events, &revision);
    publish().await.unwrap();

    let endpoint = Endpoint::parse("wss://one.example:9000").unwrap();
    listeners.add(&endpoint).unwrap();
    let permit = context.store().write_permit().await.unwrap();
    let mut tick = std::pin::pin!(membership_maintenance_tick(
      &context, &entropy, &listeners, &events, &revision
    ));
    assert!(futures_util::poll!(&mut tick).is_pending());
    listeners.remove(&endpoint).unwrap();
    let mut stop = std::pin::pin!(publish());
    assert!(futures_util::poll!(&mut stop).is_pending());
    drop(permit);
    tick.await.unwrap();
    assert!(
      listeners.needs_publication(),
      "the bind cannot settle a stop"
    );
    stop.await.unwrap();
    assert!(!listeners.needs_publication());

    let withdrawn = store::read_descriptor(context.store(), context.identity().node())
      .await
      .unwrap()
      .unwrap();
    assert!(withdrawn.endpoints().is_empty());
    assert_eq!(withdrawn.revision(), 3);
    assert_eq!(*rx.borrow(), 3);
  }

  #[tokio::test]
  async fn publication_waits_for_the_receipt_before_signalling_a_change() {
    use crate::identity::testing::{
      CommitFault, FaultingFactory, ScriptedKeys, SequenceEntropy, fresh_reference, open_context,
    };
    for unresolved in [false, true] {
      let (reference, _) = fresh_reference();
      let faults = FaultingFactory::new(&reference, vec![]);
      let entropy = Arc::new(SequenceEntropy::default());
      let context = Arc::new(
        open_context(&faults.as_factory(), &ScriptedKeys::full(), &entropy)
          .await
          .unwrap(),
      );
      let entropy: Arc<dyn Entropy> = entropy;
      let events = Arc::new(EventHub::new());
      let mut changes = events.subscribe::<crate::MemberChanged>(crate::EventOptions::new());
      let (tx, rx) = tokio::sync::watch::channel(0_u64);
      let revision = MemberRevisionSignal::new(tx);
      let endpoints = super::PublishedEndpoints::default();
      let before = faults.committed_ops().len();
      faults.push_commit_fault(CommitFault::UnknownApplied);
      if unresolved {
        faults.push_reconcile_fault(crate::ReconcileOutcome::Unknown);
      }
      let publish = || endpoints.publish(&context, &entropy, &events, &revision);
      let outcome = publish().await;
      if unresolved {
        assert_eq!(outcome.unwrap_err().kind(), crate::ErrorKind::CommitUnknown);
        assert!(context.store().is_blocked().unwrap());
        assert!(endpoints.needs_publication());
        assert_eq!(
          publish().await.unwrap_err().kind(),
          crate::ErrorKind::NotReady
        );
        assert!(endpoints.needs_publication());
        assert_eq!(*rx.borrow(), 0);
      } else {
        outcome.unwrap();
        publish().await.unwrap();
        assert_eq!(*rx.borrow(), 1);
        assert!(matches!(
          changes.try_recv().unwrap(),
          crate::EventReceive::Item(_)
        ));
      }
      assert_eq!(faults.committed_ops().len(), before + 1);
      assert!(matches!(
        changes.try_recv().unwrap(),
        crate::EventReceive::Empty
      ));
    }
  }

  /// Join and the first resource write can both observe a missing self
  /// descriptor. Only the winner of the identical revision-1 writes reports it.
  #[tokio::test]
  async fn concurrent_identical_descriptor_installs_emit_one_member_change() {
    use crate::identity::testing::{ScriptedKeys, SequenceEntropy, fresh_reference, open_context};

    let (_, factory) = fresh_reference();
    let entropy = Arc::new(SequenceEntropy::default());
    let context = Arc::new(
      open_context(&factory, &ScriptedKeys::full(), &entropy)
        .await
        .unwrap(),
    );
    let entropy: Arc<dyn Entropy> = entropy;
    let events = Arc::new(EventHub::new());
    let mut changes = events.subscribe::<crate::MemberChanged>(crate::EventOptions::new());
    let (tx, rx) = tokio::sync::watch::channel(0_u64);
    let revision = MemberRevisionSignal::new(tx);

    // Both reads complete before either caller can take the writer permit.
    let permit = context.store().write_permit().await.unwrap();
    let ensure = || ensure_local_descriptor(&context, &entropy, None, &events, &revision);
    let mut join = std::pin::pin!(ensure());
    let mut write = std::pin::pin!(ensure());
    assert!(futures_util::poll!(&mut join).is_pending());
    assert!(futures_util::poll!(&mut write).is_pending());
    drop(permit);
    tokio::try_join!(join, write).unwrap();

    assert_eq!(*rx.borrow(), 1);
    assert!(
      matches!(changes.try_recv().unwrap(), crate::EventReceive::Item(event)
      if event.node_id() == context.identity().node())
    );
    assert!(matches!(
      changes.try_recv().unwrap(),
      crate::EventReceive::Empty
    ));
  }

  /// The tolerated-conflict path must not notify the member set. A
  /// concurrent writer's different record (here the same revision carrying
  /// a label set over the unchanged endpoint set, injected between this
  /// call's read and its commit) wins the register, so the losing ensure
  /// neither bumps the member revision nor emits the paired event: one
  /// install, one bump.
  #[tokio::test]
  async fn tolerated_conflict_with_a_different_record_does_not_bump_the_member_revision() {
    use crate::{
      identity::{
        lifecycle,
        testing::{FaultingFactory, ScriptedKeys, SequenceEntropy, inject_enveloped_entry},
      },
      storage::contract::{ReferenceFactory, required_capabilities},
    };

    let reference = Arc::new(ReferenceFactory::new(required_capabilities()));
    let faulting = FaultingFactory::new(&reference, Vec::new());
    let factory: Arc<dyn crate::provider::StorageFactory> = faulting.as_factory();
    let keys = ScriptedKeys::full_at(9_700);
    let entropy: Arc<dyn Entropy> = Arc::new(SequenceEntropy::default());
    let context = Arc::new(
      lifecycle::open_local_identity(
        &factory,
        Some(&keys.as_provider()),
        entropy.as_ref(),
        std::time::Duration::from_secs(10),
      )
      .await
      .unwrap(),
    );
    let events = Arc::new(crate::node::EventHub::new());
    let mut member_events = events.subscribe::<crate::MemberChanged>(crate::EventOptions::new());
    let (revision_tx, revision_rx) = tokio::sync::watch::channel(0_u64);
    let revision = crate::node::MemberRevisionSignal::new(revision_tx);
    let one = crate::Endpoint::parse("wss://one.example:9000").unwrap();
    let two = crate::Endpoint::parse("wss://two.example:9000").unwrap();

    // First publication: revision 1 over one endpoint, one bump.
    ensure_local_descriptor(
      &context,
      &entropy,
      Some(std::slice::from_ref(&one)),
      &events,
      &revision,
    )
    .await
    .unwrap();
    assert_eq!(*revision_rx.borrow(), 1);
    assert!(matches!(
      member_events.try_recv().unwrap(),
      crate::EventReceive::Item(_)
    ));

    // The concurrent winner: revision 2 carrying a label set over the
    // unchanged endpoint set (the owner patch path), landing between this
    // call's read and its commit.
    let concurrent = crate::membership::NodeDescriptor::new(
      context.identity().node().clone(),
      context.identity().public_key().clone(),
      vec![one.clone()],
      2,
      1,
    )
    .with_labels(
      crate::LabelSet::new()
        .insert(
          crate::LabelKey::parse("example.org/labels/tier").unwrap(),
          crate::LabelValue::parse("gold").unwrap(),
        )
        .unwrap(),
    );
    let descriptor_namespace = crate::membership::descriptor_namespace().unwrap();
    let descriptor_key = {
      let state = reference.state.lock().unwrap();
      state
        .entries
        .keys()
        .find(|(namespace, _)| namespace == &descriptor_namespace)
        .map(|(_, key)| key.clone())
        .expect("the installed local descriptor row")
    };
    let encoded = concurrent.encode().unwrap();
    let injected_namespace = descriptor_namespace.clone();
    let injected_key = descriptor_key.clone();
    let injected_reference = Arc::clone(&reference);
    faulting.push_hook(Box::new(move || {
      // The injected row is exactly what the production persist path
      // stores: the sealed row envelope over the record bytes.
      inject_enveloped_entry(
        &injected_reference,
        &injected_namespace,
        &injected_key,
        encoded.clone(),
      );
    }));

    // The endpoint rewrite conflicts at the same revision. The conflict
    // stays tolerated (a current descriptor exists), but the losing call
    // must not notify: the winner already did.
    ensure_local_descriptor(
      &context,
      &entropy,
      Some(&[one.clone(), two.clone()]),
      &events,
      &revision,
    )
    .await
    .unwrap();
    assert_eq!(
      *revision_rx.borrow(),
      1,
      "the losing call must not bump the member revision"
    );
    assert!(
      matches!(
        member_events.try_recv().unwrap(),
        crate::EventReceive::Empty
      ),
      "the losing call must not emit the paired member event"
    );
    let stored =
      crate::membership::store::read_descriptor(context.store(), context.identity().node())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored, concurrent, "the concurrent record stays installed");

    // The same conflict on a last-listener withdrawal must leave work
    // for the next tick; there is no bound endpoint to trigger it later.
    let patched = crate::membership::apply_metadata_patch(
      &stored,
      crate::NodeMetadataPatch::new().add_endpoint(two).unwrap(),
    )
    .unwrap();
    let encoded = patched.encode().unwrap();
    faulting.push_hook(Box::new(move || {
      inject_enveloped_entry(
        &reference,
        &descriptor_namespace,
        &descriptor_key,
        encoded.clone(),
      );
    }));
    let listeners = PublishedEndpoints::default();
    listeners.add(&one).unwrap();
    listeners.remove(&one).unwrap();
    let tick = || membership_maintenance_tick(&context, &entropy, &listeners, &events, &revision);
    assert_eq!(tick().await.unwrap_err().kind(), crate::ErrorKind::Conflict);
    assert!(listeners.needs_publication());
    assert_eq!(*revision_rx.borrow(), 1);
    tick().await.unwrap();
    assert!(!listeners.needs_publication());
    let withdrawn = store::read_descriptor(context.store(), context.identity().node())
      .await
      .unwrap()
      .unwrap();
    assert!(withdrawn.endpoints().is_empty());
    assert_eq!(withdrawn.revision(), patched.revision() + 1);
    assert_eq!(withdrawn.labels(), patched.labels());
    assert_eq!(*revision_rx.borrow(), 2);
  }

  /// The direct protocol accepts only a verified announcement sent by
  /// the leaver. A valid third-party removal belongs to reconciliation.
  #[tokio::test]
  async fn direct_leave_rejects_invalid_signatures_forwarding_and_third_party_removal() {
    use crate::identity::{
      leave::{LeaveRecord, is_left, sign_leave_record, sign_removal_record},
      lifecycle::ensure_self_binding,
      testing::{ScriptedKeys, SequenceEntropy, fresh_reference, open_context},
      trust::store::adopt_binding,
    };

    // The receiver: a clean reference store whose context applies the
    // payload; the leaver: an independent identity signing its own record.
    let (_receiver_reference, receiver_factory) = fresh_reference();
    let receiver_keys = ScriptedKeys::full_at(9_100);
    let receiver_entropy = Arc::new(SequenceEntropy::default());
    let receiver = Arc::new(
      open_context(&receiver_factory, &receiver_keys, &receiver_entropy)
        .await
        .unwrap(),
    );
    let (_leaver_reference, leaver_factory) = fresh_reference();
    let leaver_keys = ScriptedKeys::full_at(9_200);
    let leaver_entropy = Arc::new(SequenceEntropy::starting_at(9_200));
    let leaver = Arc::new(
      open_context(&leaver_factory, &leaver_keys, &leaver_entropy)
        .await
        .unwrap(),
    );
    let record = sign_leave_record(&leaver, &leaver_keys.as_provider())
      .await
      .unwrap();

    ensure_self_binding(&receiver, receiver_entropy.as_ref())
      .await
      .unwrap();
    adopt_binding(
      receiver.store(),
      receiver_entropy.as_ref(),
      record.node(),
      record.public_key(),
    )
    .await
    .unwrap();
    let removal = sign_removal_record(&receiver, &receiver_keys.as_provider(), record.node())
      .await
      .unwrap();
    let divergent = LeaveRecord::new(
      record.node().clone(),
      record.public_key().clone(),
      record.issuer().clone(),
      record.timestamp_millis(),
      crate::identity::testing::forged_signature(),
    );

    let (packet, received) = tokio::sync::mpsc::channel(16);
    let routes: crate::routing::RouteTable =
      Arc::new(std::sync::Mutex::new(std::collections::BTreeMap::new()));
    let runtime =
      RuntimeClient::routing_only(packet, routes, crate::NodeConfig::new().route_capacity());
    let events = Arc::new(crate::node::EventHub::new());
    let (revision_tx, _revision_rx) = tokio::sync::watch::channel(0_u64);
    let revision = crate::node::MemberRevisionSignal::new(revision_tx);
    let leave_applied = LeaveAppliedSignal::new();

    let entropy: Arc<dyn Entropy> = receiver_entropy;
    for (source, evidence) in [
      (record.node(), &divergent),
      (removal.issuer(), &record),
      (record.node(), &removal),
      (removal.issuer(), &removal),
    ] {
      let payload = SyncPayload::Leave(evidence.encode().unwrap().into());
      let error = accept_payload(
        &receiver,
        Arc::clone(&entropy),
        &events,
        &revision,
        &leave_applied,
        &runtime,
        source,
        &payload,
      )
      .await
      .unwrap_err();
      assert_eq!(error.kind(), crate::ErrorKind::NotTrusted);
    }
    assert!(!is_left(receiver.store(), record.node()).await.unwrap());
    assert!(received.is_empty());
    assert_eq!(
      announce_leave(
        &receiver,
        &entropy,
        &removal,
        &SessionTable::default(),
        &leave_applied
      )
      .await
      .unwrap_err()
      .kind(),
      crate::ErrorKind::NotTrusted
    );
  }

  /// The shared cadence-test harness: a local identity holding two
  /// injected bindings (the tick's membership probe passes, the issuer
  /// snapshot is stable at revision 1), one known leave record (the
  /// tombstone lane has evidence to forward), and one live peer whose
  /// payloads the drainer admits or fails per payload kind (the leave
  /// plane's payloads; both reconciled lanes cross the peer plane). The
  /// drainer drops a failed kind's admission channel, the immediate
  /// failed verdict of a peer that never admits.
  struct CadenceHarness {
    context: Arc<crate::identity::lifecycle::LocalIdentityContext>,
    entropy: Arc<dyn Entropy>,
    runtime: RuntimeClient,
    events: Arc<crate::node::EventHub>,
    revision: crate::node::MemberRevisionSignal,
    /// The reconciliation plane driven beside the walk lanes: the
    /// descriptors lane rides it.
    plane: crate::reconcile::plane::ReconcilePlane,
    page_dispatches: Arc<std::sync::atomic::AtomicUsize>,
    /// The descriptor rows sent on the wire (the redundancy ledger's
    /// sent side: the ratio of this to the peer's adopted rows is the
    /// delivered-versus-useful traffic the plane's diff-only contract
    /// bounds).
    page_rows: Arc<std::sync::atomic::AtomicUsize>,
    /// The trust-lane rows sent on the wire (the binding redundancy
    /// ledger's sent side).
    trust_rows: Arc<std::sync::atomic::AtomicUsize>,
    /// The tombstone-lane rows sent on the wire.
    tombstone_rows: Arc<std::sync::atomic::AtomicUsize>,
    /// The far node's identity context (its store receives the applied
    /// rows): tests assert the row application end to end.
    peer_context: Arc<crate::identity::lifecycle::LocalIdentityContext>,
    /// The far node's plane: production nodes tick their own planes
    /// (the derived-view repair and the cadence live there).
    peer_plane: crate::reconcile::plane::ReconcilePlane,
    peer_runtime: RuntimeClient,
  }

  impl CadenceHarness {
    async fn build() -> Self {
      use std::sync::atomic::{AtomicUsize, Ordering};

      use futures_util::StreamExt as _;

      use crate::{
        StoreKey,
        identity::{
          lifecycle,
          records::{IdentityBinding, identity_binding_key},
          testing::{ScriptedKeys, SequenceEntropy},
        },
        storage::contract::{ReferenceFactory, required_capabilities},
      };

      let reference = Arc::new(ReferenceFactory::new(required_capabilities()));
      let factory: Arc<dyn crate::provider::StorageFactory> = reference.clone();
      let keys = ScriptedKeys::full();
      let entropy: Arc<dyn Entropy> = Arc::new(SequenceEntropy::default());
      let context = Arc::new(
        lifecycle::open_local_identity(
          &factory,
          Some(&keys.as_provider()),
          entropy.as_ref(),
          std::time::Duration::from_secs(10),
        )
        .await
        .unwrap(),
      );
      let shared_key = key_at(0);
      for index in 101..=102_u64 {
        let bound = node_at(index);
        let (namespace, key) = identity_binding_key(&bound).unwrap();
        let binding = IdentityBinding::new(bound, shared_key.clone());
        crate::identity::testing::inject_enveloped_entry(
          &reference,
          &namespace,
          &key,
          binding.encode().unwrap(),
        );
      }
      // One known leave record, properly signed by the local identity:
      // the far node applies it, and the apply path verifies the
      // signature, so a dummy would only ever be delivered.
      let record = crate::identity::leave::sign_leave_record(&context, &keys.as_provider())
        .await
        .unwrap();
      let leaver = context.identity().node().clone();
      let leave_namespace =
        crate::storage::families::namespace(crate::identity::leave::LEAVE_NAMESPACE).unwrap();
      crate::identity::testing::inject_enveloped_entry(
        &reference,
        &leave_namespace,
        &StoreKey::new(std::sync::Arc::from(leaver.as_str().as_bytes().to_vec())),
        record.encode().unwrap(),
      );

      let peer = node(2);
      let sessions: SessionTable =
        Arc::new(std::sync::Mutex::new(std::collections::BTreeMap::new()));
      let (entry, _rx) = crate::session::stream::test_entry(entropy.as_ref());
      sessions.lock().unwrap().insert(peer.clone(), entry);
      let (packet_tx, mut packet_rx) = tokio::sync::mpsc::channel(64);
      // The two nodes share a mock wire, not a trace namespace. Their
      // independent entropy sources can generate identical trace IDs.
      let routes = crate::routing::RouteTable::default();
      let peer_routes = crate::routing::RouteTable::default();
      let capacity = crate::NodeConfig::new().route_capacity();
      let runtime = RuntimeClient::routing_only(packet_tx.clone(), routes.clone(), capacity);
      let peer_runtime = RuntimeClient::routing_only(packet_tx, peer_routes.clone(), capacity);
      let events = Arc::new(crate::node::EventHub::new());
      let (revision_tx, _revision_rx) = tokio::sync::watch::channel(0_u64);
      let revision = crate::node::MemberRevisionSignal::new(revision_tx);
      // The reconciliation plane: the descriptors lane rides it, and
      // the harness tick drives it beside the walk lanes.
      let plane = crate::reconcile::plane::ReconcilePlane::new(
        Arc::clone(&context),
        Arc::clone(&entropy) as Arc<dyn Entropy>,
        Arc::clone(&events),
        revision.clone(),
        sessions.clone(),
        crate::resource::retention::RESOURCE_REMOVAL_RETENTION,
      );
      let page_dispatches = Arc::new(AtomicUsize::new(0));
      // The descriptor rows that actually went on the wire, the
      // redundancy ledger's sent side (the received side is what the
      // peer's store adopts).
      let page_rows = Arc::new(AtomicUsize::new(0));
      let trust_rows = Arc::new(AtomicUsize::new(0));
      let tombstone_rows = Arc::new(AtomicUsize::new(0));
      let drainer_pages = Arc::clone(&page_dispatches);
      let drainer_rows = Arc::clone(&page_rows);
      let drainer_trust_rows = Arc::clone(&trust_rows);
      let drainer_tombstone_rows = Arc::clone(&tombstone_rows);
      let drainer_peer = peer.clone();
      // The far side of the reconcile lane: an independent node (its own
      // store and plane) whose engines the drainer drives with every
      // frame we send, and whose responses come back to ours.
      let (_peer_reference, peer_factory) = crate::identity::testing::fresh_reference();
      let peer_keys = crate::identity::testing::ScriptedKeys::full_at(9_400);
      let peer_entropy = Arc::new(SequenceEntropy::starting_at(1));
      let peer_context = Arc::new(
        crate::identity::testing::open_context(&peer_factory, &peer_keys, &peer_entropy)
          .await
          .unwrap(),
      );
      // The far node's session table holds our node alive: production
      // peers have live sessions both ways, and the far plane's tick
      // (the repair and the cadence) keys off its own alive set.
      let peer_sessions: SessionTable =
        Arc::new(std::sync::Mutex::new(std::collections::BTreeMap::new()));
      let (peer_entry, _peer_rx) = crate::session::stream::test_entry(peer_entropy.as_ref());
      peer_sessions
        .lock()
        .unwrap()
        .insert(context.identity().node().clone(), peer_entry);
      let peer_plane = crate::reconcile::plane::ReconcilePlane::new(
        std::sync::Arc::clone(&peer_context),
        peer_entropy,
        events.clone(),
        revision.clone(),
        peer_sessions,
        crate::resource::retention::RESOURCE_REMOVAL_RETENTION,
      );
      let local = context.identity().node().clone();
      let drainer_own_plane = plane.clone();
      let drainer_peer_plane = peer_plane.clone();
      let drainer_runtime = runtime.clone();
      let drainer_peer_runtime = peer_runtime.clone();
      tokio::spawn(async move {
        while let Some(mut request) = packet_rx.recv().await {
          let mut bytes = Vec::new();
          while let Some(chunk) = request.body.as_mut().next().await {
            bytes.extend_from_slice(&chunk.unwrap());
          }
          let to_peer = matches!(&request.target, crate::StreamTarget::Exact(target) if *target == drainer_peer);
          if let Ok(payload) = crate::sync_common::decode_plain_sync_envelope(
            &bytes,
            crate::reconcile::plane::RECONCILE_SCHEMA,
            "harness reconcile canonical",
            "harness reconcile schema",
          ) && let Ok(message) = crate::reconcile::wire::decode(payload.as_ref())
          {
            if to_peer {
              // The redundancy ledger counts every row byte crossing
              // the wire: a ROWS message and an eager-delta piggyback
              // are the same delivery to the receiver's store.
              let carried = match &message {
                crate::reconcile::wire::Message::Rows { rows, lane } => {
                  Some((rows.as_slice(), *lane))
                }
                crate::reconcile::wire::Message::Hint { rows, lane, .. } if !rows.is_empty() => {
                  Some((rows.as_slice(), *lane))
                }
                _ => None,
              };
              if let Some((rows, lane)) = carried {
                match lane {
                  crate::reconcile::wire::LaneId::Trust => {
                    drainer_trust_rows.fetch_add(rows.len(), Ordering::SeqCst);
                  }
                  crate::reconcile::wire::LaneId::Tombstones => {
                    drainer_tombstone_rows.fetch_add(rows.len(), Ordering::SeqCst);
                  }
                  _ => {
                    drainer_pages.fetch_add(1, Ordering::SeqCst);
                    drainer_rows.fetch_add(rows.len(), Ordering::SeqCst);
                  }
                }
              }
              let _ = drainer_peer_plane
                .deliver(&drainer_peer_runtime, &local, message.clone())
                .await;
            } else {
              let _ = drainer_own_plane
                .deliver(&drainer_runtime, &drainer_peer, message.clone())
                .await;
            }
          }
          // This mock wire consumes the entire body instead of running a pump.
          let source = if to_peer { &routes } else { &peer_routes };
          crate::routing::update_route(source, &request.trace_id, |record| {
            record.update(crate::RouteState::Delivered);
          })
          .unwrap();
          let _ = request.ack_notify.send(Ok(crate::packet::RoutedAck {
            by: drainer_peer.clone(),
            admitted_at: std::time::SystemTime::now(),
          }));
        }
      });
      Self {
        context,
        entropy,
        runtime,
        events,
        revision,
        plane,
        page_dispatches,
        page_rows,
        trust_rows,
        tombstone_rows,
        peer_context,
        peer_plane,
        peer_runtime,
      }
    }

    /// Ticks the far node's plane (its own driver in production).
    async fn peer_tick(&self) {
      self.peer_plane.tick(&self.peer_runtime).await.unwrap();
    }

    async fn tick(&self) {
      let endpoints = PublishedEndpoints::default();
      endpoints
        .add(&crate::Endpoint::parse("wss://127.0.0.1:0").unwrap())
        .unwrap();
      membership_maintenance_tick(
        &self.context,
        &self.entropy,
        &endpoints,
        &self.events,
        &self.revision,
      )
      .await
      .unwrap();
      self.plane.tick(&self.runtime).await.unwrap();
    }

    /// Waits for the harness's asynchronous lanes (the reconcile
    /// negotiation runs in the drainer task) to satisfy `condition`,
    /// returning the harness for chained reads. The bounded wait keeps
    /// a wedged lane a test failure, never a hang.
    async fn wait_until(&self, condition: impl Fn(&Self) -> bool) -> &Self {
      for _ in 0..800 {
        if condition(self) {
          return self;
        }
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
      }
      self
    }

    /// Waits for every asynchronous lane to go quiet: the dispatch
    /// counters stop moving for a settling window. The bounded wait
    /// keeps a wedged lane a test failure, never a hang.
    async fn settle_quiet(&self) -> &Self {
      use std::sync::atomic::Ordering;
      let mut stable = 0;
      let mut last = (0_usize, 0_usize, 0_usize, 0_usize);
      for _ in 0..800 {
        let now = (
          self.page_dispatches.load(Ordering::SeqCst),
          self.page_rows.load(Ordering::SeqCst),
          self.trust_rows.load(Ordering::SeqCst),
          self.tombstone_rows.load(Ordering::SeqCst),
        );
        if now == last {
          stable += 1;
          if stable >= 20 {
            return self;
          }
        } else {
          stable = 0;
          last = now;
        }
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
      }
      self
    }
  }

  /// The zero-emission steady state: a converged mesh emits no ROWS. The
  /// reconciliation contract's steady state: the descriptor lane's only
  /// steady traffic is the cadence ROOT exchange, the converged binding
  /// walk emits nothing, the tombstone plane's only steady traffic is its
  /// bounded confirmation refresh, and a real catalog change pushes
  /// exactly one row on the next tick, alone (one changed row costs one
  /// row on the wire).
  #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
  async fn a_converged_mesh_emits_nothing_until_a_real_change() {
    use std::sync::atomic::Ordering;

    let harness = CadenceHarness::build().await;

    // Run well past several detection cadence windows: every lane
    // converges in the first round.
    for _ in 0..40 {
      harness.tick().await;
    }
    // The initial reconciliation runs asynchronously through the
    // harness drainer: wait for the ledger to settle before pinning it.
    let settled = harness
      .wait_until(|harness| {
        harness.page_dispatches.load(Ordering::SeqCst) >= 1
          && harness.trust_rows.load(Ordering::SeqCst) >= 2
      })
      .await
      .settle_quiet()
      .await;
    assert_eq!(
      settled.page_dispatches.load(Ordering::SeqCst),
      1,
      "one reconciliation delivered the catalog; the descriptor lane never re-sends"
    );
    let converged_rows = settled.page_rows.load(Ordering::SeqCst);
    assert!(
      converged_rows >= 1,
      "the catalog delivered at least one row"
    );
    let converged_bindings = settled.trust_rows.load(Ordering::SeqCst);
    assert!(
      converged_bindings >= 2,
      "the binding set (the two injected bindings) delivered"
    );
    let converged_tombstones = settled.tombstone_rows.load(Ordering::SeqCst);
    assert!(
      converged_tombstones >= 1,
      "the known leave record delivered as a tombstone row"
    );

    // Steady state over more cadence windows: the ROOT exchanges carry
    // no rows: the redundancy ledger does not move.
    for _ in 0..40 {
      harness.tick().await;
    }
    let quiet = harness.settle_quiet().await;
    assert_eq!(
      quiet.page_dispatches.load(Ordering::SeqCst),
      1,
      "a converged reconciliation emits no ROWS on the cadence"
    );
    assert_eq!(
      quiet.page_rows.load(Ordering::SeqCst),
      converged_rows,
      "the cadence ROOT exchanges send zero rows"
    );
    assert_eq!(
      quiet.trust_rows.load(Ordering::SeqCst),
      converged_bindings,
      "a converged binding set emits no rows on the cadence"
    );
    assert_eq!(
      quiet.tombstone_rows.load(Ordering::SeqCst),
      converged_tombstones,
      "a converged tombstone set emits no rows on the cadence — the old
      resend cadence's steady traffic is gone with it"
    );

    // A real catalog change (a store-committed join) drives the lane
    // through the register epoch and pushes exactly one diff row on
    // the next tick, alone.
    let joined = node_at(600);
    let descriptor = crate::membership::NodeDescriptor::new(
      joined,
      key_at(1),
      vec![crate::Endpoint::parse("wss://127.0.0.1:0").unwrap()],
      1,
      1,
    );
    crate::membership::store::store_descriptor(
      harness.context.store(),
      &crate::api::SystemEntropy,
      &descriptor,
    )
    .await
    .unwrap();
    harness.tick().await;
    let changed = harness
      .wait_until(|harness| harness.page_rows.load(Ordering::SeqCst) > converged_rows)
      .await
      .settle_quiet()
      .await;
    assert_eq!(
      changed.page_dispatches.load(Ordering::SeqCst),
      2,
      "a committed catalog change reconciles on the next tick"
    );
    assert_eq!(
      changed.page_rows.load(Ordering::SeqCst),
      converged_rows + 1,
      "one changed descriptor = exactly one row on the wire"
    );
    assert_eq!(
      changed.trust_rows.load(Ordering::SeqCst),
      converged_bindings,
      "a descriptor change does not amplify the trust lane"
    );
  }
  /// The admitted-but-not-applied heal, row shape: a tombstone row
  /// delivered before its subject's binding skips on arrival, and the
  /// later binding arrival (a store write) re-applies it through the
  /// plane's derived-view repair.
  #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
  async fn a_tombstone_row_skipped_for_a_missing_binding_heals_on_its_arrival() {
    use std::sync::atomic::Ordering;

    let harness = CadenceHarness::build().await;
    // The far node does NOT know the leaver's binding at build (the
    // harness adopts it only after the row below has been delivered).
    for _ in 0..40 {
      harness.tick().await;
    }
    let delivered = harness
      .wait_until(|harness| harness.tombstone_rows.load(Ordering::SeqCst) >= 1)
      .await
      .settle_quiet()
      .await;
    let leaver = delivered.context.identity().node().clone();
    assert!(
      !crate::identity::leave::is_left(delivered.peer_context.store(), &leaver)
        .await
        .unwrap(),
      "the row skipped: the far node lacks the leaver's binding"
    );
    // The binding arrives (a real store write through the adoption
    // path): the next epoch pass re-applies the pending row.
    crate::identity::trust::store::adopt_binding(
      delivered.peer_context.store(),
      &crate::identity::testing::SequenceEntropy::default(),
      &leaver,
      delivered.context.identity().public_key(),
    )
    .await
    .unwrap();
    for _ in 0..8 {
      harness.tick().await;
      harness.peer_tick().await;
    }
    assert!(
      crate::identity::leave::is_left(delivered.peer_context.store(), &leaver)
        .await
        .unwrap(),
      "the binding arrival re-applied the skipped row"
    );
  }
}
