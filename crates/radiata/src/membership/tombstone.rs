//! The tombstone lifecycle: the terminal evidence of a member's
//! departure, and the arms that install it.
//!
//! Four record families share one lifecycle: the owner-signed leave
//! record, the issuer-signed cleanup tombstone, the issuer-signed
//! revocation, and the unsigned cleanup checkpoint watermark. Every arm
//! verifies against the permanently retained bindings before it persists,
//! refuses evidence the cluster already collected, and reports a real
//! transition through the paired member-set notification. The same arms
//! serve both planes: the
//! interactive leave payload on an authenticated session and the
//! reconciliation lane's kind-prefixed rows, so both verify, persist,
//! notify, and collect identically.

use std::{collections::BTreeMap, sync::Arc};

use super::sync::{MEMBERSHIP_SYNC_PROTOCOL, SyncPayload, member_changed};
use crate::{
  Error, ErrorKind, NodeId, NodeRevoked, ProtocolTag, PublicKey, Result, SessionChanged,
  api::{BoxFuture, Entropy},
  audit::leave_record_persisted,
  identity::{
    cleanup::{
      CHECKPOINT_KEY, CleanupCheckpoint, CleanupRecord, checkpoint_key, latest_checkpoint_millis,
      latest_checkpoint_millis_in, persist_checkpoint, persist_cleanup_record,
    },
    leave::{LeaveRecord, persist_leave_record},
    lifecycle::LocalIdentityContext,
    records::TerminalInstall,
    revocation::{RevocationRecord, persist_revocation_record},
    trust::store as trust_store,
  },
  node::{EventHub, MemberRevisionSignal},
  provider::StoreSnapshot,
  reconcile::{
    lane::{Lane, LaneContext, LaneOutcome, LaneRows},
    wire::{LaneId, TombstoneKind},
  },
  runtime::RuntimeClient,
  session::stream::{AuthorizationBoundary, SessionTable, retire_session_deferred},
  storage::{MetadataStore, families::namespace as storage_namespace},
  sync_common::{delivered_within_bound, send_payload},
};

/// The tombstone arms' shared verification context: the trusted-binding
/// set plus the collected-tombstone watermark, loaded once per payload
/// or row batch (every arm consults both).
pub(super) struct TombstoneEvidence {
  bindings: BTreeMap<NodeId, PublicKey>,
  checkpoint: Option<i64>,
}

pub(super) async fn tombstone_evidence(store: &MetadataStore) -> Result<TombstoneEvidence> {
  Ok(TombstoneEvidence {
    bindings: trust_store::trusted_bindings(store).await?,
    checkpoint: latest_checkpoint_millis(store).await?,
  })
}

/// True when the record's timestamp sits at or before the collected
/// tombstone watermark: the cluster already asserted it collectable, so
/// re-persisting it would resurrect collected evidence. A sender never
/// forwards a record its own GC has collected, and the reconciliation
/// engines cannot forget rows, so the filter lives here.
fn collected(checkpoint: Option<i64>, timestamp_millis: i64) -> bool {
  checkpoint.is_some_and(|watermark| timestamp_millis <= watermark)
}

/// Whether one tombstone-lane row is collected evidence: a leave or
/// cleanup record stamped at or before the local checkpoint watermark
/// (the same predicate the apply boundary fails open on). Revocations are
/// never collected, and the checkpoint singleton itself never is.
///
/// One predicate serves the lane's scan boundary, its receive filter, its
/// prune, and its derived-view repair, so collected evidence can never
/// re-enter an engine by any path.
pub(crate) fn collected_row(checkpoint: Option<i64>, key: &[u8], content: &[u8]) -> bool {
  let collected_record = |record_stamp: Option<i64>| {
    checkpoint.is_some_and(|watermark| record_stamp.is_some_and(|stamp| stamp <= watermark))
  };
  match key.first().copied().and_then(TombstoneKind::from_prefix) {
    Some(TombstoneKind::Leave) => collected_record(
      LeaveRecord::decode(content)
        .ok()
        .map(|record| record.timestamp_millis()),
    ),
    Some(TombstoneKind::Cleanup) => collected_record(
      CleanupRecord::decode(content)
        .ok()
        .map(|record| record.timestamp_millis()),
    ),
    _ => false,
  }
}

/// Applies one encoded owner-signed leave record: verified against the
/// permanently retained binding before any persistence. A record whose
/// binding has not converged yet is skipped; the next epoch pass of the
/// reconciliation plane heals the ordering. The row-key<->record
/// attribution is checked at the lane's dispatch boundary. A
/// durable install answers the sender with the applied receipt when
/// `runtime` and `source` are present.
#[allow(clippy::too_many_arguments)]
pub(super) async fn apply_leave_record(
  store: &MetadataStore, entropy: &Arc<dyn Entropy>, events: &Arc<EventHub>,
  revision: &MemberRevisionSignal, evidence: &TombstoneEvidence, record: &LeaveRecord,
  source: Option<&NodeId>, runtime: Option<&RuntimeClient>,
) -> Result<()> {
  if collected(evidence.checkpoint, record.timestamp_millis()) {
    tracing::debug!(node = %record.node(), "leave record skipped: already collected");
    return Ok(());
  }
  let Some(bound_key) = evidence.bindings.get(record.node()) else {
    tracing::debug!(node = %record.node(), "leave record skipped: binding unknown");
    return Ok(());
  };
  if bound_key != record.public_key() {
    return Err(Error::not_trusted("leave record binding"));
  }
  // The writer exclusion serializes the persist against every other
  // store writer, so terminal evidence cannot be dropped on contention.
  // A persist failure must be attributable at the apply site: the
  // sender keeps forwarding the record, so an unlogged failure here
  // looks like a receiver-side roster stall.
  let install = persist_leave_record(store, entropy.as_ref(), record)
    .await
    .inspect_err(|error| {
      tracing::debug!(
        node = %record.node(),
        kind = ?error.kind(),
        "leave record persist failed"
      );
    })?;
  if install == TerminalInstall::Installed {
    leave_record_persisted(record.node().as_str());
    member_changed(events, revision, record.node().clone());
  }
  let (Some(source), Some(runtime)) = (source, runtime) else {
    return Ok(());
  };
  // An exact replay usually replaces a lost receipt. During a freeze the
  // visible row may itself be the unconfirmed write, not proof of durability.
  if install == TerminalInstall::Unchanged && store.is_blocked()? {
    tracing::debug!(node = %record.node(), "leave receipt withheld while storage is frozen");
    return Ok(());
  }
  let receipt = SyncPayload::LeaveApplied {
    node: record.node().clone(),
  }
  .encode()?;
  let protocol = ProtocolTag::parse(MEMBERSHIP_SYNC_PROTOCOL)?;
  // The applied receipt: one durable-install confirmation back to the
  // leaver, best-effort within the announcement budget. Peers that do
  // not apply the record never send it. Receipt admission is observed
  // separately: the wait runs detached so the
  // pump never serializes behind it, and a failed admission is
  // diagnostics only: the receipt is a hint, never a trust decision.
  let entropy = Arc::clone(entropy);
  let peer = source.clone();
  match send_payload(runtime, &entropy, &peer, &protocol, &receipt).await {
    Ok(ack) => {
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

/// Applies one encoded issuer-signed cleanup tombstone: verified
/// against the retained issuer and subject bindings before any
/// persistence. A tombstone whose bindings have not converged yet is
/// skipped; the ordering heals on the next pass.
#[allow(clippy::too_many_arguments)]
async fn apply_cleanup_record(
  store: &MetadataStore, entropy: &Arc<dyn Entropy>, events: &Arc<EventHub>,
  revision: &MemberRevisionSignal, evidence: &TombstoneEvidence, record: &CleanupRecord,
) -> Result<()> {
  if collected(evidence.checkpoint, record.timestamp_millis()) {
    tracing::debug!(subject = %record.subject(), "cleanup record skipped: already collected");
    return Ok(());
  }
  if !evidence.bindings.contains_key(record.issuer())
    || !evidence.bindings.contains_key(record.subject())
  {
    tracing::debug!(subject = %record.subject(), "cleanup record skipped: bindings unknown");
    return Ok(());
  }
  let install = persist_cleanup_record(store, entropy.as_ref(), record).await?;
  // Only a real install changes the member set: an exact replay or a
  // legitimate losing record is a no-op success, not a notification.
  if install == TerminalInstall::Installed {
    member_changed(events, revision, record.subject().clone());
  }
  Ok(())
}

/// Applies one encoded revocation tombstone: convergent permanent
/// evidence, verified against the retained issuer and subject bindings
/// before any persistence, never covered by checkpoints, and never
/// re-adoptable away. A persisted revocation closes the authorization
/// boundary immediately on this node too, on the same boundary the local
/// revoke effect holds: the durable install lands first, then the
/// boundary's section records the subject and retires any live session
/// with the revoked identity, and a handshake already in flight is
/// refused at its final publication (its recovery dials race the
/// propagation, so a session admitted before this tombstone landed must
/// not linger either). Session retirement is independent of the
/// evidence verdict; the paired session-and-revocation notification
/// (the same pair, in the same order, the local revoke effect emits)
/// fires only for a first revocation, never for a canonical evidence
/// replacement or an unchanged replay.
#[allow(clippy::too_many_arguments)]
async fn apply_revocation_record(
  store: &MetadataStore, entropy: &Arc<dyn Entropy>, events: &Arc<EventHub>,
  evidence: &TombstoneEvidence, record: &RevocationRecord, sessions: &SessionTable,
  authorization: &AuthorizationBoundary,
) -> Result<()> {
  if !evidence.bindings.contains_key(record.issuer())
    || !evidence.bindings.contains_key(record.subject())
  {
    tracing::debug!(subject = %record.subject(), "revocation record skipped: bindings unknown");
    return Ok(());
  }
  // The durable tombstone install runs OUTSIDE the section: it is a
  // fsync-bound commit, and the section must stay short. The section
  // then covers only the ledger record and the session retirement
  // against session publication, which still closes the in-flight
  // window: a handshake that published before the section is removed by
  // its retirement, and one that re-checks the ledger after the section
  // observes the record the durable install already made true. A failed
  // install takes no section at all and propagates as before, so a
  // refused revocation row leaves the authorization boundary untouched.
  let transition = persist_revocation_record(store, entropy.as_ref(), record).await?;
  let mut revoked = authorization.section().await;
  revoked.record(record.subject());
  let retired = retire_session_deferred(sessions, record.subject())?;
  drop(revoked);
  retired.report();
  // The paired notification the local revoke effect emits: the
  // retirement above removed the session-table entry, so the session
  // task's own exit path cannot report the change, and this lane reports
  // it: SessionChanged first, then NodeRevoked.
  if transition.changed_authorization() {
    events.emit(SessionChanged::new(record.subject().clone()));
    events.emit(NodeRevoked::new(record.subject().clone()));
  }
  Ok(())
}

/// Applies one encoded cleanup checkpoint: unsigned hygiene knowledge,
/// max-wins by watermark, never gating live entries or revocations.
async fn apply_checkpoint_record(
  store: &MetadataStore, entropy: &Arc<dyn Entropy>, checkpoint: &CleanupCheckpoint,
) -> Result<()> {
  persist_checkpoint(store, entropy.as_ref(), checkpoint).await?;
  Ok(())
}

/// One decoded reconciliation row, tagged with the kind its key prefix
/// named: the decode phase has already checked the record's own subject
/// against the key it arrived under (and, for a leave row, that the
/// record's signature verifies), so the apply phase dispatches on the
/// kind alone and never re-derives the attribution.
enum TombstoneRow {
  Leave(LeaveRecord),
  Cleanup(CleanupRecord),
  Revocation(RevocationRecord),
  Checkpoint(CleanupCheckpoint),
}

/// Decodes one reconciliation row into the evidence of its kind: the key
/// prefix names the kind, the record must decode, its own subject must
/// match the key it arrived under, and a leave row must carry a signature
/// that verifies. `None` means the row is skipped with its typed reason
/// already logged, never an error, because one poison row must not wedge
/// the batch. Every `None` is a decided refusal (no retry can make the row
/// decode, verify, or match its key), so the apply reports it to the
/// receive boundary as a refused row.
fn decode_tombstone_row(
  key: &[u8], content: &[u8], crypto: &crate::CryptoRegistry,
) -> Option<TombstoneRow> {
  let Some((prefix, subject)) = key.split_first() else {
    tracing::debug!("reconcile tombstone row skipped: no kind prefix");
    return None;
  };
  // The typed kind decoder the scan side builds row keys with: one
  // closed mapping on the wire contract, so the apply dispatch and
  // the scan cannot drift apart.
  let kind = match TombstoneKind::from_prefix(*prefix) {
    Some(kind) => kind,
    None => {
      tracing::debug!(
        kind = prefix,
        "reconcile tombstone row skipped: unknown kind"
      );
      return None;
    }
  };
  match kind {
    TombstoneKind::Leave => {
      let record = match LeaveRecord::decode(content) {
        Ok(record) if record.node().as_str().as_bytes() == subject => record,
        Ok(record) => {
          tracing::debug!(
            node = %record.node(),
            "reconcile leave row skipped: subject mismatch"
          );
          return None;
        }
        Err(error) => {
          tracing::debug!(kind = ?error.kind(), "reconcile leave row skipped: undecodable");
          return None;
        }
      };
      // A leave row is terminal evidence carried by its own signature: a
      // failed signature (AuthenticationFailed from the strict verify) is
      // an untrustworthy row, skipped exactly like a corrupt row. The
      // evidence check inside the apply (the bound key mismatching the
      // record's key, NotTrusted) is a policy refusal of the same class:
      // the row is refused and the batch continues. Real store write
      // faults still propagate.
      if let Err(error) = record.verify_with(crypto) {
        tracing::warn!(
          node = %record.node(),
          kind = ?error.kind(),
          "reconcile leave row skipped: untrusted signature"
        );
        return None;
      }
      Some(TombstoneRow::Leave(record))
    }
    TombstoneKind::Cleanup => {
      let record = match CleanupRecord::decode(content) {
        Ok(record) if record.subject().as_str().as_bytes() == subject => record,
        Ok(record) => {
          tracing::debug!(
            subject = %record.subject(),
            "reconcile cleanup row skipped: subject mismatch"
          );
          return None;
        }
        Err(error) => {
          tracing::debug!(kind = ?error.kind(), "reconcile cleanup row skipped: undecodable");
          return None;
        }
      };
      Some(TombstoneRow::Cleanup(record))
    }
    TombstoneKind::Revocation => {
      let record = match RevocationRecord::decode(content) {
        Ok(record) if record.subject().as_str().as_bytes() == subject => record,
        Ok(record) => {
          tracing::debug!(
            subject = %record.subject(),
            "reconcile revocation row skipped: subject mismatch"
          );
          return None;
        }
        Err(error) => {
          tracing::debug!(
            kind = ?error.kind(),
            "reconcile revocation row skipped: undecodable"
          );
          return None;
        }
      };
      Some(TombstoneRow::Revocation(record))
    }
    TombstoneKind::Checkpoint => {
      let checkpoint = match CleanupCheckpoint::decode(content) {
        Ok(checkpoint) if subject == CHECKPOINT_KEY.as_bytes() => checkpoint,
        Ok(_) => {
          tracing::debug!("reconcile checkpoint row skipped: subject mismatch");
          return None;
        }
        Err(error) => {
          tracing::debug!(
            kind = ?error.kind(),
            "reconcile checkpoint row skipped: undecodable"
          );
          return None;
        }
      };
      Some(TombstoneRow::Checkpoint(checkpoint))
    }
  }
}

/// Applies one decoded leave row: the record-level apply plus the row's
/// refusal policy. A NotTrusted answer is the permanently retained
/// binding disagreeing with the record's key; the batch continues past
/// the refused row, while real store faults propagate. `receipt` is the
/// applied receipt's target, the peer that carried the row and the client
/// that reaches it, present together or not at all.
async fn apply_leave_row(
  store: &MetadataStore, entropy: &Arc<dyn Entropy>, events: &Arc<EventHub>,
  revision: &MemberRevisionSignal, evidence: &TombstoneEvidence, record: &LeaveRecord,
  receipt: Option<(&NodeId, &RuntimeClient)>,
) -> Result<()> {
  let (source, runtime) = receipt.unzip();
  match apply_leave_record(
    store, entropy, events, revision, evidence, record, source, runtime,
  )
  .await
  {
    Err(error) if error.kind() == ErrorKind::NotTrusted => {
      tracing::warn!(
        node = %record.node(),
        "reconcile leave row refused by policy: binding mismatch; skipping"
      );
      Ok(())
    }
    other => other,
  }
}

/// Applies one decoded cleanup row: a forged signature
/// (AuthenticationFailed from the strict verify), a policy refusal
/// (NotTrusted issuer or subject binding), or a divergent stored record
/// over a different binding (Conflict) refuses the row, and the batch
/// continues, so one divergent record can never wedge the tombstone lane.
/// Real store faults still propagate.
async fn apply_cleanup_row(
  store: &MetadataStore, entropy: &Arc<dyn Entropy>, events: &Arc<EventHub>,
  revision: &MemberRevisionSignal, evidence: &TombstoneEvidence, record: &CleanupRecord,
) -> Result<()> {
  match apply_cleanup_record(store, entropy, events, revision, evidence, record).await {
    Err(error)
      if matches!(
        error.kind(),
        ErrorKind::Conflict | ErrorKind::NotTrusted | ErrorKind::AuthenticationFailed
      ) =>
    {
      tracing::warn!(
        subject = %record.subject(),
        kind = ?error.kind(),
        "reconcile cleanup row refused: divergent or untrusted evidence; skipping"
      );
      Ok(())
    }
    other => other,
  }
}

/// Applies one decoded revocation row under the same refusal policy as the
/// cleanup row: a forged signature, a policy refusal, or a divergent
/// stored record refuses the row and the batch continues. Real store
/// faults propagate.
async fn apply_revocation_row(
  store: &MetadataStore, entropy: &Arc<dyn Entropy>, events: &Arc<EventHub>,
  evidence: &TombstoneEvidence, record: &RevocationRecord, sessions: &SessionTable,
  authorization: &AuthorizationBoundary,
) -> Result<()> {
  match apply_revocation_record(
    store,
    entropy,
    events,
    evidence,
    record,
    sessions,
    authorization,
  )
  .await
  {
    Err(error)
      if matches!(
        error.kind(),
        ErrorKind::Conflict | ErrorKind::NotTrusted | ErrorKind::AuthenticationFailed
      ) =>
    {
      tracing::warn!(
        subject = %record.subject(),
        kind = ?error.kind(),
        "reconcile revocation row refused: divergent or untrusted evidence; skipping"
      );
      Ok(())
    }
    other => other,
  }
}

/// The tombstone apply's collaborators, bundled once per apply: the
/// plane-wide handles the per-record arms report through, plus the
/// session/authorization pair the revocation arm's durable install and
/// retirement serializes against. One struct keeps the apply path's
/// argument lists to the inputs a caller actually varies (rows, source,
/// runtime).
pub(crate) struct TombstoneApply<'a> {
  pub(crate) identity: &'a Arc<LocalIdentityContext>,
  pub(crate) entropy: &'a Arc<dyn Entropy>,
  pub(crate) events: &'a Arc<EventHub>,
  pub(crate) revision: &'a MemberRevisionSignal,
  pub(crate) sessions: &'a SessionTable,
  pub(crate) authorization: &'a AuthorizationBoundary,
}

/// The tombstone lane's reconciliation row apply: kind-prefixed keys
/// (the wire contract's [`crate::reconcile::wire::TombstoneKind`]
/// prefixes) dispatch to the same per-record
/// arms the announcement payload uses, so both planes verify, persist,
/// notify, and collect identically. `source` addresses the applied
/// receipt to the peer that carried the rows; the derived-view repair
/// passes `None`. Returns the rows the decode phase **refused** (see
/// [`decode_tombstone_row`]): decided evidence no retry can change, so the
/// receive boundary drops them from engine admission.
pub(crate) async fn apply_tombstone_rows(
  apply: &TombstoneApply<'_>, rows: &[(Vec<u8>, Vec<u8>)], source: Option<&NodeId>,
  runtime: Option<&RuntimeClient>,
) -> Result<LaneRows> {
  let store = apply.identity.store();
  let evidence = tombstone_evidence(store).await?;
  // Row-level fault tolerance, the scan side's corrupt-row policy: one
  // undecodable or misattributed tombstone row is refused with a typed
  // reason, because a whole-batch error would wedge the derived-view
  // repair on the same poison row forever. The refusal is
  // collected for the receive boundary; store failures inside the apply
  // arms still propagate, because they are real write faults.
  let mut refused = LaneRows::new();
  for (key, content) in rows {
    let Some(row) = decode_tombstone_row(key, content, apply.identity.crypto()) else {
      refused.push((key.clone(), content.clone()));
      continue;
    };
    match row {
      TombstoneRow::Leave(record) => {
        apply_leave_row(
          store,
          apply.entropy,
          apply.events,
          apply.revision,
          &evidence,
          &record,
          source.zip(runtime),
        )
        .await?;
      }
      TombstoneRow::Cleanup(record) => {
        apply_cleanup_row(
          store,
          apply.entropy,
          apply.events,
          apply.revision,
          &evidence,
          &record,
        )
        .await?;
      }
      TombstoneRow::Revocation(record) => {
        apply_revocation_row(
          store,
          apply.entropy,
          apply.events,
          &evidence,
          &record,
          apply.sessions,
          apply.authorization,
        )
        .await?;
      }
      TombstoneRow::Checkpoint(checkpoint) => {
        apply_checkpoint_record(store, apply.entropy, &checkpoint).await?;
      }
    }
  }
  Ok(refused)
}

/// The tombstones lane: the four terminal record families (leave, cleanup,
/// revocation, and the cleanup checkpoint watermark) under one key space.
#[derive(Debug)]
pub(crate) struct TombstonesLane;

impl TombstonesLane {
  /// The lane's store namespaces, in kind order: the lane<->namespace map,
  /// single-sourced from the wire contract's kind table (the lane
  /// registry projects it).
  pub(crate) const NAMESPACES: [&str; 4] = [
    TombstoneKind::Leave.namespace_tag(),
    TombstoneKind::Cleanup.namespace_tag(),
    TombstoneKind::Revocation.namespace_tag(),
    TombstoneKind::Checkpoint.namespace_tag(),
  ];

  /// The lane's immutable wire code: the frozen reconcile-wire v1 contract
  /// the registry's wire projections read.
  pub(crate) const CODE: u8 = 4;
}

impl Lane for TombstonesLane {
  fn id(&self) -> LaneId {
    LaneId::Tombstones
  }

  fn scan<'a>(&self, snapshot: &'a dyn StoreSnapshot) -> BoxFuture<'a, Result<LaneRows>> {
    Box::pin(async move {
      // The lane's collected-row watermark, self-served from the scan's
      // own snapshot: the checkpoint singleton this scan reads anyway is
      // the row the watermark derives from, so the scan and its
      // collected-row filter judge one store instant.
      let checkpoint = latest_checkpoint_millis_in(snapshot).await?;
      let mut rows = LaneRows::new();
      for kind in TombstoneKind::ALL {
        if kind == TombstoneKind::Checkpoint {
          // The cleanup checkpoint singleton: one row, max-wins at apply.
          let namespace = storage_namespace(kind.namespace_tag())?;
          let key = checkpoint_key();
          if let Some(value) = snapshot.get(&namespace, &key).await? {
            // The checkpoint singleton rides as its payload element.
            let content = kind.content(key.as_bytes(), value.as_bytes());
            if let Some(content) = content {
              rows.push((kind.row_key(key.as_bytes()), content));
            }
          }
          continue;
        }
        let namespace = storage_namespace(kind.namespace_tag())?;
        let mut raw = LaneRows::new();
        let mut scan = snapshot.scan(&namespace, &[]).await?;
        while let Some(entry) = scan.next().await? {
          let key = entry.key().as_bytes().to_vec();
          let value = entry.value().as_bytes().to_vec();
          let Some(content) = kind.content(&key, &value) else {
            tracing::debug!(
              namespace = %kind.namespace_tag(),
              key = %String::from_utf8_lossy(&key),
              "reconcile lane scan skipped an undecodable row"
            );
            continue;
          };
          raw.push((key, content));
        }
        for (key, content) in raw {
          let row_key = kind.row_key(&key);
          if collected_row(checkpoint, &row_key, &content) {
            continue;
          }
          rows.push((row_key, content));
        }
      }
      Ok(rows)
    })
  }

  fn reclaimed(
    &self, _key_present: bool, key: &[u8], content: &[u8], checkpoint: Option<i64>,
  ) -> bool {
    collected_row(checkpoint, key, content)
  }

  fn reads_checkpoint(&self) -> bool {
    true
  }

  fn receive<'a>(
    &self, store: &'a MetadataStore, rows: &'a mut LaneRows,
  ) -> BoxFuture<'a, Result<()>> {
    Box::pin(async move {
      // The collected-row receive filter: a leave or cleanup record at or
      // before the local checkpoint watermark never enters an engine (its
      // fingerprints, its fan-out, and its repair-set candidacy alike), so
      // collected evidence cannot re-propagate forever.
      let checkpoint = latest_checkpoint_millis(store).await?;
      rows.retain(|(key, content)| !collected_row(checkpoint, key, content));
      Ok(())
    })
  }

  fn apply<'a>(
    &self, lane: &'a LaneContext<'a>, rows: &'a LaneRows, source: Option<&'a NodeId>,
    runtime: Option<&'a RuntimeClient>, sessions: &'a SessionTable,
    authorization: &'a AuthorizationBoundary,
  ) -> BoxFuture<'a, Result<LaneOutcome>> {
    Box::pin(async move {
      let refused = apply_tombstone_rows(
        &TombstoneApply {
          identity: lane.identity,
          entropy: lane.entropy,
          events: lane.events,
          revision: lane.revision,
          sessions,
          authorization,
        },
        rows,
        source,
        runtime,
      )
      .await?;
      // The refused rows are the decode-phase refusals: a row with no kind
      // prefix, an unknown kind prefix, an undecodable record, a
      // subject/key mismatch, or an untrusted leave signature. They are
      // decided evidence: no re-delivery can make them decode, verify, or
      // match their key, so the receive boundary drops them from engine
      // admission. The in-arm policy skips (a subject binding that has not
      // converged, contention) stay out: their retry is the designed
      // transient path and lives in the engine, so every such row stays a
      // repair candidate until its binding lands.
      Ok(LaneOutcome { refused })
    })
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::session::stream::SessionTable;

  fn node_at(seed: u64) -> NodeId {
    NodeId::parse(&format!("node-{seed:021}")).unwrap()
  }

  fn key_at(value: u64) -> crate::PublicKey {
    crate::identity::testing::scripted_public_key(value)
  }

  /// Drains one subscription's currently available events.
  fn event_count<E: crate::Event>(subscription: &mut crate::EventSubscription<E>) -> usize {
    drained_events(subscription).len()
  }

  /// Drains one subscription's currently available events, keeping the
  /// items so payload parity can be pinned alongside the counts.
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
    use crate::identity::testing::CommitFault;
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
    use crate::{ErrorKind, ReconcileOutcome, identity::testing::CommitFault};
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
    fault: crate::identity::testing::CommitFault, reconcile: Option<crate::ReconcileOutcome>,
    expected: Result<(), crate::ErrorKind>,
  ) {
    use crate::identity::{
      leave::LEAVE_RECORD_DOMAIN,
      signature::signature_message,
      testing::{ScriptedKeys, SequenceEntropy, fresh_reference, open_context, scripted_signing},
    };

    let (reference, _) = fresh_reference();
    let faults = crate::identity::testing::FaultingFactory::new(&reference, vec![]);
    let factory = faults.as_factory();
    let keys = ScriptedKeys::full_at(9_800);
    let entropy = Arc::new(SequenceEntropy::default());
    let context = open_context(&factory, &keys, &entropy).await.unwrap();
    let store = context.store();
    let entropy: Arc<dyn Entropy> = entropy;
    let leaver = node_at(9_810);
    let key = key_at(9_811);
    trust_store::adopt_binding(store, entropy.as_ref(), &leaver, &key)
      .await
      .unwrap();
    let body = LeaveRecord::encode_signed_body(&leaver, &key, 1_000).unwrap();
    let signature = scripted_signing(9_811).sign(&signature_message(LEAVE_RECORD_DOMAIN, &body));
    let record = LeaveRecord::new(leaver.clone(), key, 1_000, signature);
    let evidence = tombstone_evidence(store).await.unwrap();
    let events = Arc::new(EventHub::new());
    let mut member_events = events.subscribe::<crate::MemberChanged>(crate::EventOptions::new());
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
      apply_leave_record(
        store,
        &entropy,
        &events,
        &revision,
        &evidence,
        &record,
        Some(&leaver),
        Some(&runtime),
      )
    };
    for expected_events in [1, 0] {
      let result = deliver().await;
      assert_eq!(result.map_err(|error| error.kind()), expected, "{fault:?}");
      assert_eq!(
        faults.committed_ops().len(),
        commits + 1,
        "never repeat the write"
      );
      if let Err(kind) = expected {
        assert!(receipts.is_empty());
        if kind != crate::ErrorKind::Conflict {
          assert!(store.is_blocked().unwrap());
          // Even an exact replay cannot confirm an unresolved transaction.
          deliver().await.unwrap();
          assert!(store.is_blocked().unwrap());
          assert!(
            receipts.is_empty(),
            "replay acknowledged a still-frozen install"
          );
          assert_eq!(faults.committed_ops().len(), commits + 1);
        }
        assert_eq!(
          (event_count(&mut member_events), *revision_rx.borrow()),
          (0, 0)
        );
        assert_eq!(store.register_epoch(), epoch);
        return;
      }
      assert_eq!(store.register_epoch(), epoch + 1);
      assert!(receipts.try_recv().is_ok(), "each delivery gets a receipt");
      assert_eq!(
        (event_count(&mut member_events), *revision_rx.borrow()),
        (expected_events, 1)
      );
    }
  }

  /// Re-delivered terminal evidence is a no-op success, not a change
  /// notification. The member revision and the revocation event move only
  /// for a real transition: an exact replay notifies nothing, a cleanup
  /// evidence replacement notifies once (the member evidence changed), and
  /// a revocation evidence replacement over an already-revoked binding
  /// fires no second revocation. Session retirement stays independent of
  /// the evidence verdict: an already-revoked identity's live session
  /// still retires.
  ///
  /// A revocation that changes authorization through the sync lane reports
  /// the session change too: one `SessionChanged` pairing with the one
  /// `NodeRevoked`, both for the revoked subject, in the same branch,
  /// exactly the pair the local revoke effect emits. The per-type
  /// subscriptions of the hub expose counts and payloads, with no
  /// cross-type total order (the documented parity contract of
  /// `tests/event_parity.rs`); the emission order is pinned by the source
  /// mirroring the local path. Neither event fires on the replay, the
  /// cleanup replacement, or the evidence-only revocation replacement, even
  /// when a live session retires there.
  #[tokio::test]
  async fn replayed_tombstone_rows_notify_only_real_transitions() {
    use crate::identity::{
      cleanup::CleanupRecord,
      revocation::{REVOCATION_RECORD_DOMAIN, RevocationRecord, revoked_subject_key},
      signature::signature_message,
      testing::{ScriptedKeys, SequenceEntropy, fresh_reference, open_context},
    };

    let (_reference, factory) = fresh_reference();
    let keys = ScriptedKeys::full_at(9_900);
    let scripted_entropy = Arc::new(SequenceEntropy::default());
    let entropy: Arc<dyn Entropy> = scripted_entropy.clone();
    let context = Arc::new(
      open_context(&factory, &keys, &scripted_entropy)
        .await
        .unwrap(),
    );
    let store = context.store();

    let subject = node_at(9_910);
    let subject_key = key_at(9_911);
    let issuer = node_at(9_920);
    let issuer_signing = crate::identity::testing::scripted_signing(9_921);
    let other_issuer = node_at(9_930);
    let other_signing = crate::identity::testing::scripted_signing(9_931);
    for (node, key) in [
      (issuer.clone(), key_at(9_921)),
      (other_issuer.clone(), key_at(9_931)),
      (subject.clone(), subject_key.clone()),
    ] {
      crate::identity::trust::store::adopt_binding(store, entropy.as_ref(), &node, &key)
        .await
        .unwrap();
    }

    let revocation = |issuer: &NodeId, signing: &crate::identity::testing::ScriptedSigningKey| {
      let body = RevocationRecord::encode_signed_body(&subject, &subject_key, issuer).unwrap();
      let signature = signing.sign(&signature_message(REVOCATION_RECORD_DOMAIN, &body));
      RevocationRecord::new(
        subject.clone(),
        subject_key.clone(),
        issuer.clone(),
        signature,
      )
    };
    let cleanup = |stamp: i64| {
      let body = CleanupRecord::encode_signed_body(&subject, &subject_key, &issuer, stamp).unwrap();
      let signature = issuer_signing.sign(&signature_message(
        crate::identity::cleanup::CLEANUP_RECORD_DOMAIN,
        &body,
      ));
      CleanupRecord::new(
        subject.clone(),
        subject_key.clone(),
        issuer.clone(),
        stamp,
        signature,
      )
    };
    // The second delivery is the canonical winner by construction, so the
    // revocation replacement branch is pinned regardless of byte layout.
    let first = revocation(&issuer, &issuer_signing);
    let second = revocation(&other_issuer, &other_signing);
    let (winner, loser) = if first.encode().unwrap() < second.encode().unwrap() {
      (first, second)
    } else {
      (second, first)
    };
    let winner_bytes = winner.encode().unwrap();

    let row = |kind: u8, subject: &NodeId, encoded: Vec<u8>| {
      let mut key = Vec::with_capacity(1 + subject.as_str().len());
      key.push(kind);
      key.extend_from_slice(subject.as_str().as_bytes());
      (key, encoded)
    };
    let events = Arc::new(crate::node::EventHub::new());
    let (revision_tx, revision_rx) = tokio::sync::watch::channel(0_u64);
    let revision = crate::node::MemberRevisionSignal::new(revision_tx);
    let sessions: SessionTable = Arc::new(std::sync::Mutex::new(std::collections::BTreeMap::new()));
    // The boundary the production wiring shares between the tombstone
    // lane and session publication.
    let authorization = crate::session::stream::AuthorizationBoundary::default();
    let mut revoked_events = events.subscribe::<crate::NodeRevoked>(crate::EventOptions::new());
    let mut member_events = events.subscribe::<crate::MemberChanged>(crate::EventOptions::new());
    let mut session_events = events.subscribe::<crate::SessionChanged>(crate::EventOptions::new());

    // The first delivery is the real transition: one revocation event,
    // one paired session event (parity with the local revoke path),
    // and one member revision for the cleanup install.
    let first_rows = vec![
      row(3, &subject, loser.encode().unwrap()),
      row(2, &subject, cleanup(9_000).encode().unwrap()),
    ];
    apply_tombstone_rows(
      &TombstoneApply {
        identity: &context,
        entropy: &entropy,
        events: &events,
        revision: &revision,
        sessions: &sessions,
        authorization: &authorization,
      },
      &first_rows,
      None,
      None,
    )
    .await
    .unwrap();
    let revoked_seen = drained_events(&mut revoked_events);
    assert_eq!(revoked_seen.len(), 1);
    assert_eq!(revoked_seen[0].subject(), &subject);
    let session_seen = drained_events(&mut session_events);
    assert_eq!(session_seen.len(), 1);
    assert_eq!(session_seen[0].peer(), &subject);
    assert_eq!(event_count(&mut member_events), 1);
    assert_eq!(*revision_rx.borrow(), 1);

    // An exact replay notifies nothing and bumps nothing.
    apply_tombstone_rows(
      &TombstoneApply {
        identity: &context,
        entropy: &entropy,
        events: &events,
        revision: &revision,
        sessions: &sessions,
        authorization: &authorization,
      },
      &first_rows,
      None,
      None,
    )
    .await
    .unwrap();
    assert_eq!(event_count(&mut revoked_events), 0);
    assert_eq!(event_count(&mut session_events), 0);
    assert_eq!(event_count(&mut member_events), 0);
    assert_eq!(*revision_rx.borrow(), 1);

    // A canonical cleanup replacement is a real member-evidence install:
    // exactly one notification.
    let replacement_rows = vec![row(2, &subject, cleanup(5_000).encode().unwrap())];
    apply_tombstone_rows(
      &TombstoneApply {
        identity: &context,
        entropy: &entropy,
        events: &events,
        revision: &revision,
        sessions: &sessions,
        authorization: &authorization,
      },
      &replacement_rows,
      None,
      None,
    )
    .await
    .unwrap();
    assert_eq!(event_count(&mut revoked_events), 0);
    assert_eq!(event_count(&mut session_events), 0);
    assert_eq!(event_count(&mut member_events), 1);
    assert_eq!(*revision_rx.borrow(), 2);

    // The surely-already-revoked identity's live session still retires on
    // an evidence-only replacement, while no second revocation fires.
    let (entry, _frames) = crate::session::stream::test_entry(&crate::api::SystemEntropy);
    sessions.lock().unwrap().insert(subject.clone(), entry);
    let replacement_rows = vec![row(3, &subject, winner_bytes.clone())];
    apply_tombstone_rows(
      &TombstoneApply {
        identity: &context,
        entropy: &entropy,
        events: &events,
        revision: &revision,
        sessions: &sessions,
        authorization: &authorization,
      },
      &replacement_rows,
      None,
      None,
    )
    .await
    .unwrap();
    assert_eq!(event_count(&mut revoked_events), 0);
    assert_eq!(event_count(&mut session_events), 0);
    assert!(
      sessions.lock().unwrap().get(&subject).is_none(),
      "a revoked identity's session retires even when only the evidence changed"
    );
    assert_eq!(
      store_revocation_bytes(store, &subject).await,
      winner_bytes,
      "the canonical winner replaced the stored evidence"
    );
    assert_eq!(
      revoked_subject_key(store, &subject).await.unwrap(),
      Some(subject_key)
    );
  }

  /// The stored revocation encoding for `subject`.
  async fn store_revocation_bytes(
    store: &crate::storage::MetadataStore, subject: &NodeId,
  ) -> Vec<u8> {
    let stored = store
      .snapshot()
      .await
      .unwrap()
      .get(
        &crate::storage::families::namespace(crate::identity::revocation::REVOCATION_NAMESPACE)
          .unwrap(),
        &crate::StoreKey::new(Arc::from(subject.as_str().as_bytes())),
      )
      .await
      .unwrap()
      .expect("the stored revocation record")
      .as_bytes()
      .to_vec();
    // The stored row is the envelope; the assertion compares payloads.
    crate::storage::RowEnvelope::open(&stored).unwrap()
  }

  /// One divergent terminal record must never abort a tombstone batch: the
  /// cleanup and revocation arms refuse the row (warn + continue) exactly
  /// like the leave arm, a same-binding divergent cleanup row merges to
  /// its canonical winner, and rows ordered after a refused row still
  /// apply in the same pass. A `?` on the apply arms would wedge the
  /// derived-view repair on the same poison row every epoch.
  #[tokio::test]
  async fn divergent_tombstone_rows_refuse_row_wise_and_never_abort_the_batch() {
    use crate::identity::{
      cleanup::{CleanupRecord, known_cleanup_records, persist_cleanup_record},
      leave::{LeaveRecord, is_left},
      revocation::{RevocationRecord, persist_revocation_record, revoked_subject_key},
      signature::signature_message,
      testing::{ScriptedKeys, SequenceEntropy, fresh_reference, open_context},
    };

    let (_reference, factory) = fresh_reference();
    let keys = ScriptedKeys::full_at(9_700);
    let scripted_entropy = Arc::new(SequenceEntropy::default());
    let entropy: Arc<dyn Entropy> = scripted_entropy.clone();
    let context = Arc::new(
      open_context(&factory, &keys, &scripted_entropy)
        .await
        .unwrap(),
    );
    let store = context.store();

    // The shared issuer of the terminal evidence and the subjects: the
    // revoked subject's binding pins the stored revocation's key (the
    // poison row pins a different one, so the apply is refused by
    // policy), and the cleaned subject's binding is the merge row's.
    let issuer = node_at(9_710);
    let issuer_signing = crate::identity::testing::scripted_signing(9_711);
    let issuer_key = key_at(9_711);
    let revoked = node_at(9_720);
    let revoked_key = key_at(9_721);
    let cleaned = node_at(9_730);
    let cleaned_key = key_at(9_731);
    let leaver = node_at(9_740);
    let leaver_key = key_at(9_741);
    for (node, key) in [
      (issuer.clone(), issuer_key),
      (revoked.clone(), revoked_key.clone()),
      (cleaned.clone(), cleaned_key.clone()),
      (leaver.clone(), leaver_key.clone()),
    ] {
      crate::identity::trust::store::adopt_binding(store, entropy.as_ref(), &node, &key)
        .await
        .unwrap();
    }

    let revocation_of = |subject_key: &crate::PublicKey| {
      let body = RevocationRecord::encode_signed_body(&revoked, subject_key, &issuer).unwrap();
      let signature = issuer_signing.sign(&signature_message(
        crate::identity::revocation::REVOCATION_RECORD_DOMAIN,
        &body,
      ));
      RevocationRecord::new(
        revoked.clone(),
        subject_key.clone(),
        issuer.clone(),
        signature,
      )
    };
    let cleanup_of = |subject_key: &crate::PublicKey, stamp: i64| {
      let body = CleanupRecord::encode_signed_body(&cleaned, subject_key, &issuer, stamp).unwrap();
      let signature = issuer_signing.sign(&signature_message(
        crate::identity::cleanup::CLEANUP_RECORD_DOMAIN,
        &body,
      ));
      CleanupRecord::new(
        cleaned.clone(),
        subject_key.clone(),
        issuer.clone(),
        stamp,
        signature,
      )
    };

    // The stored evidence the arriving rows diverge from.
    persist_revocation_record(store, entropy.as_ref(), &revocation_of(&revoked_key))
      .await
      .unwrap();
    persist_cleanup_record(store, entropy.as_ref(), &cleanup_of(&cleaned_key, 9_000))
      .await
      .unwrap();

    // The leaver's own signed record: its row must apply in the same
    // pass as the refused rows ahead of it.
    let leave_body = LeaveRecord::encode_signed_body(&leaver, &leaver_key, 1_000).unwrap();
    let leave_signature = crate::identity::testing::scripted_signing(9_741).sign(
      &signature_message(crate::identity::leave::LEAVE_RECORD_DOMAIN, &leave_body),
    );
    let leave = LeaveRecord::new(leaver.clone(), leaver_key.clone(), 1_000, leave_signature);

    let row = |kind: u8, subject: &NodeId, encoded: Vec<u8>| {
      let mut key = Vec::with_capacity(1 + subject.as_str().len());
      key.push(kind);
      key.extend_from_slice(subject.as_str().as_bytes());
      (key, encoded)
    };
    let rows = vec![
      // The poison rows: pinned keys that diverge from the stored
      // records' bindings, refused by policy while the batch continues,
      // one per terminal family.
      row(3, &revoked, revocation_of(&key_at(9_799)).encode().unwrap()),
      row(
        2,
        &cleaned,
        cleanup_of(&key_at(9_798), 5_000).encode().unwrap(),
      ),
      // The merge row: a same-binding divergent cleanup record with an
      // earlier stamp; it converges.
      row(
        2,
        &cleaned,
        cleanup_of(&cleaned_key, 5_000).encode().unwrap(),
      ),
      // The leave row behind the poison rows applies in the same pass.
      row(1, &leaver, leave.encode().unwrap()),
    ];

    let events = Arc::new(crate::node::EventHub::new());
    let (revision_tx, _revision_rx) = tokio::sync::watch::channel(0_u64);
    let revision = crate::node::MemberRevisionSignal::new(revision_tx);
    let sessions: SessionTable = Arc::new(std::sync::Mutex::new(std::collections::BTreeMap::new()));
    let authorization = crate::session::stream::AuthorizationBoundary::default();

    apply_tombstone_rows(
      &TombstoneApply {
        identity: &context,
        entropy: &entropy,
        events: &events,
        revision: &revision,
        sessions: &sessions,
        authorization: &authorization,
      },
      &rows,
      None,
      None,
    )
    .await
    .expect("one divergent record must never abort the batch");

    // The refused row left the stored revocation untouched.
    assert_eq!(
      revoked_subject_key(store, &revoked).await.unwrap(),
      Some(revoked_key)
    );
    // The merge row replaced the stored cleanup record with the
    // earliest-stamp winner.
    let cleaned_records = known_cleanup_records(store, 64).await.unwrap();
    assert_eq!(
      cleaned_records
        .iter()
        .find(|record| record.subject() == &cleaned)
        .expect("the cleaned subject keeps exactly one record")
        .timestamp_millis(),
      5_000
    );
    // The leave row ordered after the poison rows applied in the same
    // pass: the batch did not abort.
    assert!(is_left(store, &leaver).await.unwrap());
    // The refused revocation row's failed install left the shared
    // authorization boundary untouched: no section was taken, so the
    // subject's session publication stays ungated by a revocation that
    // never landed.
    assert!(
      !authorization.section().await.contains(&revoked),
      "a revocation whose persist failed must not record its subject"
    );
  }

  /// The decode-phase refusals are decided evidence: a row with no kind
  /// prefix, an unknown kind prefix, an undecodable record, a subject/key
  /// mismatch, and an untrusted leave signature all come back as refused
  /// rows, so the receive boundary drops them from engine admission. The
  /// valid row in the same batch still applies and is not refused: the
  /// refusals are per row, never batch-wide.
  #[tokio::test]
  async fn undecodable_and_unverifiable_rows_are_refused() {
    use crate::{
      identity::{
        cleanup::{CleanupRecord, known_cleanup_records},
        leave::LeaveRecord,
        signature::signature_message,
        testing::{ScriptedKeys, SequenceEntropy, fresh_reference, open_context},
      },
      reconcile::lane::LaneContext,
    };

    let (_reference, factory) = fresh_reference();
    let keys = ScriptedKeys::full_at(9_500);
    let scripted_entropy = Arc::new(SequenceEntropy::default());
    let entropy: Arc<dyn Entropy> = scripted_entropy.clone();
    let context = Arc::new(
      open_context(&factory, &keys, &scripted_entropy)
        .await
        .unwrap(),
    );
    let store = context.store();

    let subject = node_at(9_510);
    let subject_key = key_at(9_511);
    let issuer = node_at(9_520);
    let issuer_signing = crate::identity::testing::scripted_signing(9_521);
    for (node, key) in [
      (subject.clone(), subject_key.clone()),
      (issuer.clone(), key_at(9_521)),
    ] {
      crate::identity::trust::store::adopt_binding(store, entropy.as_ref(), &node, &key)
        .await
        .unwrap();
    }

    let cleanup = |recorded: &NodeId, recorded_key: &crate::PublicKey, stamp: i64| {
      let body = CleanupRecord::encode_signed_body(recorded, recorded_key, &issuer, stamp).unwrap();
      let signature = issuer_signing.sign(&signature_message(
        crate::identity::cleanup::CLEANUP_RECORD_DOMAIN,
        &body,
      ));
      CleanupRecord::new(
        recorded.clone(),
        recorded_key.clone(),
        issuer.clone(),
        stamp,
        signature,
      )
    };
    let row_key = |kind: u8, of: &NodeId| {
      let mut key = Vec::with_capacity(1 + of.as_str().len());
      key.push(kind);
      key.extend_from_slice(of.as_str().as_bytes());
      key
    };

    let valid = cleanup(&subject, &subject_key, 5_000).encode().unwrap();
    let other_subject = node_at(9_530);
    let rows = vec![
      // No kind prefix at all.
      (Vec::new(), b"no-kind".to_vec()),
      // A prefix outside the closed kind table.
      (vec![0xFF], b"unknown-kind".to_vec()),
      // A leave row whose content does not decode.
      (row_key(1, &subject), vec![0x00]),
      // A cleanup row whose record names another subject.
      (
        row_key(2, &subject),
        cleanup(&other_subject, &key_at(9_531), 5_000)
          .encode()
          .unwrap(),
      ),
      // A leave row whose signature does not verify.
      (
        row_key(1, &subject),
        LeaveRecord::new(
          subject.clone(),
          subject_key.clone(),
          1_000,
          crate::identity::testing::forged_signature(),
        )
        .encode()
        .unwrap(),
      ),
      // The one valid row: it applies and is not refused.
      (row_key(2, &subject), valid),
    ];
    let expected_refused = rows[..5].to_vec();

    let events = Arc::new(crate::node::EventHub::new());
    let (revision_tx, _revision_rx) = tokio::sync::watch::channel(0_u64);
    let revision = crate::node::MemberRevisionSignal::new(revision_tx);
    let sessions: SessionTable = Arc::new(std::sync::Mutex::new(std::collections::BTreeMap::new()));
    let authorization = crate::session::stream::AuthorizationBoundary::default();
    let lane_context = LaneContext {
      identity: &context,
      entropy: &entropy,
      events: &events,
      revision: &revision,
      resource_removal_retention: crate::resource::retention::RESOURCE_REMOVAL_RETENTION,
    };
    let outcome = crate::reconcile::wire::LaneId::Tombstones
      .policy()
      .apply(&lane_context, &rows, None, None, &sessions, &authorization)
      .await
      .unwrap();
    assert_eq!(
      outcome.refused, expected_refused,
      "every decided refusal is reported to the receive boundary"
    );
    // The valid row in the same batch applied: the batch was not aborted.
    assert!(
      known_cleanup_records(store, 64)
        .await
        .unwrap()
        .iter()
        .any(|record| record.subject() == &subject),
      "the valid row in the refused batch still applies"
    );
  }

  /// The tombstone lane's durable install runs OUTSIDE the authorization
  /// section: the section covers only the ledger record and the session
  /// retirement. An install under the section would hold every session
  /// publication (and the local revoke effect) behind an fsync-bound
  /// commit.
  #[tokio::test]
  async fn the_revocation_install_lands_before_the_authorization_section() {
    use crate::identity::{
      revocation::{REVOCATION_RECORD_DOMAIN, RevocationRecord, revoked_subject_key},
      signature::signature_message,
      testing::{ScriptedKeys, SequenceEntropy, fresh_reference, open_context},
    };

    let (_reference, factory) = fresh_reference();
    let keys = ScriptedKeys::full_at(9_960);
    let scripted_entropy = Arc::new(SequenceEntropy::default());
    let entropy: Arc<dyn Entropy> = scripted_entropy.clone();
    let context = Arc::new(
      open_context(&factory, &keys, &scripted_entropy)
        .await
        .unwrap(),
    );
    let store = context.store();

    let subject = node_at(9_961);
    let subject_key = key_at(9_962);
    let issuer = node_at(9_963);
    let issuer_signing = crate::identity::testing::scripted_signing(9_964);
    for (node, key) in [
      (issuer.clone(), key_at(9_964)),
      (subject.clone(), subject_key.clone()),
    ] {
      crate::identity::trust::store::adopt_binding(store, entropy.as_ref(), &node, &key)
        .await
        .unwrap();
    }

    let body = RevocationRecord::encode_signed_body(&subject, &subject_key, &issuer).unwrap();
    let signature = issuer_signing.sign(&signature_message(REVOCATION_RECORD_DOMAIN, &body));
    let revocation = RevocationRecord::new(
      subject.clone(),
      subject_key.clone(),
      issuer.clone(),
      signature,
    );
    let mut key = Vec::with_capacity(1 + subject.as_str().len());
    key.push(3);
    key.extend_from_slice(subject.as_str().as_bytes());
    let rows = vec![(key, revocation.encode().unwrap())];

    let events = Arc::new(crate::node::EventHub::new());
    let (revision_tx, _revision_rx) = tokio::sync::watch::channel(0_u64);
    let revision = crate::node::MemberRevisionSignal::new(revision_tx);
    let sessions: SessionTable = Arc::new(std::sync::Mutex::new(std::collections::BTreeMap::new()));
    let (entry, _frames) = crate::session::stream::test_entry(&crate::api::SystemEntropy);
    sessions.lock().unwrap().insert(subject.clone(), entry);
    let authorization = crate::session::stream::AuthorizationBoundary::default();

    // Hold the boundary the way a finishing handshake does: the apply
    // must still land its durable record, then wait for the section.
    let held = authorization.section().await;
    let apply = tokio::spawn({
      let context = Arc::clone(&context);
      let entropy = Arc::clone(&entropy);
      let events = Arc::clone(&events);
      let revision = revision.clone();
      let sessions = Arc::clone(&sessions);
      let authorization = authorization.clone();
      async move {
        apply_tombstone_rows(
          &TombstoneApply {
            identity: &context,
            entropy: &entropy,
            events: &events,
            revision: &revision,
            sessions: &sessions,
            authorization: &authorization,
          },
          &rows,
          None,
          None,
        )
        .await
      }
    });
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
      while revoked_subject_key(store, &subject)
        .await
        .unwrap()
        .is_none()
      {
        tokio::task::yield_now().await;
      }
    })
    .await
    .expect("the durable revocation lands without the authorization section");
    assert!(
      !apply.is_finished(),
      "the ledger record waits for the section instead of the install holding it"
    );
    assert!(
      !held.contains(&subject),
      "the durable install alone records nothing in the ledger"
    );

    // The section is free again: the ledger record and the retirement
    // run behind it.
    drop(held);
    apply.await.unwrap().unwrap();
    assert!(authorization.section().await.contains(&subject));
    assert!(
      sessions.lock().unwrap().get(&subject).is_none(),
      "the section retires the revoked subject's live session"
    );
  }

  /// The tombstone lane records its revocations in the shared
  /// authorization boundary: a subject whose
  /// remote tombstone landed through sync must be refused at session
  /// publication exactly like a locally revoked one. A fresh install and
  /// an unchanged replay both leave the subject in the ledger (both
  /// leave it durably revoked), and a row skipped for unknown bindings
  /// records nothing.
  #[tokio::test]
  async fn revocation_rows_record_the_shared_authorization_boundary() {
    use crate::identity::{
      revocation::{REVOCATION_RECORD_DOMAIN, RevocationRecord},
      signature::signature_message,
      testing::{ScriptedKeys, SequenceEntropy, fresh_reference, open_context},
    };

    let (_reference, factory) = fresh_reference();
    let keys = ScriptedKeys::full_at(9_950);
    let scripted_entropy = Arc::new(SequenceEntropy::default());
    let entropy: Arc<dyn Entropy> = scripted_entropy.clone();
    let context = Arc::new(
      open_context(&factory, &keys, &scripted_entropy)
        .await
        .unwrap(),
    );
    let store = context.store();

    let subject = node_at(9_951);
    let subject_key = key_at(9_952);
    let stranger = node_at(9_953);
    let stranger_key = key_at(9_954);
    let issuer = node_at(9_955);
    let issuer_signing = crate::identity::testing::scripted_signing(9_956);
    for (node, key) in [
      (issuer.clone(), key_at(9_956)),
      (subject.clone(), subject_key.clone()),
    ] {
      crate::identity::trust::store::adopt_binding(store, entropy.as_ref(), &node, &key)
        .await
        .unwrap();
    }
    // The stranger stays unbound: its row must skip without touching
    // the ledger.

    let revocation = |subject: &NodeId, key: &crate::PublicKey| {
      let body = RevocationRecord::encode_signed_body(subject, key, &issuer).unwrap();
      let signature = issuer_signing.sign(&signature_message(REVOCATION_RECORD_DOMAIN, &body));
      RevocationRecord::new(subject.clone(), key.clone(), issuer.clone(), signature)
    };
    let row = |kind: u8, subject: &NodeId, encoded: Vec<u8>| {
      let mut key = Vec::with_capacity(1 + subject.as_str().len());
      key.push(kind);
      key.extend_from_slice(subject.as_str().as_bytes());
      (key, encoded)
    };
    let events = Arc::new(crate::node::EventHub::new());
    let (revision_tx, _revision_rx) = tokio::sync::watch::channel(0_u64);
    let revision = crate::node::MemberRevisionSignal::new(revision_tx);
    let sessions: SessionTable = Arc::new(std::sync::Mutex::new(std::collections::BTreeMap::new()));
    let authorization = crate::session::stream::AuthorizationBoundary::default();

    let rows = vec![
      row(
        3,
        &subject,
        revocation(&subject, &subject_key).encode().unwrap(),
      ),
      row(
        3,
        &stranger,
        revocation(&stranger, &stranger_key).encode().unwrap(),
      ),
    ];
    apply_tombstone_rows(
      &TombstoneApply {
        identity: &context,
        entropy: &entropy,
        events: &events,
        revision: &revision,
        sessions: &sessions,
        authorization: &authorization,
      },
      &rows,
      None,
      None,
    )
    .await
    .unwrap();
    assert!(
      authorization.section().await.contains(&subject),
      "the landed tombstone must gate session publication for its subject"
    );
    assert!(
      !authorization.section().await.contains(&stranger),
      "a skipped row must not record its subject"
    );

    // An unchanged replay leaves the subject durably revoked: the
    // ledger keeps recording it, mirroring the local revoke effect's
    // fresh-commit-and-replay alike.
    apply_tombstone_rows(
      &TombstoneApply {
        identity: &context,
        entropy: &entropy,
        events: &events,
        revision: &revision,
        sessions: &sessions,
        authorization: &authorization,
      },
      &rows,
      None,
      None,
    )
    .await
    .unwrap();
    assert!(authorization.section().await.contains(&subject));
  }
}
