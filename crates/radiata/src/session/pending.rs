//! The per-session pending-admission map and its one lock discipline.
//!
//! Both data-plane directions register here: the origin pump reserves a
//! one-shot waiter for its open, and a forwarding hop reserves a relay
//! entry whose acknowledgement it carries upstream. The session's read
//! loop resolves one entry per acknowledgement, the hop deadline expires
//! a still-pending relay, and the session teardown drains whatever is
//! left. Every entry has one lifetime: a resolved, withdrawn, expired, or
//! torn-down entry leaves the map exactly once.
//!
//! The map is bounded per session by the session policy's
//! `pending_admissions`: beyond it a reservation fails closed with typed
//! `Overloaded` backpressure and the map never grows without limit.
//! The entry type itself is the routing domain's ([`PendingAck`]): this
//! module owns only the map's ownership rules, so no caller locks the map
//! directly.

use std::{
  collections::{HashMap, HashSet},
  mem,
  sync::{Arc, Mutex, MutexGuard, Weak},
};

use super::stream::{BoundedSender, PreparedFrame};
use crate::{ErrorKind, TraceId, packet::AckOutcome, routing::forward::PendingAck};

/// One session's pending-admission map, shared between the session entry
/// and every pump, hop, and read loop that resolves an entry.
#[derive(Clone)]
pub(crate) struct PendingAdmissions {
  entries: Arc<Mutex<Admissions>>,
  retire: Option<tokio::sync::watch::Sender<()>>,
  /// The concurrent-admission bound (see the module docs).
  bound: usize,
}

/// Identifies the admitting session without retaining waiters or queues.
#[derive(Debug, Default)]
pub(crate) struct AdmissionSource(Weak<Mutex<Admissions>>);

impl AdmissionSource {
  /// A local delivery has no wire acknowledgements, and a session whose
  /// last owner has gone can no longer report a late failure.
  pub(crate) fn can_report(&self) -> bool {
    self.0.strong_count() != 0
  }

  pub(crate) fn matches(&self, acks: &PendingAdmissions) -> bool {
    self.0.ptr_eq(&Arc::downgrade(&acks.entries))
  }
}

#[derive(Default)]
struct Admissions {
  /// A relay waiting for queue capacity owns a slot but cannot yet
  /// receive an ACK or generate a teardown failure upstream.
  live: HashMap<TraceId, Option<PendingAck>>,
  /// Wire ACKs have no generation. Keep only their trace IDs, separately
  /// bounded so losing an ACK never costs a live admission slot.
  retired: HashSet<TraceId>,
  closed: bool,
}

/// Dropping a parked send withdraws only its unpublished reservation.
pub(crate) struct RelayReservation<'a> {
  pending: &'a PendingAdmissions,
  trace_id: &'a TraceId,
  published: bool,
}

impl RelayReservation<'_> {
  /// Commit the frame and its reservation under the forwarding lock.
  /// The session cannot drain between those operations, and even an
  /// immediate ACK must wait for the caller to install the hop.
  pub(crate) fn publish(mut self, upstream: BoundedSender, frame: PreparedFrame<'_>) -> bool {
    let Ok(mut entries) = self.pending.entries.lock() else {
      return false;
    };
    if entries.closed {
      return false;
    }
    let Some(slot @ None) = entries.live.get_mut(self.trace_id) else {
      return false;
    };
    if frame.enqueue().is_err() {
      return false;
    }
    *slot = Some(PendingAck::Relay { upstream });
    self.published = true;
    true
  }
}

impl Drop for RelayReservation<'_> {
  fn drop(&mut self) {
    if !self.published
      && let Ok(mut entries) = self.pending.entries.lock()
    {
      entries.live.remove(self.trace_id);
    }
  }
}

impl PendingAdmissions {
  pub(crate) fn source(&self) -> AdmissionSource {
    AdmissionSource(Arc::downgrade(&self.entries))
  }

  pub(crate) fn new(bound: usize) -> Self {
    Self {
      entries: Arc::default(),
      retire: None,
      bound,
    }
  }

  pub(super) fn for_session(bound: usize, retire: tokio::sync::watch::Sender<()>) -> Self {
    Self {
      retire: Some(retire),
      ..Self::new(bound)
    }
  }

  pub(crate) fn reserve_relay<'a>(
    &'a self, trace_id: &'a TraceId,
  ) -> Result<RelayReservation<'a>, ErrorKind> {
    self.reserve(trace_id, None)?;
    Ok(RelayReservation {
      pending: self,
      trace_id,
      published: false,
    })
  }

  /// Reserves one pending entry for `trace_id`. `Overloaded` is the typed
  /// backpressure at the per-session bound; `Conflict` means the trace
  /// already holds an entry (a duplicate open for one trace is a
  /// protocol violation; the standing waiter stays); `Internal` is the
  /// poisoned map.
  pub(crate) fn try_reserve_admission(
    &self, trace_id: &TraceId, ack: PendingAck,
  ) -> Result<(), ErrorKind> {
    self.reserve(trace_id, Some(ack))
  }

  fn reserve(&self, trace_id: &TraceId, ack: Option<PendingAck>) -> Result<(), ErrorKind> {
    let mut entries = self.entries.lock().map_err(|_| ErrorKind::Internal)?;
    if entries.closed {
      return Err(ErrorKind::StreamInterrupted);
    }
    if entries.live.contains_key(trace_id) || entries.retired.contains(trace_id) {
      return Err(ErrorKind::Conflict);
    }
    if entries.live.len() >= self.bound {
      return Err(ErrorKind::Overloaded);
    }
    entries.live.insert(trace_id.clone(), ack);
    Ok(())
  }

  /// Close under the map lock so even concurrent cancellations can only
  /// withdraw their own waiter. A replacement must not be interrupted.
  pub(crate) fn withdraw(
    &self, trace_id: &TraceId, ack: &mut tokio::sync::oneshot::Receiver<AckOutcome>,
    wire_open: bool,
  ) -> bool {
    let Ok(mut entries) = self.entries.lock() else {
      return false;
    };
    let notify = match entries.live.get(trace_id) {
      Some(Some(PendingAck::Wait { notify, .. })) if !notify.is_closed() => notify,
      // An ACK may already have taken the waiter without the pump having
      // observed admission. The remote consumer still needs an End.
      None => return !entries.retired.contains(trace_id),
      _ => return false,
    };
    ack.close();
    if !notify.is_closed() {
      return false;
    }
    if wire_open {
      self.retire(entries, trace_id);
    } else {
      entries.live.remove(trace_id);
    }
    true
  }

  /// Consume a failed attempt whose wire ACK has arrived. Expiry without
  /// an ACK must retire the trace instead.
  pub(crate) fn resolve_failed_relay(&self, trace_id: &TraceId) -> bool {
    let Ok(mut entries) = self.entries.lock() else {
      return false;
    };
    if matches!(
      entries.live.get(trace_id),
      Some(Some(PendingAck::Relay { .. }))
    ) {
      entries.live.remove(trace_id);
      return true;
    }
    false
  }

  /// The open reached the wire but its hop retired before admission. The
  /// wire ACK carries no generation, so this session cannot reuse the trace
  /// until that ACK is accounted for.
  pub(crate) fn retire_relay(&self, trace_id: &TraceId) -> bool {
    let Ok(entries) = self.entries.lock() else {
      return false;
    };
    if !matches!(
      entries.live.get(trace_id),
      Some(Some(PendingAck::Relay { .. }))
    ) {
      return false;
    }
    self.retire(entries, trace_id);
    true
  }

  fn retire(&self, mut entries: MutexGuard<'_, Admissions>, trace_id: &TraceId) {
    entries.live.remove(trace_id);
    if !entries.closed {
      entries.retired.insert(trace_id.clone());
      if entries.retired.len() >= self.bound {
        // Never evict a trace or guess its ACK lifetime. Only a new
        // session incarnation gives us a fresh wire namespace.
        entries.closed = true;
        drop(entries);
        self.request_retirement();
      }
    }
  }

  /// Signal just this incarnation, even if another session with the
  /// same peer has already replaced it in the live table.
  pub(crate) fn request_retirement(&self) {
    if let Some(retire) = &self.retire {
      let _ = retire.send(());
    }
  }

  /// Retired, unpublished and closed-session ACKs must not fall through
  /// to the origin's terminal route handling.
  pub(crate) fn discard_ack(&self, trace_id: &TraceId) -> bool {
    let Ok(mut entries) = self.entries.lock() else {
      return true;
    };
    entries.closed
      || entries.retired.remove(trace_id)
      || matches!(entries.live.get(trace_id), Some(None))
  }

  /// Takes the entry one acknowledgement resolves, if it is still
  /// pending.
  pub(crate) fn take(&self, trace_id: &TraceId) -> Option<PendingAck> {
    let mut entries = self.entries.lock().ok()?;
    let Some(slot) = entries.live.get(trace_id) else {
      // Source cancellation can race between discard_ack and resolution.
      // This ACK still consumes the retired trace in that ordering.
      entries.retired.remove(trace_id);
      return None;
    };
    slot.as_ref()?;
    entries.live.remove(trace_id).flatten()
  }

  /// Whether the trace's pending entry is a relay: the attribution test a
  /// discovering hop's live attempt must pass.
  pub(crate) fn holds_relay(&self, trace_id: &TraceId) -> bool {
    self
      .entries
      .lock()
      .ok()
      .and_then(|entries| {
        entries
          .live
          .get(trace_id)
          .map(|entry| matches!(entry, Some(PendingAck::Relay { .. })))
      })
      .unwrap_or(false)
  }

  /// The oldest queued local waiter's wall-clock stamp, or `None` when the
  /// map holds no waiter: the liveness policy's owned-work exemption
  /// reads it (a relay-only map is bounded transitively by the sessions
  /// on both ends of the hop).
  pub(crate) fn oldest_wait(&self) -> Option<u64> {
    self.entries.lock().ok().and_then(|entries| {
      entries
        .live
        .values()
        .flatten()
        .filter_map(|entry| match entry {
          PendingAck::Wait { queued_at, .. } => Some(*queued_at),
          PendingAck::Relay { .. } => None,
        })
        .min()
    })
  }

  /// Whether the session has no live admission work.
  pub(crate) fn is_empty(&self) -> bool {
    self
      .entries
      .lock()
      .map(|entries| entries.live.is_empty())
      .unwrap_or(false)
  }

  /// Drains every pending entry (session teardown): the caller fails the
  /// local waiters and relays the forwarded hops upstream.
  pub(crate) fn drain(&self) -> Vec<(TraceId, PendingAck)> {
    match self.entries.lock() {
      Ok(mut entries) => {
        entries.closed = true;
        entries.retired.clear();
        mem::take(&mut entries.live)
          .into_iter()
          .filter_map(|(trace, slot)| slot.map(|ack| (trace, ack)))
          .collect()
      }
      Err(_) => Vec::new(),
    }
  }

  /// Whether two handles name the same session's map: forwarded-hop
  /// attribution requires the exact map the attempt registered in, so a
  /// superseded branch's map never steers the live hop.
  pub(crate) fn is_same_map(&self, other: &Self) -> bool {
    Arc::ptr_eq(&self.entries, &other.entries)
  }

  #[cfg(test)]
  pub(crate) fn contains(&self, trace_id: &TraceId) -> bool {
    self
      .entries
      .lock()
      .map(|entries| entries.live.contains_key(trace_id))
      .unwrap_or(false)
  }
}

#[cfg(test)]
mod tests {
  use super::PendingAdmissions;
  use crate::{
    ErrorKind, TraceId,
    routing::forward::PendingAck,
    session::stream::{BoundedSender, MAX_PENDING_ADMISSIONS, test_queue},
  };

  fn trace(seed: u32) -> TraceId {
    TraceId::parse(&format!("trace-{seed:021}")).unwrap()
  }

  fn relay() -> (PendingAck, BoundedSender) {
    let (upstream, _receiver) = test_queue(4, 1024);
    (
      PendingAck::Relay {
        upstream: upstream.clone(),
      },
      upstream,
    )
  }

  fn reserve_waiter(
    pending: &PendingAdmissions, id: &TraceId,
  ) -> tokio::sync::oneshot::Receiver<crate::packet::AckOutcome> {
    let (notify, ack) = tokio::sync::oneshot::channel();
    pending
      .try_reserve_admission(
        id,
        PendingAck::Wait {
          notify,
          queued_at: 1,
        },
      )
      .unwrap();
    ack
  }

  /// The reservation bound is the typed backpressure, and a duplicate
  /// reservation for one trace is a conflict that leaves the standing
  /// waiter in place.
  #[test]
  fn reserve_enforces_the_bound_and_refuses_duplicates() {
    let pending = PendingAdmissions::new(2);
    let (ack, _keep) = relay();
    pending.try_reserve_admission(&trace(1), ack).unwrap();
    let (ack, _keep) = relay();
    pending.try_reserve_admission(&trace(2), ack).unwrap();

    let (ack, _keep) = relay();
    assert_eq!(
      pending.try_reserve_admission(&trace(3), ack),
      Err(ErrorKind::Overloaded)
    );
    let (ack, _keep) = relay();
    assert_eq!(
      pending.try_reserve_admission(&trace(1), ack),
      Err(ErrorKind::Conflict)
    );

    // A resolved relay frees the slot for the next reservation.
    assert!(pending.resolve_failed_relay(&trace(1)));
    let (ack, _keep) = relay();
    pending.try_reserve_admission(&trace(3), ack).unwrap();
    assert!(pending.contains(&trace(2)) && pending.contains(&trace(3)));
  }

  #[test]
  fn lost_relay_acks_retire_only_the_exhausted_session_incarnation() {
    let (retire, signal) = tokio::sync::watch::channel(());
    let pending = PendingAdmissions::for_session(2, retire);
    let (replace, replacement_signal) = tokio::sync::watch::channel(());
    let replacement = PendingAdmissions::for_session(2, replace);
    for seed in 1..=2 {
      assert!(!signal.has_changed().unwrap());
      let id = trace(seed);
      pending.try_reserve_admission(&id, relay().0).unwrap();
      assert!(pending.retire_relay(&id));
      assert!(pending.is_empty());
    }
    assert!(signal.has_changed().unwrap());
    assert_eq!(
      pending.reserve_relay(&trace(3)).err(),
      Some(ErrorKind::StreamInterrupted)
    );
    assert!(!replacement_signal.has_changed().unwrap());
    let id = trace(1);
    replacement.try_reserve_admission(&id, relay().0).unwrap();
    assert!(pending.discard_ack(&id));
    assert!(replacement.holds_relay(&id));
  }

  #[test]
  fn withdraw_and_failed_ack_remove_exactly_their_own_entry() {
    let pending = PendingAdmissions::new(MAX_PENDING_ADMISSIONS);
    let (ack, _keep) = relay();
    pending.try_reserve_admission(&trace(1), ack).unwrap();
    let (_, mut stale) = tokio::sync::oneshot::channel();
    assert!(!pending.withdraw(&trace(1), &mut stale, true));
    assert!(
      pending.holds_relay(&trace(1)),
      "an origin cannot withdraw a relay"
    );
    assert!(pending.resolve_failed_relay(&trace(1)));
    assert!(!pending.contains(&trace(1)));
    assert!(!pending.resolve_failed_relay(&trace(1)));

    // A failed relay never consumes an origin's admission wait.
    let mut ack_rx = reserve_waiter(&pending, &trace(3));
    assert!(!pending.resolve_failed_relay(&trace(3)));
    assert!(pending.contains(&trace(3)));
    assert!(!pending.holds_relay(&trace(3)));
    assert!(!pending.withdraw(&trace(3), &mut stale, true));
    assert!(pending.contains(&trace(3)));
    assert!(pending.withdraw(&trace(3), &mut ack_rx, false));
    assert!(pending.is_empty());
    assert!(!pending.discard_ack(&trace(3)));
  }

  #[test]
  fn source_and_relay_share_one_retirement_bound() {
    let (retire, signal) = tokio::sync::watch::channel(());
    let pending = PendingAdmissions::for_session(2, retire);
    pending.try_reserve_admission(&trace(1), relay().0).unwrap();
    assert!(pending.retire_relay(&trace(1)));
    assert!(!signal.has_changed().unwrap());
    let mut ack = reserve_waiter(&pending, &trace(2));
    assert!(pending.withdraw(&trace(2), &mut ack, true));
    assert!(pending.is_empty());
    assert!(signal.has_changed().unwrap());
    assert_eq!(
      pending.reserve_relay(&trace(3)).err(),
      Some(ErrorKind::StreamInterrupted)
    );
  }

  #[test]
  fn ack_racing_source_withdrawal_never_leaves_a_retired_trace() {
    let pending = PendingAdmissions::new(2);
    let id = trace(1);
    for ack_first in [true, false] {
      let mut ack = reserve_waiter(&pending, &id);
      assert!(!pending.discard_ack(&id));
      if ack_first {
        assert!(pending.take(&id).is_some());
        assert!(pending.withdraw(&id, &mut ack, true));
      } else {
        assert!(pending.withdraw(&id, &mut ack, true));
        assert!(pending.take(&id).is_none());
      }
      assert!(pending.reserve_relay(&id).is_ok());
    }
  }

  /// Resolution takes one entry exactly once, and the teardown drain
  /// leaves the map empty: the two terminal paths never double-resolve an
  /// entry.
  #[test]
  fn resolution_and_drain_take_each_entry_once() {
    let pending = PendingAdmissions::new(MAX_PENDING_ADMISSIONS);
    let (ack, _keep) = relay();
    pending.try_reserve_admission(&trace(1), ack).unwrap();
    assert!(pending.take(&trace(1)).is_some());
    assert!(pending.take(&trace(1)).is_none());

    let (ack, _keep) = relay();
    pending.try_reserve_admission(&trace(2), ack).unwrap();
    let (ack, _keep) = relay();
    pending.try_reserve_admission(&trace(3), ack).unwrap();
    let drained = pending.drain();
    assert_eq!(drained.len(), 2);
    assert!(pending.is_empty());
    assert!(pending.drain().is_empty());
  }
}
