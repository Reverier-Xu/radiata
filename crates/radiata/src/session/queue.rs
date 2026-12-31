//! The bounded outbound session queue: the writer-side frame channel
//! with atomically enforced message-count and encoded-byte bounds.
//! Admission and reservation are one critical section, a rejected frame
//! is never partially enqueued, and the receiving half releases each
//! reservation as a frame drains.

use std::sync::{
  Arc, Mutex,
  atomic::{AtomicUsize, Ordering},
};

use tokio::sync::mpsc;
use tracing::warn;

use super::liveness::SessionRtt;
use crate::{Error, NodeId, Result, protocol::wire::PacketKind};

/// One framed outbound session message.
pub(crate) struct SessionFrame {
  pub(crate) kind: PacketKind,
  pub(crate) body: Vec<u8>,
}

impl SessionFrame {
  pub(crate) const fn new(kind: PacketKind, body: Vec<u8>) -> Self {
    Self { kind, body }
  }

  fn queued_bytes(&self) -> usize {
    Self::encoded_bytes(self.body.len())
  }

  pub(super) fn encoded_bytes(body_len: usize) -> usize {
    FRAME_OVERHEAD.saturating_add(body_len)
  }
}

/// The shared admission state of one outbound session queue: the count of
/// queued frames and their summed encoded bytes. Both bounds are checked
/// atomically (under `admit`) before enqueue, and a rejected frame is never
/// partially enqueued.
#[derive(Debug, Default)]
pub(super) struct QueueState {
  // Bound once at session registration. Synthetic queues have no peer.
  endpoints: Option<(NodeId, NodeId)>,
  // Shared by the writer, reader and table entry for this incarnation only.
  rtt: SessionRtt,
  count: AtomicUsize,
  bytes: AtomicUsize,
  admit: Mutex<()>,
  /// Signalled after a drain or an uncommitted reservation's rollback.
  released: tokio::sync::Notify,
  /// Soak diagnostic: admissions granted and removals (drains
  /// plus error-path releases). reserved - removed = frames sitting in
  /// the channel.
  audit_reserved: AtomicUsize,
  audit_removed: AtomicUsize,
}

impl QueueState {
  fn release(&self, bytes: usize) {
    self.count.fetch_sub(1, Ordering::Relaxed);
    self.bytes.fetch_sub(bytes, Ordering::Relaxed);
    self.audit_removed.fetch_add(1, Ordering::Relaxed);
    // The oldest waiter may need more bytes than were just released.
    self.released.notify_waiters();
  }
}

/// The admission overhead of one queued frame beyond its body bytes.
const FRAME_OVERHEAD: usize = 16;

/// A held admission reservation: releases the queue accounting on drop
/// unless [`Self::commit`] transfers it to the channel, so a send
/// future cancelled mid-flight (the hop deadline dropping a parked
/// open) can never strand count or byte accounting. Private to this
/// module by construction: every admission path goes through
/// [`BoundedSender`].
struct Reservation {
  state: Arc<QueueState>,
  /// The held accounting payload until committed: `None` disarms the
  /// drop-time release while the owned state clone still drops, so a
  /// commit can never strand a strong reference to the queue state.
  held: Option<usize>,
}

impl Reservation {
  /// The reservation transfers to the channel: disarms the drop-time
  /// release (the receiving half releases the accounting when the frame
  /// drains) while the owned `Arc<QueueState>` clone drops normally: the
  /// reservation is disarmed, never forgotten, so every commit returns
  /// its strong reference.
  fn commit(mut self) {
    self.held = None;
  }
}

impl Drop for Reservation {
  fn drop(&mut self) {
    if let Some(bytes) = self.held.take() {
      self.state.release(bytes);
    }
  }
}

/// An accounted frame that is not yet visible to the writer. Every
/// sender charges the same count before enqueue, and the receiver only
/// returns it after dequeue. A reservation thus guarantees a channel
/// slot, but the receiver can still close before publication.
pub(crate) struct PreparedFrame<'a> {
  channel: &'a mpsc::Sender<SessionFrame>,
  frame: SessionFrame,
  reserved: Reservation,
}

impl PreparedFrame<'_> {
  pub(crate) fn enqueue(self) -> Result<()> {
    self
      .channel
      .try_send(self.frame)
      .map_err(|error| match error {
        mpsc::error::TrySendError::Closed(_) => Error::shutting_down("session queue"),
        mpsc::error::TrySendError::Full(_) => Error::internal("session queue reservation"),
      })?;
    self.reserved.commit();
    Ok(())
  }
}

/// A bounded outbound frame sender. `send` atomically checks message count
/// and summed encoded bytes against the caller-selected limits, distinguishing
/// oversized frames from temporary saturation without partial enqueue.
#[derive(Clone)]
pub(crate) struct BoundedSender {
  inner: mpsc::Sender<SessionFrame>,
  state: Arc<QueueState>,
  max_count: usize,
  max_bytes: usize,
}

impl BoundedSender {
  /// The single construction site for a bounded queue pair: both halves
  /// share one fresh admission state, and the count and byte bounds are
  /// fixed at construction. Field access stays private to this module so
  /// no caller can bypass the atomic admission invariants.
  pub(crate) fn channel(
    max_count: usize, max_bytes: usize, endpoints: Option<(NodeId, NodeId)>,
  ) -> (BoundedSender, BoundedReceiver) {
    let (inner, receiver_inner) = mpsc::channel(max_count);
    let state = Arc::new(QueueState {
      endpoints,
      ..QueueState::default()
    });
    (
      BoundedSender {
        inner,
        state: Arc::clone(&state),
        max_count,
        max_bytes,
      },
      BoundedReceiver {
        inner: receiver_inner,
        state,
      },
    )
  }

  /// Resolves even if this queue's writer exited before the wait began.
  pub(super) async fn closed(&self) {
    self.inner.closed().await;
  }

  /// The current queued frame count (runtime status view).
  pub(crate) fn queued_messages(&self) -> usize {
    self.state.count.load(Ordering::Relaxed)
  }

  /// The current queued frame bytes (runtime status view).
  pub(crate) fn queued_bytes(&self) -> u64 {
    u64::try_from(self.state.bytes.load(Ordering::Relaxed)).unwrap_or(u64::MAX)
  }

  /// The reservation audit delta: reserved minus removed. Zero means
  /// every admission was matched by a drain or release; positive means
  /// frames are sitting in the channel (soak diagnostic).
  pub(crate) fn audit_delta(&self) -> usize {
    self
      .state
      .audit_reserved
      .load(Ordering::Relaxed)
      .saturating_sub(self.state.audit_removed.load(Ordering::Relaxed))
  }

  /// Test-only weak handle on the shared queue state, so leak
  /// regression tests observe the last strong reference dropping.
  #[cfg(test)]
  fn state_weak(&self) -> std::sync::Weak<QueueState> {
    Arc::downgrade(&self.state)
  }

  pub(super) fn rtt(&self) -> &SessionRtt {
    &self.state.rtt
  }

  pub(crate) fn endpoints(&self) -> Option<&(NodeId, NodeId)> {
    self.state.endpoints.as_ref()
  }

  /// The non-blocking variant used for best-effort control frames (relay
  /// acknowledgements): saturation drops the frame.
  pub(crate) fn try_send(&self, frame: SessionFrame) -> bool {
    if let Ok(Some(reserved)) = self.reserve(&frame)
      && self.inner.try_send(frame).is_ok()
    {
      reserved.commit();
      true
    } else {
      false
    }
  }

  /// The admission check and reservation are one atomic critical section:
  /// concurrent senders cannot both pass the count/byte check and exceed
  /// the budget (the check-then-act is synchronous, no await inside).
  /// `Ok(None)` means saturated; an error means poisoned state.
  fn reserve(&self, frame: &SessionFrame) -> Result<Option<Reservation>> {
    let bytes = frame.queued_bytes();
    // Background gossip must never take the last ACK slot. Apply the
    // lower watermark atomically with normal traffic, not as a precheck.
    let (max_count, max_bytes) = if frame.kind == PacketKind::Topology {
      (self.max_count / 2, self.max_bytes / 2)
    } else {
      (self.max_count, self.max_bytes)
    };
    match self.state.admit.lock() {
      Ok(_guard) => {
        let count = self.state.count.load(Ordering::Relaxed);
        let queued_bytes = self.state.bytes.load(Ordering::Relaxed);
        if count >= max_count || queued_bytes.saturating_add(bytes) > max_bytes {
          Ok(None)
        } else {
          self.state.count.fetch_add(1, Ordering::Relaxed);
          self.state.bytes.fetch_add(bytes, Ordering::Relaxed);
          self.state.audit_reserved.fetch_add(1, Ordering::Relaxed);
          Ok(Some(Reservation {
            state: Arc::clone(&self.state),
            held: Some(bytes),
          }))
        }
      }
      Err(_) => Err(Error::internal("session queue")),
    }
  }

  /// The forwarding variant: waits for downstream capacity, so a slow
  /// destination stops the relay's reads until it progresses. Order is
  /// preserved by the FIFO queue.
  /// Waiters retry admission on any reservation release and stop on
  /// receiver closure, even if all reservations are still unpublished.
  /// A frame whose encoded size alone exceeds the byte bound can never be
  /// admitted, so it is rejected immediately with the dedicated
  /// frame-too-large kind: a permanent rejection, never backpressure.
  /// Waiting on a release cannot help such a frame. The waiting itself
  /// is cancellation-safe: a dropped future releases any reservation it
  /// held, so a cancelled park leaves the accounting intact.
  pub(crate) async fn send_waiting(&self, frame: SessionFrame) -> Result<()> {
    // The fast path enqueues with try_send. Like Sender::send, yield
    // to cancellation even when every reservation is immediately ready.
    tokio::task::coop::cooperative(self.prepare_send(frame))
      .await?
      .enqueue()
  }

  fn check_frame_size(&self, frame: &SessionFrame) -> Result<()> {
    let bytes = frame.queued_bytes();
    if bytes > self.max_bytes {
      warn!(kind = ?frame.kind, bytes, "oversized frame exceeds session queue byte bound");
      return Err(Error::frame_too_large("session queue"));
    }
    Ok(())
  }

  /// Reserve both queue budgets and the channel slot before exposing a
  /// frame. A forwarding hop can now publish its ACK owner and enqueue
  /// synchronously; dropping the unsent frame returns every reservation.
  pub(crate) async fn prepare_send(&self, frame: SessionFrame) -> Result<PreparedFrame<'_>> {
    self.check_frame_size(&frame)?;
    while !self.inner.is_closed() {
      // A Notified created before the check observes notify_waiters even
      // if the release races with our first poll after failed admission.
      let released = self.state.released.notified();
      if let Some(reserved) = self.reserve(&frame)? {
        return Ok(PreparedFrame {
          channel: &self.inner,
          frame,
          reserved,
        });
      }
      tokio::select! {
        _ = released => {}
        _ = self.closed() => break,
      }
    }
    Err(Error::shutting_down("session queue"))
  }

  /// Reject saturation immediately; only await enqueue after admission.
  pub(crate) async fn send(&self, frame: SessionFrame) -> Result<()> {
    self.check_frame_size(&frame)?;
    let Some(reserved) = self.reserve(&frame)? else {
      return Err(Error::overloaded("session queue"));
    };
    self
      .inner
      .send(frame)
      .await
      .map_err(|_| Error::shutting_down("session queue"))?;
    reserved.commit();
    Ok(())
  }
}

/// The receiving half that releases queue reservations as frames drain.
pub(crate) struct BoundedReceiver {
  inner: mpsc::Receiver<SessionFrame>,
  state: Arc<QueueState>,
}

impl BoundedReceiver {
  pub(super) fn rtt(&self) -> &SessionRtt {
    &self.state.rtt
  }

  pub(crate) async fn recv(&mut self) -> Option<SessionFrame> {
    let frame = self.inner.recv().await?;
    self.state.release(frame.queued_bytes());
    Some(frame)
  }
}

impl Drop for BoundedReceiver {
  /// Frames still queued when the receiver goes away release their
  /// reservations exactly like a drain: the accounting must not outlive
  /// the channel, so a later send reports the closed queue
  /// (`ShuttingDown`) and never permanent saturation (`Overloaded`).
  /// Idempotent: a receiver the caller already drained finds nothing
  /// left and subtracts nothing.
  fn drop(&mut self) {
    self.inner.close();
    while let Ok(frame) = self.inner.try_recv() {
      self.state.release(frame.queued_bytes());
    }
  }
}

#[cfg(test)]
pub(crate) fn test_queue(max_count: usize, max_bytes: usize) -> (BoundedSender, BoundedReceiver) {
  BoundedSender::channel(max_count, max_bytes, None)
}

#[cfg(test)]
mod queue_tests {
  use std::time::Duration;

  use futures_util::FutureExt;

  use super::{FRAME_OVERHEAD, SessionFrame, test_queue as queue};
  use crate::{ErrorKind, TraceId, packet::wire::AckStatus, protocol::wire::PacketKind};

  fn frame(bytes: usize) -> SessionFrame {
    SessionFrame {
      kind: PacketKind::Chunk,
      body: vec![0_u8; bytes],
    }
  }

  #[tokio::test(start_paused = true)]
  async fn a_drain_wakes_a_fitting_ack_behind_a_larger_waiter() {
    use crate::packet::wire::{AckFrame, encode_ack};

    let ack = encode_ack(&AckFrame {
      trace_id: TraceId::parse("trace-000000000000000000001").unwrap(),
      status: AckStatus::Overloaded,
      admitted_at_millis: 1_000,
    })
    .unwrap();
    assert!(ack.len() <= 128);
    let (sender, mut receiver) = queue(2, 2 * FRAME_OVERHEAD + 128 + 512);
    assert!(sender.try_send(frame(128)));
    assert!(sender.try_send(frame(512)));
    let mut large = Box::pin(sender.send_waiting(frame(400)));
    let mut small = Box::pin(sender.send_waiting(SessionFrame::new(PacketKind::Ack, ack)));
    assert!(large.as_mut().now_or_never().is_none());
    assert!(small.as_mut().now_or_never().is_none());

    // One slot opens, but only the ACK fits the released byte budget.
    receiver.recv().await.unwrap();
    assert!(large.as_mut().now_or_never().is_none());
    assert!(matches!(small.now_or_never(), Some(Ok(()))));
    drop(large);
    assert_eq!(receiver.recv().await.unwrap().body.len(), 512);
    assert_eq!(receiver.recv().await.unwrap().kind, PacketKind::Ack);
    assert_eq!(sender.audit_delta(), 0);
  }

  #[tokio::test(start_paused = true)]
  async fn rolling_back_a_prepared_frame_wakes_waiters_even_if_one_cancels() {
    let (sender, mut receiver) = queue(1, 1_000);
    let prepared = sender.prepare_send(frame(10)).await.unwrap();
    let mut cancelled = Box::pin(sender.send_waiting(frame(20)));
    let mut waiting = Box::pin(sender.send_waiting(frame(30)));
    assert!(cancelled.as_mut().now_or_never().is_none());
    assert!(waiting.as_mut().now_or_never().is_none());

    drop(prepared);
    drop(cancelled);
    assert!(matches!(waiting.now_or_never(), Some(Ok(()))));
    assert_eq!(sender.audit_delta(), 1);
    assert_eq!(receiver.recv().await.unwrap().body.len(), 30);
    assert_eq!(sender.audit_delta(), 0);
    assert_eq!(sender.queued_bytes(), 0);
  }

  #[tokio::test(start_paused = true)]
  async fn closing_without_a_drain_wakes_a_waiter_behind_a_prepared_frame() {
    let (sender, receiver) = queue(1, 1_000);
    let prepared = sender.prepare_send(frame(10)).await.unwrap();
    let mut waiting = Box::pin(sender.send_waiting(frame(10)));
    assert!(waiting.as_mut().now_or_never().is_none());

    drop(receiver);
    assert!(matches!(
      waiting.now_or_never(),
      Some(Err(error)) if error.kind() == ErrorKind::ShuttingDown
    ));
    assert_eq!(sender.audit_delta(), 1);
    drop(prepared);
    assert!(matches!(
      sender.prepare_send(frame(10)).await,
      Err(error) if error.kind() == ErrorKind::ShuttingDown
    ));
    assert_eq!(sender.audit_delta(), 0);
    assert_eq!(sender.queued_bytes(), 0);
  }

  #[tokio::test]
  async fn topology_leaves_room_for_admission_control() {
    let (sender, _receiver) = queue(2, 256);
    let update = || SessionFrame::new(PacketKind::Topology, vec![0; 64]);
    assert!(sender.try_send(update()));
    assert!(!sender.try_send(update()));
    assert!(sender.try_send(SessionFrame::new(PacketKind::Ack, vec![0; 64])));
    let (sender, _receiver) = queue(1, 256);
    assert!(!sender.try_send(update()));
    let (sender, _receiver) = queue(10, 128);
    assert!(!sender.try_send(update()));
  }

  #[tokio::test]
  async fn send_status_drops_on_saturation_without_waiting_for_a_drain() {
    let (sender, mut receiver) = queue(1, 1_000);
    let trace = TraceId::parse("trace-000000000000000000001").unwrap();
    sender.send(frame(10)).await.unwrap();
    sender.try_send_status(&trace, AckStatus::Failed);
    assert_eq!(receiver.recv().await.unwrap().kind, PacketKind::Chunk);
    assert_eq!(sender.audit_delta(), 0);
    assert_eq!(sender.queued_bytes(), 0);

    sender.try_send_status(&trace, AckStatus::Failed);
    assert_eq!(sender.queued_messages(), 1);
    assert_eq!(receiver.recv().await.unwrap().kind, PacketKind::Ack);
  }

  #[tokio::test]
  async fn a_prepared_frame_is_invisible_and_rolls_back_if_the_writer_closes() {
    let (sender, mut receiver) = queue(1, 1_000);
    let prepared = sender.prepare_send(frame(10)).await.unwrap();
    assert!(receiver.recv().now_or_never().is_none());
    assert_eq!(sender.audit_delta(), 1);
    drop(receiver);
    assert_eq!(
      prepared.enqueue().unwrap_err().kind(),
      ErrorKind::ShuttingDown
    );
    assert_eq!(sender.audit_delta(), 0);
    assert_eq!(sender.queued_bytes(), 0);
  }

  /// Count and byte bounds are checked atomically and a rejected frame is
  /// never partially enqueued.
  #[tokio::test]
  async fn bounded_queue_rejects_at_either_boundary_without_partial_enqueue() {
    let (sender, mut receiver) = queue(2, 1_000);

    // Two frames fit the count bound.
    sender.send(frame(10)).await.unwrap();
    sender.send(frame(20)).await.unwrap();
    // Third exceeds the count bound.
    let error = sender.send(frame(5)).await.unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Overloaded);
    assert_eq!(error.context(), "session queue");

    // Drain one; the queue admits again at the count boundary.
    let _ = receiver.recv().await.unwrap();
    sender.send(frame(5)).await.unwrap();

    // A full byte budget is temporary only if the frame fits by itself.
    let (byte_sender, mut byte_receiver) = queue(16, FRAME_OVERHEAD + 32);
    byte_sender.send(frame(32)).await.unwrap();
    let error = byte_sender.send(frame(1)).await.unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Overloaded);
    let error = byte_sender.send(frame(33)).await.unwrap_err();
    assert_eq!(error.kind(), ErrorKind::FrameTooLarge);
    assert_eq!(byte_receiver.recv().await.unwrap().body.len(), 32);
    assert!(byte_receiver.recv().now_or_never().is_none());
    assert_eq!(byte_sender.audit_delta(), 0);
  }

  /// The permanent rejection is distinguishable from retryable
  /// backpressure at the origin: a frame that fits waits out a saturated
  /// queue and lands as soon as the receiver drains, while the oversized
  /// frame fails closed with the frame-too-large kind from the same
  /// saturated state: the two conditions never share a kind.
  #[tokio::test(start_paused = true)]
  async fn permanent_oversize_is_distinguishable_from_temporary_saturation() {
    let (sender, mut receiver) = queue(1, 1_000);
    // Temporary saturation: the only slot fills, the next waiting send
    // parks.
    sender.send(frame(10)).await.unwrap();
    let mut waiting = Box::pin(sender.send_waiting(frame(10)));
    for _ in 0..20 {
      if waiting.as_mut().now_or_never().is_some() {
        panic!("the waiting send ignored downstream backpressure");
      }
      tokio::time::sleep(Duration::from_millis(10)).await;
    }
    // Draining admits the parked frame: backpressure was retryable.
    let _ = receiver.recv().await.unwrap();
    waiting.await.unwrap();
    assert_eq!(sender.audit_delta(), 1);

    // The permanent case fails closed from the same saturated state
    // (the one admitted frame still occupies the only slot).
    let error = sender.send_waiting(frame(2_000)).await.unwrap_err();
    assert_eq!(error.kind(), ErrorKind::FrameTooLarge);
    assert_eq!(error.context(), "session queue");
    assert_eq!(
      sender.audit_delta(),
      1,
      "the rejected frame reserved nothing"
    );
  }

  /// Dropping the receiver with frames still queued releases their
  /// reservations: the accounting must not outlive the channel, so a
  /// send after the receiver goes away still reports the closed queue.
  #[tokio::test]
  async fn dropping_a_receiver_with_queued_frames_releases_their_reservations() {
    let (sender, receiver) = queue(1, 1_000);
    sender.send(frame(10)).await.unwrap();
    assert_eq!(sender.queued_messages(), 1);
    drop(receiver);

    assert_eq!(sender.queued_messages(), 0, "the drain released the count");
    assert_eq!(sender.queued_bytes(), 0, "the drain released the bytes");
    assert_eq!(sender.audit_delta(), 0, "the drain released the audit");
    // A closed queue reports the shutdown, never saturation: the send
    // fails typed even though the drained reservations left the queue
    // counter-freely empty.
    let error = sender.send(frame(10)).await.unwrap_err();
    assert_eq!(error.kind(), ErrorKind::ShuttingDown);
    assert_eq!(error.context(), "session queue");
  }

  /// A cancelled waiting send leaves no reservation behind: the hop
  /// deadline drops parked opens mid-wait, so the accounting must return
  /// to exactly the queued frames and the queue must keep admitting.
  #[tokio::test(start_paused = true)]
  async fn a_cancelled_waiting_send_leaves_no_reservation_behind() {
    let (sender, mut receiver) = queue(1, 1_000);
    sender.send(frame(10)).await.unwrap();
    let mut parked = Box::pin(sender.send_waiting(frame(10)));
    for _ in 0..20 {
      if parked.as_mut().now_or_never().is_some() {
        panic!("the waiting send ignored downstream backpressure");
      }
      tokio::time::sleep(Duration::from_millis(10)).await;
    }
    drop(parked);
    // Only the one queued frame is accounted; the cancelled park kept
    // nothing.
    assert_eq!(sender.audit_delta(), 1);
    // Draining frees the slot and a fresh send still admits.
    let _ = receiver.recv().await.unwrap();
    sender.send(frame(10)).await.unwrap();
    assert_eq!(sender.audit_delta(), 1);
  }

  /// Every committed reservation transfers its accounting to the
  /// channel and returns its own strong reference: after the receiver
  /// drains and both halves drop, no committed clone may keep the
  /// shared `QueueState` allocation alive (leak regression: a commit
  /// disarms the drop-time release and forgets nothing).
  #[tokio::test]
  async fn committed_reservations_do_not_leak_the_shared_queue_state() {
    let (sender, mut receiver) = queue(2, 1_000);
    let weak = sender.state_weak();
    for _ in 0..4 {
      sender.send(frame(10)).await.unwrap();
      let _ = receiver.recv().await.unwrap();
    }
    assert_eq!(sender.audit_delta(), 0, "every drain matched its admission");
    drop(sender);
    drop(receiver);
    assert!(
      weak.upgrade().is_none(),
      "committed reservations must not keep the queue state alive"
    );
  }
}
