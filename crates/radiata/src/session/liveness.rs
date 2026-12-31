//! The session liveness policy: idle and keepalive deadlines evaluated
//! against the injected wall clock, with owned in-flight admissions
//! holding the session open up to their own deadline.

use std::{
  future,
  sync::{
    Arc, Mutex,
    atomic::{AtomicU64, Ordering},
  },
  time::Duration,
};

use tokio::{sync::watch, time::Instant};

use super::{pending::PendingAdmissions, stream::clock_seconds};
use crate::time::WallClock;

/// Heartbeats carry no nonce. Time the first pong against one outstanding
/// send, without changing the liveness cadence. A late or unsolicited pong
/// during that window is indistinguishable from a reply, and the measured
/// interval includes transport flushing and reader scheduling.
#[derive(Debug, Default)]
pub(super) struct SessionRtt(Mutex<RttState>);

#[derive(Debug, Default)]
struct RttState {
  sent: Option<Instant>,
  estimate: Option<(Instant, Duration)>,
}

// Bound an unanswered measurement separately from the liveness deadline.
const PROBE_TTL: Duration = Duration::from_secs(5);
// Three default keepalive intervals without a sample discard the EWMA.
const ESTIMATE_TTL: Duration = Duration::from_secs(60);

impl RttState {
  fn fresh_estimate(&self, now: Instant) -> Option<Duration> {
    self
      .estimate
      .filter(|(at, _)| now.duration_since(*at) < ESTIMATE_TTL)
      .map(|(_, rtt)| rtt)
  }
}

impl SessionRtt {
  pub(super) fn on_ping(&self) {
    if let Ok(mut state) = self.0.lock() {
      let now = Instant::now();
      if state
        .sent
        .is_none_or(|sent| now.duration_since(sent) >= PROBE_TTL)
      {
        state.sent = Some(now);
      }
    }
  }

  pub(super) fn on_pong(&self) {
    if let Ok(mut state) = self.0.lock()
      && let Some(sent) = state.sent.take()
    {
      let now = Instant::now();
      let sample = now.duration_since(sent);
      if sample < PROBE_TTL {
        let smoothed = match state.fresh_estimate(now) {
          Some(previous) => (previous * 3 + sample) / 4,
          None => sample,
        };
        state.estimate = Some((now, smoothed));
      }
    }
  }

  pub(super) fn link_cost(&self) -> u16 {
    use crate::routing::graph::HOP_COST;
    const MAX_COST: u16 = 1_000;
    let Some(rtt) = self
      .0
      .lock()
      .ok()
      .and_then(|state| state.fresh_estimate(Instant::now()))
    else {
      return HOP_COST;
    };
    // Round the EWMA to 5 ms bands so small jitter rarely changes a route.
    let band_ms = (rtt.as_micros() + 2_500) / 5_000 * 5;
    HOP_COST + band_ms.min(u128::from(MAX_COST - HOP_COST)) as u16
  }
}

/// A completed write is traffic for idleness, but only received traffic
/// can answer an outstanding keepalive. Merely queuing a frame does neither.
pub(super) struct Activity {
  pub(super) received: AtomicU64,
  pub(super) sent: AtomicU64,
}

impl Activity {
  pub(super) fn new(now: u64) -> Self {
    Self {
      received: AtomicU64::new(now),
      sent: AtomicU64::new(now),
    }
  }
}

/// Enforces the session liveness policy on host wall time:
/// a session with no authenticated traffic or owned in-flight work for the
/// idle deadline closes; a peer that leaves the earliest outstanding
/// keepalive probe unanswered for the keepalive deadline closes. The
/// keepalive cadence is a bound `sched` schedule: a ping is due at each
/// scheduled wall-clock instant. Wall-clock rollback or freeze delays
/// both deadlines and a forward jump makes them immediately due.
pub(super) async fn liveness_observer(
  activity: &Activity, pending_acks: &PendingAdmissions, clock: Arc<dyn WallClock>,
  idle_timeout: Duration, keepalive_schedule: Option<Arc<sched::BoundSchedule>>,
  keepalive_timeout: Duration, ping_tx: &watch::Sender<()>,
) {
  if idle_timeout.is_zero() && keepalive_schedule.is_none() {
    // No liveness policy configured; never resolves.
    future::pending::<()>().await;
    return;
  }
  let tick = if idle_timeout.is_zero() {
    Duration::from_secs(1)
  } else {
    idle_timeout.min(Duration::from_secs(1))
  }
  .max(Duration::from_millis(10));
  // The next scheduled ping instant, in UNIX seconds. A schedule that
  // never fires again leaves this `None`: only the idle deadline can
  // close the session.
  let mut next_ping = keepalive_schedule
    .as_ref()
    .and_then(|schedule| schedule.next_after(timestamp_at(clock_seconds(clock.as_ref()))))
    .map(|zoned| timestamp_seconds(zoned.timestamp()));
  // Stamp of the earliest keepalive ping still awaiting a result. It must
  // stay separate from the send cadence: keying the deadline on the last
  // send could never leave a gap of `keepalive_timeout` between
  // consecutive stamps (the send branch runs at each scheduled instant).
  let mut probe_since: Option<u64> = None;
  loop {
    tokio::time::sleep(tick).await;
    let now = clock_seconds(clock.as_ref());
    let last_received = activity.received.load(Ordering::Relaxed);
    let last = last_received.max(activity.sent.load(Ordering::Relaxed));
    // Owned in-flight work holds the session open, but the hold-off is
    // itself deadline-bounded: once the oldest waiting admission has been
    // outstanding for a full idle deadline, a silent peer stops
    // exempting the session from the idle close (which then fails every
    // pending admission explicitly with StreamInterrupted).
    let holds_session = if pending_acks.is_empty() {
      false
    } else {
      match pending_acks.oldest_wait() {
        Some(oldest) => now.saturating_sub(oldest) < idle_timeout.as_secs(),
        // Pure forwarding hops are bounded transitively by the liveness
        // policies of the sessions on both ends of the relay.
        None => true,
      }
    };
    // Idle close only when no owned in-flight work remains (or it went stale).
    if !idle_timeout.is_zero()
      && !holds_session
      && now.saturating_sub(last) >= idle_timeout.as_secs()
    {
      return;
    }
    // A pong or any traffic at or after the probe stamp answered it: the
    // deadline fully resets, and the next ping opens a fresh probe.
    if probe_since.is_some_and(|sent| last_received >= sent) {
      probe_since = None;
    }
    if probe_since.is_some_and(|sent| now.saturating_sub(sent) >= keepalive_timeout.as_secs()) {
      // The peer left the outstanding probe unanswered (no pong or traffic
      // at or after its ping) for the full keepalive deadline; close even
      // though pings keep being sent.
      return;
    }
    if next_ping.is_some_and(|due| now >= due) {
      next_ping = keepalive_schedule
        .as_ref()
        .and_then(|schedule| schedule.next_after(timestamp_at(now)))
        .map(|zoned| timestamp_seconds(zoned.timestamp()));
      // Only the first ping of an unanswered run opens a probe; later
      // pings keep the deadline anchored to that run's earliest stamp.
      probe_since.get_or_insert(now);
      let _ = ping_tx.send(());
    }
  }
}

/// The `sched` instant for one UNIX-second reading; the conversion
/// saturates at the epoch for pre-epoch readings.
fn timestamp_at(seconds: u64) -> sched::Timestamp {
  sched::Timestamp::from_second(i64::try_from(seconds).unwrap_or(i64::MAX))
    .unwrap_or(sched::Timestamp::UNIX_EPOCH)
}

/// The UNIX-second reading of a `sched` instant, saturating at the epoch.
fn timestamp_seconds(at: sched::Timestamp) -> u64 {
  u64::try_from(at.as_second()).unwrap_or(0)
}

#[cfg(test)]
mod rtt_tests {
  use super::{Duration, ESTIMATE_TTL, PROBE_TTL, SessionRtt};
  use crate::{api::SystemEntropy, session::stream::test_entry};

  #[tokio::test(start_paused = true)]
  async fn one_ping_stamp_per_incarnation_and_only_one_pong_per_sample() {
    let (entry, writer) = test_entry(&SystemEntropy);
    let reader = entry.frames.clone();
    reader.rtt().on_pong();
    assert_eq!(entry.link_cost(), 10);
    writer.rtt().on_ping();
    tokio::time::advance(Duration::from_millis(30)).await;
    writer.rtt().on_ping();
    tokio::time::advance(Duration::from_millis(10)).await;
    reader.rtt().on_pong();
    assert_eq!(entry.link_cost(), 50);
    tokio::time::advance(Duration::from_millis(60)).await;
    reader.rtt().on_pong();
    assert_eq!(entry.link_cost(), 50);
    assert_eq!(test_entry(&SystemEntropy).0.link_cost(), 10);
  }

  #[tokio::test(start_paused = true)]
  async fn link_cost_smooths_buckets_caps_and_forgets_stale_samples() {
    let rtt = SessionRtt::default();
    for (millis, cost) in [(20, 30), (60, 40), (34, 40)] {
      rtt.on_ping();
      tokio::time::advance(Duration::from_millis(millis)).await;
      rtt.on_pong();
      assert_eq!(rtt.link_cost(), cost);
    }
    tokio::time::advance(ESTIMATE_TTL).await;
    assert_eq!(rtt.link_cost(), 10);
    rtt.on_ping();
    tokio::time::advance(PROBE_TTL).await;
    rtt.on_pong();
    assert_eq!(rtt.link_cost(), 10);
    rtt.on_ping();
    tokio::time::advance(PROBE_TTL).await;
    rtt.on_ping();
    tokio::time::advance(Duration::from_secs(1)).await;
    rtt.on_pong();
    assert_eq!(rtt.link_cost(), 1_000);
  }
}

#[cfg(test)]
mod liveness_tests {
  use std::{
    sync::{Arc, atomic::Ordering},
    time::{Duration, UNIX_EPOCH},
  };

  use tokio::{
    sync::{oneshot, watch},
    task::JoinHandle,
  };

  use super::{Activity, liveness_observer};
  use crate::{session::pending::PendingAdmissions, storage::contract::helpers::ManualClock};

  fn no_pending() -> PendingAdmissions {
    PendingAdmissions::new(crate::session::stream::MAX_PENDING_ADMISSIONS)
  }

  fn pending_since(queued_at: u64) -> PendingAdmissions {
    let pending = no_pending();
    let (notify, _wait) = oneshot::channel();
    pending
      .try_reserve_admission(
        &crate::TraceId::parse("trace-000000000000000000001").unwrap(),
        crate::routing::forward::PendingAck::Wait { notify, queued_at },
      )
      .unwrap();
    pending
  }

  fn start_idle_observer(clock: Arc<ManualClock>, pending: PendingAdmissions) -> JoinHandle<()> {
    tokio::spawn(async move {
      let (ping_tx, _) = watch::channel(());
      liveness_observer(
        &Activity::new(100),
        &pending,
        clock,
        Duration::from_secs(10),
        None,
        Duration::ZERO,
        &ping_tx,
      )
      .await
    })
  }

  /// A bound keepalive schedule firing every `step` seconds at the
  /// matching second values of every minute.
  fn keepalive_every(step: u64) -> Option<Arc<sched::BoundSchedule>> {
    let values = (0..60)
      .step_by(step as usize)
      .map(|second| format!("{second:02}"))
      .collect::<Vec<_>>()
      .join(",");
    let expression = format!("{{*}}-{{*}}-{{*}}T{{*}}:{{*}}:{{{values}}}Z");
    let schedule = sched::Schedule::parse(&expression).expect("schedule");
    Some(Arc::new(schedule.bind().expect("bind")))
  }

  async fn start_keepalive_observer(
    clock: Arc<ManualClock>, last_activity: Arc<Activity>,
  ) -> (JoinHandle<()>, watch::Receiver<()>) {
    let (ping_tx, ping_rx) = watch::channel(());
    let handle = tokio::spawn(async move {
      liveness_observer(
        &last_activity,
        &no_pending(),
        clock,
        Duration::ZERO,
        keepalive_every(5),
        Duration::from_secs(10),
        &ping_tx,
      )
      .await
    });
    tokio::task::yield_now().await;
    (handle, ping_rx)
  }

  /// While host wall time advances normally, only sessions without
  /// authenticated traffic or owned in-flight work close after the
  /// configured idle deadline.
  #[tokio::test(start_paused = true)]
  async fn idle_closes_at_the_deadline_only_without_owned_work() {
    let clock = Arc::new(ManualClock::new(UNIX_EPOCH + Duration::from_secs(100)));
    let handle = start_idle_observer(clock.clone(), no_pending());
    tokio::task::yield_now().await;

    // Before the deadline the observer stays alive.
    clock.set(UNIX_EPOCH + Duration::from_secs(109));
    tokio::time::advance(Duration::from_secs(2)).await;
    assert!(!handle.is_finished());

    // At the same idle deadline only the session with fresh work stays open.
    let mut held = start_idle_observer(clock.clone(), pending_since(109));
    clock.set(UNIX_EPOCH + Duration::from_secs(110));
    tokio::time::advance(Duration::from_secs(2)).await;
    handle.await.unwrap();
    assert!(
      tokio::time::timeout(Duration::from_secs(2), &mut held)
        .await
        .is_err()
    );
    held.abort();
  }

  /// Clock rollback or freeze delays closure and a forward jump makes it
  /// immediately due.
  #[tokio::test(start_paused = true)]
  async fn idle_respects_clock_rollback_and_forward_jumps() {
    let clock = Arc::new(ManualClock::new(UNIX_EPOCH + Duration::from_secs(100)));
    let handle = start_idle_observer(clock.clone(), no_pending());
    tokio::task::yield_now().await;

    // Rollback keeps the session alive (deadline recedes).
    clock.set(UNIX_EPOCH + Duration::from_secs(50));
    tokio::time::advance(Duration::from_secs(2)).await;
    assert!(!handle.is_finished());

    // A forward jump makes the deadline immediately due.
    clock.set(UNIX_EPOCH + Duration::from_secs(500));
    tokio::time::advance(Duration::from_secs(2)).await;
    handle.await.unwrap();
  }

  /// A peer missing the keepalive result is closed after the keepalive
  /// deadline.
  #[tokio::test(start_paused = true)]
  async fn keepalive_closes_a_peer_missing_the_result() {
    let clock = Arc::new(ManualClock::new(UNIX_EPOCH + Duration::from_secs(1_000)));
    let last_activity = Arc::new(Activity::new(1_000));
    let (handle, mut ping_rx) =
      start_keepalive_observer(clock.clone(), last_activity.clone()).await;

    // After the keepalive interval a ping fires.
    clock.set(UNIX_EPOCH + Duration::from_secs(1_005));
    tokio::time::advance(Duration::from_secs(2)).await;
    assert!(ping_rx.changed().await.is_ok());

    // A successful outbound write cannot answer our own probe.
    last_activity.sent.store(1_014, Ordering::Relaxed);
    clock.set(UNIX_EPOCH + Duration::from_secs(1_015));
    tokio::time::advance(Duration::from_secs(2)).await;
    handle.await.unwrap();
  }

  /// An answered probe fully resets the keepalive deadline: the peer
  /// answers the first ping, then goes silent, and the close keys on the
  /// next unanswered probe.
  #[tokio::test(start_paused = true)]
  async fn an_answered_probe_fully_resets_the_keepalive_deadline() {
    let start = UNIX_EPOCH + Duration::from_secs(1_000);
    let clock = Arc::new(ManualClock::new(start));
    let last_activity = Arc::new(Activity::new(1_000));
    let (handle, mut ping_rx) =
      start_keepalive_observer(clock.clone(), last_activity.clone()).await;

    // Answer only the first ping, then stay silent forever.
    let mut answered = false;
    let mut closed_at = None;
    for second in 1..=20_u64 {
      clock.set(start + Duration::from_secs(second));
      tokio::time::advance(Duration::from_secs(1)).await;
      if !answered && ping_rx.has_changed().unwrap_or(false) {
        let _ = ping_rx.borrow_and_update();
        answered = true;
        last_activity
          .received
          .store(1_000 + second, Ordering::Relaxed);
      }
      if handle.is_finished() {
        closed_at = Some(second);
        break;
      }
    }
    let closed_at = closed_at.expect("a peer that stops answering must close");
    // The next probe opens at the second ping (second 6), so its deadline
    // is due at second 16.
    assert!(closed_at >= 16, "closed_at = {closed_at}");
    handle.await.unwrap();
  }

  /// A peer that keeps answering every probe stays alive well past several
  /// keepalive timeouts.
  #[tokio::test(start_paused = true)]
  async fn answering_every_probe_keeps_a_responsive_peer_alive() {
    let start = UNIX_EPOCH + Duration::from_secs(1_000);
    let clock = Arc::new(ManualClock::new(start));
    let last_activity = Arc::new(Activity::new(1_000));
    let (handle, mut ping_rx) =
      start_keepalive_observer(clock.clone(), last_activity.clone()).await;

    // Every ping is answered by traffic at the current stamp: four full
    // keepalive timeouts pass and the session stays open.
    for second in 1..=40_u64 {
      clock.set(start + Duration::from_secs(second));
      tokio::time::advance(Duration::from_secs(1)).await;
      if ping_rx.has_changed().unwrap_or(false) {
        let _ = ping_rx.borrow_and_update();
        last_activity
          .received
          .store(1_000 + second, Ordering::Relaxed);
      }
      assert!(!handle.is_finished(), "closed at second {second}");
    }
  }

  /// The owned-work hold-off is itself deadline-bounded: a waiting
  /// admission older than the idle deadline stops exempting the
  /// session, so a peer that never acknowledges cannot hold it open
  /// forever.
  #[tokio::test(start_paused = true)]
  async fn stale_owned_work_no_longer_blocks_the_idle_close() {
    let clock = Arc::new(ManualClock::new(UNIX_EPOCH + Duration::from_secs(100)));
    let handle = start_idle_observer(clock.clone(), pending_since(100));
    tokio::task::yield_now().await;

    // Fresh owned work still holds the session open.
    clock.set(UNIX_EPOCH + Duration::from_secs(109));
    tokio::time::advance(Duration::from_secs(2)).await;
    assert!(!handle.is_finished());

    // Once the oldest waiting admission is a full idle deadline old, the
    // hold-off expires and the idle close proceeds.
    clock.set(UNIX_EPOCH + Duration::from_secs(110));
    tokio::time::advance(Duration::from_secs(2)).await;
    handle.await.unwrap();
  }
}
