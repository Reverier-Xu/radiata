//! The runtime's internal sched-driven cadences.
//!
//! One `sched::Trigger` table per worker, driven by the host wall clock.
//! The crate's stance is unconditional trust in that clock, so the
//! driver reads [`crate::trigger::timestamp_now`] and hands the
//! expression to `sched` as written; no interval conversion happens in
//! radiata.
//!
//! The worker body runs inline in the driver loop: a slow pass delays the
//! next tick, and a tick that is already stale at dispatch time is
//! skipped, never replayed, the same policy the user time triggers get.
//! The first pass is the next scheduled tick, never an extra startup run.

use std::{future::Future, time::Duration};

use tokio::sync::watch;
use tokio_stream::{Stream, StreamExt as _};

use crate::trigger;

/// Runs `body` on the `expression` schedule until `shutdown` fires.
///
/// The first occurrence is computed at registration from the host wall
/// clock. A registration failure (an unparsable expression or an
/// unresolvable zone) is an error log and disables the worker: internal
/// expressions are constants or validated config, so this is a
/// programming/configuration failure, never a transient one.
pub(super) async fn run<F, Fut>(expression: &str, shutdown: watch::Receiver<()>, body: F)
where
  F: Fn() -> Fut + Clone + Send + 'static,
  Fut: Future<Output = ()> + Send + 'static, {
  run_with_requests(
    expression,
    shutdown,
    tokio_stream::pending::<()>(),
    move |_| body(),
  )
  .await;
}

/// Serve on-demand work in the same loop as scheduled runs. Only select
/// between wakeups: a new request cannot cancel a pass in progress.
pub(super) async fn run_with_requests<T, F, Fut>(
  expression: &str, mut shutdown: watch::Receiver<()>, mut requests: impl Stream<Item = T> + Unpin,
  body: F,
) where
  F: Fn(Option<T>) -> Fut + Clone + Send + 'static,
  Fut: Future<Output = ()> + Send + 'static, {
  let scheduled = body.clone();
  let mut trigger = sched::Trigger::new();
  if let Err(error) =
    trigger.register_at(trigger::timestamp_now(), expression, move |_scheduled_at| {
      scheduled(None)
    })
  {
    tracing::error!(
      %error,
      schedule = expression,
      "internal cadence registration failed"
    );
    return;
  }
  loop {
    let now = trigger::timestamp_now();
    let next = trigger.next(now);
    let wait = next.map(|at| trigger::wait_until(now, at));
    tokio::select! {
      _ = shutdown.changed() => break,
      Some(request) = requests.next() => body(Some(request)).await,
      _ = tokio::time::sleep(wait.unwrap_or(Duration::ZERO)), if next.is_some() => {
        let Some(scheduled_at) = next else {
          continue;
        };
        let started_at = trigger::timestamp_now();
        // Run the body inline so the pass serializes with the driver
        // loop: a slow pass delays the next tick, which `sched` skips,
        // and passes never overlap.
        for run in trigger.fire_due(scheduled_at, started_at) {
          run.await;
        }
      }
    }
  }
}
