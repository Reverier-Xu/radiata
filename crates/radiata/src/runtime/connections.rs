//! Session pumps, in-flight dials and background work that may still
//! publish sessions or descriptors. Registration is shared, but only the
//! supervisor joins tasks while running; shutdown takes over once it exits.

use std::{
  future::poll_fn,
  sync::{Mutex, PoisonError},
};

use tokio::{
  sync::Notify,
  task::{JoinError, JoinSet},
};

use crate::{Error, Result};

#[derive(Default)]
pub(crate) struct ConnectionTasks {
  pub(super) jobs: Mutex<JoinSet<()>>,
  started: Notify,
}

impl ConnectionTasks {
  /// Tokio doesn't poll the task inline. Spawn and register under the
  /// same lock that shutdown takes, or drop the unstarted future.
  pub(super) fn spawn(&self, task: impl Future<Output = ()> + Send + 'static) {
    let Ok(mut jobs) = self.jobs.lock() else {
      tracing::warn!("connection task registry poisoned; not starting task");
      return;
    };
    let first = jobs.is_empty();
    jobs.spawn(task);
    drop(jobs);
    if first {
      self.started.notify_one();
    }
  }

  pub(super) async fn reap_one(&self) {
    loop {
      let result = poll_fn(|cx| {
        self
          .jobs
          .lock()
          .unwrap_or_else(PoisonError::into_inner)
          .poll_join_next(cx)
      })
      .await;
      if let Some(result) = result {
        if let Err(error) = result {
          report(error);
        }
        return;
      }
      // An empty JoinSet returns immediately. notify_one retains a permit
      // if the first registration raced the empty observation.
      self.started.notified().await;
    }
  }

  pub(super) fn live_count(&self) -> Result<usize> {
    // A metrics request may win the select against a ready completion.
    // Harvest what is already complete, without waiting on live work.
    let lock = || {
      self
        .jobs
        .lock()
        .map_err(|_| Error::poisoned("connection tasks"))
    };
    let mut jobs = lock()?;
    while let Some(result) = jobs.try_join_next() {
      if let Err(error) = result {
        // A panic payload can run caller code on drop.
        drop(jobs);
        report(error);
        jobs = lock()?;
      }
    }
    Ok(jobs.len())
  }

  /// Shutdown waits outside the registry lock. A dial in this generation
  /// may register a kept session in the next one.
  pub(super) fn take(&self) -> JoinSet<()> {
    std::mem::take(&mut *self.jobs.lock().unwrap_or_else(PoisonError::into_inner))
  }
}

fn report(error: JoinError) {
  tracing::warn!(task = %error.id(), panic = error.is_panic(), "connection task exited abnormally");
}
