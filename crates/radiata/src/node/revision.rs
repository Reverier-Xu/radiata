//! The node's membership revision: a monotonically increasing counter
//! that bumps exactly when the member set changes, in the same order as
//! the [`crate::MemberChanged`] events. The revision is state: a watcher
//! that subscribes before acting can never miss a bump, and a late
//! subscriber observes the current revision immediately. It exists so
//! hosts and tests can await member changes deterministically.

use tokio::sync::watch;

use crate::{Error, Result};

/// The node-side half of the membership revision: bumps the counter.
/// Clone-scoped like the event hub; every bump pairs one-to-one with a
/// `MemberChanged` emission after the underlying persist lands.
#[derive(Clone, Debug)]
pub(crate) struct MemberRevisionSignal {
  revision: watch::Sender<u64>,
}

impl MemberRevisionSignal {
  pub(crate) const fn new(revision: watch::Sender<u64>) -> Self {
    Self { revision }
  }

  /// Records one member-set change. Called immediately after the paired
  /// `MemberChanged` emission, so a watcher released by this bump is
  /// guaranteed the state change is already durable and observable
  /// through the paged member queries.
  pub(crate) fn bump(&self) {
    self.revision.send_modify(|revision| *revision += 1);
  }

  /// One independent observer half over the same counter: the runtime's
  /// internal handle holders (the trigger engine's reconciler contexts)
  /// observe the same revision signal the node builder's handle does.
  pub(crate) fn subscribe(&self) -> MemberRevision {
    MemberRevision::new(self.revision.subscribe())
  }
}

/// The observer half handed out through
/// [`crate::NodeHandle::member_revision`]: watch the member-set revision
/// and await changes.
#[derive(Clone, Debug)]
pub struct MemberRevision {
  revision: watch::Receiver<u64>,
}

impl MemberRevision {
  pub(crate) const fn new(revision: watch::Receiver<u64>) -> Self {
    Self { revision }
  }

  /// Start at the current revision, not the handle's last seen revision.
  pub(super) fn subscribe(&self) -> Self {
    let mut revision = self.revision.clone();
    revision.mark_unchanged();
    Self::new(revision)
  }

  /// The current member-set revision. Compare before and after an action
  /// to detect that this node observed a change at all.
  pub fn current(&self) -> u64 {
    *self.revision.borrow()
  }

  /// Returns the latest revision after a change since subscription or
  /// the previous successful wait. Multiple changes can coalesce.
  /// Fails with `ShuttingDown` once the node (and every sender) is gone.
  pub async fn changed(&mut self) -> Result<u64> {
    self
      .revision
      .changed()
      .await
      .map(|()| *self.revision.borrow_and_update())
      .map_err(|_| Error::shutting_down("member revision"))
  }
}

#[cfg(test)]
mod tests {
  use futures_util::FutureExt;
  use tokio::sync::watch;

  use super::{MemberRevision, MemberRevisionSignal};

  #[tokio::test]
  async fn member_revision_subscription_starts_at_the_current_revision() {
    let (sender, receiver) = watch::channel(0);
    let signal = MemberRevisionSignal::new(sender);
    let handle_revision = MemberRevision::new(receiver);
    let mut early = handle_revision.subscribe();
    signal.bump();
    let mut late = handle_revision.subscribe();

    assert_eq!(late.current(), 1);
    assert!(late.changed().now_or_never().is_none());
    assert_eq!(early.changed().await.unwrap(), 1);

    signal.bump();
    signal.bump();
    assert_eq!(late.changed().await.unwrap(), 3);
    assert!(late.changed().now_or_never().is_none());
  }
}
