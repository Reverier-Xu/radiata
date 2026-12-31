use std::{collections::BTreeMap, time::SystemTime};

use super::{super::supervisor::Supervisor, ObservabilityCounts};
use crate::{Error, QualifiedTag, Result, storage::pending::pending_transaction_count, time::now};

/// The bounded observability snapshot of one node: counters keyed by
/// well-known tags covering sessions, listeners, background tasks, queue
/// totals, open routes, pending transactions, and metadata-store availability,
/// sampled during the request, not atomically across subsystems.
/// The timestamp uses the local host wall clock. Counters and flags only; the
/// snapshot carries no identity, address, path, selector, body, or
/// credential material and returns no per-entry data.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct ObservabilitySnapshot {
  captured_at: SystemTime,
  counters: BTreeMap<QualifiedTag, u64>,
}

impl ObservabilitySnapshot {
  /// Well-known counter tag: live authenticated sessions.
  pub const SESSIONS: &str = "radiata.woooo.tech/status/sessions";
  /// Well-known counter tag: live listeners.
  pub const LISTENERS: &str = "radiata.woooo.tech/status/listeners";
  /// Live packet admissions and pumps, consumers, tracked connection and
  /// publication work, sync, trigger and maintenance workers. Excludes
  /// listener loops, the supervisor and the operation task manager.
  pub const BACKGROUND_TASKS: &str = "radiata.woooo.tech/status/background-tasks";
  /// Well-known counter tag: total queued outbound session frames.
  pub const QUEUED_SESSION_MESSAGES: &str = "radiata.woooo.tech/status/queued-session-messages";
  /// Well-known counter tag: total queued outbound session bytes.
  pub const QUEUED_SESSION_BYTES: &str = "radiata.woooo.tech/status/queued-session-bytes";
  /// Well-known counter tag: nonterminal outbound routes, excluding retained
  /// history.
  pub const OPEN_ROUTES: &str = "radiata.woooo.tech/status/open-routes";
  /// Well-known counter tag: pending metadata transactions.
  pub const PENDING_TRANSACTIONS: &str = "radiata.woooo.tech/status/pending-transactions";
  /// Well-known counter tag: metadata store availability (1 = available).
  pub const METADATA_STORE_AVAILABLE: &str = "radiata.woooo.tech/status/metadata-store-available";

  /// The value of one well-known counter, if the snapshot carries it.
  pub fn counter(&self, tag: &QualifiedTag) -> Option<u64> {
    self.counters.get(tag).copied()
  }

  /// The local host wall-clock instant of the capture.
  pub fn captured_at(&self) -> SystemTime {
    self.captured_at
  }

  /// Builds the snapshot from the runtime collectors; every well-known
  /// tag is present exactly once, in canonical order.
  pub(crate) fn new(captured_at: SystemTime, counts: ObservabilityCounts) -> Result<Self> {
    let counters: [(&str, u64); 8] = [
      (Self::SESSIONS, count(counts.sessions)?),
      (Self::LISTENERS, count(counts.listeners)?),
      (Self::BACKGROUND_TASKS, count(counts.background_tasks)?),
      (
        Self::QUEUED_SESSION_MESSAGES,
        count(counts.queued_session_messages)?,
      ),
      (Self::QUEUED_SESSION_BYTES, counts.queued_session_bytes),
      (Self::OPEN_ROUTES, count(counts.open_routes)?),
      (
        Self::PENDING_TRANSACTIONS,
        count(counts.pending_transactions)?,
      ),
      (
        Self::METADATA_STORE_AVAILABLE,
        u64::from(counts.storage_available),
      ),
    ];
    let mut map = BTreeMap::new();
    for (tag, value) in counters {
      let parsed = QualifiedTag::parse(tag)?;
      if map.insert(parsed, value).is_some() {
        return Err(Error::internal("observability duplicate counter"));
      }
    }
    Ok(Self {
      captured_at,
      counters: map,
    })
  }
}

/// Widens one collected counter into the snapshot's counter width.
fn count(value: usize) -> Result<u64> {
  u64::try_from(value).map_err(|_| Error::internal("observability counter"))
}

impl Supervisor {
  /// The bounded observability snapshot:
  /// session/listener/task counters, queue totals, open routes,
  /// the pending-transaction count, and metadata-store
  /// availability, captured at the local host wall clock. Counters and
  /// flags only; the snapshot carries no identity, address, path,
  /// selector, body, or credential
  /// material.
  pub(in crate::runtime) async fn observability_snapshot(
    &self, packet_tasks: usize,
  ) -> Result<ObservabilitySnapshot> {
    let Some(context) = self.dependencies.context.clone() else {
      return Err(Error::not_ready("observability snapshot"));
    };
    let (sessions, queued_messages, queued_bytes, audit_delta) = {
      let table = self
        .dependencies
        .sessions
        .lock()
        .map_err(|_| Error::poisoned("session table"))?;
      let live = table.values().filter(|entry| entry.alive()).count();
      // Retired entries may still hold queue reservations until drained.
      let messages = table.values().map(|entry| entry.queued_messages()).sum();
      let bytes = table.values().map(|entry| entry.queued_bytes()).sum();
      let audit: usize = table.values().map(|entry| entry.queue_audit_delta()).sum();
      (live, messages, bytes, audit)
    };
    let open_routes = crate::routing::table::open_count(&self.dependencies.routes)?;
    let workers = self
      .tick_workers
      .iter()
      .chain(&self.sync_driver)
      .filter(|task| !task.is_finished());
    let background_tasks = packet_tasks
      + self.dependencies.connection_tasks.live_count()?
      + self.packet.live_consumers.in_use()
      + workers.count();
    let pending_transactions = pending_transaction_count(context.store()).await?;
    let storage_available = !context.store().is_blocked()?;
    if queued_messages > 0 || audit_delta != queued_messages {
      tracing::warn!(
        queued_messages,
        queued_bytes,
        audit_reserved_minus_removed = audit_delta,
        "runtime status: queued session frames"
      );
    }
    ObservabilitySnapshot::new(
      now(),
      ObservabilityCounts {
        sessions,
        listeners: self
          .dependencies
          .listeners
          .lock()
          .map(|listeners| listeners.len())
          .unwrap_or(0),
        background_tasks,
        queued_session_messages: queued_messages,
        queued_session_bytes: queued_bytes,
        open_routes,
        pending_transactions,
        storage_available,
      },
    )
  }
}

#[cfg(test)]
mod tests {
  use std::sync::Arc;

  use super::ObservabilitySnapshot;
  use crate::{
    ErrorKind, NodeConfig, QualifiedTag,
    protocol::wire::PacketKind,
    runtime::supervisor::test_support::{
      insert_live_session, member_id, reference_and_config, supervisor_over,
    },
    session::stream::{DialClass, SessionFrame, retire, test_queue},
  };

  #[tokio::test]
  async fn retired_sessions_stop_counting_but_their_queued_frames_count_until_drained() {
    let (factory, config) = reference_and_config();
    let (supervisor, entropy, sessions) = supervisor_over(factory, config).await;
    for peer in [member_id(101), member_id(102)] {
      insert_live_session(&sessions, peer, entropy.as_ref(), DialClass::Caller);
    }
    let (frames, mut receiver) = test_queue(8, 4096);
    frames.try_send(SessionFrame::new(PacketKind::Chunk, vec![1, 2, 3]));
    let bytes = frames.queued_bytes();
    assert!(bytes > 0);
    {
      let mut table = sessions.lock().unwrap();
      let entry = table.get_mut(&member_id(101)).unwrap();
      entry.frames = frames;
      retire(entry);
    }

    let live = QualifiedTag::parse(ObservabilitySnapshot::SESSIONS).unwrap();
    let messages = QualifiedTag::parse(ObservabilitySnapshot::QUEUED_SESSION_MESSAGES).unwrap();
    let queued = QualifiedTag::parse(ObservabilitySnapshot::QUEUED_SESSION_BYTES).unwrap();
    let snapshot = supervisor.observability_snapshot(0).await.unwrap();
    assert_eq!(snapshot.counter(&live), Some(1));
    assert_eq!(snapshot.counter(&messages), Some(1));
    assert_eq!(snapshot.counter(&queued), Some(bytes));
    receiver.recv().await.unwrap();
    let drained = supervisor.observability_snapshot(0).await.unwrap();
    assert_eq!(drained.counter(&messages), Some(0));
    assert_eq!(drained.counter(&queued), Some(0));
  }

  #[tokio::test]
  async fn background_tasks_only_count_live_connections_and_workers() {
    let (factory, config) = reference_and_config();
    let (mut supervisor, ..) = supervisor_over(factory, config).await;
    let tag = QualifiedTag::parse(ObservabilitySnapshot::BACKGROUND_TASKS).unwrap();
    let (release, wait) = tokio::sync::oneshot::channel();
    let (done, finished) = tokio::sync::oneshot::channel();
    supervisor.dependencies.connection_tasks.spawn(async move {
      wait.await.unwrap();
      done.send(()).unwrap();
    });
    assert_eq!(
      supervisor
        .observability_snapshot(0)
        .await
        .unwrap()
        .counter(&tag),
      Some(2)
    );
    release.send(()).unwrap();
    finished.await.unwrap();
    assert_eq!(
      supervisor
        .observability_snapshot(0)
        .await
        .unwrap()
        .counter(&tag),
      Some(1)
    );
    let worker = tokio::spawn(std::future::pending());
    supervisor.tick_workers.push(worker);
    assert_eq!(
      supervisor
        .observability_snapshot(0)
        .await
        .unwrap()
        .counter(&tag),
      Some(2)
    );
    supervisor.tick_workers[0].abort();
    assert!(
      (&mut supervisor.tick_workers[0])
        .await
        .unwrap_err()
        .is_cancelled()
    );
    assert_eq!(
      supervisor
        .observability_snapshot(0)
        .await
        .unwrap()
        .counter(&tag),
      Some(1)
    );
  }

  #[tokio::test]
  async fn background_tasks_count_live_consumers_but_not_unreaped_completions() {
    let (factory, config) = reference_and_config();
    let (supervisor, ..) = supervisor_over(factory, config).await;
    let tag = QualifiedTag::parse(ObservabilitySnapshot::BACKGROUND_TASKS).unwrap();
    let baseline = supervisor
      .observability_snapshot(0)
      .await
      .unwrap()
      .counter(&tag)
      .unwrap();
    let permit = supervisor.packet.live_consumers.reserve().unwrap();
    let (finish, wait) = tokio::sync::oneshot::channel::<()>();
    let (done, finished) = tokio::sync::oneshot::channel();
    supervisor
      .packet
      .consumers
      .lock()
      .unwrap()
      .spawn(async move {
        let _ = wait.await;
        drop(permit);
        let _ = done.send(());
      });
    assert_eq!(
      supervisor
        .observability_snapshot(0)
        .await
        .unwrap()
        .counter(&tag),
      Some(baseline + 1)
    );
    finish.send(()).unwrap();
    finished.await.unwrap();
    assert_eq!(
      supervisor
        .observability_snapshot(0)
        .await
        .unwrap()
        .counter(&tag),
      Some(baseline)
    );
  }

  /// A poisoned connection-task list reports the list's named internal
  /// error, so the lock-poison diagnostic stays uniform with the other
  /// shared tables.
  #[tokio::test]
  async fn observability_snapshot_reports_the_named_connection_tasks_error_on_a_poisoned_list() {
    let reference = Arc::new(crate::storage::contract::ReferenceFactory::new(
      crate::storage::contract::required_capabilities(),
    ));
    let (supervisor, _entropy, _sessions) = supervisor_over(
      reference as Arc<dyn crate::provider::StorageFactory>,
      NodeConfig::new(),
    )
    .await;
    let poisoner = Arc::clone(&supervisor.dependencies.connection_tasks);
    let _ = std::thread::spawn(move || {
      let _guard = poisoner.jobs.lock().expect("connection tasks guard");
      panic!("poison the connection tasks");
    })
    .join();

    let error = supervisor.observability_snapshot(0).await.unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Internal);
    assert_eq!(error.context(), "connection tasks");
  }
}
