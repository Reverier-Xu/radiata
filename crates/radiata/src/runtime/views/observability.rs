use std::{collections::BTreeMap, sync::atomic::Ordering, time::SystemTime};

use tokio::task::JoinSet;

use super::{super::supervisor::Supervisor, ObservabilityCounts};
use crate::{Error, QualifiedTag, Result, storage::pending::pending_transaction_count, time::now};

/// The bounded observability snapshot of one node: counters keyed by
/// well-known tags covering sessions,
/// listeners, background tasks, queue totals, open routes, retained trace
/// metadata plus its dropped-record counter, pending transactions, and
/// metadata-store availability,
/// captured at the local host wall clock. Counters and flags only; the
/// snapshot carries no identity, address, path, selector, body, or
/// credential material and never enumerates a whole population.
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
  /// Well-known counter tag: live background tasks.
  pub const BACKGROUND_TASKS: &str = "radiata.woooo.tech/status/background-tasks";
  /// Well-known counter tag: total queued outbound session frames.
  pub const QUEUED_SESSION_MESSAGES: &str = "radiata.woooo.tech/status/queued-session-messages";
  /// Well-known counter tag: total queued outbound session bytes.
  pub const QUEUED_SESSION_BYTES: &str = "radiata.woooo.tech/status/queued-session-bytes";
  /// Well-known counter tag: open outbound routes.
  pub const OPEN_ROUTES: &str = "radiata.woooo.tech/status/open-routes";
  /// Well-known counter tag: retained trace metadata records.
  pub const TRACE_RECORDS: &str = "radiata.woooo.tech/status/trace-records";
  /// Well-known counter tag: terminal trace records dropped because the
  /// persistence queue was full or the node tore down mid-flight
  /// (best-effort lane, never a data loss).
  pub const TRACE_RECORDS_DROPPED: &str = "radiata.woooo.tech/status/trace-records-dropped";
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
    let counters: [(&str, u64); 10] = [
      (Self::SESSIONS, count(counts.sessions)?),
      (Self::LISTENERS, count(counts.listeners)?),
      (Self::BACKGROUND_TASKS, count(counts.background_tasks)?),
      (
        Self::QUEUED_SESSION_MESSAGES,
        count(counts.queued_session_messages)?,
      ),
      (Self::QUEUED_SESSION_BYTES, counts.queued_session_bytes),
      (Self::OPEN_ROUTES, count(counts.open_routes)?),
      (Self::TRACE_RECORDS, count(counts.trace_records)?),
      (
        Self::TRACE_RECORDS_DROPPED,
        count(counts.trace_records_dropped)?,
      ),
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
  /// session/listener/task counters, queue totals, route and trace
  /// counters, the pending-transaction count, and metadata-store
  /// availability, captured at the local host wall clock. Counters and
  /// flags only; the snapshot never enumerates a whole population and
  /// carries no identity, address, path, selector, body, or credential
  /// material.
  pub(in crate::runtime) async fn observability_snapshot(
    &mut self, tasks: &JoinSet<()>,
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
      let messages = table.values().map(|entry| entry.queued_messages()).sum();
      let bytes = table.values().map(|entry| entry.queued_bytes()).sum();
      let audit: usize = table.values().map(|entry| entry.queue_audit_delta()).sum();
      (table.len(), messages, bytes, audit)
    };
    let open_routes = {
      let routes = self
        .dependencies
        .routes
        .lock()
        .map_err(|_| Error::poisoned("route records"))?;
      routes.len()
    };
    let connection_tasks = self
      .dependencies
      .connection_tasks
      .lock()
      .map_err(|_| Error::poisoned("connection tasks"))?
      .len();
    let background_tasks = tasks.len()
      + connection_tasks
      + self.packet.live_consumers.in_use()
      + usize::from(self.sync_driver.is_some());
    let trace_records = self.trace_records.load(Ordering::Relaxed);
    let trace_records_dropped = self.trace_sink.dropped();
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
        trace_records,
        trace_records_dropped,
        pending_transactions,
        storage_available,
      },
    )
  }
}

#[cfg(test)]
mod tests {
  use std::sync::Arc;

  use tokio::task::JoinSet;

  use super::ObservabilitySnapshot;
  use crate::{
    ErrorKind, NodeConfig, QualifiedTag,
    runtime::supervisor::test_support::{reference_and_config, supervisor_over},
  };

  #[tokio::test]
  async fn background_tasks_count_live_consumers_but_not_unreaped_completions() {
    let (factory, config) = reference_and_config();
    let (mut supervisor, ..) = supervisor_over(factory, config).await;
    let tag = QualifiedTag::parse(ObservabilitySnapshot::BACKGROUND_TASKS).unwrap();
    let tasks = JoinSet::new();
    let baseline = supervisor
      .observability_snapshot(&tasks)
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
        .observability_snapshot(&tasks)
        .await
        .unwrap()
        .counter(&tag),
      Some(baseline + 1)
    );
    finish.send(()).unwrap();
    finished.await.unwrap();
    assert_eq!(
      supervisor
        .observability_snapshot(&tasks)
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
    let (mut supervisor, _entropy, _sessions) = supervisor_over(
      reference as Arc<dyn crate::provider::StorageFactory>,
      NodeConfig::new(),
    )
    .await;
    let poisoner = Arc::clone(&supervisor.dependencies.connection_tasks);
    let _ = std::thread::spawn(move || {
      let _guard = poisoner.lock().expect("connection tasks guard");
      panic!("poison the connection tasks");
    })
    .join();

    let error = supervisor
      .observability_snapshot(&JoinSet::new())
      .await
      .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Internal);
    assert_eq!(error.context(), "connection tasks");
  }
}
