//! The node-local route table: bounded in-memory trace
//! metadata only: identity, selected node, progress, terminal state.
//! Never payload bytes, no durability claim.

use std::{
  collections::BTreeMap,
  sync::{Arc, Mutex},
};

use crate::{
  Error, ErrorKind, Result, TraceId,
  packet::{RouteRecord, RouteState, RouteStatusView},
};

/// The shared node-local route table: bounded in-memory trace metadata
/// (identity, selected node, progress, terminal state, never payload
/// bytes, no durability claim). Routing-domain state: session framing
/// only borrows it while demultiplexing frames.
pub(crate) type RouteTable = Arc<Mutex<BTreeMap<TraceId, RouteRecord>>>;

fn is_terminal(record: &RouteRecord) -> bool {
  matches!(record.state, RouteState::Delivered | RouteState::Failed(_))
}

/// Terminal history remains queryable but occupies no active route.
pub(crate) fn open_count(routes: &RouteTable) -> Result<usize> {
  let table = routes
    .lock()
    .map_err(|_| Error::poisoned("route records"))?;
  Ok(table.values().filter(|record| !is_terminal(record)).count())
}

/// After the last writer exits, fail only records left without an owner.
/// Return the transitions so observers run outside the table lock.
pub(crate) fn shutdown_routes(routes: &RouteTable) -> Vec<RouteStatusView> {
  let mut table = routes
    .lock()
    .unwrap_or_else(std::sync::PoisonError::into_inner);
  let mut changed = Vec::new();
  for record in table.values_mut().filter(|record| !is_terminal(record)) {
    record.update(RouteState::Failed(ErrorKind::ShuttingDown));
    changed.push(record.view());
  }
  changed
}

/// Inserts one route record under the configured capacity, evicting the
/// oldest terminal record when full. Active records are never evicted.
/// A recorded failure is final: an insert never replaces an existing
/// `Failed` record (the same stickiness [`update_route`] enforces on
/// updates), so no route progress can overwrite a terminal fact.
pub(crate) fn insert_route(
  routes: &RouteTable, capacity: usize, record: RouteRecord,
) -> Result<()> {
  let mut table = routes
    .lock()
    .map_err(|_| Error::poisoned("route records"))?;
  insert_locked(&mut table, capacity, record)
}

/// Keep the absence check in [`record_unsupported_open`] and its insert
/// under the same lock as capacity eviction and trace conflict checks.
fn insert_locked(
  table: &mut BTreeMap<TraceId, RouteRecord>, capacity: usize, record: RouteRecord,
) -> Result<()> {
  // Delivered means the End was queued, not consumed. A late Failed ACK
  // on the admitting session would resolve a new waiter for the same ID.
  if let Some(existing) = table.get(&record.trace_id) {
    if !matches!(existing.state, RouteState::Delivered) || existing.admitted_by.can_report() {
      return Err(Error::conflict("route trace"));
    }
  } else if table.len() >= capacity {
    let oldest = table
      .iter()
      .filter(|(_, entry)| is_terminal(entry))
      .min_by_key(|(_, entry)| entry.updated_at)
      .map(|(trace_id, _)| trace_id.clone());
    match oldest {
      Some(trace_id) => {
        table.remove(&trace_id);
      }
      None => return Err(Error::resource_exhausted("route records")),
    }
  }
  table.insert(record.trace_id.clone(), record);
  Ok(())
}

/// Returns the applied update's result under the same lock as the
/// decision. Only the winning writer may publish the transition. A late
/// interruption may override `Delivered`, but `Failed` is final.
pub(crate) fn update_route<T>(
  routes: &RouteTable, trace_id: &TraceId, update: impl FnOnce(&mut RouteRecord) -> T,
) -> Option<T> {
  let mut table = routes.lock().ok()?;
  let record = table.get_mut(trace_id)?;
  if matches!(record.state, RouteState::Failed(_)) {
    return None;
  }
  Some(update(record))
}

/// A rejected inbound reply can share a trace with our outbound stream.
/// Only record the rejection if no route already owns that trace, including
/// a delivered one. Check and insert under the same lock.
pub(crate) fn record_unsupported_open(routes: &RouteTable, capacity: usize, trace_id: &TraceId) {
  if let Ok(mut table) = routes.lock()
    && !table.contains_key(trace_id)
  {
    let mut record = RouteRecord::unselected(trace_id.clone());
    record.update(RouteState::Failed(ErrorKind::Unsupported));
    let _ = insert_locked(&mut table, capacity, record);
  }
}

#[cfg(test)]
mod terminal_failure_tests {
  use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
  };

  use super::*;
  use crate::NodeId;

  fn node(value: u8) -> NodeId {
    NodeId::parse(&format!("node-{value:021}")).unwrap()
  }

  fn trace(seed: u32) -> TraceId {
    TraceId::parse(&format!("trace-{seed:021}")).unwrap()
  }

  #[test]
  fn terminal_failure_is_final_and_keeps_the_selected_node_and_progress() {
    let routes: RouteTable = Arc::new(Mutex::new(BTreeMap::new()));
    let mut record = RouteRecord::new(trace(1), node(7));
    record.forward(128);
    insert_route(&routes, 8, record).unwrap();

    for kind in [ErrorKind::StreamInterrupted, ErrorKind::Unsupported] {
      update_route(&routes, &trace(1), |record| {
        record.update(RouteState::Failed(kind));
      });

      let table = routes.lock().unwrap();
      assert_eq!(table.len(), 1);
      let record = table.get(&trace(1)).unwrap();
      assert_eq!(
        record.state,
        RouteState::Failed(ErrorKind::StreamInterrupted)
      );
      assert_eq!(record.selected_node.as_ref(), Some(&node(7)));
      assert_eq!(record.bytes_forwarded, 128);
    }
  }

  #[test]
  fn unsupported_opens_record_one_bounded_fact_without_a_selected_node() {
    let routes: RouteTable = Arc::new(Mutex::new(BTreeMap::new()));
    record_unsupported_open(&routes, 8, &trace(2));
    record_unsupported_open(&routes, 8, &trace(2));

    let table = routes.lock().unwrap();
    assert_eq!(table.len(), 1);
    let record = table.get(&trace(2)).unwrap();
    assert!(record.selected_node.is_none());
    assert!(matches!(
      record.state,
      RouteState::Failed(ErrorKind::Unsupported)
    ));
  }
}

#[cfg(test)]
mod insert_route_tests {
  use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
  };

  use super::*;
  use crate::NodeId;

  fn node(value: u8) -> NodeId {
    NodeId::parse(&format!("node-{value:021}")).unwrap()
  }

  fn trace(seed: u32) -> TraceId {
    TraceId::parse(&format!("trace-{seed:021}")).unwrap()
  }

  #[test]
  fn repeated_reply_cannot_take_over_an_active_or_failed_trace() {
    let routes: RouteTable = Arc::new(Mutex::new(BTreeMap::new()));
    insert_route(&routes, 8, RouteRecord::new(trace(1), node(7))).unwrap();
    let retry = || insert_route(&routes, 8, RouteRecord::new(trace(1), node(9)));
    assert_eq!(retry().unwrap_err().kind(), ErrorKind::Conflict);
    update_route(&routes, &trace(1), |record| {
      record.update(RouteState::Failed(ErrorKind::StreamInterrupted));
    });
    assert_eq!(retry().unwrap_err().kind(), ErrorKind::Conflict);

    let table = routes.lock().unwrap();
    assert_eq!(table.len(), 1);
    let record = table.get(&trace(1)).unwrap();
    assert_eq!(
      record.state,
      RouteState::Failed(ErrorKind::StreamInterrupted)
    );
    assert_eq!(record.selected_node.as_ref(), Some(&node(7)));
  }
}
