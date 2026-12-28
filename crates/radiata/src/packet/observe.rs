//! Packet facts only. No buffering, re-encoding wire frames or inspecting the
//! application data outside a subscriber's formatting of a TRACE field.

use std::fmt;

use tracing::{info, trace};

use super::{
  StreamMetadata,
  wire::{AckFrame, EndReason, OpenFrame},
};
use crate::{NodeId, TraceId};

pub(crate) const TARGET: &str = "radiata::route";

struct Hex<'a>(&'a [u8]);

impl fmt::Display for Hex<'_> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    for byte in self.0 {
      write!(f, "{byte:02x}")?;
    }
    Ok(())
  }
}

struct Metadata<'a>(&'a StreamMetadata);

impl fmt::Display for Metadata<'_> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    // Neither separator is legal in a qualified tag or a hex value.
    for (index, (key, value)) in self.0.entries().enumerate() {
      if index != 0 {
        f.write_str(",")?;
      }
      write!(f, "{key}={}", Hex(value))?;
    }
    Ok(())
  }
}

/// An attempt is identified on each edge by its peer: the relay's search
/// tries each candidate once per trace. Local delivery has a single point.
#[derive(Clone, Copy)]
pub(crate) struct Point<'a> {
  node: &'a NodeId,
  peer: &'a NodeId,
  role: &'static str,
  direction: &'static str,
}

impl<'a> Point<'a> {
  pub(crate) fn new(
    node: &'a NodeId, peer: &'a NodeId, role: &'static str, direction: &'static str,
  ) -> Self {
    Self {
      node,
      peer,
      role,
      direction,
    }
  }

  pub(crate) fn local(node: &'a NodeId) -> Self {
    Self::new(node, node, "local", "local")
  }

  pub(crate) fn open(self, frame: &OpenFrame, stage: &str) {
    info!(target: TARGET, trace_id = %frame.trace_id, node = %self.node, role = self.role,
      direction = self.direction, peer = %self.peer, attempt = %self.peer, stage,
      source = %frame.source, destination = %frame.destination, protocol = %frame.protocol,
      "route open");
    trace!(target: TARGET, trace_id = %frame.trace_id, node = %self.node, role = self.role,
      direction = self.direction, peer = %self.peer, attempt = %self.peer, stage, entry = "Open",
      source = %frame.source, destination = %frame.destination, protocol = %frame.protocol,
      metadata = %Metadata(&frame.metadata), routed = frame.route.is_some(),
      current = frame.route.as_ref().map(|hop| hop.current.as_str()),
      visited = ?frame.route.as_ref().map(|hop| &hop.visited),
      remaining_hops = frame.route.as_ref().map(|hop| hop.remaining_hops),
      path = ?frame.route.as_ref().map(|hop| &hop.path));
  }

  pub(crate) fn ack(self, frame: &AckFrame, stage: &str) {
    info!(target: TARGET, trace_id = %frame.trace_id, node = %self.node, role = self.role,
      direction = self.direction, peer = %self.peer, attempt = %self.peer, stage,
      status = ?frame.status, error = ?frame.status.to_kind(), "route acknowledgement");
    trace!(target: TARGET, trace_id = %frame.trace_id, node = %self.node, role = self.role,
      direction = self.direction, peer = %self.peer, attempt = %self.peer, stage, entry = "Ack",
      status = ?frame.status, admitted_at_millis = frame.admitted_at_millis);
  }

  pub(crate) fn chunk(self, trace_id: &TraceId, sequence: u64, data: &[u8], stage: &str) {
    trace!(target: TARGET, %trace_id, node = %self.node, role = self.role,
      direction = self.direction, peer = %self.peer, attempt = %self.peer, stage, entry = "Chunk",
      sequence, length = data.len(), data_hex = %Hex(data));
  }

  pub(crate) fn end(self, trace_id: &TraceId, reason: EndReason, stage: &str) {
    info!(target: TARGET, %trace_id, node = %self.node, role = self.role,
      direction = self.direction, peer = %self.peer, attempt = %self.peer, stage, ?reason, "route end");
    trace!(target: TARGET, %trace_id, node = %self.node, role = self.role,
      direction = self.direction, peer = %self.peer, attempt = %self.peer, stage, entry = "End", ?reason);
  }
}
