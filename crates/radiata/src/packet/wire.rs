//! Packet-stream wire frames under base schema `0x0001`.
//!
//! Four deterministic-CBOR bodies ride the closed kind registry's packet
//! kinds (`0x0010..=0x0014`): Open and negotiated RequestOpen share
//! an identical body carrying the trace ID, both
//! session-authenticated endpoints, the protocol tag, and the bounded
//! canonical metadata map; chunk carries an ordered sequence number and up
//! to [`MAX_CHUNK_BYTES`] payload bytes; end terminates a stream; ack
//! reports current-process admission or a typed rejection. Every decoder
//! re-encodes and byte-compares so noncanonical encodings fail closed.

use std::sync::Arc;

use minicbor::{Decode, Encode, bytes::ByteVec};

use super::{MAX_CHUNK_BYTES, StreamMetadata};
/// Packet frames share the authentication phase's frame budget: one frame
/// never exceeds the 64 KiB handshake control limit.
use crate::protocol::CONTROL_CBOR_LIMITS as PACKET_CBOR_LIMITS;
use crate::{
  Error, ErrorKind, NodeId, ProtocolTag, Result, TraceId,
  protocol::{CborLimits, decode_canonical_strict, encode_canonical},
  routing::{HopState, path_duplicate_free},
};

/// The wire admission outcome of one open frame.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum AckStatus {
  /// Admitted to the destination's bounded incoming stream.
  Admitted,
  /// Rejected before admission: protocol tag or owning feature unknown.
  Unsupported,
  /// Rejected before admission: the bounded incoming queue is saturated.
  Overloaded,
  /// A hop along the route failed after the open was relayed (session
  /// interruption); no admission claim is made either way. A peer that
  /// does not recognize this code fails closed on it.
  Failed,
  /// A relay found no route, before dispatch or after explicit negatives
  /// on every dispatched branch. Only this status permits another Open.
  /// Like Failed, it is a closed discriminator: older peers fail closed.
  NoBranch,
}

impl AckStatus {
  /// The single source of truth for `ErrorKind` -> wire status: a relayed
  /// rejection keeps its precise kind while any other failure collapses to
  /// the generic-failure code.
  pub(crate) fn from_kind(kind: ErrorKind) -> Self {
    match kind {
      ErrorKind::Unsupported => Self::Unsupported,
      ErrorKind::Overloaded => Self::Overloaded,
      _ => Self::Failed,
    }
  }

  /// A generic error never produces `NoBranch` via `from_kind`: only
  /// routing can certify that the open did not reach admission.
  pub(crate) fn to_kind(self) -> Option<ErrorKind> {
    match self {
      Self::Admitted => None,
      Self::Unsupported => Some(ErrorKind::Unsupported),
      Self::Overloaded => Some(ErrorKind::Overloaded),
      Self::Failed => Some(ErrorKind::StreamInterrupted),
      Self::NoBranch => Some(ErrorKind::RouteUnavailable),
    }
  }

  const fn code(self) -> u8 {
    match self {
      Self::Admitted => 0,
      Self::Unsupported => 1,
      Self::Overloaded => 2,
      Self::Failed => 3,
      Self::NoBranch => 4,
    }
  }

  fn from_code(code: u8) -> Option<Self> {
    match code {
      0 => Some(Self::Admitted),
      1 => Some(Self::Unsupported),
      2 => Some(Self::Overloaded),
      3 => Some(Self::Failed),
      4 => Some(Self::NoBranch),
      _ => None,
    }
  }
}

pub(crate) fn returns_negotiated(features: &[crate::FeatureTag]) -> bool {
  features
    .iter()
    .any(|feature| feature.as_str() == crate::protocol::feature::RETURN_STREAM)
}

/// A decoded packet-open frame.
#[derive(Clone, Debug)]
pub(crate) struct OpenFrame {
  /// Carried by the negotiated frame kind, not the application metadata.
  pub(crate) replyable: bool,
  pub(crate) trace_id: TraceId,
  pub(crate) source: NodeId,
  pub(crate) destination: NodeId,
  pub(crate) protocol: ProtocolTag,
  pub(crate) metadata: StreamMetadata,
  /// The per-hop route envelope. `None` is a direct delivery: the
  /// authenticated source sent the frame straight to this node.
  pub(crate) route: Option<HopState>,
}

/// A decoded packet-ack frame.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct AckFrame {
  pub(crate) trace_id: TraceId,
  pub(crate) status: AckStatus,
  /// Milliseconds since the Unix epoch at the destination's admission.
  pub(crate) admitted_at_millis: i64,
}

/// A decoded packet-chunk frame.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ChunkFrame {
  pub(crate) trace_id: TraceId,
  pub(crate) sequence: u64,
  pub(crate) bytes: ByteVec,
}

/// A decoded packet-end frame. The typed terminal reason separates a
/// sender-completed body from a transport interruption a relay
/// synthesized when its upstream leg died mid-stream, so a destination
/// can never mistake a truncated body for a complete one.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct EndFrame {
  pub(crate) trace_id: TraceId,
  pub(crate) reason: EndReason,
}

/// The typed terminal outcome of one packet stream's end frame.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum EndReason {
  /// The authenticated sender completed the body: a normal end.
  Completed,
  /// A relay's upstream feeding leg died mid-stream: the body is
  /// truncated and the destination surfaces it as a typed
  /// `StreamInterrupted` body error.
  Interrupted,
}

impl EndReason {
  const fn code(self) -> u8 {
    match self {
      Self::Completed => 0,
      Self::Interrupted => 1,
    }
  }

  fn from_code(code: u8) -> Option<Self> {
    match code {
      0 => Some(Self::Completed),
      1 => Some(Self::Interrupted),
      _ => None,
    }
  }
}

/// The wire-carried per-hop route state of one routed open frame
/// (canonical, bounded): the current upstream holder, the visited chain,
/// the remaining caller-selected hop budget, and the remaining path after
/// the holder. Identity fields (trace, source, destination) ride the frame
/// itself and are not duplicated.
#[derive(Encode, Decode)]
#[cbor(array)]
struct RouteWire {
  #[n(0)]
  current: String,
  #[n(1)]
  visited: Vec<String>,
  #[n(2)]
  remaining_hops: u32,
  /// The remaining path after `current`, ending at the destination. Empty
  /// means the next holder plans the remainder from itself.
  #[n(3)]
  path: Vec<String>,
}

#[derive(Encode, Decode)]
#[cbor(array)]
struct OpenWire {
  #[n(0)]
  trace_id: String,
  #[n(1)]
  source: String,
  #[n(2)]
  destination: String,
  #[n(3)]
  protocol: String,
  /// Canonical metadata: key/value pairs sorted by key text, unique keys.
  #[n(4)]
  metadata: Vec<(String, ByteVec)>,
  /// `None` on direct-delivery frames; present only on routed frames.
  #[n(5)]
  route: Option<RouteWire>,
}

#[derive(Encode, Decode)]
#[cbor(array)]
struct ChunkWire {
  #[n(0)]
  trace_id: String,
  #[n(1)]
  sequence: u64,
  #[n(2)]
  bytes: ByteVec,
}

#[derive(Encode, Decode)]
#[cbor(array)]
struct EndWire {
  #[n(0)]
  trace_id: String,
  #[n(1)]
  reason: u8,
}

#[derive(Encode, Decode)]
#[cbor(array)]
struct AckWire {
  #[n(0)]
  trace_id: String,
  #[n(1)]
  outcome: u8,
  #[n(2)]
  admitted_at_millis: i64,
}

/// Encodes one packet-open frame body.
pub(crate) fn encode_open(frame: &OpenFrame) -> Result<Vec<u8>> {
  let metadata = frame
    .metadata
    .entries()
    .map(|(key, value)| (key.as_str().to_owned(), ByteVec::from(value.to_vec())))
    .collect();
  let route = frame.route.as_ref().map(|route| RouteWire {
    current: route.current.to_string(),
    visited: route.visited.iter().map(NodeId::to_string).collect(),
    remaining_hops: route.remaining_hops,
    path: route.path.iter().map(NodeId::to_string).collect(),
  });
  encode_canonical(
    &OpenWire {
      trace_id: frame.trace_id.to_string(),
      source: frame.source.to_string(),
      destination: frame.destination.to_string(),
      protocol: frame.protocol.to_string(),
      metadata,
      route,
    },
    PACKET_CBOR_LIMITS,
  )
}

/// Decodes one packet-open frame body, enforcing the single six-element
/// shape (direct delivery carries a `None` route element), canonical
/// encoding, canonical metadata ordering, the bounded metadata map, and,
/// for routed frames, a duplicate-free visited chain and a duplicate-free
/// remaining path. The caller-selected parser limits bound every decode
/// allocation.
pub(crate) fn decode_open(body: &[u8], limits: CborLimits) -> Result<OpenFrame> {
  let wire: OpenWire = decode_canonical_strict(body, limits, "packet open canonical")?;
  open_from_wire(wire)
}

fn open_from_wire(wire: OpenWire) -> Result<OpenFrame> {
  if !wire.metadata.windows(2).all(|pair| pair[0].0 < pair[1].0) {
    return Err(Error::invalid_input("packet metadata order"));
  }
  let mut metadata = StreamMetadata::new();
  for (key, value) in wire.metadata {
    metadata = metadata.insert(key.parse()?, Arc::from(value.as_slice()))?;
  }
  let destination: NodeId = wire.destination.parse()?;
  let route = match wire.route {
    Some(route) => {
      let current = route.current.parse()?;
      let mut visited: Vec<NodeId> = Vec::with_capacity(route.visited.len());
      for node in route.visited {
        visited.push(node.parse()?);
      }
      // A duplicate-free chain fails closed at the wire boundary.
      if !path_duplicate_free(&visited) {
        return Err(Error::invalid_input("packet route chain"));
      }
      let mut path: Vec<NodeId> = Vec::with_capacity(route.path.len());
      for node in route.path {
        path.push(node.parse()?);
      }
      // The path is structurally one route: duplicate-free. It may stop
      // short of the destination, where the holder of its last entry
      // plans the remainder, so its end is not pinned here.
      if !path_duplicate_free(&path) {
        return Err(Error::invalid_input("packet route path"));
      }
      Some(HopState {
        current,
        visited,
        remaining_hops: route.remaining_hops,
        path,
      })
    }
    None => None,
  };
  Ok(OpenFrame {
    // The body alone cannot grant the right to reuse a trace.
    replyable: false,
    trace_id: wire.trace_id.parse()?,
    source: wire.source.parse()?,
    destination,
    protocol: wire.protocol.parse()?,
    metadata,
    route,
  })
}

/// Encodes one packet-chunk frame body. Chunks above the streaming quantum
/// are rejected before encoding.
pub(crate) fn encode_chunk(frame: &ChunkFrame) -> Result<Vec<u8>> {
  if frame.bytes.len() > MAX_CHUNK_BYTES {
    return Err(Error::invalid_input("packet chunk"));
  }
  encode_canonical(
    &ChunkWire {
      trace_id: frame.trace_id.to_string(),
      sequence: frame.sequence,
      bytes: frame.bytes.clone(),
    },
    PACKET_CBOR_LIMITS,
  )
}

/// Decodes one packet-chunk frame body, enforcing the streaming quantum.
pub(crate) fn decode_chunk(body: &[u8], limits: CborLimits) -> Result<ChunkFrame> {
  let wire: ChunkWire = decode_canonical_strict(body, limits, "packet frame canonical")?;
  if wire.bytes.len() > MAX_CHUNK_BYTES {
    return Err(Error::invalid_input("packet chunk"));
  }
  Ok(ChunkFrame {
    trace_id: wire.trace_id.parse()?,
    sequence: wire.sequence,
    bytes: wire.bytes,
  })
}

/// Encodes one packet-end frame body.
pub(crate) fn encode_end(frame: &EndFrame) -> Result<Vec<u8>> {
  encode_canonical(
    &EndWire {
      trace_id: frame.trace_id.to_string(),
      reason: frame.reason.code(),
    },
    PACKET_CBOR_LIMITS,
  )
}

/// Decodes one packet-end frame body. Unknown terminal reason codes
/// fail closed.
pub(crate) fn decode_end(body: &[u8], limits: CborLimits) -> Result<EndFrame> {
  let wire: EndWire = decode_canonical_strict(body, limits, "packet frame canonical")?;
  let reason =
    EndReason::from_code(wire.reason).ok_or_else(|| Error::invalid_input("packet end reason"))?;
  Ok(EndFrame {
    trace_id: wire.trace_id.parse()?,
    reason,
  })
}

/// Encodes one packet-ack frame body.
pub(crate) fn encode_ack(frame: &AckFrame) -> Result<Vec<u8>> {
  encode_canonical(
    &AckWire {
      trace_id: frame.trace_id.to_string(),
      outcome: frame.status.code(),
      admitted_at_millis: frame.admitted_at_millis,
    },
    PACKET_CBOR_LIMITS,
  )
}

/// Decodes one packet-ack frame body. Unknown outcomes and admission
/// times outside the host clock's range fail closed.
pub(crate) fn decode_ack(body: &[u8], limits: CborLimits) -> Result<AckFrame> {
  let wire: AckWire = decode_canonical_strict(body, limits, "packet frame canonical")?;
  let status =
    AckStatus::from_code(wire.outcome).ok_or_else(|| Error::invalid_input("packet ack outcome"))?;
  crate::time::checked_from_millis(wire.admitted_at_millis)
    .ok_or_else(|| Error::invalid_input("packet ack admission time"))?;
  Ok(AckFrame {
    trace_id: wire.trace_id.parse()?,
    status,
    admitted_at_millis: wire.admitted_at_millis,
  })
}

#[cfg(test)]
mod tests {
  use std::sync::Arc;

  use minicbor::bytes::ByteVec;

  use super::{
    AckFrame, AckStatus, ChunkFrame, EndFrame, EndReason, MAX_CHUNK_BYTES, OpenFrame,
    PACKET_CBOR_LIMITS, decode_ack, decode_chunk, decode_end, decode_open, encode_ack,
    encode_chunk, encode_end, encode_open,
  };
  use crate::{
    ErrorKind, NodeId, ProtocolTag, StreamMetadata, TraceId,
    protocol::{CONTROL_CBOR_LIMITS, encode_canonical},
  };

  fn ids() -> (TraceId, NodeId, NodeId) {
    (
      TraceId::parse("trace-000000000000000000001").unwrap(),
      NodeId::parse("node-000000000000000000001").unwrap(),
      NodeId::parse("node-000000000000000000002").unwrap(),
    )
  }

  fn open_frame() -> OpenFrame {
    let (trace_id, source, destination) = ids();
    let metadata = StreamMetadata::new()
      .insert(
        "radiata.woooo.tech/labels/alpha".parse().unwrap(),
        Arc::from(&b"one"[..]),
      )
      .unwrap()
      .insert(
        "radiata.woooo.tech/labels/beta".parse().unwrap(),
        Arc::from(&b"two"[..]),
      )
      .unwrap();
    OpenFrame {
      replyable: false,
      trace_id,
      source,
      destination,
      protocol: ProtocolTag::parse("radiata.woooo.tech/protocols/test-packets").unwrap(),
      metadata,
      route: None,
    }
  }

  #[test]
  fn tls_transport_packet_open_frame_round_trips_canonically() {
    let frame = open_frame();
    let body = encode_open(&frame).unwrap();
    let decoded = decode_open(&body, PACKET_CBOR_LIMITS).unwrap();
    assert_eq!(decoded.trace_id, frame.trace_id);
    assert_eq!(decoded.source, frame.source);
    assert_eq!(decoded.destination, frame.destination);
    assert_eq!(decoded.protocol, frame.protocol);
    assert_eq!(decoded.metadata, frame.metadata);
    assert_eq!(encode_open(&decoded).unwrap(), body);
    let mut padded = body;
    padded.push(0x00);
    assert!(decode_open(&padded, PACKET_CBOR_LIMITS).is_err());
  }

  #[test]
  fn tls_transport_packet_open_frame_rejects_unordered_metadata() {
    let (trace_id, source, destination) = ids();
    let wire = super::OpenWire {
      trace_id: trace_id.to_string(),
      source: source.to_string(),
      destination: destination.to_string(),
      protocol: "radiata.woooo.tech/protocols/test-packets".to_owned(),
      metadata: vec![
        (
          "radiata.woooo.tech/labels/zeta".to_owned(),
          ByteVec::from(b"1".to_vec()),
        ),
        (
          "radiata.woooo.tech/labels/alpha".to_owned(),
          ByteVec::from(b"2".to_vec()),
        ),
      ],
      route: None,
    };
    let body = encode_canonical(&wire, CONTROL_CBOR_LIMITS).unwrap();
    let error = decode_open(&body, PACKET_CBOR_LIMITS).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::InvalidInput);
  }

  #[test]
  fn tls_transport_packet_chunk_frame_round_trips_and_enforces_quantum() {
    let (trace_id, ..) = ids();
    let frame = ChunkFrame {
      trace_id: trace_id.clone(),
      sequence: 7,
      bytes: ByteVec::from(vec![0xAB; 1_024]),
    };
    let body = encode_chunk(&frame).unwrap();
    let decoded = decode_chunk(&body, PACKET_CBOR_LIMITS).unwrap();
    assert_eq!(decoded, frame);

    let oversize = ChunkFrame {
      trace_id: trace_id.clone(),
      sequence: 8,
      bytes: ByteVec::from(vec![0xAB; MAX_CHUNK_BYTES + 1]),
    };
    let error = encode_chunk(&oversize).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::InvalidInput);

    // A hand-encoded oversize chunk (bypassing the encoder) is rejected at
    // decode as well.
    let wire = super::ChunkWire {
      trace_id: trace_id.to_string(),
      sequence: 9,
      bytes: ByteVec::from(vec![0xAB; MAX_CHUNK_BYTES + 1]),
    };
    let body = encode_canonical(&wire, CONTROL_CBOR_LIMITS).unwrap();
    let error = decode_chunk(&body, PACKET_CBOR_LIMITS).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::InvalidInput);
  }

  #[test]
  fn tls_transport_packet_end_and_ack_frames_round_trip() {
    let (trace_id, ..) = ids();
    for reason in [EndReason::Completed, EndReason::Interrupted] {
      let end = EndFrame {
        trace_id: trace_id.clone(),
        reason,
      };
      let decoded = decode_end(&encode_end(&end).unwrap(), PACKET_CBOR_LIMITS).unwrap();
      assert_eq!(decoded, end);
      // The two terminal outcomes carry distinct wire bytes.
      assert_eq!(decoded.reason, reason);
    }

    for status in [
      AckStatus::Admitted,
      AckStatus::Unsupported,
      AckStatus::Overloaded,
      AckStatus::Failed,
      AckStatus::NoBranch,
    ] {
      let ack = AckFrame {
        trace_id: trace_id.clone(),
        status,
        admitted_at_millis: 1_700_000_000_000,
      };
      let decoded = decode_ack(&encode_ack(&ack).unwrap(), PACKET_CBOR_LIMITS).unwrap();
      assert_eq!(decoded, ack);
    }
  }

  /// The terminal reason is a closed discriminator: unknown codes fail
  /// closed at the wire boundary. A normal end is the only code that
  /// decodes as one.
  #[test]
  fn tls_transport_packet_end_rejects_unknown_reason() {
    let (trace_id, ..) = ids();
    let wire = super::EndWire {
      trace_id: trace_id.to_string(),
      reason: 9,
    };
    let body = encode_canonical(&wire, CONTROL_CBOR_LIMITS).unwrap();
    let error = decode_end(&body, PACKET_CBOR_LIMITS).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::InvalidInput);
  }

  #[test]
  fn ack_decoding_rejects_times_outside_signed_wire_range() {
    let (trace_id, ..) = ids();
    for millis in [i128::from(i64::MIN) - 1, i128::from(i64::MAX) + 1] {
      let time = minicbor::data::Int::try_from(millis).unwrap();
      let wire = (trace_id.to_string(), AckStatus::Admitted.code(), time);
      let body = encode_canonical(&wire, CONTROL_CBOR_LIMITS).unwrap();
      let error = decode_ack(&body, PACKET_CBOR_LIMITS).unwrap_err();
      assert_eq!(error.kind(), ErrorKind::InvalidInput);
    }
  }

  #[test]
  fn ack_decoding_requires_a_host_representable_admission_time() {
    use std::time::{Duration, UNIX_EPOCH};

    let (trace_id, ..) = ids();
    for millis in [i64::MIN, -1, 0, 1, i64::MAX] {
      let wire = super::AckWire {
        trace_id: trace_id.to_string(),
        outcome: AckStatus::Admitted.code(),
        admitted_at_millis: millis,
      };
      let body = encode_canonical(&wire, CONTROL_CBOR_LIMITS).unwrap();
      let decoded = decode_ack(&body, PACKET_CBOR_LIMITS);
      let offset = Duration::from_millis(millis.unsigned_abs());
      let instant = if millis < 0 {
        UNIX_EPOCH.checked_sub(offset)
      } else {
        UNIX_EPOCH.checked_add(offset)
      };
      match instant {
        Some(_) => assert_eq!(decoded.unwrap().admitted_at_millis, millis),
        None => assert_eq!(decoded.unwrap_err().kind(), ErrorKind::InvalidInput),
      }
    }
  }

  #[test]
  fn tls_transport_packet_ack_rejects_unknown_outcome() {
    let (trace_id, ..) = ids();
    let wire = super::AckWire {
      trace_id: trace_id.to_string(),
      outcome: 9,
      admitted_at_millis: 0,
    };
    let body = encode_canonical(&wire, CONTROL_CBOR_LIMITS).unwrap();
    let error = decode_ack(&body, PACKET_CBOR_LIMITS).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::InvalidInput);
  }

  #[test]
  fn tls_transport_packet_frames_reject_malformed_ids() {
    let wire = super::EndWire {
      trace_id: "trace_NOT-CANONICAL".to_owned(),
      reason: 0,
    };
    let body = encode_canonical(&wire, CONTROL_CBOR_LIMITS).unwrap();
    let error = decode_end(&body, PACKET_CBOR_LIMITS).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::InvalidInput);

    let wire = super::OpenWire {
      trace_id: "trace-000000000000000000001".to_owned(),
      source: "node-000000000000000000001".to_owned(),
      destination: "node-000000000000000000002".to_owned(),
      protocol: "radiata.woooo.tech/features/not-a-protocol".to_owned(),
      metadata: Vec::new(),
      route: None,
    };
    let body = encode_canonical(&wire, CONTROL_CBOR_LIMITS).unwrap();
    let error = decode_open(&body, PACKET_CBOR_LIMITS).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::InvalidInput);
  }
}

#[cfg(test)]
mod route_tests {
  use std::sync::Arc;

  use super::{OpenFrame, PACKET_CBOR_LIMITS, RouteWire, decode_open, encode_open};
  use crate::{
    ErrorKind, NodeId, ProtocolTag, StreamMetadata, TraceId,
    protocol::{CONTROL_CBOR_LIMITS, encode_canonical},
    routing::HopState,
  };

  fn ids() -> (TraceId, NodeId, NodeId, NodeId) {
    (
      TraceId::parse("trace-000000000000000000001").unwrap(),
      NodeId::parse("node-000000000000000000001").unwrap(),
      NodeId::parse("node-000000000000000000002").unwrap(),
      NodeId::parse("node-000000000000000000003").unwrap(),
    )
  }

  /// The current routed-frame shape round-trips canonically with its
  /// per-hop state, including the remaining path.
  #[test]
  fn routed_open_frame_round_trips_canonically() {
    let (trace_id, source, destination, holder) = ids();
    let frame = OpenFrame {
      replyable: false,
      trace_id,
      source: source.clone(),
      destination: destination.clone(),
      protocol: ProtocolTag::parse("radiata.woooo.tech/protocols/test-packets").unwrap(),
      metadata: StreamMetadata::new(),
      route: Some(HopState {
        current: holder.clone(),
        visited: vec![source],
        remaining_hops: 3,
        path: vec![destination.clone()],
      }),
    };
    let body = encode_open(&frame).unwrap();
    let decoded = decode_open(&body, PACKET_CBOR_LIMITS).unwrap();
    assert_eq!(decoded.destination, destination);
    // Canonical: re-encoding reproduces the exact bytes.
    assert_eq!(encode_open(&decoded).unwrap(), body);
    let route = decoded.route.unwrap();
    assert_eq!(route.current, holder);
    assert_eq!(
      route.visited,
      vec![NodeId::parse("node-000000000000000000001").unwrap()]
    );
    assert_eq!(route.remaining_hops, 3);
    assert_eq!(route.path, vec![destination]);
  }

  /// A frame without a route decodes with `None` route state (direct
  /// delivery) through the single six-field wire shape.
  #[test]
  fn direct_open_frame_decodes_without_route_state() {
    let (trace_id, source, destination, _) = ids();
    let frame = OpenFrame {
      replyable: false,
      trace_id,
      source: source.clone(),
      destination: destination.clone(),
      protocol: ProtocolTag::parse("radiata.woooo.tech/protocols/test-packets").unwrap(),
      metadata: StreamMetadata::new(),
      route: None,
    };
    let body = encode_open(&frame).unwrap();
    let decoded = decode_open(&body, PACKET_CBOR_LIMITS).unwrap();
    assert!(decoded.route.is_none());
    assert_eq!(decoded.source, source);
    assert_eq!(decoded.destination, destination);
    assert_eq!(encode_open(&decoded).unwrap(), body);

    // Padded bodies fail closed through the same single path.
    let mut padded = body;
    padded.push(0x00);
    assert!(decode_open(&padded, PACKET_CBOR_LIMITS).is_err());

    // A seventh field makes the open frame invalid.
    let mut oversized = encode_open(&frame).unwrap();
    oversized[0] = 0x87;
    oversized.extend_from_slice(&[0x00]);
    let error = decode_open(&oversized, PACKET_CBOR_LIMITS).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::InvalidInput);
  }

  /// A duplicate-free chain is enforced at the wire boundary; reordered
  /// (non-canonical) label maps and padded frames fail closed.
  #[test]
  fn routed_open_frame_rejects_duplicate_chain_entries() {
    let (trace_id, source, destination, _) = ids();
    let wire = super::OpenWire {
      trace_id: trace_id.to_string(),
      source: source.to_string(),
      destination: destination.to_string(),
      protocol: "radiata.woooo.tech/protocols/test-packets".to_owned(),
      metadata: Vec::new(),
      route: Some(RouteWire {
        current: "node-000000000000000000009".to_owned(),
        visited: vec![
          "node-000000000000000000005".to_owned(),
          "node-000000000000000000005".to_owned(),
        ],
        remaining_hops: 2,
        path: vec![destination.to_string()],
      }),
    };
    let body = encode_canonical(&wire, CONTROL_CBOR_LIMITS).unwrap();
    assert!(decode_open(&body, PACKET_CBOR_LIMITS).is_err());

    // Truncation and padding stay rejected on routed frames too.
    let frame = OpenFrame {
      replyable: false,
      trace_id,
      source,
      destination,
      protocol: ProtocolTag::parse("radiata.woooo.tech/protocols/test-packets").unwrap(),
      metadata: StreamMetadata::new()
        .insert(
          "radiata.woooo.tech/labels/alpha".parse().unwrap(),
          Arc::from(&b"v"[..]),
        )
        .unwrap(),
      route: Some(HopState {
        current: NodeId::parse("node-000000000000000000009").unwrap(),
        visited: Vec::new(),
        remaining_hops: 1,
        path: Vec::new(),
      }),
    };
    let body = encode_open(&frame).unwrap();
    let mut truncated = body.clone();
    truncated.pop();
    assert!(decode_open(&truncated, PACKET_CBOR_LIMITS).is_err());
  }

  /// The remaining path is structurally one route: a duplicate entry
  /// fails closed at the wire boundary, while a path that stops short of
  /// the destination is a legal prefix (the last holder plans the rest).
  #[test]
  fn routed_open_frame_rejects_a_malformed_remaining_path() {
    let (trace_id, source, destination, _) = ids();
    let frame = |path: Vec<String>| super::OpenWire {
      trace_id: trace_id.to_string(),
      source: source.to_string(),
      destination: destination.to_string(),
      protocol: "radiata.woooo.tech/protocols/test-packets".to_owned(),
      metadata: Vec::new(),
      route: Some(RouteWire {
        current: "node-000000000000000000009".to_owned(),
        visited: Vec::new(),
        remaining_hops: 4,
        path,
      }),
    };
    let malformed = vec![
      "node-000000000000000000005".to_owned(),
      "node-000000000000000000005".to_owned(),
      destination.to_string(),
    ];
    let body = encode_canonical(&frame(malformed), CONTROL_CBOR_LIMITS).unwrap();
    let error = decode_open(&body, PACKET_CBOR_LIMITS).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::InvalidInput);
    // A duplicate-free prefix decodes, even when it stops short of the
    // destination.
    let body = encode_canonical(
      &frame(vec!["node-000000000000000000005".to_owned()]),
      CONTROL_CBOR_LIMITS,
    )
    .unwrap();
    let decoded = decode_open(&body, PACKET_CBOR_LIMITS).unwrap();
    assert_eq!(decoded.route.unwrap().path.len(), 1);
  }
}
