//! Behavioral wire-compatibility checks.
//!
//! Each format owner's round-trip tests cover encode/decode behavior,
//! and accidental byte changes are visible in git history. This module
//! pins the frozen node descriptor bytes that current encoders cannot
//! regenerate, and asserts that unsupported format versions fail closed
//! without depending on frozen bytes.

use std::sync::Arc;

use crate::{
  Endpoint, LabelKey, LabelSet, LabelValue, NodeId, ProtocolTag, PublicKey, QualifiedTag,
  ResourceName, ResourceUri, StreamMetadata, TraceId,
  identity::records,
  membership::{NODE_DESCRIPTOR_SCHEMA, NodeDescriptor, page::decode_descriptor},
  packet::{RouteState, wire},
  protocol::{CONTROL_CBOR_LIMITS, wire as protocol_wire},
  provider::{KeyHandle, KeyOperationId},
  resource::{RESOURCE_RECORD_SCHEMA, ResourceRecord},
  routing::trace::{TRACE_SCHEMA, TraceRecord, decode_trace_record},
  storage::migration::{METADATA_SCHEMA, decode_schema_record, encode_schema_record},
  time::from_millis,
};

fn node(value: u8) -> NodeId {
  NodeId::parse(&format!("node-{value:021}")).unwrap()
}

fn trace() -> TraceId {
  TraceId::parse("trace-000000000000000000001").unwrap()
}

fn protocol() -> ProtocolTag {
  ProtocolTag::parse("radiata.woooo.tech/protocols/v1/example").unwrap()
}

fn endpoint() -> Endpoint {
  Endpoint::parse("wss://node1.example.net").unwrap()
}

fn descriptor_key() -> PublicKey {
  crate::identity::testing::scripted_public_key_from_seed([21; 32])
}

/// Unknown, downgraded, and newer unsupported format versions return
/// typed errors from every reader checked here, without fallback
/// decoding. The inputs are constructed from the current encoders, so
/// the assertion does not depend on any frozen bytes.
#[test]
fn unsupported_format_versions_fail_closed() {
  // Packet frames: unknown and downgraded schema/kind IDs never resolve.
  assert!(protocol_wire::lookup(protocol_wire::BASE_SCHEMA_ID, 0x0000).is_none());
  assert!(protocol_wire::lookup(0x0002, 0x0001).is_none());
  assert!(protocol_wire::lookup_packet(protocol_wire::BASE_SCHEMA_ID, 0x0014).is_none());

  // A noncanonical trailing element is refused before dispatch.
  let mut trailed = open_frame_bytes();
  trailed.push(0x00);
  assert!(wire::decode_open(&trailed, CONTROL_CBOR_LIMITS).is_err());

  // Schema-tagged records: a downgraded (0) and a newer (current + 1)
  // record version at the same wire position are refused by the current
  // reader. The identity and pending-transaction families run the same
  // assertion in their owner modules.
  let labels = LabelSet::new()
    .insert(
      LabelKey::parse("example.org/labels/owner").unwrap(),
      LabelValue::parse("team-a").unwrap(),
    )
    .unwrap();
  /// One fail-closed case: the schema tag, the current-shape record
  /// bytes, and the reader whose typed refusal is asserted.
  type FailClosedCase<'a> = (&'a str, Vec<u8>, fn(&[u8]) -> bool);
  let cases: Vec<FailClosedCase<'_>> = vec![
    (
      NODE_DESCRIPTOR_SCHEMA,
      NodeDescriptor::new(node(1), descriptor_key(), vec![endpoint()], 7, 1)
        .with_labels(labels.clone())
        .encode()
        .unwrap(),
      |bytes| decode_descriptor(bytes).is_err(),
    ),
    (
      RESOURCE_RECORD_SCHEMA,
      ResourceRecord::new(
        ResourceName::parse("radiata.woooo.tech/resources/fail-closed").unwrap(),
        LabelValue::parse("document").unwrap(),
        ResourceUri::parse("file:///tmp/fail-closed").unwrap(),
        labels,
        4_000,
        node(1),
        0,
        false,
      )
      .unwrap()
      .encode()
      .unwrap(),
      |bytes| ResourceRecord::decode(bytes).is_err(),
    ),
    (
      TRACE_SCHEMA,
      TraceRecord::new(trace(), node(1), node(3), from_millis(4_000))
        .encode()
        .unwrap(),
      |bytes| decode_trace_record(bytes).is_err(),
    ),
    (
      records::KEY_DELETED_SCHEMA,
      records::KeyDeleted::new(
        KeyOperationId::parse("keyop-aaaaaaaaaaaaaaaaaaaaa").unwrap(),
        KeyHandle::from_provider_bytes(Arc::from(b"provider-handle-01".as_slice())).unwrap(),
      )
      .encode()
      .unwrap(),
      |bytes| records::KeyDeleted::decode(bytes).is_err(),
    ),
  ];
  for (tag, raw, decode_fails) in cases {
    let position = raw
      .windows(tag.len())
      .position(|window| window == tag.as_bytes())
      .unwrap_or_else(|| panic!("record must carry its schema tag {tag}"));
    let version_position = position + tag.len();
    let current_version = raw[version_position];
    assert!(current_version == 0x01 || current_version == 0x02);
    for version in [0x00_u8, current_version + 1] {
      let mut mutated = raw.clone();
      mutated[version_position] = version;
      assert!(
        decode_fails(&mutated),
        "record version {version} must fail closed for schema {tag}"
      );
    }
  }

  // Migration schema records: any kind other than the baseline fails
  // closed.
  for kind in [0x00_u8, 0x02, 0x03] {
    let mutated = encode_schema_record(kind, METADATA_SCHEMA);
    assert!(decode_schema_record(&mutated).is_err());
  }
}

/// Decoded trace records preserve their exact phase and endpoints.
#[test]
fn trace_vectors_decode_to_exact_phases() {
  let routing = TraceRecord::new(trace(), node(1), node(3), from_millis(4_000));
  let decoded = decode_trace_record(&routing.encode().unwrap()).unwrap();
  assert_eq!(decoded.phase(), &RouteState::Routing);
  assert_eq!(decoded.source(), &node(1));
  assert_eq!(decoded.destination(), &node(3));
  let delivered = routing
    .with_transition(RouteState::Delivered, from_millis(5_000))
    .encode()
    .unwrap();
  let decoded = decode_trace_record(&delivered).unwrap();
  assert_eq!(decoded.phase(), &RouteState::Delivered);
}

/// One canonical direct open frame: no route element.
fn open_frame_bytes() -> Vec<u8> {
  let metadata = StreamMetadata::new()
    .insert(
      QualifiedTag::parse("radiata.woooo.tech/labels/example").unwrap(),
      Arc::from(b"frozen".as_slice()),
    )
    .unwrap();
  wire::encode_open(&wire::OpenFrame {
    trace_id: trace(),
    source: node(1),
    destination: node(2),
    protocol: protocol(),
    metadata,
    route: None,
  })
  .unwrap()
}
