//! The shared canonical-CBOR codec behind [`TaskOutput`].
//!
//! A core verb's result crosses the task table as bytes, so the typed
//! result is recovered by decoding the payload under the kind it was
//! produced as. Each per-domain task output codec lives next to the type
//! it produces, over this module's one canonical CBOR form
//! ([`crate::protocol::encode_canonical`] /
//! [`crate::protocol::decode_canonical`]), so the payloads are
//! self-delimiting, canonically ordered, and validated against the same
//! limits every other crate payload uses.
//!
//! The wire structs stay private: no `minicbor` type or derive reaches
//! the public surface. Each `encode_*` names the kind it produces and
//! each `decode_*` names the type it rebuilds, so the one caller
//! [`TaskResult`](crate::task::TaskResult) reads as a table of the
//! verb surface.

use minicbor::{Decode, Encode};

use crate::{
  Digest, Error, LabelKey, LabelSet, LabelValue, Result, TaskOutput,
  label::{LABEL_SET_MAX_ENTRIES, LABEL_VALUE_MAX_BYTES},
  protocol::{CborLimits, decode_canonical, encode_canonical, tag::MAX_TAG_LEN},
};

/// One maximal label entry's wire budget: a full-length key text plus a
/// full-length value text.
const LABEL_ENTRY_BUDGET: usize = MAX_TAG_LEN + LABEL_VALUE_MAX_BYTES;

/// The framing headroom over the maximal label set: the non-label fields
/// a core result may also carry (names, ids, digests, and timestamps)
/// plus the CBOR framing itself. Member views use the descriptor's own
/// limits instead, since they also carry the full endpoint list.
const FRAMING_HEADROOM: usize = 4 * 1024;

/// The default bounds, derived from the label limits: the body budget is
/// the maximal label set a payload may carry
/// ([`LABEL_SET_MAX_ENTRIES`] * ([`MAX_TAG_LEN`] + [`LABEL_VALUE_MAX_BYTES`]))
/// plus the framing headroom, so a record that is legitimate under the
/// label limits can never overflow its own task output; an overflow
/// would turn an already-landed write into an internal failure.
const OUTPUT_LIMITS: CborLimits = CborLimits::new(
  8,
  256,
  LABEL_SET_MAX_ENTRIES * LABEL_ENTRY_BUDGET + FRAMING_HEADROOM,
);

/// The decode failure context: the bytes are crate-produced, so a
/// payload that does not decode is a drift between the stored kind and
/// its payload, never caller data.
pub(crate) const DECODE_FAILURE: &str = "task output decode";

// -- the shared codec ---------------------------------------------------

/// Encodes one core result payload.
pub(crate) fn encode<T: Encode<()>>(value: &T) -> Result<TaskOutput> {
  encode_with_limits(value, OUTPUT_LIMITS)
}

pub(crate) fn encode_with_limits<T: Encode<()>>(
  value: &T, limits: CborLimits,
) -> Result<TaskOutput> {
  let bytes = encode_canonical(value, limits).map_err(|_| Error::internal("task output encode"))?;
  Ok(TaskOutput::new(bytes.into()))
}

/// Decodes one core result's payload.
pub(crate) fn decode<'bytes, T: Decode<'bytes, ()>>(bytes: &'bytes [u8]) -> Result<T> {
  decode_with_limits(bytes, OUTPUT_LIMITS)
}

pub(crate) fn decode_with_limits<'bytes, T: Decode<'bytes, ()>>(
  bytes: &'bytes [u8], limits: CborLimits,
) -> Result<T> {
  decode_canonical(bytes, limits).map_err(|_| Error::internal(DECODE_FAILURE))
}

/// Maps one field's parse failure onto the typed internal error: the
/// bytes are crate-produced, so a field that does not parse is a drift
/// between the stored kind and its payload.
pub(crate) fn decode_field<T>(value: Result<T>) -> Result<T> {
  value.map_err(|_| Error::internal(DECODE_FAILURE))
}

#[derive(Decode, Encode)]
#[cbor(array)]
pub(crate) struct LabelWire {
  #[n(0)]
  key: String,
  #[n(1)]
  value: String,
}

impl LabelWire {
  pub(crate) fn decode_entry(&self) -> Result<(LabelKey, LabelValue)> {
    Ok((
      decode_field(LabelKey::parse(&self.key))?,
      decode_field(LabelValue::parse(&self.value))?,
    ))
  }
}

pub(crate) fn label_entries(labels: &LabelSet) -> Vec<LabelWire> {
  labels
    .entries()
    .map(|(key, value)| LabelWire {
      key: key.as_str().to_owned(),
      value: value.as_str().to_owned(),
    })
    .collect()
}

pub(crate) fn decode_digest(bytes: &[u8]) -> Result<Digest> {
  let bytes = bytes
    .try_into()
    .map_err(|_| Error::internal(DECODE_FAILURE))?;
  Ok(Digest::from_bytes(bytes))
}

#[cfg(test)]
mod tests {
  use std::time::{Duration, SystemTime};

  use crate::{
    ConnectivityStatus, Digest, Endpoint, LabelKey, LabelSet, LabelValue, LeaveOutcome, ListenerId,
    MemberStatus, MemberView, MergeView, NodeId, ReceiptRetentionReport, RecoveryView,
    ResourceLabels, ResourceMutationView, ResourceName, ResourceUri, ResourceVersion, ResourceView,
    RevokeOutcome,
    identity::{
      cleanup::{decode_checkpoint, encode_checkpoint},
      credential::{decode_credential, encode_credential},
      leave::{decode_leave, encode_leave},
      merge::{decode_join, encode_join},
      revocation::{decode_revoke, encode_revoke},
    },
    label::LABEL_SET_MAX_ENTRIES,
    membership::{NodeDescriptor, decode_member, encode_member, member_view},
    protocol::tag::MAX_TAG_LEN,
    resource::{decode_resource_mutation, encode_resource_mutation},
    runtime::{
      listeners::{decode_listen, encode_listen},
      recovery::{decode_recovery, encode_recovery},
    },
    session::{decode_connect, encode_connect},
    storage::receipt::{decode_receipt_retention, encode_receipt_retention},
    task::{decode_unit, encode_unit},
  };

  fn node(suffix: char) -> NodeId {
    NodeId::parse(&format!("node-00000000000000000000{suffix}")).expect("node id")
  }

  fn labels() -> LabelSet {
    LabelSet::new()
      .insert(
        LabelKey::parse("example.com/labels/lane").expect("key"),
        LabelValue::parse("one").expect("value"),
      )
      .expect("labels")
  }

  fn resource_mutation() -> ResourceMutationView {
    let labels = ResourceLabels::new(
      LabelValue::parse("document").expect("type"),
      ResourceUri::parse("file:///one").expect("uri"),
    )
    .custom(
      LabelKey::parse("example.com/labels/lane").expect("key"),
      LabelValue::parse("two").expect("value"),
    )
    .expect("labels");
    ResourceMutationView::new(
      ResourceView::new(
        ResourceName::parse("example.com/resources/one").expect("name"),
        labels,
        ResourceVersion::from_parts(
          SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000),
          node('a'),
          false,
          Digest::from_bytes([3; 32]),
        ),
      ),
      true,
    )
  }

  fn member() -> MemberView {
    MemberView::new(
      node('b'),
      crate::identity::testing::scripted_public_key_from_seed([5; 32]),
      9,
      Digest::from_bytes([7; 32]),
      ConnectivityStatus::Reachable,
      vec![Endpoint::parse("wss://127.0.0.1:9000").expect("endpoint")],
      labels(),
    )
    .with_status(MemberStatus::Left)
  }

  /// Every core payload survives its own encode/decode pair unchanged:
  /// the typed result a `wait` recovers is exactly the effect's result.
  #[test]
  fn every_core_payload_round_trips() {
    let merge = MergeView::new(node('a'), node('b'));
    assert_eq!(
      decode_join(encode_join(&merge).expect("encode").bytes()).expect("decode"),
      merge
    );

    let leave = LeaveOutcome::new(node('c'), node('d'));
    assert_eq!(
      decode_leave(encode_leave(&leave).expect("encode").bytes()).expect("decode"),
      leave
    );

    let peer = node('e');
    assert_eq!(
      decode_connect(encode_connect(&peer).expect("encode").bytes()).expect("decode"),
      peer
    );

    let unit = encode_unit().expect("encode");
    decode_unit(unit.bytes()).expect("decode");

    let watermark = 41_i64;
    assert_eq!(
      decode_checkpoint(encode_checkpoint(watermark).expect("encode").bytes()).expect("decode"),
      watermark
    );

    let listener = crate::ListenerView::new(
      ListenerId::parse("listener-000000000000000000001").expect("listener"),
      Endpoint::parse("wss://127.0.0.1:9001").expect("endpoint"),
    );
    assert_eq!(
      decode_listen(encode_listen(&listener).expect("encode").bytes()).expect("decode"),
      listener
    );

    let mutation = resource_mutation();
    assert_eq!(
      decode_resource_mutation(encode_resource_mutation(&mutation).expect("encode").bytes())
        .expect("decode"),
      mutation
    );

    let member = member();
    assert_eq!(
      decode_member(encode_member(&member).expect("encode").bytes()).expect("decode"),
      member
    );

    let expires_at = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_123);
    assert_eq!(
      decode_credential(encode_credential(expires_at).expect("encode").bytes())
        .expect("decode")
        .expires_at(),
      expires_at
    );

    let recovery = RecoveryView::new(
      true,
      3,
      Some(SystemTime::UNIX_EPOCH + Duration::from_secs(7)),
    );
    assert_eq!(
      decode_recovery(encode_recovery(&recovery).expect("encode").bytes()).expect("decode"),
      recovery
    );
    let idle = RecoveryView::new(false, 0, None);
    assert_eq!(
      decode_recovery(encode_recovery(&idle).expect("encode").bytes()).expect("decode"),
      idle
    );

    let report = ReceiptRetentionReport::new(7, true);
    assert_eq!(
      decode_receipt_retention(encode_receipt_retention(&report).expect("encode").bytes())
        .expect("decode"),
      report
    );

    let revoke = RevokeOutcome::new(node('f'), true);
    assert_eq!(
      decode_revoke(encode_revoke(&revoke).expect("encode").bytes()).expect("decode"),
      revoke
    );
  }

  /// The instant codec is the shared signed-millisecond representation:
  /// exact to the millisecond on both sides of the epoch, so a
  /// pre-epoch stamp keeps a distinct, negative reading.
  #[test]
  fn instants_round_trip_across_the_epoch() {
    let after = SystemTime::UNIX_EPOCH + Duration::from_millis(1_700_000_000_123);
    let before = SystemTime::UNIX_EPOCH - Duration::from_millis(1_500);
    let epoch = SystemTime::UNIX_EPOCH;
    for instant in [epoch, after, before] {
      let output = encode_credential(instant).unwrap();
      let decoded = decode_credential(output.bytes()).unwrap();
      assert_eq!(decoded.expires_at(), instant);
    }
  }

  /// The body bound is derived from the label limits: a payload carrying
  /// the maximal label set ([`LABEL_SET_MAX_ENTRIES`] entries at the full
  /// [`MAX_TAG_LEN`] key length and the maximal 256-byte value length)
  /// encodes and round-trips. The label text alone exceeds 16 KiB, so
  /// this pins that a legitimate record can never overflow its own task
  /// output.
  #[test]
  fn a_maximal_label_set_round_trips_at_the_derived_bound() {
    // A full-length key: the 62-byte domain + `labels` + the 58-byte
    // zero-padded name total exactly MAX_TAG_LEN bytes (each component
    // stays inside its own 63-byte cap).
    let max_key = |index: usize| {
      LabelKey::parse(&format!("{}.com/labels/k{index:057}", "d".repeat(58))).expect("key")
    };
    assert_eq!(max_key(0).as_str().len(), MAX_TAG_LEN);
    let maximal_labels = || {
      let mut labels = LabelSet::new();
      for index in 0..LABEL_SET_MAX_ENTRIES {
        let value =
          LabelValue::parse(&"v".repeat(crate::label::LABEL_VALUE_MAX_BYTES)).expect("value");
        labels = labels.insert(max_key(index), value).expect("labels");
      }
      labels
    };

    let member = MemberView::new(
      node('b'),
      crate::identity::testing::scripted_public_key_from_seed([5; 32]),
      9,
      Digest::from_bytes([7; 32]),
      ConnectivityStatus::Reachable,
      Vec::new(),
      maximal_labels(),
    )
    .with_status(MemberStatus::Left);
    let encoded = encode_member(&member).expect("a maximal member view encodes");
    assert!(
      encoded.bytes().len() > 16 * 1024,
      "the maximal payload must exceed the retired hand-set bound"
    );
    assert_eq!(
      decode_member(encoded.bytes()).expect("decode"),
      member,
      "the maximal payload round-trips"
    );

    let mut labels = ResourceLabels::new(
      LabelValue::parse("document").expect("type"),
      ResourceUri::parse("file:///one").expect("uri"),
    );
    for index in 0..LABEL_SET_MAX_ENTRIES {
      let value =
        LabelValue::parse(&"v".repeat(crate::label::LABEL_VALUE_MAX_BYTES)).expect("value");
      labels = labels.custom(max_key(index), value).expect("labels");
    }
    let mutation = ResourceMutationView::new(
      ResourceView::new(
        ResourceName::parse("example.com/resources/one").expect("name"),
        labels,
        ResourceVersion::from_parts(
          SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000),
          node('a'),
          false,
          Digest::from_bytes([3; 32]),
        ),
      ),
      true,
    );
    let encoded = encode_resource_mutation(&mutation).expect("maximal mutation encodes");
    assert_eq!(
      decode_resource_mutation(encoded.bytes()).expect("decode"),
      mutation
    );
  }

  #[test]
  fn member_output_fits_the_descriptor_endpoint_and_body_budgets() {
    // Fill the control-plane collection and leave room for the public key.
    let host = "x".repeat(32);
    let endpoints = (0..1_024)
      .map(|index| Endpoint::parse(&format!("wss://n{index:04}.{host}.example:9000")).unwrap())
      .collect();
    let descriptor = NodeDescriptor::new(
      node('b'),
      crate::identity::testing::scripted_public_key_from_seed([5; 32]),
      endpoints,
      9,
      1,
    )
    .with_labels(labels());
    let view = member_view(&descriptor, ConnectivityStatus::Connected).unwrap();
    let encoded = encode_member(&view).unwrap();
    assert!(encoded.bytes().len() > super::OUTPUT_LIMITS.max_body_len());
    assert!(encoded.bytes().len() <= descriptor.encode().unwrap().len());
    assert_eq!(decode_member(encoded.bytes()).unwrap(), view);
  }

  /// A payload that is not the shape its kind owns is the typed internal
  /// error, never caller data: the stored bytes are crate-produced.
  #[test]
  fn a_payload_of_the_wrong_shape_is_a_typed_internal_error() {
    let error =
      decode_leave(encode_checkpoint(9).expect("encode").bytes()).expect_err("wrong shape");
    assert_eq!(error.kind(), crate::ErrorKind::Internal);
    assert_eq!(error.context(), "task output decode");
  }
}
