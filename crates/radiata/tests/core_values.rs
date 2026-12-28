use std::time::Duration;

use proptest::prelude::*;
use radiata::{
  Digest, Endpoint, ErrorKind, FeatureTag, NodeConfig, NodeId, ProviderErrorContext,
  ProviderErrorKind, PublicKey, QualifiedTag, RecoveryConfig, Signature, TraceId, TransactionId,
};

#[test]
fn core_ids_reject_noncanonical_forms() {
  for value in [
    "node-0123456789abcdefghij",
    "node-0123456789abcdefghijkl",
    "node-0123456789abcdefghij-",
    " node-0123456789abcdefghijk",
    "Node-0123456789abcdefghijk",
    "node_0123456789abcdefghijk",
    "node-0123456789ABCDEFGHIJK",
  ] {
    assert_eq!(
      NodeId::parse(value).unwrap_err().kind(),
      ErrorKind::InvalidInput
    );
  }

  for value in [
    "txn-abcdefghijklmnopqrst",
    "txn-abcdefghijklmnopqrstuv",
    "txn-abcdefghijklmnopqrst-",
    "Txn-abcdefghijklmnopqrstu",
  ] {
    assert_eq!(
      TransactionId::parse(value).unwrap_err().kind(),
      ErrorKind::InvalidInput,
    );
  }
}

#[test]
fn core_tags_reject_noncanonical_namespaces() {
  let too_long_name = "a".repeat(64);
  let too_long_tag = format!("example.com/features/{too_long_name}");
  for value in [
    "example..com/features/work",
    "example.com/features/-work",
    "example.com/features/work-",
    "example.com/features/work/extra",
    "example.com/features/wörk",
    "radiata.woooo.tech/crypto/v1/admission-grant",
    // Canonical domains only: the trailing dot, uppercase spellings, and
    // underscores all parse as DNS grammar but must not become tag
    // identities.
    "example.com./features/work",
    "EXAMPLE.com/features/work",
    "under_score.example.com/features/work",
    too_long_tag.as_str(),
  ] {
    assert!(QualifiedTag::parse(value).is_err(), "accepted {value:?}");
  }

  // The reserved builtin-domain crypto category cannot be bypassed by a
  // non-canonical spelling: every case or dot variant is rejected before
  // any reserved comparison sees it.
  for value in [
    "RADIATA.WOOOO.TECH/crypto/v1/session",
    "radiata.woooo.tech./crypto/v1/session",
  ] {
    assert!(QualifiedTag::parse(value).is_err(), "accepted {value:?}");
  }
}

#[test]
fn core_endpoints_reject_noncanonical_dns_hosts() {
  for value in [
    // Trailing dot, uppercase spelling, and underscore all parse as DNS
    // grammar; canonical endpoints reject them so text equality stays
    // identity.
    "wss://relay.example.com.:443",
    "wss://Relay.Example.COM:443",
    "wss://under_score.example.com:443",
  ] {
    assert!(Endpoint::parse(value).is_err(), "accepted {value:?}");
  }
}

#[test]
fn route_capacity_defaults_to_8192_and_requires_a_positive_value() {
  assert_eq!(NodeConfig::new().route_capacity(), 8_192);
  assert_eq!(
    NodeConfig::new()
      .with_route_capacity(1)
      .unwrap()
      .route_capacity(),
    1
  );
  assert_eq!(
    NodeConfig::new().with_route_capacity(0).unwrap_err().kind(),
    ErrorKind::InvalidInput
  );
}

#[test]
fn core_config_rejects_only_invalid_foundation_relationships() {
  assert!(RecoveryConfig::new(0, Duration::from_secs(1), Duration::from_secs(2)).is_err());
  assert!(RecoveryConfig::new(1, Duration::ZERO, Duration::from_secs(2)).is_err());
  assert!(RecoveryConfig::new(1, Duration::from_secs(2), Duration::from_secs(1)).is_err());
  assert!(
    NodeConfig::new()
      .with_anti_entropy_schedule("not-a-schedule")
      .is_err()
  );
  assert!(NodeConfig::new().with_session_queue_limits(0, 1).is_err());
  assert!(NodeConfig::new().with_session_queue_limits(1, 0).is_err());
  assert!(
    NodeConfig::new()
      .with_receipt_retention(Duration::ZERO)
      .is_err()
  );

  let feature = FeatureTag::parse("example.com/features/work").unwrap();
  let config = NodeConfig::new().require_feature(feature.clone()).unwrap();
  assert_eq!(
    config.require_feature(feature).unwrap_err().kind(),
    ErrorKind::Conflict
  );
}

#[test]
fn core_provider_errors_match_manifest() {
  let cases = [
    (
      ProviderErrorKind::UnsupportedSchema,
      ErrorKind::UnsupportedSchema,
    ),
    (ProviderErrorKind::CommitUnknown, ErrorKind::CommitUnknown),
    (
      ProviderErrorKind::ResourceExhausted,
      ErrorKind::ResourceExhausted,
    ),
  ];
  for (provider, expected) in cases {
    let error = radiata::Error::provider(provider, ProviderErrorContext::StorageScan);
    assert_eq!(error.kind(), expected);
    assert_eq!(error.context(), "storage scan");
  }
}

#[test]
fn core_byte_wrappers_require_explicit_access() {
  let digest = Digest::from_bytes([7; 32]);
  let algorithm = radiata::SignatureAlgorithmId::ml_dsa_65();
  let public_key = PublicKey::from_bytes(algorithm.clone(), vec![8; 32]).unwrap();
  let signature = Signature::from_bytes(algorithm, vec![9; 64]).unwrap();

  assert_eq!(digest.as_bytes(), &[7; 32]);
  assert_eq!(public_key.as_bytes(), &[8; 32]);
  assert_eq!(signature.as_bytes(), &[9; 64]);
  assert_eq!(format!("{digest:?}"), "Digest(..)");
  assert!(format!("{public_key:?}").starts_with("PublicKey"));
  assert!(format!("{signature:?}").starts_with("Signature"));
}

proptest! {
  #[test]
  fn core_generated_ids_round_trip(suffix in "[0-9a-z]{21}") {
    let node = format!("node-{suffix}");
    let trace = format!("trace-{suffix}");
    let transaction = format!("txn-{suffix}");

    prop_assert_eq!(NodeId::parse(&node).unwrap().to_string(), node);
    prop_assert_eq!(TraceId::parse(&trace).unwrap().to_string(), trace);
    prop_assert_eq!(TransactionId::parse(&transaction).unwrap().to_string(), transaction);
  }

  #[test]
  fn core_generated_tags_round_trip(
    owner in "[a-z][a-z0-9]{0,7}",
    label in "[a-z][a-z0-9]{0,7}",
    name in "[a-z][a-z0-9-]{0,15}[a-z0-9]",
  ) {
    let value = format!("{owner}.{label}/features/{name}");
    let tag = QualifiedTag::parse(&value).unwrap();
    prop_assert_eq!(tag.as_str(), value.as_str());
    prop_assert!(FeatureTag::parse(&value).is_ok());
  }
}
