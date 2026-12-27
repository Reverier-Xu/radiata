use std::sync::Arc;

use radiata::{
  CommitReceipt, CreatedKey, DurabilityLevel, KeyCapabilities, KeyHandle, KeyOperationId,
  PublicKey, QualifiedTag, SignatureAlgorithmId, StoreCapabilities, StoreEntry, StoreKey,
  StoreNamespace, StoreRevision, StoreValue, TransactionId,
};

#[test]
fn core_key_boundary_is_constructible_inspectable_and_redacted() {
  let capabilities = KeyCapabilities::new()
    .signature_algorithm(SignatureAlgorithmId::ml_dsa_65())
    .reconciliation(true)
    .deletion(true);
  assert!(capabilities.has_signature_algorithm(&SignatureAlgorithmId::ml_dsa_65()));
  assert!(capabilities.has_reconciliation());
  assert!(capabilities.has_deletion());

  let operation = KeyOperationId::parse("keyop-0123456789abcdefghijk").unwrap();
  assert_eq!(operation.as_str(), "keyop-0123456789abcdefghijk");
  assert_eq!(
    operation.to_string().parse::<KeyOperationId>().unwrap(),
    operation
  );
  assert!(KeyOperationId::parse("keyop-0123456789abcdefghij-").is_err());
  assert!(KeyOperationId::parse("keyop-0123456789ABCDEFGHIJK").is_err());

  let handle = KeyHandle::from_provider_bytes(Arc::from(b"sensitive-handle".as_slice())).unwrap();
  assert_eq!(handle.expose_provider_handle(), b"sensitive-handle");
  assert_eq!(format!("{handle:?}"), "KeyHandle(..)");
  assert!(KeyHandle::from_provider_bytes(Arc::from([])).is_err());

  let public_key = PublicKey::from_bytes(SignatureAlgorithmId::ml_dsa_65(), vec![7; 32]).unwrap();
  let created = CreatedKey::new(handle.clone(), public_key.clone());
  assert_eq!(created.handle(), &handle);
  assert_eq!(created.public_key(), &public_key);
}

#[test]
fn core_storage_boundary_values_round_trip() {
  let capabilities = StoreCapabilities::new(DurabilityLevel::OsCrashDurable)
    .conditional_batch(true)
    .ordered_scan(true)
    .reconciliation(true)
    .exclusive_lifetime_lock(true);
  assert_eq!(capabilities.durability(), DurabilityLevel::OsCrashDurable);
  assert!(capabilities.has_conditional_batch());
  assert!(capabilities.has_ordered_scan());
  assert!(capabilities.has_reconciliation());
  assert!(capabilities.has_exclusive_lifetime_lock());

  let revision = StoreRevision::new(Arc::from([1_u8, 2, 3])).unwrap();
  assert_eq!(revision.as_bytes(), &[1, 2, 3]);
  assert!(StoreRevision::new(Arc::from([])).is_err());

  let namespace =
    StoreNamespace::new(QualifiedTag::parse("radiata.woooo.tech/metadata/identity").unwrap());
  let key = StoreKey::new(Arc::from(b"node-key".as_slice()));
  let value = StoreValue::new(Arc::from(b"metadata-value".as_slice()));
  assert_eq!(namespace.as_str(), "radiata.woooo.tech/metadata/identity");
  assert_eq!(key.as_bytes(), b"node-key");
  assert_eq!(value.as_bytes(), b"metadata-value");
  assert_eq!(
    value.digest(),
    StoreValue::new(Arc::from(b"metadata-value".as_slice())).digest(),
  );
  assert_ne!(
    value.digest(),
    StoreValue::new(Arc::from(b"different".as_slice())).digest(),
  );

  let entry = StoreEntry::new(namespace.clone(), key.clone(), value.clone());
  assert_eq!(entry.namespace(), &namespace);
  assert_eq!(entry.key(), &key);
  assert_eq!(entry.value(), &value);

  let digest = value.digest().clone();
  let transaction = TransactionId::parse("txn-0123456789abcdefghijk").unwrap();
  let receipt = CommitReceipt::new(transaction.clone(), digest.clone(), revision.clone());
  assert_eq!(receipt.transaction(), &transaction);
  assert_eq!(receipt.operation_digest(), &digest);
  assert_eq!(receipt.committed_revision(), &revision);
}
