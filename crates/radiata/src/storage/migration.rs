//! The metadata schema gate.
//!
//! Opening a store reads and decodes the store's schema record and
//! fails closed on a version this build does not know
//! ([`ensure_open_schema`]). An absent schema record is the implicit
//! baseline and stays absent, so opening a store writes nothing. The
//! upgrade path for a metadata format change is one registry entry plus
//! one conditional transaction.

use std::sync::Arc;

use crate::{
  Error, Result, StoreKey, StoreNamespace, StoreValue, provider::Storage, storage::families,
};

/// The store's current logical schema version record.
pub(crate) const SCHEMA_NAMESPACE: &str = "radiata.woooo.tech/metadata/v1/store-schema";

pub(crate) const FAMILIES: &[families::MetadataFamily] = &[families::MetadataFamily::new(
  families::MetadataDomain::Schema,
  SCHEMA_NAMESPACE,
  families::default_policy(
    families::FamilyContest::GuardedSingleRecord,
    families::FamilyCleanup::StorageInternal,
  ),
)];

pub(crate) const BASE_RECORD_KIND: u8 = 1;

const SCHEMA_KEY: &str = "store";

pub(crate) fn schema_key() -> StoreKey {
  StoreKey::new(Arc::from(SCHEMA_KEY.as_bytes()))
}

pub(crate) fn schema_namespace() -> Result<StoreNamespace> {
  super::families::namespace(SCHEMA_NAMESPACE)
}

/// Encodes one canonical schema record: kind byte, tag length, tag text.
/// Test-only: production writes no schema record, so only test fixtures
/// and the fail-closed assertions construct one.
#[cfg(test)]
pub(crate) fn encode_schema_record(kind: u8, tag: &str) -> StoreValue {
  let mut bytes = Vec::with_capacity(2 + tag.len());
  bytes.push(kind);
  bytes.push(tag.len() as u8);
  bytes.extend_from_slice(tag.as_bytes());
  StoreValue::new(Arc::from(bytes))
}

/// The canonical schema-record decoder; the open gate consumes the same
/// fail-closed path as every reader. Only the baseline record kind is
/// known: any other kind, a trailing byte, or a malformed frame fails
/// closed.
pub(crate) fn decode_schema_record(value: &StoreValue) -> Result<String> {
  let bytes = value.as_bytes();
  let (kind, rest) = bytes.split_first().ok_or_else(corrupt)?;
  let (tag_len, rest) = rest.split_first().ok_or_else(corrupt)?;
  if *kind != BASE_RECORD_KIND || rest.len() < *tag_len as usize {
    return Err(corrupt());
  }
  let (tag_bytes, tail) = rest.split_at(*tag_len as usize);
  if !tail.is_empty() {
    return Err(corrupt());
  }
  std::str::from_utf8(tag_bytes)
    .map(str::to_owned)
    .map_err(|_| corrupt())
}

fn corrupt() -> Error {
  Error::unsupported_schema("metadata schema record")
}

/// The production metadata schema version: the record format every store
/// carries. A store whose schema record names any other version fails
/// closed on open.
pub(crate) const METADATA_SCHEMA: &str = "radiata.woooo.tech/schemas/v1/metadata";

/// Older pre-release stores had no explicit schema marker. Their signed
/// exclusions cannot be rewritten as issuer-signed leaves without the
/// signer's key. Never silently omit them or abandon an in-progress exit.
pub(crate) const INCOMPATIBLE_NAMESPACES: [&str; 3] = [
  "radiata.woooo.tech/metadata/v1/leave",
  "radiata.woooo.tech/metadata/v1/cleanup",
  "radiata.woooo.tech/metadata/v1/revocation",
];

/// The open-time schema gate: accept a store at the current version
/// (including the implicit baseline of an absent record) and fail closed
/// on a version this build does not know, without mutating anything.
pub(crate) async fn ensure_open_schema(storage: &dyn Storage) -> Result<()> {
  let snapshot = storage.snapshot().await?;
  let existing = snapshot
    .get(&schema_namespace()?, &schema_key())
    .await?
    .map(|value| decode_schema_record(&value))
    .transpose()?;
  if existing.is_some_and(|tag| tag != METADATA_SCHEMA) {
    return Err(Error::unsupported_schema("metadata schema version"));
  }
  for tag in INCOMPATIBLE_NAMESPACES {
    let namespace = families::namespace(tag)?;
    if snapshot
      .scan(&namespace, &[])
      .await?
      .next()
      .await?
      .is_some()
    {
      return Err(Error::unsupported_schema("legacy membership records"));
    }
  }
  Ok(())
}

#[cfg(test)]
mod tests {
  use std::sync::Arc;

  use super::*;
  #[cfg(feature = "redb")]
  use crate::{
    StoreExpectation, StoreOperation, StoreTransaction, provider::StorageFactory,
    storage::test_util as util,
  };

  #[cfg(feature = "redb")]
  fn redb_factory() -> (Option<tempfile::TempDir>, Arc<dyn StorageFactory>) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("store.redb");
    (
      Some(dir),
      Arc::new(crate::storage::redb::RedbStoreFactory::new(path)),
    )
  }

  /// One compiled storage backend under test. The backend dimension is
  /// this table alone, so a new backend is one row here. The label names
  /// the backend in every assertion message and the factory opens a
  /// fresh store for it.
  #[cfg(feature = "redb")]
  struct BackendCase {
    label: &'static str,
    factory: fn() -> (Option<tempfile::TempDir>, Arc<dyn StorageFactory>),
  }

  #[cfg(feature = "redb")]
  const BACKEND_CASES: &[BackendCase] = &[
    #[cfg(feature = "redb")]
    BackendCase {
      label: "redb",
      factory: redb_factory,
    },
  ];

  #[cfg(feature = "redb")]
  async fn read_schema(storage: &dyn Storage) -> Option<String> {
    let snapshot = storage.snapshot().await.unwrap();
    let namespace = schema_namespace().unwrap();
    let stored = snapshot.get(&namespace, &schema_key()).await.unwrap();
    stored.map(|value| decode_schema_record(&value).unwrap())
  }

  /// The open-time gate: a fresh store opens without any schema write
  /// (the absent record is the implicit baseline) and a reopen is
  /// equally quiet.
  #[cfg(feature = "redb")]
  async fn open_gate_accepts_fresh_and_reopened_stores_without_writes(case: &BackendCase) {
    let backend = case.label;
    let (_dir, factory) = (case.factory)();
    crate::storage::MetadataStore::open(&factory, std::time::Duration::from_secs(30))
      .await
      .unwrap();
    // The first open released the store lock; the gate wrote nothing.
    let raw = factory
      .open(crate::StoreRequirements::metadata())
      .await
      .unwrap();
    ensure_open_schema(raw.as_ref()).await.unwrap();
    assert_eq!(
      read_schema(raw.as_ref()).await,
      None,
      "{backend}: the open gate must not write a schema record"
    );
    drop(raw);
    crate::storage::MetadataStore::open(&factory, std::time::Duration::from_secs(30))
      .await
      .unwrap();
  }

  #[cfg(feature = "redb")]
  #[tokio::test]
  async fn metadata_open_gate_accepts_fresh_and_reopened_stores_without_writes_per_backend() {
    for case in BACKEND_CASES {
      open_gate_accepts_fresh_and_reopened_stores_without_writes(case).await;
    }
  }

  /// A legacy removal or an interrupted local departure must not silently
  /// disappear from the admission and recovery paths during an upgrade.
  #[cfg(feature = "redb")]
  #[tokio::test]
  async fn incompatible_membership_evidence_blocks_open_without_changing_the_store() {
    for family in ["leave", "cleanup", "revocation"] {
      let (_dir, factory) = redb_factory();
      let raw = factory
        .open(crate::StoreRequirements::metadata())
        .await
        .unwrap();
      let namespace =
        families::namespace(&format!("radiata.woooo.tech/metadata/v1/{family}")).unwrap();
      let key = util::key(b"node-000000000000000000001");
      let value = util::value(b"incompatible signed evidence");
      let transaction = StoreTransaction::new(
        util::transaction_id(911),
        raw.snapshot().await.unwrap().revision().clone(),
        vec![StoreOperation::Put {
          namespace: namespace.clone(),
          key: key.clone(),
          expected: StoreExpectation::Absent,
          value: value.clone(),
        }],
      )
      .unwrap();
      assert!(matches!(
        raw.commit(transaction).await.unwrap(),
        crate::CommitOutcome::Committed(_)
      ));
      let before = raw.snapshot().await.unwrap().revision().clone();
      assert_eq!(
        ensure_open_schema(raw.as_ref()).await.unwrap_err().kind(),
        crate::ErrorKind::UnsupportedSchema,
        "{family}"
      );
      let after = raw.snapshot().await.unwrap();
      assert_eq!(after.revision(), &before);
      assert_eq!(after.get(&namespace, &key).await.unwrap(), Some(value));
    }
  }

  /// A store whose schema record names a version this build does not
  /// know fails closed on open without mutating anything.
  #[cfg(feature = "redb")]
  async fn open_rejects_a_schema_version_outside_the_chain(case: &BackendCase) {
    use crate::StoreOperation;
    let backend = case.label;
    let (_dir, factory) = (case.factory)();
    // Commit a foreign schema record through the raw storage before the
    // metadata store ever opens.
    let raw = factory
      .open(crate::StoreRequirements::metadata())
      .await
      .unwrap();
    let snapshot = raw.snapshot().await.unwrap();
    let foreign = encode_schema_record(
      BASE_RECORD_KIND,
      "radiata.woooo.tech/schemas/v9/metadata-foreign",
    );
    let transaction = StoreTransaction::new(
      util::transaction_id(910),
      snapshot.revision().clone(),
      vec![StoreOperation::Put {
        namespace: schema_namespace().unwrap(),
        key: schema_key(),
        expected: crate::StoreExpectation::Absent,
        value: foreign,
      }],
    )
    .unwrap();
    assert!(matches!(
      raw.commit(transaction).await.unwrap(),
      crate::CommitOutcome::Committed(_)
    ));
    drop(raw);
    let error = crate::storage::MetadataStore::open(&factory, std::time::Duration::from_secs(30))
      .await
      .unwrap_err();
    assert_eq!(
      error.kind(),
      crate::ErrorKind::UnsupportedSchema,
      "{backend}: open must reject a schema version outside the chain"
    );
  }

  #[cfg(feature = "redb")]
  #[tokio::test]
  async fn metadata_open_rejects_a_schema_version_outside_the_chain_per_backend() {
    for case in BACKEND_CASES {
      open_rejects_a_schema_version_outside_the_chain(case).await;
    }
  }

  /// The pending recovery path opens through the same gate: a store whose
  /// schema record names a version this build does not know fails closed
  /// there too, before any pending record is discovered.
  #[cfg(feature = "redb")]
  async fn pending_recovery_rejects_a_schema_version_outside_the_chain(case: &BackendCase) {
    let backend = case.label;
    let (_dir, factory) = (case.factory)();
    // Commit a foreign schema record through the raw storage before the
    // metadata store ever opens.
    let raw = factory
      .open(crate::StoreRequirements::metadata())
      .await
      .unwrap();
    let snapshot = raw.snapshot().await.unwrap();
    let foreign = encode_schema_record(
      BASE_RECORD_KIND,
      "radiata.woooo.tech/schemas/v9/metadata-foreign",
    );
    let transaction = StoreTransaction::new(
      util::transaction_id(911),
      snapshot.revision().clone(),
      vec![StoreOperation::Put {
        namespace: schema_namespace().unwrap(),
        key: schema_key(),
        expected: StoreExpectation::Absent,
        value: foreign,
      }],
    )
    .unwrap();
    assert!(
      matches!(
        raw.commit(transaction).await.unwrap(),
        crate::CommitOutcome::Committed(_)
      ),
      "{backend}: the foreign schema record must commit"
    );
    drop(raw);
    let error = crate::storage::MetadataStore::open_pending_recovered(
      &factory,
      std::time::Duration::from_secs(30),
      "local-identity",
    )
    .await
    .unwrap_err();
    assert_eq!(
      error.kind(),
      crate::ErrorKind::UnsupportedSchema,
      "{backend}: pending recovery must reject a schema version outside the chain"
    );
  }

  #[cfg(feature = "redb")]
  #[tokio::test]
  async fn pending_recovery_rejects_a_schema_version_outside_the_chain_per_backend() {
    for case in BACKEND_CASES {
      pending_recovery_rejects_a_schema_version_outside_the_chain(case).await;
    }
  }

  /// The schema-record decoder fails closed on unknown kinds, trailing
  /// bytes, truncated tags, and non-UTF-8 tag text.
  #[test]
  fn schema_record_decode_fails_closed_on_malformed_frames() {
    let tag = METADATA_SCHEMA;
    assert_eq!(
      decode_schema_record(&encode_schema_record(BASE_RECORD_KIND, tag)).unwrap(),
      tag
    );
    // Unknown record kinds are refused.
    for kind in [0x00_u8, 0x02, 0x03] {
      assert!(decode_schema_record(&encode_schema_record(kind, tag)).is_err());
    }
    // Truncated and trailing-byte frames are refused.
    let full = encode_schema_record(BASE_RECORD_KIND, tag)
      .as_bytes()
      .to_vec();
    for len in [0_usize, 1, 2, full.len() - 1] {
      let truncated = StoreValue::new(Arc::from(full[..len].to_vec().into_boxed_slice()));
      assert!(decode_schema_record(&truncated).is_err(), "len {len}");
    }
    let mut trailed = full.clone();
    trailed.push(0x00);
    assert!(decode_schema_record(&StoreValue::new(Arc::from(trailed.into_boxed_slice()))).is_err());
    // Non-UTF-8 tag text is refused.
    let mut binary = full;
    let tag_start = 2;
    binary[tag_start] = 0xFF;
    assert!(decode_schema_record(&StoreValue::new(Arc::from(binary.into_boxed_slice()))).is_err());
  }
}
