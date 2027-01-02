//! Test fixtures and checks specific to the in-memory contract oracle.

#[cfg(test)]
pub(crate) mod helpers;
pub(crate) use crate::storage::memory::ReferenceFactory;

pub(crate) fn required_capabilities() -> crate::StoreCapabilities {
  crate::StoreCapabilities::full_metadata(crate::DurabilityLevel::OsCrashDurable)
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::{
    CommitOutcome, DurabilityLevel, ErrorKind, StoreCapabilities, StoreExpectation, StoreOperation,
    StoreRequirements, StoreTransaction, provider::StorageFactory, storage::test_util::*,
  };

  #[tokio::test]
  async fn storage_contract_capability_refusal_checks_each_requirement() {
    for capability in [
      StoreCapabilities::full_metadata(DurabilityLevel::ProcessCrashAtomic),
      required_capabilities().conditional_batch(false),
      required_capabilities().ordered_scan(false),
      required_capabilities().exclusive_lifetime_lock(false),
    ] {
      let factory = ReferenceFactory::new(capability);
      let error = factory
        .open(StoreRequirements::metadata())
        .await
        .unwrap_err();
      assert_eq!(error.kind(), ErrorKind::UnsupportedCapability);
    }
  }

  #[tokio::test]
  async fn storage_contract_reference_provider_holds_exclusive_lock_for_storage_lifetime() {
    let factory = ReferenceFactory::new(required_capabilities());
    let storage = factory.open(StoreRequirements::metadata()).await.unwrap();
    let locked = factory
      .open(StoreRequirements::metadata())
      .await
      .unwrap_err();
    assert_eq!(locked.kind(), ErrorKind::StorageLocked);
    drop(storage);
    assert!(factory.open(StoreRequirements::metadata()).await.is_ok());
  }

  #[tokio::test]
  async fn storage_contract_reference_provider_revision_exhaustion_is_atomic() {
    let factory = ReferenceFactory::new(required_capabilities());
    let storage = factory.open(StoreRequirements::metadata()).await.unwrap();
    factory.state.lock().unwrap().generation = u64::MAX - 1;
    let put = |index, revision| {
      StoreTransaction::new(
        transaction_id(index),
        revision,
        vec![StoreOperation::Put {
          namespace: namespace("revision-overflow"),
          key: key(&index.to_be_bytes()),
          expected: StoreExpectation::Absent,
          value: value(b"value"),
        }],
      )
      .unwrap()
    };
    let before = storage.snapshot().await.unwrap();
    let result = storage
      .commit(put(40, before.revision().clone()))
      .await
      .unwrap();
    let at_max = storage.snapshot().await.unwrap();
    assert_eq!(at_max.revision().as_bytes(), &u64::MAX.to_be_bytes());
    assert_eq!(result, CommitOutcome::Committed(at_max.revision().clone()));
    let entries = factory.state.lock().unwrap().entries.clone();
    let error = storage
      .commit(put(41, at_max.revision().clone()))
      .await
      .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::ResourceExhausted);
    let state = factory.state.lock().unwrap();
    assert_eq!(state.generation, u64::MAX);
    assert_eq!(state.entries, entries);
  }
}
