//! The storage-author rails' acceptance, in the external-crate shape:
//! the public contract suite runs the public memory store, a backend that
//! is neither redb nor json, to green, exactly as a third-party
//! backend author would drive it, and the public commit-semantics
//! helpers are nameable and callable from outside the crate.

use std::sync::Arc;

use radiata::{
  BoxFuture, Digest, DurabilityLevel, ErrorKind, NodeBuilder, QualifiedTag, StoreCapabilities,
  StoreExpectation, StoreKey, StoreNamespace, StoreOperation, StoreRequirements,
  adapters::memory_store,
  contract::run_storage_contract,
  extension::{Storage, StorageFactory},
};

mod common;

#[tokio::test]
async fn the_storage_contract_suite_checks_the_integration_test_provider() {
  run_storage_contract(|| {
    Arc::new(common::MemoryStorageFactory::new(
      common::required_capabilities(),
    ))
  })
  .await;
}

/// The full public contract suite over the public memory store: five
/// lanes, one fresh factory per lane, all green.
#[tokio::test]
async fn the_storage_contract_suite_runs_the_memory_store_to_green() {
  run_storage_contract(memory_store).await;
}

/// Simulate an adapter that ignores the requested durability and returns
/// an ephemeral store without opting out of the durable default.
#[derive(Debug)]
struct UndeclaredEphemeral(Arc<dyn StorageFactory>);

impl StorageFactory for UndeclaredEphemeral {
  fn open<'a>(
    &'a self, requirements: StoreRequirements,
  ) -> BoxFuture<'a, radiata::Result<Box<dyn Storage>>> {
    assert_eq!(
      requirements.required_durability(),
      DurabilityLevel::OsCrashDurable
    );
    self.0.open(self.0.metadata_requirements())
  }
}

#[tokio::test]
async fn node_rejects_undeclared_ephemeral_storage_after_open() {
  let factory = Arc::new(UndeclaredEphemeral(memory_store()));
  let error = NodeBuilder::new(factory).start().await.err().unwrap();
  assert_eq!(error.kind(), ErrorKind::UnsupportedCapability);
}

#[tokio::test]
#[should_panic(expected = "UnsupportedCapability")]
async fn contract_rejects_undeclared_ephemeral_storage_after_open() {
  run_storage_contract(|| Arc::new(UndeclaredEphemeral(memory_store()))).await;
}

#[tokio::test]
async fn memory_store_preserves_metadata_across_reopen_and_outlives_factory() {
  let factory = memory_store();
  let requirements = factory.metadata_requirements();
  assert_eq!(requirements, StoreRequirements::ephemeral_metadata());
  let durable = UndeclaredEphemeral(factory.clone()).metadata_requirements();
  let error = factory.open(durable).await.unwrap_err();
  assert_eq!(error.kind(), ErrorKind::UnsupportedCapability);

  let store = factory.open(requirements).await.unwrap();
  let capabilities = store.capabilities();
  assert_eq!(capabilities.durability(), DurabilityLevel::Ephemeral);
  assert!(capabilities.satisfies(&requirements));
  assert!(!capabilities.satisfies(&durable));
  let initial = store.snapshot().await.unwrap().revision().clone();
  drop(store);

  let node = NodeBuilder::new(factory.clone()).start().await.unwrap();
  let identity = node.local_node().await.unwrap();
  node.shutdown().await.unwrap();
  drop(node);
  let restarted = NodeBuilder::new(factory.clone()).start().await.unwrap();
  let reloaded = restarted.local_node().await.unwrap();
  assert_eq!(identity.node_id(), reloaded.node_id());
  assert_eq!(identity.public_key(), reloaded.public_key());
  restarted.shutdown().await.unwrap();
  drop(restarted);
  let reopened = factory.open(requirements).await.unwrap();
  let weak = Arc::downgrade(&factory);
  drop(factory);
  assert!(weak.upgrade().is_none());
  assert_ne!(reopened.snapshot().await.unwrap().revision(), &initial);
}

#[test]
fn ephemeral_metadata_relaxes_only_durability() {
  let requirements = StoreRequirements::ephemeral_metadata();
  assert_eq!(
    requirements.required_durability(),
    DurabilityLevel::Ephemeral
  );
  assert!(requirements.requires_conditional_batch());
  assert!(requirements.requires_ordered_scan());
  assert!(requirements.requires_exclusive_lifetime_lock());
  for level in [
    DurabilityLevel::Ephemeral,
    DurabilityLevel::ProcessCrashAtomic,
    DurabilityLevel::OsCrashDurable,
  ] {
    let full = StoreCapabilities::full_metadata(level);
    assert!(full.satisfies(&requirements));
    assert!(!full.conditional_batch(false).satisfies(&requirements));
    assert!(!full.ordered_scan(false).satisfies(&requirements));
    assert!(!full.exclusive_lifetime_lock(false).satisfies(&requirements));
  }
}

/// The public commit-semantics derivation is callable from outside the
/// crate: an absent-record `Absent` expectation holds, an exact-digest
/// expectation holds only over that digest, and a delete expectation
/// only over an exactly matching record. These are the same clauses the
/// built-in adapters enforce through the shared helpers.
#[test]
fn the_public_commit_semantics_helpers_evaluate_expectations() {
  let namespace = StoreNamespace::new(
    QualifiedTag::parse("radiata.woooo.tech/metadata/v1/resource-record").unwrap(),
  );
  let key = StoreKey::new(Arc::from(b"rail-probe".as_slice()));
  let digest = Digest::from_bytes([7_u8; 32]);

  let check = |expected| StoreOperation::Check {
    namespace: namespace.clone(),
    key: key.clone(),
    expected,
  };
  let delete = StoreOperation::Delete {
    namespace: namespace.clone(),
    key: key.clone(),
    expected: digest.clone(),
  };
  for current in [
    None,
    Some(digest.clone()),
    Some(Digest::from_bytes([8; 32])),
  ] {
    let entry = |ns: &StoreNamespace, k: &StoreKey| {
      assert_eq!((ns, k), (&namespace, &key));
      Ok(current.clone())
    };
    assert_eq!(
      radiata::condition_matches(entry, &check(StoreExpectation::Absent)).unwrap(),
      current.is_none()
    );
    let exact = check(StoreExpectation::Exact(digest.clone()));
    for operation in [&exact, &delete] {
      assert_eq!(
        radiata::condition_matches(entry, operation).unwrap(),
        current.as_ref() == Some(&digest)
      );
    }
  }
}
