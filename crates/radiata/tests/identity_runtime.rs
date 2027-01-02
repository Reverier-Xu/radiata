use std::sync::Arc;

use radiata::{
  ErrorKind, KeyCapabilities, KeyOperationId, NodeBuilder, NodeHandle, NodeStatus, StoreKey,
  extension::{KeyProvider, StorageFactory},
};

mod common;

use common::{
  CommitFault, CreateScript, DropTracker, FaultingFactory, KEY_CREATION_INTENT_NAMESPACE, KeyCall,
  LOCAL_IDENTITY_NAMESPACE, MemoryStorageFactory, ScriptedKeys, SequenceEntropy, namespace,
  required_capabilities,
};

struct Providers {
  factory: Arc<MemoryStorageFactory>,
  keys: Arc<ScriptedKeys>,
  entropy: Arc<SequenceEntropy>,
  factory_drops: Arc<DropTracker>,
  storage_drops: Arc<DropTracker>,
  key_drops: Arc<DropTracker>,
}

impl Providers {
  fn new() -> Self {
    let factory_drops = Arc::new(DropTracker::default());
    let storage_drops = Arc::new(DropTracker::default());
    let key_drops = Arc::new(DropTracker::default());
    Self {
      factory: Arc::new(
        MemoryStorageFactory::new(required_capabilities())
          .with_factory_drops(Arc::clone(&factory_drops))
          .with_storage_drops(Arc::clone(&storage_drops)),
      ),
      keys: Arc::new(ScriptedKeys::full().with_drops(Arc::clone(&key_drops))),
      entropy: Arc::new(SequenceEntropy::default()),
      factory_drops,
      storage_drops,
      key_drops,
    }
  }

  fn builder(&self) -> NodeBuilder {
    builder(
      factory_arc(self),
      Arc::clone(&self.keys),
      Arc::clone(&self.entropy),
    )
  }
}

fn builder(
  factory: Arc<dyn StorageFactory>, keys: Arc<ScriptedKeys>, entropy: Arc<SequenceEntropy>,
) -> NodeBuilder {
  let provider: Arc<dyn KeyProvider> = keys;
  NodeBuilder::new(factory).keys(provider).entropy(entropy)
}

fn factory_arc(providers: &Providers) -> Arc<dyn StorageFactory> {
  Arc::<MemoryStorageFactory>::clone(&providers.factory)
}

fn fault_factory(fault: &Arc<FaultingFactory>) -> Arc<dyn StorageFactory> {
  Arc::<FaultingFactory>::clone(fault)
}

async fn start(providers: &Providers) -> NodeHandle {
  let handle = providers.builder().start().await.unwrap();
  assert_eq!(handle.status(), NodeStatus::Running,);
  handle
}

fn local_identity_bytes(factory: &MemoryStorageFactory) -> Option<Vec<u8>> {
  factory
    .entries()
    .get(&(
      namespace(LOCAL_IDENTITY_NAMESPACE),
      StoreKey::new(Arc::from(b"self".as_slice())),
    ))
    .map(|value| value.as_bytes().to_vec())
}

fn intent_keys(factory: &MemoryStorageFactory) -> Vec<Vec<u8>> {
  factory
    .entries()
    .keys()
    .filter(|(entry_namespace, _)| entry_namespace == &namespace(KEY_CREATION_INTENT_NAMESPACE))
    .map(|(_, key)| key.as_bytes().to_vec())
    .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn identity_runtime_fresh_start_provisions_once_and_restart_reloads_same_identity() {
  let providers = Providers::new();

  let handle = start(&providers).await;
  let calls = providers.keys.take_calls();
  let [KeyCall::Create(operation), KeyCall::PublicKey(handle_bytes)] = calls.as_slice() else {
    panic!("unexpected key calls: {calls:?}");
  };
  let operation = operation.clone();
  let handle_bytes = handle_bytes.clone();
  assert!(providers.keys.lookup_operation(&operation).is_some());
  let stored = local_identity_bytes(&providers.factory).expect("local identity stored");
  assert!(intent_keys(&providers.factory).is_empty());
  // Intent, atomic replacement by the identity, then the self binding.
  assert_eq!(providers.factory.commit_calls(), 3);
  assert_eq!(providers.factory.entries().len(), 2);
  handle.shutdown().await.unwrap();
  assert_eq!(providers.storage_drops.count(), 1);
  assert_eq!(providers.factory_drops.count(), 0);
  assert_eq!(providers.key_drops.count(), 0);

  let restarted = start(&providers).await;
  assert_eq!(
    providers.keys.take_calls(),
    vec![KeyCall::PublicKey(handle_bytes)],
    "restart must verify the persisted key without creating",
  );
  assert_eq!(providers.factory.commit_calls(), 3);
  assert_eq!(
    local_identity_bytes(&providers.factory).as_deref(),
    Some(stored.as_slice()),
    "restart must keep the exact persisted identity",
  );
  assert!(intent_keys(&providers.factory).is_empty());
  restarted.shutdown().await.unwrap();
  assert_eq!(providers.storage_drops.count(), 2);

  drop(handle);
  drop(restarted);
  drop(providers.factory);
  drop(providers.keys);
  assert_eq!(providers.factory_drops.count(), 1);
  assert_eq!(providers.key_drops.count(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn identity_runtime_missing_handle_or_mismatched_public_key_stops_without_replacement() {
  let providers = Providers::new();
  let handle = start(&providers).await;
  let calls = providers.keys.take_calls();
  let [KeyCall::Create(operation), KeyCall::PublicKey(handle_bytes)] = calls.as_slice() else {
    panic!("unexpected key calls: {calls:?}");
  };
  let created = providers.keys.lookup_operation(operation).unwrap();
  assert_eq!(
    created.handle().expose_provider_handle(),
    handle_bytes.as_slice()
  );
  let stored = local_identity_bytes(&providers.factory).unwrap();
  let commits = providers.factory.commit_calls();
  handle.shutdown().await.unwrap();

  let missing = Arc::new(ScriptedKeys::full());
  let mismatched = Arc::new(ScriptedKeys::full());
  let wrong_key = common::scripted_public_key(9_999);
  assert_ne!(created.public_key(), &wrong_key);
  mismatched.override_public_key(wrong_key);
  for keys in [missing, mismatched] {
    let error = builder(
      factory_arc(&providers),
      Arc::clone(&keys),
      Arc::clone(&providers.entropy),
    )
    .start()
    .await
    .err()
    .unwrap();

    assert_eq!(error.kind(), ErrorKind::Internal);
    assert_eq!(error.context(), "key public key");
    assert_eq!(
      keys.take_calls(),
      vec![KeyCall::PublicKey(handle_bytes.clone())],
      "no replacement create, sign, or delete may run",
    );
    assert_eq!(providers.factory.commit_calls(), commits);
    assert_eq!(
      local_identity_bytes(&providers.factory).as_deref(),
      Some(stored.as_slice()),
    );
  }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn identity_runtime_missing_key_capabilities_refused_after_storage_probe() {
  for capabilities in [
    KeyCapabilities::new()
      .with_signature_algorithm(radiata::SignatureAlgorithmId::ml_dsa_65(), false)
      .reconciliation(true)
      .deletion(true),
    KeyCapabilities::new()
      .signature_algorithm(radiata::SignatureAlgorithmId::ml_dsa_65())
      .reconciliation(false)
      .deletion(true),
    KeyCapabilities::new()
      .signature_algorithm(radiata::SignatureAlgorithmId::ml_dsa_65())
      .reconciliation(true)
      .deletion(false),
    KeyCapabilities::new(),
  ] {
    let providers = Providers::new();
    let incapable = Arc::new(ScriptedKeys::new(capabilities));
    let error = builder(
      factory_arc(&providers),
      incapable,
      Arc::clone(&providers.entropy),
    )
    .start()
    .await
    .err()
    .unwrap();

    assert_eq!(error.kind(), ErrorKind::UnsupportedCapability);
    assert_eq!(error.context(), "key create");
    assert_eq!(
      providers.factory.open_calls(),
      1,
      "storage must be probed before the capability refusal",
    );
    assert_eq!(providers.factory.commit_calls(), 0);
    assert!(local_identity_bytes(&providers.factory).is_none());
    assert!(intent_keys(&providers.factory).is_empty());
  }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn identity_runtime_create_unknown_restart_reconciles_the_same_operation() {
  let providers = Providers::new();
  providers
    .keys
    .push_create_script(CreateScript::ApplyReportUnknown);

  let error = providers.builder().start().await.err().unwrap();
  assert_eq!(error.kind(), ErrorKind::CommitUnknown);
  assert_eq!(error.context(), "key create");
  let first_calls = providers.keys.take_calls();
  let [KeyCall::Create(operation)] = first_calls.as_slice() else {
    panic!("unexpected key calls: {first_calls:?}");
  };
  let operation: KeyOperationId = operation.clone();
  assert_eq!(
    intent_keys(&providers.factory),
    vec![operation.as_str().as_bytes().to_vec()],
    "exactly one intent must persist for the failed operation",
  );
  assert!(local_identity_bytes(&providers.factory).is_none());
  assert_eq!(providers.factory.entries().len(), 1);
  assert_eq!(providers.factory.commit_calls(), 1);

  // Custody can still be uncertain on reopen. Neither the operation nor
  // the intent may be replaced before a definitive reconciliation.
  let before = providers.factory.entries();
  providers.keys.add_reconcile_unknowns(1);
  let error = providers.builder().start().await.err().unwrap();
  assert_eq!(error.kind(), ErrorKind::CommitUnknown);
  assert_eq!(error.context(), "key reconcile");
  assert_eq!(
    providers.keys.take_calls(),
    vec![KeyCall::ReconcileCreate(operation.clone())]
  );
  assert_eq!(providers.factory.entries(), before);
  assert_eq!(providers.factory.commit_calls(), 1);

  let handle = start(&providers).await;
  let created = providers.keys.lookup_operation(&operation).unwrap();
  let restart_calls = providers.keys.take_calls();
  assert_eq!(
    restart_calls,
    vec![
      KeyCall::ReconcileCreate(operation),
      KeyCall::PublicKey(created.handle().expose_provider_handle().to_vec()),
    ],
    "restart must reconcile the same operation without a duplicate create",
  );
  assert!(local_identity_bytes(&providers.factory).is_some());
  assert!(intent_keys(&providers.factory).is_empty());
  assert_eq!(providers.factory.commit_calls(), 3);
  handle.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn identity_runtime_unknown_intent_stops_before_custody_until_reopen() {
  for outcome in [CommitFault::UnknownApplied, CommitFault::UnknownNotApplied] {
    let providers = Providers::new();
    let fault = Arc::new(FaultingFactory::new(
      providers.factory.clone(),
      vec![outcome],
    ));
    let error = builder(
      fault.clone(),
      providers.keys.clone(),
      providers.entropy.clone(),
    )
    .start()
    .await
    .err()
    .unwrap();
    assert_eq!(error.kind(), ErrorKind::CommitUnknown);
    assert_eq!(error.context(), "storage commit");
    assert_eq!(fault.attempts(), 1);
    assert!(providers.keys.take_calls().is_empty());
    assert!(local_identity_bytes(&providers.factory).is_none());
    let intents = intent_keys(&providers.factory);
    let applied = outcome == CommitFault::UnknownApplied;
    assert_eq!(intents.len(), usize::from(applied));
    assert_eq!(providers.factory.entries().len(), intents.len());

    let handle = start(&providers).await;
    let calls = providers.keys.take_calls();
    if applied {
      let [
        KeyCall::ReconcileCreate(original),
        KeyCall::Create(created),
        KeyCall::PublicKey(_),
      ] = calls.as_slice()
      else {
        panic!("unexpected key calls: {calls:?}");
      };
      assert_eq!(original.as_str().as_bytes(), intents[0]);
      assert_eq!(original, created);
    } else {
      assert!(matches!(
        calls.as_slice(),
        [KeyCall::Create(_), KeyCall::PublicKey(_)]
      ));
    }
    assert!(local_identity_bytes(&providers.factory).is_some());
    assert!(intent_keys(&providers.factory).is_empty());
    assert_eq!(providers.factory.commit_calls(), 3);
    handle.shutdown().await.unwrap();
  }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn identity_runtime_finalize_unknown_applied_reloads_stored_identity_on_restart() {
  let providers = Providers::new();
  let fault = Arc::new(FaultingFactory::new(
    Arc::clone(&providers.factory),
    vec![CommitFault::Pass, CommitFault::UnknownApplied],
  ));

  let error = builder(
    fault_factory(&fault),
    Arc::clone(&providers.keys),
    Arc::clone(&providers.entropy),
  )
  .start()
  .await
  .err()
  .unwrap();
  assert_eq!(error.kind(), ErrorKind::CommitUnknown);
  assert_eq!(error.context(), "storage commit");
  let calls = providers.keys.take_calls();
  let [KeyCall::Create(_), KeyCall::PublicKey(handle_bytes)] = calls.as_slice() else {
    panic!("unexpected key calls: {calls:?}");
  };
  let handle_bytes = handle_bytes.clone();
  let stored =
    local_identity_bytes(&providers.factory).expect("applied finalize persists identity");
  assert!(intent_keys(&providers.factory).is_empty());
  assert_eq!(providers.factory.entries().len(), 1);
  assert_eq!(fault.attempts(), 2);
  assert_eq!(providers.factory.commit_calls(), 2);

  let handle = builder(
    fault_factory(&fault),
    Arc::clone(&providers.keys),
    Arc::clone(&providers.entropy),
  )
  .start()
  .await
  .unwrap();
  assert_eq!(handle.status(), NodeStatus::Running,);
  assert_eq!(
    providers.keys.take_calls(),
    vec![KeyCall::PublicKey(handle_bytes)],
    "recovery must only verify the persisted key",
  );
  assert_eq!(local_identity_bytes(&providers.factory), Some(stored));
  assert_eq!(providers.factory.entries().len(), 2);
  assert_eq!(providers.factory.commit_calls(), 3);
  handle.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn identity_runtime_finalize_unknown_not_applied_resumes_intent_on_restart() {
  let providers = Providers::new();
  let fault = Arc::new(FaultingFactory::new(
    Arc::clone(&providers.factory),
    vec![CommitFault::Pass, CommitFault::UnknownNotApplied],
  ));

  let error = builder(
    fault_factory(&fault),
    Arc::clone(&providers.keys),
    Arc::clone(&providers.entropy),
  )
  .start()
  .await
  .err()
  .unwrap();
  assert_eq!(error.kind(), ErrorKind::CommitUnknown);
  assert_eq!(error.context(), "storage commit");
  let calls = providers.keys.take_calls();
  let [KeyCall::Create(operation), KeyCall::PublicKey(_)] = calls.as_slice() else {
    panic!("unexpected key calls: {calls:?}");
  };
  let operation = operation.clone();
  assert_eq!(
    intent_keys(&providers.factory),
    vec![operation.as_str().as_bytes().to_vec()]
  );
  assert!(local_identity_bytes(&providers.factory).is_none());
  assert_eq!(providers.factory.entries().len(), 1);
  assert_eq!(fault.attempts(), 2);
  assert_eq!(providers.factory.commit_calls(), 1);

  let handle = builder(
    fault_factory(&fault),
    Arc::clone(&providers.keys),
    Arc::clone(&providers.entropy),
  )
  .start()
  .await
  .unwrap();
  assert_eq!(handle.status(), NodeStatus::Running,);
  let created = providers.keys.lookup_operation(&operation).unwrap();
  assert_eq!(
    providers.keys.take_calls(),
    vec![
      KeyCall::ReconcileCreate(operation),
      KeyCall::PublicKey(created.handle().expose_provider_handle().to_vec()),
    ],
    "restart must resume the intent without a duplicate create",
  );
  assert!(local_identity_bytes(&providers.factory).is_some());
  assert!(intent_keys(&providers.factory).is_empty());
  assert_eq!(providers.factory.commit_calls(), 3);
  handle.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn identity_runtime_storage_corruption_error_is_typed_and_fails_before_key_calls() {
  let providers = Providers::new();
  let handle = start(&providers).await;
  // Drain the provisioning calls; the assertion below requires that the
  // corrupt reopen performs none of its own.
  providers.keys.take_calls();
  handle.shutdown().await.unwrap();

  providers.factory.inject_entry(
    namespace(KEY_CREATION_INTENT_NAMESPACE),
    StoreKey::new(Arc::from(b"orphaned-intent".as_slice())),
    b"not a key creation intent".to_vec(),
  );
  let error = providers.builder().start().await.err().unwrap();

  assert_eq!(error.kind(), ErrorKind::StorageCorrupt);
  assert_eq!(error.context(), "storage snapshot");
  assert_eq!(
    providers.keys.take_calls(),
    vec![],
    "corrupt discovery must fail before any key call",
  );
}
