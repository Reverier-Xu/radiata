//! External-crate proof of the public API.
//!
//! This integration test is an ordinary external consumer of the published
//! facade: every supported public signature is constructed, dispatched,
//! or implemented from outside the crate, solely through `radiata::*`. A
//! signature that disappears, renames, or changes shape breaks this build.
//!
//! The facade contract is proven at compile time in
//! `facade_signatures_type_check`, which is never polled: every call is
//! type-checked against its expected type, so the test stays deterministic
//! with no timing, retry ladder, or cluster race. Behavioral coverage lives
//! in the dedicated integration suites.

use std::{
  sync::{Arc, Mutex},
  time::Duration,
};

mod common;

use radiata::{
  BoxFuture, CommitOutcome, CommitReceipt, ConnectivityStatus, CreatedKey,
  DeclareInterruptedTransactionUncommitted, DeliveryAck, Digest, Endpoint, EventOptions,
  EventReceive, EventSubscription, ExtensionRegistry, FeatureDefinition, FeatureTag,
  IncomingStream, IssuedMergeCredential, KeyCapabilities, KeyCreateState, KeyDeleteState,
  KeyHandle, KeyOperationId, LabelKey, LabelSet, LabelValue, LeaveOutcome, LocalNodeView,
  MemberChanged, MemberView, MergeCredential, MergeView, NodeBuilder, NodeConfig, NodeHandle,
  NodeId, NodeMetadataPatch, NodeRevoked, NodeStatus, ObservabilitySnapshot, OutboundStream,
  PacketConsumer, PageCursor, PageSpec, ProtocolDefinition, ProtocolTag, QualifiedTag,
  ReceiptRetentionReport, RecoveryChanged, RecoveryConfig, RecoveryView,
  ReplaceIdentityAndDeleteOldCoreMetadata, ResourceChanged, ResourceLabels, ResourceMutationView,
  ResourceName, ResourceOrigin, ResourcePage, ResourceUri, ResourceVersion, ResourceWrite, Result,
  RouteChanged, RouteHandle, RouteNextHop, RouteState, RoutingPolicy, Selector, SessionChanged,
  SessionView, ShutdownOutcome, ShutdownReason, Signature, StoreCapabilities, StoreEntry, StoreKey,
  StoreNamespace, StoreOperation, StoreRequirements, StoreRevision, StoreTransaction, StoreValue,
  StreamMetadata, StreamPolicy, StreamTarget, TraceId, TraceMetadataLimits, TransactionId,
  TransportTag,
  extension::{Entropy, KeyProvider, Storage, StorageFactory, StoreScan, StoreSnapshot},
};

// ---------------------------------------------------------------- values

/// Every public value constructor and canonical accessor.
#[test]
fn boundary_values_construct_parse_and_round_trip() {
  let node = NodeId::parse("node-0000000000000000000a1").unwrap();
  assert_eq!(node.as_str(), "node-0000000000000000000a1");
  assert_eq!(node.to_string().parse::<NodeId>().unwrap(), node);

  let txn = TransactionId::parse("txn-0000000000000000000c3").unwrap();
  assert_eq!(txn.as_str(), "txn-0000000000000000000c3");

  let digest = Digest::from_bytes([7; 32]);
  assert_eq!(digest.as_bytes(), &[7; 32]);

  let algorithm = radiata::SignatureAlgorithmId::ml_dsa_65();
  let public_key = radiata::PublicKey::from_bytes(algorithm.clone(), vec![9; 32]).unwrap();
  assert_eq!(public_key.as_bytes(), &[9; 32]);

  let signature = Signature::from_bytes(algorithm, vec![11; 64]).unwrap();
  assert_eq!(signature.as_bytes(), &[11; 64]);

  let endpoint = Endpoint::parse("wss://127.0.0.1:0").unwrap();
  assert_eq!(endpoint.as_str(), "wss://127.0.0.1:0");

  let tag = QualifiedTag::parse("example.org/labels/lane").unwrap();
  assert_eq!(tag.domain(), "example.org");
  assert_eq!(tag.category(), "labels");
  assert_eq!(tag.name(), "lane");

  let feature = FeatureTag::parse("example.org/features/echo").unwrap();
  assert_eq!(feature.as_str(), "example.org/features/echo");
  let protocol = ProtocolTag::parse("example.org/protocols/echo").unwrap();
  assert_eq!(protocol.as_str(), "example.org/protocols/echo");
  let transport = TransportTag::parse("example.org/transports/wss").unwrap();
  assert_eq!(transport.as_str(), "example.org/transports/wss");

  let name = ResourceName::parse("radiata.woooo.tech/resources/pub-api-001").unwrap();
  assert_eq!(name.as_str(), "radiata.woooo.tech/resources/pub-api-001");
  let uri = ResourceUri::parse("file:///pub-api").unwrap();
  assert_eq!(uri.as_str(), "file:///pub-api");

  // The observed-version tuple round-trips through the public
  // constructor, so a caller can forward an observation across a
  // process boundary and issue a conditional removal with it.
  let version = ResourceVersion::from_parts(std::time::UNIX_EPOCH, node.clone(), false, digest);
  assert_eq!(version.timestamp(), std::time::UNIX_EPOCH);
  assert_eq!(version.writer(), &node);
  assert!(!version.is_removal());
  assert_eq!(version.digest().as_bytes(), &[7; 32]);

  // The typed caller-error construction: extension callbacks build it
  // directly, and its Display/Error behavior is pinned semantically (the
  // public-api rendering omits the derive-generated trait impls).
  let caller_error = radiata::Error::caller("extension callback failed");
  assert_eq!(caller_error.kind(), radiata::ErrorKind::CallerError);
  assert_eq!(caller_error.context(), "extension callback failed");
  assert_eq!(
    caller_error.to_string(),
    "extension callback failed: CallerError"
  );
  fn assert_std_error<T: std::error::Error>(_: &T) {}
  assert_std_error(&caller_error);

  let key = LabelKey::parse("example.org/labels/lane").unwrap();
  let value = LabelValue::parse("one").unwrap();
  let labels = LabelSet::new().insert(key.clone(), value.clone()).unwrap();
  assert_eq!(labels.get(&key), Some(&value));

  let credential =
    MergeCredential::parse("join_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA").unwrap();
  assert_eq!(
    credential.expose_secret(),
    "join_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
  );

  let trace = TraceId::parse("trace-0000000000000000000e5").unwrap();
  assert_eq!(trace.as_str(), "trace-0000000000000000000e5");

  let key_operation = KeyOperationId::parse("keyop-0000000000000000000d4").unwrap();
  assert_eq!(key_operation.as_str(), "keyop-0000000000000000000d4");

  // Key-handle material is constructed from provider bytes exactly as an
  // external provider passes custody through the facade.
  let handle = KeyHandle::from_provider_bytes(Arc::from(b"pub-handle".to_vec())).unwrap();
  assert_eq!(handle.expose_provider_handle(), b"pub-handle");
}

// ------------------------------------------------------------ pages/views

/// Page specs, cursors, and the page accessor contract. View types are
/// core-constructed: external crates read them through accessors, never
/// struct literals.
#[test]
fn page_specs_and_cursors() {
  let spec = PageSpec::first(8).unwrap();
  let cursor_bytes: Arc<[u8]> = Arc::from(b"cursor-bytes".to_vec());
  let cursor = PageCursor::new(cursor_bytes.clone()).unwrap();
  assert_eq!(cursor.as_bytes(), cursor_bytes.as_ref());
  let _after = PageSpec::after(cursor, 8).unwrap();
  let _first_again = spec;

  // Enumerations are non_exhaustive and matchable from outside.
  let connectivity = ConnectivityStatus::Connected;
  assert!(matches!(connectivity, ConnectivityStatus::Connected));
  let status = NodeStatus::Running;
  assert!(matches!(status, NodeStatus::Running));
}

// -------------------------------------------------------- provider traits

/// An external key provider implementing the complete open SPI with real
/// ML-DSA-65 custody: deterministic keys from fixed seeds, exact handle
/// records, and genuine signatures (the merge protocol verifies them).
#[derive(Debug, Default)]
struct PubKeys {
  records: Mutex<std::collections::BTreeMap<Vec<u8>, common::ScriptedSigningKey>>,
  counter: Mutex<u64>,
}

impl PubKeys {
  fn new() -> Arc<Self> {
    Arc::new(Self::default())
  }

  fn signing_for(&self, handle_bytes: &[u8]) -> common::ScriptedSigningKey {
    let mut records = self.records.lock().unwrap();
    if let Some(signing) = records.get(handle_bytes) {
      return signing.clone();
    }
    let mut index = self.counter.lock().unwrap();
    *index += 1;
    let mut seed = [0_u8; 32];
    seed[..8].copy_from_slice(&index.to_be_bytes());
    let signing = common::ScriptedSigningKey::from_seed(seed);
    records.insert(handle_bytes.to_vec(), signing.clone());
    signing
  }
}

impl KeyProvider for PubKeys {
  fn capabilities(&self) -> KeyCapabilities {
    KeyCapabilities::new()
      .signature_algorithm(radiata::SignatureAlgorithmId::ml_dsa_65())
      .reconciliation(true)
      .deletion(true)
  }

  fn create<'a>(
    &'a self, operation: &'a KeyOperationId, _algorithm: radiata::SignatureAlgorithmId,
  ) -> BoxFuture<'a, Result<KeyCreateState>> {
    Box::pin(async move {
      let handle_bytes = operation.as_str().as_bytes().to_vec();
      let handle = KeyHandle::from_provider_bytes(Arc::from(handle_bytes.clone()))?;
      let signing = self.signing_for(&handle_bytes);
      Ok(KeyCreateState::Present(CreatedKey::new(
        handle,
        signing.public_key(),
      )))
    })
  }

  fn reconcile_create<'a>(
    &'a self, operation: &'a KeyOperationId,
  ) -> BoxFuture<'a, Result<KeyCreateState>> {
    Box::pin(async move {
      let handle_bytes = operation.as_str().as_bytes().to_vec();
      let known = self.records.lock().unwrap().contains_key(&handle_bytes);
      if !known {
        return Ok(KeyCreateState::Absent);
      }
      let handle = KeyHandle::from_provider_bytes(Arc::from(handle_bytes))?;
      let signing = self.signing_for(operation.as_str().as_bytes());
      Ok(KeyCreateState::Present(CreatedKey::new(
        handle,
        signing.public_key(),
      )))
    })
  }

  fn public_key<'a>(&'a self, handle: &'a KeyHandle) -> BoxFuture<'a, Result<radiata::PublicKey>> {
    Box::pin(async move {
      let signing = self.signing_for(handle.expose_provider_handle());
      Ok(signing.public_key())
    })
  }

  fn sign<'a>(
    &'a self, handle: &'a KeyHandle, message: &'a [u8],
  ) -> BoxFuture<'a, Result<Signature>> {
    Box::pin(async move {
      let signing = self.signing_for(handle.expose_provider_handle());
      Ok(signing.sign(message))
    })
  }

  fn delete<'a>(
    &'a self, _operation: &'a KeyOperationId, handle: &'a KeyHandle,
  ) -> BoxFuture<'a, Result<KeyDeleteState>> {
    // The provider performs the deletion and reports the post-state: a
    // deleted handle is gone from custody.
    let removed = self
      .records
      .lock()
      .unwrap()
      .remove(handle.expose_provider_handle());
    let removed = removed.is_some();
    Box::pin(async move {
      let _ = removed;
      Ok(KeyDeleteState::Absent)
    })
  }

  fn reconcile_delete<'a>(
    &'a self, _operation: &'a KeyOperationId, handle: &'a KeyHandle,
  ) -> BoxFuture<'a, Result<KeyDeleteState>> {
    let known = self
      .records
      .lock()
      .unwrap()
      .contains_key(handle.expose_provider_handle());
    Box::pin(async move {
      Ok(if known {
        KeyDeleteState::Present
      } else {
        KeyDeleteState::Unknown
      })
    })
  }
}

/// An external storage provider implementing the complete storage SPI:
/// factory, storage, snapshot, scan, capabilities, and outcomes.
#[derive(Debug)]
struct PubStore {
  entries: Mutex<Vec<(StoreNamespace, StoreKey, StoreValue)>>,
}

#[derive(Debug)]
struct PubSnapshot {
  entries: Vec<(StoreNamespace, StoreKey, StoreValue)>,
  revision: StoreRevision,
}

#[derive(Debug)]
struct PubScan {
  entries: Vec<StoreEntry>,
}

impl StoreScan for PubScan {
  fn next<'a>(&'a mut self) -> BoxFuture<'a, Result<Option<StoreEntry>>> {
    Box::pin(async move { Ok(self.entries.pop()) })
  }
}

impl StoreSnapshot for PubSnapshot {
  fn revision(&self) -> &StoreRevision {
    &self.revision
  }

  fn get<'a>(
    &'a self, namespace: &'a StoreNamespace, key: &'a StoreKey,
  ) -> BoxFuture<'a, Result<Option<StoreValue>>> {
    Box::pin(async move {
      Ok(
        self
          .entries
          .iter()
          .find(|(ns, k, _)| ns == namespace && k == key)
          .map(|(_, _, value)| value.clone()),
      )
    })
  }

  fn scan<'a>(
    &'a self, namespace: &'a StoreNamespace, prefix: &'a [u8],
  ) -> BoxFuture<'a, Result<Box<dyn StoreScan + 'a>>> {
    Box::pin(async move {
      let mut entries: Vec<StoreEntry> = self
        .entries
        .iter()
        .filter(|(ns, key, _)| ns == namespace && key.as_bytes().starts_with(prefix))
        .map(|(ns, key, value)| StoreEntry::new(ns.clone(), key.clone(), value.clone()))
        .collect();
      entries.reverse();
      Ok(Box::new(PubScan { entries }) as Box<dyn StoreScan + 'a>)
    })
  }
}

impl Storage for PubStore {
  fn capabilities(&self) -> StoreCapabilities {
    StoreCapabilities::new(radiata::DurabilityLevel::OsCrashDurable)
      .conditional_batch(true)
      .ordered_scan(true)
      .reconciliation(true)
      .exclusive_lifetime_lock(true)
  }

  fn snapshot<'a>(&'a self) -> BoxFuture<'a, Result<Box<dyn StoreSnapshot>>> {
    Box::pin(async move {
      Ok(Box::new(PubSnapshot {
        entries: self.entries.lock().unwrap().clone(),
        revision: StoreRevision::new(Arc::from(b"pub-revision".to_vec())).unwrap(),
      }) as Box<dyn StoreSnapshot>)
    })
  }

  fn commit<'a>(&'a self, transaction: StoreTransaction) -> BoxFuture<'a, Result<CommitOutcome>> {
    Box::pin(async move {
      for operation in transaction.operations() {
        if let StoreOperation::Put {
          namespace,
          key,
          value,
          ..
        } = operation
        {
          self
            .entries
            .lock()
            .unwrap()
            .push((namespace.clone(), key.clone(), value.clone()));
        }
      }
      Ok(CommitOutcome::Committed(CommitReceipt::new(
        transaction.id().clone(),
        transaction.operation_digest().clone(),
        StoreRevision::new(Arc::from(b"pub-revision-2".to_vec())).unwrap(),
      )))
    })
  }

  fn reconcile<'a>(
    &'a self, transaction: &'a radiata::TransactionId, digest: &'a Digest,
  ) -> BoxFuture<'a, Result<radiata::ReconcileOutcome>> {
    let _ = (transaction, digest);
    Box::pin(async move { Ok(radiata::ReconcileOutcome::Aborted) })
  }

  fn flush<'a>(&'a self) -> BoxFuture<'a, Result<()>> {
    Box::pin(async move { Ok(()) })
  }
}

impl StorageFactory for PubStoreFactory {
  fn open<'a>(
    &'a self, requirements: StoreRequirements,
  ) -> BoxFuture<'a, Result<Box<dyn Storage>>> {
    let _ = requirements.required_durability();
    let _ = (
      requirements.requires_conditional_batch(),
      requirements.requires_ordered_scan(),
      requirements.requires_reconciliation(),
      requirements.requires_exclusive_lifetime_lock(),
    );
    Box::pin(async move {
      Ok(Box::new(PubStore {
        entries: Mutex::new(Vec::new()),
      }) as Box<dyn Storage>)
    })
  }
}

#[derive(Debug)]
struct PubStoreFactory;

/// A counter-based external entropy source: every fill yields a fresh,
/// unique byte stream so generated identifiers never collide (a constant
/// fill would make every generated ID identical).
#[derive(Debug)]
struct PubEntropy {
  offset: u128,
  counter: Mutex<u128>,
}

impl Default for PubEntropy {
  fn default() -> Self {
    static INSTANCE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    Self {
      offset: u128::from(INSTANCE.fetch_add(1, std::sync::atomic::Ordering::SeqCst)) << 64,
      counter: Mutex::new(0),
    }
  }
}

impl Entropy for PubEntropy {
  fn fill(&self, output: &mut [u8]) -> Result<()> {
    let mut counter = self.counter.lock().unwrap();
    *counter = counter.wrapping_add(1);
    let seed = (self.offset | *counter).to_le_bytes();
    for (index, byte) in output.iter_mut().enumerate() {
      *byte = seed[index % seed.len()] ^ (index as u8).wrapping_mul(31);
    }
    Ok(())
  }
}

/// The storage SPI shapes are constructible externally: requirements,
/// capabilities, namespaces, keys, values, transactions, and receipts.
/// `StoreRequirements` is core-constructed (the open factory receives it);
/// capabilities are provider-constructed.
#[test]
fn storage_spi_values_are_externally_constructible() {
  let namespace = StoreNamespace::new(QualifiedTag::parse("example.org/pubs/one").unwrap());
  assert_eq!(namespace.as_str(), "example.org/pubs/one");
  let key = StoreKey::new(Arc::from(b"pub-key".to_vec()));
  let value = StoreValue::new(Arc::from(b"pub-value".to_vec()));
  // The stored digest is the provider-visible integrity proof of the
  // exact bytes; it is stable across re-wraps of identical bytes.
  let rewrapped = StoreValue::new(Arc::from(b"pub-value".to_vec()));
  assert_eq!(value.digest(), rewrapped.digest());
  let entry = StoreEntry::new(namespace.clone(), key.clone(), value.clone());
  assert_eq!(entry.namespace(), &namespace);

  let _capabilities = StoreCapabilities::new(radiata::DurabilityLevel::OsCrashDurable)
    .conditional_batch(true)
    .ordered_scan(true)
    .reconciliation(true)
    .exclusive_lifetime_lock(true);
}

/// The `StoreScan` to `BoxStream` converter is externally drivable:
/// an external scan composes with the standard stream combinators.
#[tokio::test]
async fn store_scan_stream_is_externally_drivable() {
  use futures_util::StreamExt;

  let namespace = StoreNamespace::new(QualifiedTag::parse("example.org/pubs/scan").unwrap());
  let entries = vec![StoreEntry::new(
    namespace.clone(),
    StoreKey::new(Arc::from(b"scan-key".to_vec())),
    StoreValue::new(Arc::from(b"scan-value".to_vec())),
  )];
  let scan: Box<dyn StoreScan> = Box::new(PubScan {
    entries: entries.clone(),
  });
  let collected: Vec<StoreEntry> = radiata::store_scan_stream(scan)
    .map(|item| item.unwrap())
    .collect()
    .await;
  assert_eq!(collected, entries);
}

// ------------------------------------------------------- streams/policies

/// An external stream body: any standard `Stream` of ordered chunks is a
/// body; the trivial one-shot case needs no trait ceremony.
fn pub_body(
  chunk: &'static [u8],
) -> impl futures_core::Stream<Item = Result<Arc<[u8]>>> + Send + 'static {
  futures_util::stream::once(async move { Ok(Arc::from(chunk) as Arc<[u8]>) })
}

#[derive(Debug, Default)]
struct PubConsumer {
  received: Mutex<usize>,
}

impl PacketConsumer for PubConsumer {
  fn accept<'a>(&'a self, mut packet: IncomingStream) -> BoxFuture<'a, Result<()>> {
    Box::pin(async move {
      let _ = packet.source();
      let _ = packet.destination();
      let _ = packet.trace_id();
      let _ = packet.protocol();
      let _ = packet.metadata();
      let mut body = packet.body();
      while std::future::poll_fn(|cx| body.as_mut().poll_next(cx))
        .await
        .transpose()?
        .is_some()
      {}
      *self.received.lock().unwrap() += 1;
      Ok(())
    })
  }
}

#[derive(Debug)]
struct PubNextHop;

impl RouteNextHop for PubNextHop {
  fn plan<'a>(
    &'a self, view: radiata::NextHopView<'a>,
  ) -> BoxFuture<'a, Result<Option<Vec<NodeId>>>> {
    Box::pin(async move {
      let _ = (view.destination(), view.local(), view.remaining_hops());
      view
        .peers()
        .first()
        .cloned()
        .map(|peer| Some(vec![peer]))
        .ok_or_else(|| {
          radiata::Error::provider(
            radiata::ProviderErrorKind::Unsupported,
            radiata::ProviderErrorContext::RoutingPolicy,
          )
        })
    })
  }
}

/// Stream policies, metadata, and targets are externally constructible.
#[test]
fn stream_surface_is_externally_constructible() {
  let policy = StreamPolicy::new(RoutingPolicy::DIRECT, 3)
    .unwrap()
    .load_balancer(QualifiedTag::parse(radiata::DefaultLoadBalancer::TAG).unwrap());
  assert_eq!(policy.max_hops(), 3);
  assert_eq!(
    policy.load_balancing_policy(),
    Some(&QualifiedTag::parse(radiata::DefaultLoadBalancer::TAG).unwrap())
  );
  assert_eq!(policy.routing_policy(), &RoutingPolicy::DIRECT);

  let key = QualifiedTag::parse("example.org/pubs/hint").unwrap();
  let metadata = StreamMetadata::new()
    .insert(key.clone(), Arc::from(b"hint-value".to_vec()))
    .unwrap();
  assert_eq!(metadata.get(&key), Some(b"hint-value".as_slice()));
  assert_eq!(metadata.entries().count(), 1);

  let node = NodeId::parse("node-0000000000000000000a1").unwrap();
  let _exact = StreamTarget::Exact(node.clone());
  let _matching =
    StreamTarget::MatchingNodes(Selector::parse("example.org/labels/lane=one").unwrap());
  let _path = StreamTarget::Path {
    destination: node.clone(),
    path: vec![node.clone()],
  };
  let selector = Selector::parse("example.org/labels/lane=one").unwrap();
  assert_eq!(selector.as_str(), "example.org/labels/lane=one");
}

/// Configuration values, definitions, and the extension registry are
/// externally constructible.
#[test]
fn config_and_registry_are_externally_constructible() {
  let config = NodeConfig::new()
    .with_anti_entropy_schedule("{*}-{*}-{*}T{*}:{*}:{*}Z")
    .unwrap()
    .with_recovery_policy(
      RecoveryConfig::new(8, Duration::from_secs(1), Duration::from_secs(300)).unwrap(),
    )
    .unwrap()
    .with_session_queue_limits(64, 1024)
    .unwrap()
    .with_trace_metadata_limits(
      TraceMetadataLimits::new(64, 256, Duration::from_secs(3600)).unwrap(),
    )
    .unwrap()
    .with_receipt_retention(Duration::from_secs(86400))
    .unwrap()
    // The degree override: a maintenance target, never a hard limit.
    .with_connection_degree(3)
    .require_feature(FeatureTag::parse("example.org/features/echo").unwrap())
    .unwrap();
  let _default = NodeConfig::default();

  let feature = FeatureDefinition::new(
    FeatureTag::parse("example.org/features/echo").unwrap(),
    Digest::from_bytes([1; 32]),
  )
  .unwrap()
  .dependency(FeatureTag::parse("example.org/features/base").unwrap())
  .unwrap()
  .conflict(FeatureTag::parse("example.org/features/rival").unwrap())
  .unwrap()
  .protocol(ProtocolTag::parse("example.org/protocols/echo").unwrap())
  .unwrap();
  let _protocol_definition = ProtocolDefinition::new(
    ProtocolTag::parse("example.org/protocols/echo").unwrap(),
    FeatureTag::parse("example.org/features/echo").unwrap(),
  );

  let mut registry = ExtensionRegistry::new();
  registry.register_feature(feature).unwrap();
  registry
    .register_protocol(
      ProtocolDefinition::new(
        ProtocolTag::parse("example.org/protocols/echo").unwrap(),
        FeatureTag::parse("example.org/features/echo").unwrap(),
      ),
      Arc::new(PubConsumer::default()),
    )
    .unwrap();
  registry
    .register_next_hop(
      QualifiedTag::parse("example.org/policies/next-hop").unwrap(),
      Arc::new(PubNextHop),
    )
    .unwrap();
  let _config = config;
}

/// Compile-time proof of the typed facade signature surface.
///
/// This async function is never polled: every call is type-checked, so a
/// public signature that disappears, renames, or changes shape breaks the
/// build, while nothing executes and no timing or cluster race exists.
#[allow(dead_code)]
async fn facade_signatures_type_check() {
  use futures_core::Stream as _;

  let factory: Arc<dyn StorageFactory> = radiata::adapters::memory_store();
  let keys: Arc<dyn KeyProvider> = PubKeys::new();
  let config = NodeConfig::new()
    .with_anti_entropy_schedule("{*}-{*}-{*}T{*}:{*}:{*}Z")
    .unwrap();
  let mut extensions = ExtensionRegistry::new();
  extensions
    .register_protocol(
      ProtocolDefinition::new(
        ProtocolTag::parse("example.org/protocols/echo").unwrap(),
        FeatureTag::parse("example.org/features/echo").unwrap(),
      ),
      Arc::new(PubConsumer::default()),
    )
    .unwrap();
  let handle: NodeHandle = NodeBuilder::new(factory)
    .keys(keys)
    .config(config)
    .extensions(extensions)
    .entropy(Arc::new(PubEntropy::default()))
    .start()
    .await
    .unwrap();

  // The provider SPIs are implementable from an external crate.
  let _: Arc<dyn StorageFactory> = Arc::new(PubStoreFactory);
  let _: Arc<dyn KeyProvider> = PubKeys::new();

  let local: LocalNodeView = handle.local_node().await.unwrap();
  let node: NodeId = local.node_id().clone();
  let _: &radiata::PublicKey = local.public_key();
  let _: NodeStatus = handle.status();

  let endpoint = Endpoint::parse("wss://127.0.0.1:0").unwrap();
  let protocol = ProtocolTag::parse("example.org/protocols/echo").unwrap();

  // Credentials: rotate, issue, and the issued-secret accessors.
  let issued: IssuedMergeCredential = handle
    .credentials()
    .rotate()
    .await
    .unwrap()
    .wait()
    .await
    .unwrap();
  let _: std::time::SystemTime = issued.expires_at();
  let _: &MergeCredential = issued.credential();
  let credential: MergeCredential = issued.into_credential();
  let _: &str = credential.expose_secret();
  let _: IssuedMergeCredential = handle
    .credentials()
    .issue()
    .await
    .unwrap()
    .wait()
    .await
    .unwrap();

  // Merge: join task and view accessors.
  let merge: MergeView = handle
    .join(
      endpoint.clone(),
      MergeCredential::parse("join_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA").unwrap(),
    )
    .await
    .unwrap()
    .wait()
    .await
    .unwrap();
  let _: &NodeId = merge.node();
  let _: &NodeId = merge.peer();

  // Sessions.
  let sessions: radiata::SessionPage = handle
    .sessions()
    .list(PageSpec::first(8).unwrap())
    .await
    .unwrap();
  let session: &SessionView = sessions.items().first().unwrap();
  let _: &radiata::SessionId = session.id();
  let _: u64 = session.generation();
  let _: &NodeId = session.peer();
  let _: &Endpoint = session.endpoint();
  let _: &[radiata::SessionFeatureView] = session.selected_features();

  // Listeners: list, create, delete, and accessors.
  let listeners: radiata::ListenerPage = handle
    .listeners()
    .list(PageSpec::first(8).unwrap())
    .await
    .unwrap();
  let listener: &radiata::ListenerView = listeners.items().first().unwrap();
  let _: &Endpoint = listener.endpoint();
  let listener_id: radiata::ListenerId = listener.id().clone();
  let created: radiata::ListenerView = handle
    .listeners()
    .create(endpoint.clone())
    .await
    .unwrap()
    .wait()
    .await
    .unwrap();
  let _: &Endpoint = created.endpoint();
  let _: () = handle
    .listeners()
    .delete(listener_id)
    .await
    .unwrap()
    .wait()
    .await
    .unwrap();

  // Members: page, point read, and accessors.
  let members: radiata::MemberPage = handle
    .members()
    .list(PageSpec::first(8).unwrap())
    .await
    .unwrap();
  let member_view: &MemberView = members.items().last().unwrap();
  let _: u64 = member_view.owner_revision();
  let _: &NodeId = member_view.node_id();
  let _: &radiata::PublicKey = member_view.public_key();
  let _: &Digest = member_view.digest();
  let _: ConnectivityStatus = member_view.connectivity();
  let _: &[Endpoint] = member_view.endpoints();
  let _: &LabelSet = member_view.labels();
  let _: Option<MemberView> = handle.members().get(node.clone()).await.unwrap();

  // Trust and topology pages.
  let trust: radiata::TrustPage = handle
    .trust()
    .list(PageSpec::first(8).unwrap())
    .await
    .unwrap();
  let _: radiata::TrustStatus = trust.items().first().unwrap().status();
  let topology: radiata::TopologyPage = handle
    .topology()
    .list(PageSpec::first(8).unwrap())
    .await
    .unwrap();
  let edge: &radiata::TopologyEdgeView = topology.items().first().unwrap();
  let _: &NodeId = edge.source();
  let _: &NodeId = edge.destination();
  let _: bool = edge.connected();
  let _: std::time::SystemTime = edge.observed_at();

  // Owner metadata patch through the typed builder.
  let patch = NodeMetadataPatch::new()
    .set_capability(
      LabelKey::parse("example.org/labels/lane").unwrap(),
      LabelValue::parse("pub-api").unwrap(),
    )
    .unwrap()
    .remove_capability(LabelKey::parse("example.org/labels/lane").unwrap())
    .unwrap();
  let _: radiata::Task<MemberView> = handle.patch_metadata(1, patch).await.unwrap();

  // Resource writes, conditional writes, reads, selection, and events.
  let mut events: EventSubscription<ResourceChanged> = handle
    .watch(EventOptions::new().capacity(8).unwrap())
    .unwrap();
  let write = ResourceWrite::new(
    ResourceName::parse("radiata.woooo.tech/resources/pub-api-001").unwrap(),
    ResourceLabels::new(
      LabelValue::parse("document").unwrap(),
      ResourceUri::parse("file:///pub-api").unwrap(),
    )
    .custom(
      LabelKey::parse("example.org/labels/lane").unwrap(),
      LabelValue::parse("one").unwrap(),
    )
    .unwrap(),
  );
  let mutation: ResourceMutationView = handle
    .resources()
    .put(write)
    .await
    .unwrap()
    .wait()
    .await
    .unwrap();
  let _: bool = mutation.is_current_winner();
  let accepted: &radiata::ResourceView = mutation.accepted();
  let version: &ResourceVersion = accepted.version();
  let _: std::time::SystemTime = version.timestamp();
  let _: &NodeId = version.writer();
  let _: bool = version.is_removal();
  let _: &Digest = version.digest();
  let _: &ResourceName = accepted.name();
  let _: &ResourceLabels = accepted.labels();

  let event: EventReceive<ResourceChanged> = events.recv().await.unwrap();
  if let EventReceive::Item(changed) = event {
    let _: &ResourceName = changed.resource();
    let _: ResourceOrigin = changed.origin();
    let _: bool = changed.removal();
  }

  let conditional = ResourceWrite::new(
    ResourceName::parse("radiata.woooo.tech/resources/pub-api-001").unwrap(),
    ResourceLabels::new(
      LabelValue::parse("document").unwrap(),
      ResourceUri::parse("file:///pub-api-conditional").unwrap(),
    )
    .custom(
      LabelKey::parse("example.org/labels/lane").unwrap(),
      LabelValue::parse("two").unwrap(),
    )
    .unwrap(),
  );
  let _: radiata::Task<ResourceMutationView> = handle
    .resources()
    .put_expected(conditional, version.clone())
    .await
    .unwrap();
  let _: ResourcePage = handle
    .resources()
    .list(PageSpec::first(8).unwrap())
    .await
    .unwrap();
  let _: ResourcePage = handle
    .resources()
    .select(
      Selector::parse("radiata.woooo.tech/resources/type=document").unwrap(),
      PageSpec::first(8).unwrap(),
    )
    .await
    .unwrap();
  let _: Option<radiata::ResourceView> = handle
    .resources()
    .get(ResourceName::parse("radiata.woooo.tech/resources/pub-api-001").unwrap())
    .await
    .unwrap();
  let _: radiata::Task<ResourceMutationView> = handle
    .resources()
    .delete(
      ResourceName::parse("radiata.woooo.tech/resources/pub-api-001").unwrap(),
      version.clone(),
    )
    .await
    .unwrap();

  // The durable resource feed: replay, live follow, and change accessors.
  let mut feed: radiata::ResourceWatch = handle.watch_resources(Some(0)).await.unwrap();
  let replayed: radiata::ResourceChange = feed.next().await.unwrap();
  let _: u64 = replayed.version();
  let _: &ResourceName = replayed.name();
  let _: &radiata::ResourceChangeKind = replayed.kind();
  if let radiata::ResourceChangeKind::Put(view) = replayed.kind() {
    let _: &ResourceLabels = view.labels();
  }
  let _: radiata::ResourceWatch = handle.watch_resources(None).await.unwrap();

  // Stream with an exact-node target, sync ack, one-shot sugar, async route.
  let packet: OutboundStream = handle
    .open_stream(
      StreamTarget::Exact(node.clone()),
      protocol.clone(),
      StreamPolicy::new(RoutingPolicy::DIRECT, 1).unwrap(),
      StreamMetadata::new(),
    )
    .unwrap();
  let _: &TraceId = packet.trace_id();
  let ack: DeliveryAck = packet.send_sync(pub_body(b"pub-body")).await.unwrap();
  let _: &TraceId = ack.trace_id();
  let _: &NodeId = ack.destination();
  let _: std::time::SystemTime = ack.admitted_at();

  let one_shot: DeliveryAck = handle
    .send(
      StreamTarget::Exact(node.clone()),
      protocol.clone(),
      StreamPolicy::new(RoutingPolicy::DIRECT, 1).unwrap(),
      pub_body(b"pub-body"),
    )
    .await
    .unwrap();
  let _: &TraceId = one_shot.trace_id();

  let routed: OutboundStream = handle
    .open_stream(
      StreamTarget::Exact(node.clone()),
      protocol.clone(),
      StreamPolicy::new(RoutingPolicy::DIRECT, 1).unwrap(),
      StreamMetadata::new(),
    )
    .unwrap();
  let route_handle: RouteHandle = routed.send_async(pub_body(b"pub-body")).unwrap();
  let _: &TraceId = route_handle.trace_id();
  let route_status: Result<radiata::RouteStatusView> = handle.routes().get(&route_handle);
  let route_status = route_status.unwrap();
  let _: &RouteHandle = route_status.handle();
  let _: &TraceId = route_status.trace_id();
  let _: Option<&NodeId> = route_status.selected_node();
  let _: u64 = route_status.bytes_forwarded();
  let _: std::time::SystemTime = route_status.updated_at();
  let state: &RouteState = route_status.state();
  let _ = matches!(
    state,
    RouteState::Selecting
      | RouteState::Routing
      | RouteState::Streaming
      | RouteState::Delivered
      | RouteState::Failed(_)
  );

  // Connect/disconnect, recovery, sync, degree, and observability.
  let _: NodeId = handle
    .connect(endpoint.clone(), node.clone())
    .await
    .unwrap()
    .wait()
    .await
    .unwrap();
  let _: () = handle
    .disconnect(node.clone())
    .await
    .unwrap()
    .wait()
    .await
    .unwrap();
  let recovery: RecoveryView = handle.start_recovery().await.unwrap().wait().await.unwrap();
  let _: bool = recovery.is_connected();
  let _: usize = recovery.unreachable_members();
  let _: Option<std::time::SystemTime> = recovery.next_attempt_at();
  let recovery: RecoveryView = handle.recovery().await.unwrap();
  let _: bool = recovery.is_connected();
  let _: Result<()> = handle.sync().await;
  let degree: radiata::ConnectionDegreeView = handle.connection_degree().await.unwrap();
  let _: radiata::ConnectionDegreeState = degree.state();
  let _: usize = degree.sessions();
  let _: usize = degree.target();
  let observability: ObservabilitySnapshot = handle.metrics().await.unwrap();
  let _: std::time::SystemTime = observability.captured_at();
  let _: Option<u64> =
    observability.counter(&QualifiedTag::parse(ObservabilitySnapshot::SESSIONS).unwrap());

  // Every event subscription type, its recv/try_recv, and its Stream view.
  let mut session_events: EventSubscription<SessionChanged> =
    handle.watch(EventOptions::new()).unwrap();
  let mut member_events: EventSubscription<MemberChanged> =
    handle.watch(EventOptions::new()).unwrap();
  let mut route_events: EventSubscription<RouteChanged> =
    handle.watch(EventOptions::new()).unwrap();
  let mut revoked_events: EventSubscription<NodeRevoked> =
    handle.watch(EventOptions::new()).unwrap();
  let mut recovery_events: EventSubscription<RecoveryChanged> =
    handle.watch(EventOptions::new()).unwrap();
  let _: Result<EventReceive<SessionChanged>> = session_events.try_recv();
  let _: Result<EventReceive<MemberChanged>> = member_events.try_recv();
  let _: Result<EventReceive<RouteChanged>> = route_events.try_recv();
  let _: Result<EventReceive<NodeRevoked>> = revoked_events.try_recv();
  let _: Result<EventReceive<RecoveryChanged>> = recovery_events.try_recv();
  futures_util::future::poll_fn(|cx| {
    let _: std::task::Poll<Option<EventReceive<SessionChanged>>> =
      std::pin::Pin::new(&mut session_events).poll_next(cx);
    std::task::Poll::Ready(())
  })
  .await;

  // Leave, retention, frozen-journal resolution, shutdown.
  let outcome: LeaveOutcome = handle
    .leave(ReplaceIdentityAndDeleteOldCoreMetadata::new())
    .await
    .unwrap()
    .wait()
    .await
    .unwrap();
  let _: &NodeId = outcome.former_identity();
  let _: &NodeId = outcome.replacement_identity();
  let retention: ReceiptRetentionReport = handle
    .apply_receipt_retention()
    .await
    .unwrap()
    .wait()
    .await
    .unwrap();
  let _: u64 = retention.forgotten();
  let _: bool = retention.remaining();
  let _: radiata::Task<()> = handle
    .resolve_frozen_journal(DeclareInterruptedTransactionUncommitted::new())
    .await
    .unwrap();
  let shutdown: ShutdownOutcome = handle.shutdown().await.unwrap();
  let _: &ShutdownReason = shutdown.reason();
  let _: ShutdownReason = handle.wait_for_shutdown().await.unwrap();
}

/// The built-in file-backed key store is externally drivable: the
/// adapter constructor hands back the open `KeyProvider` trait object,
/// and a real directory backs create/replay/reconcile/delete plus the
/// strict ML-DSA-65 verification the runtime performs.
#[cfg(unix)]
#[tokio::test]
async fn file_key_store_is_externally_drivable() {
  let dir = tempfile::tempdir().unwrap();
  let store: Arc<dyn KeyProvider> = radiata::adapters::file_key_store(dir.path().to_path_buf());
  let operation = KeyOperationId::parse("keyop-0000000000000000000f1").unwrap();
  let message = b"built-in key store strict message";

  let created = store
    .create(&operation, radiata::SignatureAlgorithmId::ml_dsa_65())
    .await
    .unwrap();
  let created = match created {
    KeyCreateState::Present(created) => created,
    other => panic!("expected Present, got {other:?}"),
  };
  let public_key = store.public_key(created.handle()).await.unwrap();
  assert_eq!(public_key.as_bytes(), created.public_key().as_bytes());

  let signature = store.sign(created.handle(), message).await.unwrap();
  radiata::CryptoRegistry::builtin()
    .signature_scheme(&radiata::SignatureAlgorithmId::ml_dsa_65())
    .unwrap()
    .verify(&public_key, message, &signature)
    .unwrap();

  let replayed = store
    .create(&operation, radiata::SignatureAlgorithmId::ml_dsa_65())
    .await
    .unwrap();
  let replayed = match replayed {
    KeyCreateState::Present(replayed) => replayed,
    other => panic!("expected Present, got {other:?}"),
  };
  assert_eq!(
    replayed.public_key().as_bytes(),
    created.public_key().as_bytes()
  );

  let reconciled = store.reconcile_create(&operation).await.unwrap();
  assert!(matches!(reconciled, KeyCreateState::Present(_)));
  let deleted = store.delete(&operation, created.handle()).await.unwrap();
  assert!(matches!(deleted, KeyDeleteState::Present));
  let error = store.sign(created.handle(), message).await.unwrap_err();
  assert_eq!(error.kind(), radiata::ErrorKind::StorageCorrupt);
}

/// The built-in ephemeral key store is externally drivable: the
/// in-memory constructor backs the same `KeyProvider` lifecycle within
/// one process, and deleted keys can never sign again.
#[tokio::test]
async fn ephemeral_key_store_is_externally_drivable() {
  let store: Arc<dyn KeyProvider> = radiata::adapters::ephemeral_key_store();
  let operation = KeyOperationId::parse("keyop-0000000000000000000f2").unwrap();
  let message = b"ephemeral key store message";

  assert!(matches!(
    store.reconcile_create(&operation).await.unwrap(),
    KeyCreateState::Absent
  ));
  let created = store
    .create(&operation, radiata::SignatureAlgorithmId::ml_dsa_65())
    .await
    .unwrap();
  let created = match created {
    KeyCreateState::Present(created) => created,
    other => panic!("expected Present, got {other:?}"),
  };
  let signature = store.sign(created.handle(), message).await.unwrap();
  radiata::CryptoRegistry::builtin()
    .signature_scheme(&radiata::SignatureAlgorithmId::ml_dsa_65())
    .unwrap()
    .verify(created.public_key(), message, &signature)
    .unwrap();

  let replayed = store
    .create(&operation, radiata::SignatureAlgorithmId::ml_dsa_65())
    .await
    .unwrap();
  let replayed = match replayed {
    KeyCreateState::Present(replayed) => replayed,
    other => panic!("expected Present, got {other:?}"),
  };
  assert_eq!(
    replayed.public_key().as_bytes(),
    created.public_key().as_bytes()
  );
  let deleted = store.delete(&operation, created.handle()).await.unwrap();
  assert!(matches!(deleted, KeyDeleteState::Present));
  let error = store.sign(created.handle(), message).await.unwrap_err();
  assert_eq!(error.kind(), radiata::ErrorKind::StorageCorrupt);
}
