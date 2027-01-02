use std::{
  collections::{BTreeMap, VecDeque},
  pin,
  sync::{Arc, Mutex},
  task::Poll,
};

use crate::{
  BoxFuture, CommitOutcome, Error, ErrorKind, ProviderErrorContext, ProviderErrorKind, Result,
  StoreCapabilities, StoreEntry, StoreExpectation, StoreKey, StoreNamespace, StoreOperation,
  StoreRequirements, StoreRevision, StoreTransaction, StoreValue,
  identity::{
    records::IDENTITY_BINDING_NAMESPACE,
    testing::{CommitFault, FaultingFactory, fresh_reference},
  },
  membership::NODE_DESCRIPTOR_NAMESPACE,
  provider::{Storage, StorageFactory, StoreScan, StoreSnapshot},
  resource::{feed::RESOURCE_CHANGE_FEED_NAMESPACE, store::RESOURCE_RECORD_NAMESPACE},
  storage::{
    MetadataStore, PreparedTransaction, WriterPermit,
    contract::required_capabilities,
    families,
    test_util::{key, namespace, transaction_id, value},
  },
};

fn register() -> StoreNamespace {
  families::namespace(RESOURCE_RECORD_NAMESPACE).unwrap()
}

fn feed() -> StoreNamespace {
  families::namespace(RESOURCE_CHANGE_FEED_NAMESPACE).unwrap()
}

fn put(namespace: StoreNamespace, index: u8, bytes: &[u8]) -> StoreOperation {
  StoreOperation::Put {
    namespace,
    key: key(&[index]),
    expected: StoreExpectation::Absent,
    value: value(bytes),
  }
}

/// The feed participates in the atomic batch, but only the register owns a
/// derived index.
async fn batch(store: &MetadataStore, index: u8) -> PreparedTransaction {
  let base = store.snapshot().await.unwrap().revision().clone();
  store
    .prepare_transaction(
      transaction_id(u64::from(index)),
      base,
      vec![
        put(register(), index, b"record"),
        put(feed(), index, b"event"),
      ],
    )
    .unwrap()
    .indexed(register())
}

async fn assert_reentry_refused(store: &MetadataStore) {
  let mut attempt = pin::pin!(store.commit(batch(store, 2).await));
  assert!(matches!(
    futures_util::poll!(attempt.as_mut()),
    Poll::Ready(Err(error)) if error.kind() == ErrorKind::NotReady
  ));
}

async fn assert_blocked(store: &MetadataStore) {
  assert_eq!(store.commit_status().unwrap(), (1, false));
  assert_eq!(
    store.write_permit().await.unwrap_err().kind(),
    ErrorKind::NotReady
  );
  assert_reentry_refused(store).await;
  let changes = store.dirty_namespaces_since(0);
  assert_eq!(changes.epoch, 1);
  assert_eq!(changes.namespaces, [register()].into());
}

#[tokio::test]
async fn commit_unknown_blocks_until_reopen_with_all_or_none_of_the_batch() {
  for fault in [CommitFault::UnknownApplied, CommitFault::UnknownNotApplied] {
    check_uncertain_commit(fault).await;
  }
}

#[tokio::test]
async fn cancelled_provider_call_blocks_until_reopen_with_the_applied_batch() {
  check_uncertain_commit(CommitFault::HangApplied).await;
}

async fn check_uncertain_commit(fault: CommitFault) {
  let (reference, factory) = fresh_reference();
  let faults = FaultingFactory::new(&reference, vec![fault]);
  let store = MetadataStore::open(&faults.as_factory()).await.unwrap();
  let generation = reference.state.lock().unwrap().generation;
  let permit = store.write_permit().await.unwrap();
  let submitted = batch(&store, 1).await;
  use tracing_subscriber::prelude::*;
  #[derive(Clone, Default)]
  struct Warnings(Arc<Mutex<Vec<String>>>);
  impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for Warnings {
    fn on_event(&self, event: &tracing::Event<'_>, _: tracing_subscriber::layer::Context<'_, S>) {
      if event.metadata().level() == &tracing::Level::WARN
        && event.metadata().target() == module_path!().trim_end_matches("::tests")
      {
        let mut fields = String::new();
        event.record(
          &mut |_: &tracing::field::Field, value: &dyn std::fmt::Debug| {
            fields.push_str(&format!("{value:?}"))
          },
        );
        self.0.lock().unwrap().push(fields);
      }
    }
  }
  let warnings = Warnings::default();
  let _silent = tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default());
  let _guard =
    tracing::subscriber::set_default(tracing_subscriber::registry().with(warnings.clone()));
  if fault == CommitFault::HangApplied {
    let mut commit = Box::pin(store.commit(submitted));
    assert!(futures_util::poll!(commit.as_mut()).is_pending());
    assert_eq!(store.commit_status().unwrap(), (1, true));
    assert_reentry_refused(&store).await;
    assert_eq!(store.register_epoch(), 0);
    drop(commit);
  } else {
    assert_eq!(
      store.commit(submitted).await.unwrap_err().kind(),
      ErrorKind::CommitUnknown
    );
  }
  drop(permit);
  assert_blocked(&store).await;
  store.provider().flush().await.unwrap();
  // A flush fences the old provider's work; it does not restore admission.
  assert_blocked(&store).await;
  assert_eq!(
    faults.committed_ops(),
    [vec![
      put(register(), 1, b"record"),
      put(feed(), 1, b"event")
    ]]
  );
  let logs = warnings.0.lock().unwrap().clone();
  assert_eq!(logs.len(), 1);
  assert!(logs[0].contains(transaction_id(1).as_str()) && logs[0].contains("reopen"));
  let live = store.snapshot().await.unwrap().revision().clone();
  drop(store);

  let reopened = MetadataStore::open(&factory).await.unwrap();
  let applied = fault != CommitFault::UnknownNotApplied;
  let expected = if applied {
    BTreeMap::from([
      ((register(), key(&[1])), value(b"record")),
      ((feed(), key(&[1])), value(b"event")),
    ])
  } else {
    BTreeMap::new()
  };
  let expected_generation = generation + u64::from(applied);
  assert_eq!(live.as_bytes(), &expected_generation.to_be_bytes());
  {
    let state = reference.state.lock().unwrap();
    assert_eq!(state.generation, expected_generation);
    assert_eq!(state.entries, expected);
  }
  let snapshot = reopened.snapshot().await.unwrap();
  assert_eq!(snapshot.revision(), &live);
  for namespace in [register(), feed()] {
    assert_eq!(
      snapshot.get(&namespace, &key(&[1])).await.unwrap(),
      expected.get(&(namespace, key(&[1]))).cloned()
    );
  }
  drop(snapshot);
  assert!(!reopened.is_blocked().unwrap());
  assert_eq!(reopened.commit_status().unwrap(), (0, true));
  assert_eq!(reopened.register_epoch(), 0);
  let _permit = reopened.write_permit().await.unwrap();
  assert!(matches!(
    reopened.commit(batch(&reopened, 2).await).await.unwrap(),
    CommitOutcome::Committed(_)
  ));
  assert_eq!(
    reopened.dirty_namespaces_since(0).namespaces,
    [register()].into()
  );
}

/// Script only the responses that a reference provider cannot produce on
/// demand, including invalid revisions and definite I/O failures.
#[derive(Debug)]
struct Script {
  revision: StoreRevision,
  commits: VecDeque<Result<CommitOutcome>>,
}

#[derive(Clone, Debug)]
struct ScriptStorage(Arc<Mutex<Script>>);

impl StorageFactory for ScriptStorage {
  fn open<'a>(
    &'a self, _requirements: StoreRequirements,
  ) -> BoxFuture<'a, Result<Box<dyn Storage>>> {
    Box::pin(async { Ok(Box::new(self.clone()) as Box<dyn Storage>) })
  }
}

impl Storage for ScriptStorage {
  fn capabilities(&self) -> StoreCapabilities {
    required_capabilities()
  }

  fn snapshot<'a>(&'a self) -> BoxFuture<'a, Result<Box<dyn StoreSnapshot>>> {
    let revision = self.0.lock().unwrap().revision.clone();
    Box::pin(async move { Ok(Box::new(EmptySnapshot(revision)) as Box<dyn StoreSnapshot>) })
  }

  fn commit<'a>(&'a self, _transaction: StoreTransaction) -> BoxFuture<'a, Result<CommitOutcome>> {
    let result = self.0.lock().unwrap().commits.pop_front().unwrap();
    Box::pin(async move { result })
  }

  fn flush<'a>(&'a self) -> BoxFuture<'a, Result<()>> {
    Box::pin(async { Ok(()) })
  }
}

#[derive(Debug)]
struct EmptySnapshot(StoreRevision);

impl StoreSnapshot for EmptySnapshot {
  fn revision(&self) -> &StoreRevision {
    &self.0
  }

  fn get<'a>(
    &'a self, _namespace: &'a StoreNamespace, _key: &'a StoreKey,
  ) -> BoxFuture<'a, Result<Option<StoreValue>>> {
    Box::pin(async { Ok(None) })
  }

  fn scan<'a>(
    &'a self, _namespace: &'a StoreNamespace, _prefix: &'a [u8],
  ) -> BoxFuture<'a, Result<Box<dyn StoreScan + 'a>>> {
    Box::pin(async { Ok(Box::new(EmptyScan) as Box<dyn StoreScan>) })
  }
}

#[derive(Debug)]
struct EmptyScan;

impl StoreScan for EmptyScan {
  fn next<'a>(&'a mut self) -> BoxFuture<'a, Result<Option<StoreEntry>>> {
    Box::pin(async { Ok(None) })
  }
}

fn token(size: usize) -> StoreRevision {
  StoreRevision::new(Arc::from(vec![0x56; size])).unwrap()
}

async fn scripted(commits: Vec<Result<CommitOutcome>>) -> (MetadataStore, Arc<Mutex<Script>>) {
  let script = Arc::new(Mutex::new(Script {
    revision: token(1),
    commits: commits.into(),
  }));
  let factory: Arc<dyn StorageFactory> = Arc::new(ScriptStorage(script.clone()));
  (MetadataStore::open(&factory).await.unwrap(), script)
}

#[tokio::test]
async fn storage_contract_engine_definitive_outcomes_and_ordinary_errors_restore_ready() {
  let (store, script) = scripted(vec![
    Ok(CommitOutcome::Aborted),
    Ok(CommitOutcome::Conflict),
    Err(Error::provider(
      ProviderErrorKind::Io,
      ProviderErrorContext::StorageCommit,
    )),
    Ok(CommitOutcome::Committed(token(65_536))),
    Ok(CommitOutcome::Aborted),
  ])
  .await;
  for (index, expected) in [(1, CommitOutcome::Aborted), (2, CommitOutcome::Conflict)] {
    assert_eq!(
      store.commit(batch(&store, index).await).await.unwrap(),
      expected
    );
    assert_eq!(store.commit_status().unwrap(), (0, true));
    assert_eq!(store.register_epoch(), 0);
  }
  assert_eq!(
    store
      .commit(batch(&store, 3).await)
      .await
      .unwrap_err()
      .kind(),
    ErrorKind::Io
  );
  assert_eq!(store.commit_status().unwrap(), (0, true));
  assert_eq!(store.register_epoch(), 0);
  assert_eq!(
    store.commit(batch(&store, 4).await).await.unwrap(),
    CommitOutcome::Committed(token(65_536))
  );
  assert_eq!(store.commit_status().unwrap(), (0, true));
  assert_eq!(
    store.dirty_namespaces_since(0).namespaces,
    [register()].into()
  );
  assert_eq!(
    store.commit(batch(&store, 5).await).await.unwrap(),
    CommitOutcome::Aborted
  );
  assert_eq!(store.register_epoch(), 1);
  assert!(script.lock().unwrap().commits.is_empty());
}

#[tokio::test]
async fn unchanged_or_oversized_commit_revision_is_corrupt_and_blocks_writes() {
  for revision in [token(1), token(65_537)] {
    let (store, _) = scripted(vec![Ok(CommitOutcome::Committed(revision))]).await;
    assert_eq!(
      store
        .commit(batch(&store, 1).await)
        .await
        .unwrap_err()
        .kind(),
      ErrorKind::StorageCorrupt
    );
    assert_blocked(&store).await;
  }
}

#[tokio::test]
async fn an_invalid_commit_revision_cannot_publish_a_cached_key() {
  use crate::{KeyOperationId, SignatureAlgorithmId, extension::KeyProvider};
  let op = KeyOperationId::parse("keyop-000000000000000000001").unwrap();
  for revision in [token(1), token(65_537)] {
    let (store, _) = scripted(vec![Ok(CommitOutcome::Committed(revision))]).await;
    let keys = crate::keys::metadata::MetadataKeyStore::new(store.provider());
    let error = keys
      .create(&op, SignatureAlgorithmId::ml_dsa_65())
      .await
      .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::StorageCorrupt);
    assert!(
      keys
        .public_key(&crate::keys::handle_for(&op).unwrap())
        .await
        .is_err()
    );
    assert_eq!(
      keys.reconcile_create(&op).await.unwrap(),
      crate::KeyCreateState::Absent
    );
  }
}

#[tokio::test]
async fn an_explicit_provider_cancellation_is_a_definite_non_commit() {
  let (store, _) = scripted(vec![
    Err(Error::provider(
      ProviderErrorKind::Cancelled,
      ProviderErrorContext::StorageCommit,
    )),
    Ok(CommitOutcome::Aborted),
  ])
  .await;
  assert_eq!(
    store
      .commit(batch(&store, 1).await)
      .await
      .unwrap_err()
      .kind(),
    ErrorKind::Cancelled
  );
  let _permit = store.write_permit().await.unwrap();
  assert_eq!(
    store.commit(batch(&store, 2).await).await.unwrap(),
    CommitOutcome::Aborted
  );
  assert_eq!(store.register_epoch(), 0);
}

#[tokio::test]
async fn metadata_checks_the_live_revision_before_preparing_identity_writes() {
  let (store, script) = scripted(vec![]).await;
  script.lock().unwrap().revision = token(65_536);
  assert_eq!(store.snapshot().await.unwrap().revision(), &token(65_536));
  script.lock().unwrap().revision = token(65_537);
  assert_eq!(
    store.snapshot().await.unwrap_err().kind(),
    ErrorKind::UnsupportedCapability
  );
}

/// The namespace-granular write epochs (the reconciliation plane's
/// incremental scan input): a namespaced note lands the namespace in
/// the dirty set past the caller's watermark, a second query from the
/// advanced watermark sees it clean, and later writes remain visible.
#[tokio::test]
async fn namespace_write_epochs_drive_the_incremental_scan() {
  let (_, factory) = fresh_reference();
  let store = MetadataStore::open(&factory).await.unwrap();
  let descriptors = families::namespace(NODE_DESCRIPTOR_NAMESPACE).unwrap();
  let bindings = families::namespace(IDENTITY_BINDING_NAMESPACE).unwrap();
  store.note_local_write_in(&descriptors);
  store.note_local_write_in(&bindings);
  let first = store.dirty_namespaces_since(0);
  assert_eq!(first.namespaces.len(), 2);
  assert!(first.namespaces.contains(&descriptors) && first.namespaces.contains(&bindings));
  // Consumed at the observed epoch: the steady state is zero dirty.
  let steady = store.dirty_namespaces_since(first.epoch);
  assert_eq!(steady.epoch, first.epoch);
  assert!(steady.namespaces.is_empty());
  // A write after sampling must survive acknowledgement of that sample.
  store.note_local_write_in(&descriptors);
  let second = store.dirty_namespaces_since(first.epoch);
  assert!(second.epoch > first.epoch);
  assert_eq!(
    second.namespaces.len(),
    1,
    "only the written family is dirty"
  );
  assert!(second.namespaces.contains(&descriptors));
  store.note_local_write_in(&bindings);
  let third = store.dirty_namespaces_since(second.epoch);
  assert!(third.epoch > second.epoch);
  assert_eq!(third.namespaces, [bindings].into());
}

/// Two sibling futures of the same task contend for the writer like any other
/// callers.
#[tokio::test]
async fn writer_permit_queues_sibling_futures_in_the_same_task() {
  let (_, factory) = fresh_reference();
  let store = MetadataStore::open(&factory).await.unwrap();
  let held = store.write_permit().await.unwrap();
  let mut sibling = pin::pin!(store.write_permit());
  assert!(
    futures_util::poll!(sibling.as_mut()).is_pending(),
    "a sibling future in the same task must wait for the section, not share it"
  );
  drop(held);
  assert!(matches!(
    futures_util::poll!(sibling.as_mut()),
    Poll::Ready(Ok(_))
  ));
}

#[tokio::test]
async fn writer_permit_transfers_into_an_inner_section_without_reacquiring() {
  async fn commit_inside_section(
    _permit: &WriterPermit<'_>, store: &MetadataStore, transaction: PreparedTransaction,
  ) -> Result<CommitOutcome> {
    store.commit(transaction).await
  }

  let (reference, factory) = fresh_reference();
  let store = MetadataStore::open(&factory).await.unwrap();
  let permit = store.write_permit().await.unwrap();
  let submitted = batch(&store, 1).await;
  let mut sibling = pin::pin!(store.write_permit());
  assert!(futures_util::poll!(sibling.as_mut()).is_pending());
  assert!(matches!(
    commit_inside_section(&permit, &store, submitted)
      .await
      .unwrap(),
    CommitOutcome::Committed(_)
  ));
  assert_eq!(crate::identity::testing::commit_calls(&reference), 1);
  assert!(
    futures_util::poll!(sibling.as_mut()).is_pending(),
    "the inner section runs under the caller's permit, not a nested acquisition"
  );
  drop(permit);
  assert!(matches!(
    futures_util::poll!(sibling.as_mut()),
    Poll::Ready(Ok(_))
  ));
}

#[tokio::test]
async fn the_plain_write_entry_refuses_core_verb_gated_families() {
  let (_, factory) = fresh_reference();
  let store = MetadataStore::open(&factory).await.unwrap();
  let descriptor = families::namespace(NODE_DESCRIPTOR_NAMESPACE).unwrap();
  let base = store.snapshot().await.unwrap().revision().clone();
  for operation in [
    put(descriptor.clone(), 1, b"probe"),
    put(namespace("not-a-family"), 1, b"probe"),
    StoreOperation::Check {
      namespace: descriptor.clone(),
      key: key(&[1]),
      expected: StoreExpectation::Absent,
    },
    StoreOperation::Delete {
      namespace: descriptor.clone(),
      key: key(&[1]),
      expected: value(b"probe").digest().clone(),
    },
  ] {
    let error = store
      .prepare_transaction(transaction_id(1), base.clone(), vec![operation])
      .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::PermissionDenied, "{error:?}");
  }

  // The multiwriter register and the node-local feed admit external writes.
  for (index, namespace) in [(3, register()), (4, feed())] {
    let revision = store.snapshot().await.unwrap().revision().clone();
    let prepared = store
      .prepare_transaction(
        transaction_id(index),
        revision,
        vec![put(namespace, 1, b"probe")],
      )
      .unwrap();
    assert!(matches!(
      store.commit(prepared).await.unwrap(),
      CommitOutcome::Committed(_)
    ));
  }

  // The core-verb entry keeps its authority over the same core family.
  let prepared = store
    .prepare_core_verb_transaction(
      transaction_id(5),
      store.snapshot().await.unwrap().revision().clone(),
      vec![put(descriptor.clone(), 1, b"probe")],
    )
    .unwrap();
  assert!(matches!(
    store.commit(prepared).await.unwrap(),
    CommitOutcome::Committed(_)
  ));
  let snapshot = store.snapshot().await.unwrap();
  for namespace in [descriptor, register(), feed()] {
    assert_eq!(
      snapshot.get(&namespace, &key(&[1])).await.unwrap(),
      Some(value(b"probe"))
    );
  }
}

/// The catalog's admission declarations are the gate's source: exactly
/// the two resource namespaces admit external-shape writers, and every
/// other family is core-verb-gated.
#[test]
fn the_catalog_admits_external_writes_only_for_the_resource_namespaces() {
  for family in families::metadata_families() {
    let namespace = family.namespace().unwrap();
    let admitted = families::external_write_admitted(&namespace).unwrap();
    assert_eq!(
      admitted,
      matches!(
        family.namespace_tag(),
        RESOURCE_RECORD_NAMESPACE | RESOURCE_CHANGE_FEED_NAMESPACE
      ),
      "family {}",
      family.namespace_tag()
    );
  }
  assert_eq!(
    families::external_write_admitted(&namespace("not-a-family"))
      .unwrap_err()
      .kind(),
    ErrorKind::InvalidInput,
    "an unknown namespace fails closed outside the catalog"
  );
}

/// The public read seam's visibility gate: the resource register is
/// declared publicly readable, so the gate admits the public read
/// helpers; a core-only family keeps its own core read helpers.
#[test]
fn the_resource_register_is_declared_publicly_readable() {
  crate::resource::store::require_public_read().unwrap();

  // The declaration itself is pinned: exactly the resource register
  // carries PublicRead visibility.
  for family in families::metadata_families() {
    let public_read = family.policy().visibility() == families::FamilyVisibility::PublicRead;
    assert_eq!(
      public_read,
      family.namespace_tag() == RESOURCE_RECORD_NAMESPACE,
      "family {}",
      family.namespace_tag()
    );
  }
}
