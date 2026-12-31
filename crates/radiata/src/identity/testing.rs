//! Shared test harness for the identity record state machines.
//!
//! Provides scripted key providers, fault-injecting storage factories over
//! the reference storage contract, deterministic sequence entropy, and
//! reference-state inspection helpers used by the genesis and admission
//! state-machine tests.

use std::{
  collections::{BTreeMap, VecDeque},
  fmt, future, mem,
  sync::{
    Arc, Mutex,
    atomic::{AtomicUsize, Ordering},
  },
  time::Duration,
};

use zeroize::Zeroizing;

use super::lifecycle::{LocalIdentityContext, open_local_identity};
use crate::{
  BoxFuture, CommitOutcome, CreatedKey, CryptoRegistry, Digest, Error, KeyCapabilities,
  KeyCreateState, KeyDeleteState, KeyHandle, KeyOperationId, LabelSet, NodeId,
  ProviderErrorContext, ProviderErrorKind, PublicKey, QualifiedTag, ReconcileOutcome, Result,
  Signature, SignatureAlgorithmId, StoreCapabilities, StoreKey, StoreNamespace, StoreOperation,
  StoreRequirements, StoreRevision, StoreTransaction, StoreValue, TransactionId,
  api::Entropy,
  provider::{KeyProvider, Storage, StorageFactory, StoreScan, StoreSnapshot},
  storage::{
    RowEnvelope,
    contract::{ReferenceFactory, required_capabilities},
  },
};

pub(crate) const RETENTION: Duration = Duration::from_secs(3_600);
pub(crate) use crate::storage::pending::PENDING_NAMESPACE;

/// Deterministic entropy: fills produce lowercase base-36 suffix values
/// 1, 2, 3, ...; every test uses fewer than ten fills per id, so decimal
/// zero-padding matches the encoding.
#[derive(Debug, Default)]
pub(crate) struct SequenceEntropy(Mutex<u128>);

impl SequenceEntropy {
  #[allow(dead_code)]
  pub(crate) fn fills(&self) -> u128 {
    *self.0.lock().unwrap()
  }

  /// Starts the deterministic sequence at `offset` so two test nodes never
  /// derive the same identities.
  pub(crate) fn starting_at(offset: u128) -> Self {
    Self(Mutex::new(offset))
  }
}

impl Entropy for SequenceEntropy {
  fn fill(&self, output: &mut [u8]) -> Result<()> {
    // Deterministic per-call sequence: each fill draws sequential 16-byte
    // blocks right-aligned into the output, so 14-, 16-, and 32-byte
    // requests all observe the same low-order counter values.
    let mut offset = 0;
    while offset < output.len() {
      let mut next = self.0.lock().unwrap();
      *next = next
        .checked_add(1)
        .ok_or_else(|| Error::internal("sequence entropy exhausted"))?;
      let block = next.to_be_bytes();
      drop(next);
      let take = (output.len() - offset).min(16);
      output[offset..offset + take].copy_from_slice(&block[16 - take..]);
      offset += take;
    }
    Ok(())
  }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum KeyCall {
  Create(KeyOperationId, SignatureAlgorithmId),
  ReconcileCreate(KeyOperationId),
  PublicKey(Vec<u8>),
  Sign(Vec<u8>),
  Delete,
  ReconcileDelete,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum DeleteScript {
  Apply,
  Unknown,
}

/// Scripts the key-creation-intent path: `ApplyReportUnknown` commits the
/// key then reports an unknown outcome so the caller exercises
/// reconciliation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum CreateScript {
  Apply,
  ApplyReportUnknown,
}

pub(crate) struct ScriptedKeys {
  capabilities: KeyCapabilities,
  inner: Arc<ScriptedKeyInner>,
}

impl fmt::Debug for ScriptedKeys {
  fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
    formatter
      .debug_struct("ScriptedKeys")
      .finish_non_exhaustive()
  }
}

#[derive(Debug)]
struct ScriptedKeyInner {
  records: Mutex<BTreeMap<Vec<u8>, ScriptedSigningKey>>,
  operations: Mutex<BTreeMap<KeyOperationId, Vec<u8>>>,
  calls: Mutex<Vec<KeyCall>>,
  delete_script: Mutex<VecDeque<DeleteScript>>,
  create_script: Mutex<VecDeque<CreateScript>>,
  reconcile_unknowns: Mutex<usize>,
  next_handle: AtomicUsize,
}

#[derive(Clone)]
pub(crate) struct ScriptedSigningKey {
  secret: Zeroizing<Vec<u8>>,
  public: PublicKey,
}

impl fmt::Debug for ScriptedSigningKey {
  fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
    formatter.write_str("ScriptedSigningKey(..)")
  }
}

impl ScriptedSigningKey {
  pub(crate) fn from_seed(seed: [u8; 32]) -> Self {
    let scheme = builtin_signature_scheme();
    let secret = Zeroizing::new(seed.to_vec());
    let public = scheme.public_key(&secret).unwrap();
    Self { secret, public }
  }

  pub(crate) fn public_key(&self) -> PublicKey {
    self.public.clone()
  }

  pub(crate) fn sign(&self, message: &[u8]) -> Signature {
    builtin_signature_scheme()
      .sign(&self.secret, message)
      .unwrap()
  }
}

fn builtin_signature_scheme() -> Arc<dyn crate::extension::SignatureScheme> {
  CryptoRegistry::builtin()
    .signature_scheme(&SignatureAlgorithmId::ml_dsa_65())
    .unwrap()
}

pub(crate) fn scripted_signing(index: u64) -> ScriptedSigningKey {
  let mut seed = [0_u8; 32];
  seed[..8].copy_from_slice(&index.to_be_bytes());
  ScriptedSigningKey::from_seed(seed)
}

pub(crate) fn scripted_public_key(index: u64) -> PublicKey {
  scripted_signing(index).public_key()
}

pub(crate) fn forged_signature() -> Signature {
  Signature::from_bytes(SignatureAlgorithmId::ml_dsa_65(), vec![0x5A; 64]).unwrap()
}

pub(crate) fn scripted_public_key_from_seed(seed: [u8; 32]) -> PublicKey {
  ScriptedSigningKey::from_seed(seed).public_key()
}

impl ScriptedKeys {
  pub(crate) fn full() -> Arc<Self> {
    Self::full_at(0)
  }

  /// Starts handle allocation at `base` so distinct test nodes never share
  /// a key pair.
  pub(crate) fn full_at(base: u64) -> Arc<Self> {
    Arc::new(Self {
      capabilities: KeyCapabilities::new()
        .signature_algorithm(SignatureAlgorithmId::ml_dsa_65())
        .reconciliation(true)
        .deletion(true),
      inner: Arc::new(ScriptedKeyInner {
        records: Mutex::new(BTreeMap::new()),
        operations: Mutex::new(BTreeMap::new()),
        calls: Mutex::new(Vec::new()),
        delete_script: Mutex::new(VecDeque::new()),
        create_script: Mutex::new(VecDeque::new()),
        reconcile_unknowns: Mutex::new(0),
        next_handle: AtomicUsize::new(base as usize),
      }),
    })
  }

  /// A scripted provider with caller-chosen capabilities, for refusal
  /// tests that must prove no key mutation happens before capability
  /// checks.
  pub(crate) fn with_capabilities(capabilities: KeyCapabilities) -> Self {
    Self {
      capabilities,
      inner: Arc::new(ScriptedKeyInner {
        records: Mutex::new(BTreeMap::new()),
        operations: Mutex::new(BTreeMap::new()),
        calls: Mutex::new(Vec::new()),
        delete_script: Mutex::new(VecDeque::new()),
        create_script: Mutex::new(VecDeque::new()),
        reconcile_unknowns: Mutex::new(0),
        next_handle: AtomicUsize::new(0),
      }),
    }
  }

  pub(crate) fn as_provider(self: &Arc<Self>) -> Arc<dyn KeyProvider> {
    self.clone()
  }

  #[allow(dead_code)]
  pub(crate) fn take_calls(&self) -> Vec<KeyCall> {
    mem::take(&mut *self.inner.calls.lock().unwrap())
  }

  pub(crate) fn all_calls(&self) -> Vec<KeyCall> {
    self.inner.calls.lock().unwrap().clone()
  }

  pub(crate) fn push_delete_script(&self, script: DeleteScript) {
    self.inner.delete_script.lock().unwrap().push_back(script);
  }

  pub(crate) fn push_create_script(&self, script: CreateScript) {
    self.inner.create_script.lock().unwrap().push_back(script);
  }

  /// Makes the next `count` reconciliation calls report `Unknown`.
  pub(crate) fn set_reconcile_unknowns(&self, count: usize) {
    *self.inner.reconcile_unknowns.lock().unwrap() = count;
  }

  /// Installs an arbitrary operation binding for reconciliation tests,
  /// including providers that alias handles or reuse signing material.
  pub(crate) fn register_operation(
    &self, operation: &KeyOperationId, handle: &KeyHandle, signing: ScriptedSigningKey,
  ) {
    let bytes = handle.expose_provider_handle().to_vec();
    self
      .inner
      .operations
      .lock()
      .unwrap()
      .insert(operation.clone(), bytes.clone());
    self.inner.records.lock().unwrap().insert(bytes, signing);
  }

  pub(crate) fn create_detached(&self, operation: &KeyOperationId) -> CreatedKey {
    self.inner.apply_create(operation)
  }

  pub(crate) fn has_handle(&self, handle: &KeyHandle) -> bool {
    self
      .inner
      .records
      .lock()
      .unwrap()
      .contains_key(handle.expose_provider_handle())
  }

  #[allow(dead_code)]
  pub(crate) fn signing_key(&self, handle: &KeyHandle) -> ScriptedSigningKey {
    self
      .inner
      .records
      .lock()
      .unwrap()
      .get(handle.expose_provider_handle())
      .unwrap()
      .clone()
  }

  /// Registers the deterministic handle for one creation index without
  /// consuming the creation counter (crash-matrix parents resolve the
  /// child process's handles this way).
  #[cfg(all(test, unix, feature = "redb"))]
  pub(crate) fn register_handle_index(&self, index: u64) {
    let handle = format!("scripted-handle-{index}").into_bytes();
    self
      .inner
      .records
      .lock()
      .unwrap()
      .entry(handle)
      .or_insert_with(|| scripted_signing(index));
  }

  /// Looks up the created key for one operation without recording a
  /// provider call, for assertions on already-created handles.
  pub(crate) fn lookup_operation(&self, operation: &KeyOperationId) -> Option<CreatedKey> {
    self.inner.lookup_operation(operation)
  }
}

impl ScriptedKeyInner {
  fn push_call(&self, call: KeyCall) {
    self.calls.lock().unwrap().push(call);
  }

  fn apply_create(&self, operation: &KeyOperationId) -> CreatedKey {
    let mut operations = self.operations.lock().unwrap();
    if let Some(handle) = operations.get(operation) {
      let records = self.records.lock().unwrap();
      let signing = records.get(handle).unwrap();
      return CreatedKey::new(
        KeyHandle::from_provider_bytes(Arc::from(handle.clone())).unwrap(),
        signing.public_key(),
      );
    }
    let index = self.next_handle.fetch_add(1, Ordering::SeqCst) as u64;
    let signing = scripted_signing(index);
    let handle = format!("scripted-handle-{index}").into_bytes();
    let created = CreatedKey::new(
      KeyHandle::from_provider_bytes(Arc::from(handle.clone())).unwrap(),
      signing.public_key(),
    );
    operations.insert(operation.clone(), handle.clone());
    self.records.lock().unwrap().insert(handle, signing);
    created
  }

  fn lookup_operation(&self, operation: &KeyOperationId) -> Option<CreatedKey> {
    let handle = self.operations.lock().unwrap().get(operation).cloned()?;
    let records = self.records.lock().unwrap();
    let signing = records.get(&handle).unwrap();
    Some(CreatedKey::new(
      KeyHandle::from_provider_bytes(Arc::from(handle)).unwrap(),
      signing.public_key(),
    ))
  }
}

impl KeyProvider for ScriptedKeys {
  fn capabilities(&self) -> KeyCapabilities {
    self.capabilities.clone()
  }

  fn create<'a>(
    &'a self, operation: &'a KeyOperationId, algorithm: SignatureAlgorithmId,
  ) -> BoxFuture<'a, Result<KeyCreateState>> {
    self
      .inner
      .push_call(KeyCall::Create(operation.clone(), algorithm));
    let script = self
      .inner
      .create_script
      .lock()
      .unwrap()
      .pop_front()
      .unwrap_or(CreateScript::Apply);
    Box::pin(async move {
      match script {
        CreateScript::Apply => Ok(KeyCreateState::Present(self.inner.apply_create(operation))),
        CreateScript::ApplyReportUnknown => {
          self.inner.apply_create(operation);
          Ok(KeyCreateState::Unknown)
        }
      }
    })
  }

  fn reconcile_create<'a>(
    &'a self, operation: &'a KeyOperationId,
  ) -> BoxFuture<'a, Result<KeyCreateState>> {
    self
      .inner
      .push_call(KeyCall::ReconcileCreate(operation.clone()));
    let unknown = {
      let mut left = self.inner.reconcile_unknowns.lock().unwrap();
      if *left > 0 {
        *left -= 1;
        true
      } else {
        false
      }
    };
    let present = self.inner.lookup_operation(operation);
    Box::pin(async move {
      if unknown {
        return Ok(KeyCreateState::Unknown);
      }
      Ok(match present {
        Some(created) => KeyCreateState::Present(created),
        None => KeyCreateState::Absent,
      })
    })
  }

  fn public_key<'a>(&'a self, handle: &'a KeyHandle) -> BoxFuture<'a, Result<PublicKey>> {
    self
      .inner
      .push_call(KeyCall::PublicKey(handle.expose_provider_handle().to_vec()));
    let result = self
      .inner
      .records
      .lock()
      .unwrap()
      .get(handle.expose_provider_handle())
      .map(ScriptedSigningKey::public_key)
      .ok_or_else(|| {
        Error::provider(
          ProviderErrorKind::Internal,
          ProviderErrorContext::KeyPublicKey,
        )
      });
    Box::pin(async move { result })
  }

  fn sign<'a>(
    &'a self, handle: &'a KeyHandle, message: &'a [u8],
  ) -> BoxFuture<'a, Result<Signature>> {
    self
      .inner
      .push_call(KeyCall::Sign(handle.expose_provider_handle().to_vec()));
    let result = self
      .inner
      .records
      .lock()
      .unwrap()
      .get(handle.expose_provider_handle())
      .map(|signing| signing.sign(message))
      .ok_or_else(|| Error::provider(ProviderErrorKind::Internal, ProviderErrorContext::KeySign));
    Box::pin(async move { result })
  }

  fn delete<'a>(
    &'a self, _operation: &'a KeyOperationId, handle: &'a KeyHandle,
  ) -> BoxFuture<'a, Result<KeyDeleteState>> {
    self.inner.push_call(KeyCall::Delete);
    let script = self
      .inner
      .delete_script
      .lock()
      .unwrap()
      .pop_front()
      .unwrap_or(DeleteScript::Apply);
    let state = match script {
      DeleteScript::Apply => {
        self
          .inner
          .records
          .lock()
          .unwrap()
          .remove(handle.expose_provider_handle());
        KeyDeleteState::Absent
      }
      DeleteScript::Unknown => KeyDeleteState::Unknown,
    };
    Box::pin(async move { Ok(state) })
  }

  fn reconcile_delete<'a>(
    &'a self, _operation: &'a KeyOperationId, handle: &'a KeyHandle,
  ) -> BoxFuture<'a, Result<KeyDeleteState>> {
    self.inner.push_call(KeyCall::ReconcileDelete);
    let state = if self
      .inner
      .records
      .lock()
      .unwrap()
      .contains_key(handle.expose_provider_handle())
    {
      KeyDeleteState::Present
    } else {
      KeyDeleteState::Absent
    };
    Box::pin(async move { Ok(state) })
  }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum CommitFault {
  Pass,
  /// Returns `Aborted` after applying: the caller observes an equivocated
  /// pre-commit rejection while the records actually committed.
  Aborted,
  /// Returns `Conflict` after applying: equivocated pre-commit conflict.
  Conflict,
  /// Returns `Aborted` without touching the provider: a genuine pre-commit
  /// rejection that leaves every record absent.
  PureAborted,
  /// Returns `Conflict` without touching the provider: a genuine
  /// pre-commit conflict that leaves every record absent.
  PureConflict,
  UnknownApplied,
  ErrorUnknownApplied,
  UnknownNotApplied,
  HangApplied,
}

pub(crate) type CommitHook = Box<dyn FnOnce() + Send>;

type ReadFault = Arc<Mutex<Option<(StoreNamespace, StoreKey)>>>;

/// A fault-injecting storage factory over the reference contract that also
/// records the exact operation list of every commit attempt.
pub(crate) struct FaultingFactory {
  pub(crate) reference: Arc<ReferenceFactory>,
  read_fault: ReadFault,
  script: Arc<Mutex<VecDeque<CommitFault>>>,
  reconcile_script: Arc<Mutex<VecDeque<ReconcileOutcome>>>,
  hooks: Arc<Mutex<VecDeque<Option<CommitHook>>>>,
  committed_ops: Arc<Mutex<Vec<Vec<StoreOperation>>>>,
}

impl fmt::Debug for FaultingFactory {
  fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
    formatter
      .debug_struct("FaultingFactory")
      .finish_non_exhaustive()
  }
}

impl FaultingFactory {
  pub(crate) fn new(reference: &Arc<ReferenceFactory>, script: Vec<CommitFault>) -> Arc<Self> {
    Arc::new(Self {
      reference: Arc::clone(reference),
      read_fault: Arc::default(),
      script: Arc::new(Mutex::new(script.into())),
      reconcile_script: Arc::new(Mutex::new(VecDeque::new())),
      hooks: Arc::new(Mutex::new(VecDeque::new())),
      committed_ops: Arc::new(Mutex::new(Vec::new())),
    })
  }

  pub(crate) fn fail_next_get(&self, location: (StoreNamespace, StoreKey)) {
    *self.read_fault.lock().unwrap() = Some(location);
  }

  pub(crate) fn push_commit_fault(&self, fault: CommitFault) {
    self.script.lock().unwrap().push_back(fault);
  }

  pub(crate) fn push_reconcile_fault(&self, outcome: ReconcileOutcome) {
    self.reconcile_script.lock().unwrap().push_back(outcome);
  }

  pub(crate) fn as_factory(self: &Arc<Self>) -> Arc<dyn StorageFactory> {
    self.clone()
  }

  pub(crate) fn push_hook(&self, hook: CommitHook) {
    self.hooks.lock().unwrap().push_back(Some(hook));
  }

  pub(crate) fn pad_hooks(&self, count: usize) {
    let mut hooks = self.hooks.lock().unwrap();
    while hooks.len() < count {
      hooks.push_back(None);
    }
  }

  pub(crate) fn committed_ops(&self) -> Vec<Vec<StoreOperation>> {
    self.committed_ops.lock().unwrap().clone()
  }
}

#[derive(Debug)]
struct FaultingSnapshot {
  reference: Box<dyn StoreSnapshot>,
  read_fault: ReadFault,
}

impl StoreSnapshot for FaultingSnapshot {
  fn revision(&self) -> &StoreRevision {
    self.reference.revision()
  }

  fn get<'a>(
    &'a self, namespace: &'a StoreNamespace, key: &'a StoreKey,
  ) -> BoxFuture<'a, Result<Option<StoreValue>>> {
    let mut fault = self.read_fault.lock().unwrap();
    if fault
      .as_ref()
      .is_some_and(|(ns, k)| ns == namespace && k == key)
    {
      *fault = None;
      return Box::pin(async { Err(Error::not_ready("injected read fault")) });
    }
    self.reference.get(namespace, key)
  }

  fn scan<'a>(
    &'a self, namespace: &'a StoreNamespace, prefix: &'a [u8],
  ) -> BoxFuture<'a, Result<Box<dyn StoreScan + 'a>>> {
    self.reference.scan(namespace, prefix)
  }
}

struct FaultingStorage {
  reference: Box<dyn Storage>,
  read_fault: ReadFault,
  script: Arc<Mutex<VecDeque<CommitFault>>>,
  reconcile_script: Arc<Mutex<VecDeque<ReconcileOutcome>>>,
  hooks: Arc<Mutex<VecDeque<Option<CommitHook>>>>,
  committed_ops: Arc<Mutex<Vec<Vec<StoreOperation>>>>,
}

impl fmt::Debug for FaultingStorage {
  fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
    formatter
      .debug_struct("FaultingStorage")
      .finish_non_exhaustive()
  }
}

impl StorageFactory for FaultingFactory {
  fn open<'a>(
    &'a self, requirements: StoreRequirements,
  ) -> BoxFuture<'a, Result<Box<dyn Storage>>> {
    Box::pin(async move {
      let reference = self.reference.open(requirements).await?;
      Ok(Box::new(FaultingStorage {
        reference,
        read_fault: Arc::clone(&self.read_fault),
        script: Arc::clone(&self.script),
        reconcile_script: Arc::clone(&self.reconcile_script),
        hooks: Arc::clone(&self.hooks),
        committed_ops: Arc::clone(&self.committed_ops),
      }) as Box<dyn Storage>)
    })
  }
}

impl Storage for FaultingStorage {
  fn capabilities(&self) -> StoreCapabilities {
    self.reference.capabilities()
  }

  fn snapshot<'a>(&'a self) -> BoxFuture<'a, Result<Box<dyn StoreSnapshot>>> {
    Box::pin(async move {
      let reference = self.reference.snapshot().await?;
      if self.read_fault.lock().unwrap().is_none() {
        return Ok(reference);
      }
      Ok(Box::new(FaultingSnapshot {
        reference,
        read_fault: Arc::clone(&self.read_fault),
      }) as Box<dyn StoreSnapshot>)
    })
  }

  fn commit<'a>(&'a self, transaction: StoreTransaction) -> BoxFuture<'a, Result<CommitOutcome>> {
    if let Some(hook) = self.hooks.lock().unwrap().pop_front().unwrap_or(None) {
      hook();
    }
    self
      .committed_ops
      .lock()
      .unwrap()
      .push(transaction.operations().to_vec());
    let fault = self
      .script
      .lock()
      .unwrap()
      .pop_front()
      .unwrap_or(CommitFault::Pass);
    Box::pin(async move {
      let id = transaction.id().clone();
      let digest = transaction.operation_digest().clone();
      match fault {
        CommitFault::Pass => self.reference.commit(transaction).await,
        CommitFault::Aborted => {
          assert!(matches!(
            self.reference.commit(transaction).await?,
            CommitOutcome::Committed(_)
          ));
          Ok(CommitOutcome::Aborted)
        }
        CommitFault::Conflict => {
          assert!(matches!(
            self.reference.commit(transaction).await?,
            CommitOutcome::Committed(_)
          ));
          Ok(CommitOutcome::Conflict)
        }
        CommitFault::PureAborted => Ok(CommitOutcome::Aborted),
        CommitFault::PureConflict => Ok(CommitOutcome::Conflict),
        CommitFault::UnknownNotApplied => Ok(CommitOutcome::Unknown {
          transaction: id,
          operation_digest: digest,
        }),
        CommitFault::UnknownApplied | CommitFault::ErrorUnknownApplied => {
          assert!(matches!(
            self.reference.commit(transaction).await?,
            CommitOutcome::Committed(_)
          ));
          if fault == CommitFault::ErrorUnknownApplied {
            return Err(Error::provider(
              ProviderErrorKind::CommitUnknown,
              ProviderErrorContext::StorageCommit,
            ));
          }
          Ok(CommitOutcome::Unknown {
            transaction: id,
            operation_digest: digest,
          })
        }
        CommitFault::HangApplied => {
          assert!(matches!(
            self.reference.commit(transaction).await?,
            CommitOutcome::Committed(_)
          ));
          future::pending().await
        }
      }
    })
  }

  fn reconcile<'a>(
    &'a self, transaction: &'a TransactionId, digest: &'a Digest,
  ) -> BoxFuture<'a, Result<ReconcileOutcome>> {
    let fault = self.reconcile_script.lock().unwrap().pop_front();
    Box::pin(async move {
      if let Some(outcome) = fault {
        return Ok(outcome);
      }
      self.reference.reconcile(transaction, digest).await
    })
  }

  fn flush<'a>(&'a self) -> BoxFuture<'a, Result<()>> {
    self.reference.flush()
  }
}

pub(crate) fn fresh_reference() -> (Arc<ReferenceFactory>, Arc<dyn StorageFactory>) {
  let reference = Arc::new(ReferenceFactory::new(required_capabilities()));
  let factory: Arc<dyn StorageFactory> = reference.clone();
  (reference, factory)
}

pub(crate) async fn open_context(
  factory: &Arc<dyn StorageFactory>, keys: &Arc<ScriptedKeys>, entropy: &Arc<SequenceEntropy>,
) -> Result<LocalIdentityContext> {
  open_local_identity(
    factory,
    Some(&keys.as_provider()),
    entropy.as_ref(),
    RETENTION,
  )
  .await
}

pub(crate) fn node(value: u128) -> NodeId {
  NodeId::parse(&format!("node-{value:021}")).unwrap()
}

pub(crate) fn namespace(tag: &str) -> StoreNamespace {
  StoreNamespace::new(QualifiedTag::parse(tag).unwrap())
}

pub(crate) fn entry(
  reference: &Arc<ReferenceFactory>, namespace: &StoreNamespace, key: &StoreKey,
) -> Option<StoreValue> {
  reference
    .state
    .lock()
    .unwrap()
    .entries
    .get(&(namespace.clone(), key.clone()))
    .cloned()
}

#[allow(dead_code)]
pub(crate) fn inject_entry(
  reference: &Arc<ReferenceFactory>, location: (StoreNamespace, StoreKey), bytes: Vec<u8>,
) {
  reference
    .state
    .lock()
    .unwrap()
    .entries
    .insert(location, StoreValue::new(Arc::from(bytes)));
}

/// Injects one identity-family row as the sealed row envelope over
/// `payload`, so harness-injected rows are exactly what the production
/// persist path stores and the envelope-opening readers decode.
#[allow(dead_code)]
pub(crate) fn inject_enveloped_entry(
  reference: &Arc<ReferenceFactory>, namespace: &StoreNamespace, key: &StoreKey, payload: Vec<u8>,
) {
  let value = RowEnvelope::seal(
    namespace,
    key,
    &StoreRevision::new(Arc::from(&b"test-revision"[..])).unwrap(),
    &LabelSet::new(),
    Arc::from(payload),
  )
  .unwrap();
  reference
    .state
    .lock()
    .unwrap()
    .entries
    .insert((namespace.clone(), key.clone()), value);
}

pub(crate) fn remove_entry(
  reference: &Arc<ReferenceFactory>, namespace: &StoreNamespace, key: &StoreKey,
) {
  reference
    .state
    .lock()
    .unwrap()
    .entries
    .remove(&(namespace.clone(), key.clone()));
}

pub(crate) fn pending_keys(reference: &Arc<ReferenceFactory>) -> Vec<Vec<u8>> {
  let namespace = namespace(PENDING_NAMESPACE);
  let mut keys: Vec<Vec<u8>> = reference
    .state
    .lock()
    .unwrap()
    .entries
    .keys()
    .filter(|(entry_namespace, _)| entry_namespace == &namespace)
    .map(|(_, key)| key.as_bytes().to_vec())
    .collect();
  keys.sort();
  keys
}

pub(crate) fn receipt_ids(reference: &Arc<ReferenceFactory>) -> Vec<TransactionId> {
  let mut ids: Vec<TransactionId> = reference
    .state
    .lock()
    .unwrap()
    .receipts
    .keys()
    .cloned()
    .collect();
  ids.sort();
  ids
}

pub(crate) fn commit_calls(reference: &Arc<ReferenceFactory>) -> usize {
  reference.commit_calls.load(Ordering::SeqCst)
}

pub(crate) fn assert_never_deleted(keys: &ScriptedKeys) {
  for call in keys.all_calls() {
    assert!(
      !matches!(call, KeyCall::Delete | KeyCall::ReconcileDelete),
      "unexpected provider call: {call:?}"
    );
  }
}
