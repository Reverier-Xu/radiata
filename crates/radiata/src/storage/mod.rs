use std::{
  collections::{BTreeMap, BTreeSet},
  sync::{Arc, Mutex, MutexGuard, PoisonError},
};

use crate::{
  CommitOutcome, CryptoRegistry, Error, ErrorKind, ProviderErrorContext, ProviderErrorKind, Result,
  StoreNamespace, StoreOperation, StoreRevision, StoreTransaction,
  identity::id::{Id, IdFamily, IdGenerator, Sealed},
  provider::{Storage, StorageFactory, StoreSnapshot},
};

pub struct TransactionFamily;
impl Sealed for TransactionFamily {}
impl IdFamily for TransactionFamily {
  const GENERATOR: IdGenerator = IdGenerator::new("TransactionId", "txn", "transaction id");
}
/// Correlates a submission with diagnostics, not a persistent replay key.
pub type TransactionId = Id<TransactionFamily>;

/// The fair writer mutex serializes read-decide-commit sections. Pass the
/// permit down to helpers rather than reacquiring it inside a section.
#[derive(Debug)]
pub(crate) struct WriterPermit<'a> {
  retired: tokio::sync::MutexGuard<'a, bool>,
}

impl WriterPermit<'_> {
  /// Cancellation or failure releases the guard but never reopens this
  /// incarnation.
  pub(crate) fn retire(&mut self) {
    *self.retired = true;
  }
}

#[derive(Clone, Debug)]
pub(crate) struct PreparedTransaction {
  transaction: StoreTransaction,
  registers: Vec<StoreNamespace>,
}

impl PreparedTransaction {
  /// Only the register owner knows which derived indexes a batch affects.
  pub(crate) fn indexed(mut self, namespace: StoreNamespace) -> Self {
    self.registers.push(namespace);
    self
  }
}

#[derive(Debug, PartialEq, Eq)]
enum CommitState {
  Ready,
  Writing,
  Blocked,
}

/// The provider may finish even after its caller has been cancelled. Only
/// a definite outcome permits another submission in this open instance.
struct ProviderCall<'a> {
  store: &'a MetadataStore,
  id: TransactionId,
  registers: Vec<StoreNamespace>,
  settled: bool,
}

impl Drop for ProviderCall<'_> {
  fn drop(&mut self) {
    if !self.settled {
      *self
        .store
        .state
        .lock()
        .unwrap_or_else(PoisonError::into_inner) = CommitState::Blocked;
      for namespace in &self.registers {
        self.store.note_local_write_in(namespace);
      }
      tracing::warn!(transaction = %self.id, "metadata commit uncertain; reopen before writing");
    }
  }
}

/// Publish a write and its namespace together. A scan must never claim
/// an epoch while the corresponding dirty mark is still in flight.
#[derive(Debug, Default)]
struct RegisterEpochs {
  current: u64,
  namespaces: BTreeMap<StoreNamespace, u64>,
}

pub(crate) struct NamespaceChanges {
  pub(crate) epoch: u64,
  pub(crate) namespaces: BTreeSet<StoreNamespace>,
}

#[derive(Debug)]
pub(crate) struct MetadataStore {
  provider: Arc<dyn Storage>,
  crypto: CryptoRegistry,
  state: Mutex<CommitState>,
  writer_retired: tokio::sync::Mutex<bool>,
  metadata_notify: tokio::sync::Notify,
  register_epochs: Mutex<RegisterEpochs>,
}

/// Check the opened provider against the same requirements passed to the
/// factory, before either schema discovery or the contract suite reads it.
async fn open_metadata_provider(factory: &dyn StorageFactory) -> Result<Box<dyn Storage>> {
  let requirements = factory.metadata_requirements();
  let provider = factory.open(requirements).await?;
  if !provider.capabilities().satisfies(&requirements) {
    return Err(Error::provider(
      ProviderErrorKind::UnsupportedCapability,
      ProviderErrorContext::StorageOpen,
    ));
  }
  Ok(provider)
}

impl MetadataStore {
  pub(crate) async fn open(factory: &Arc<dyn StorageFactory>) -> Result<Self> {
    let provider: Arc<dyn Storage> = open_metadata_provider(factory.as_ref()).await?.into();
    migration::ensure_open_schema(provider.as_ref()).await?;
    Ok(Self {
      provider,
      crypto: CryptoRegistry::builtin(),
      state: Mutex::new(CommitState::Ready),
      writer_retired: tokio::sync::Mutex::new(false),
      metadata_notify: tokio::sync::Notify::new(),
      register_epochs: Mutex::new(RegisterEpochs::default()),
    })
  }

  fn register_epochs(&self) -> MutexGuard<'_, RegisterEpochs> {
    self
      .register_epochs
      .lock()
      .unwrap_or_else(PoisonError::into_inner)
  }

  pub(crate) fn note_local_write_in(&self, namespace: &StoreNamespace) {
    let mut epochs = self.register_epochs();
    let epoch = epochs.current + 1;
    epochs.namespaces.insert(namespace.clone(), epoch);
    epochs.current = epoch;
  }

  pub(crate) fn dirty_namespaces_since(&self, since: u64) -> NamespaceChanges {
    let epochs = self.register_epochs();
    NamespaceChanges {
      epoch: epochs.current,
      namespaces: epochs
        .namespaces
        .iter()
        .filter(|(_, epoch)| **epoch > since)
        .map(|(namespace, _)| namespace.clone())
        .collect(),
    }
  }

  #[cfg(test)]
  pub(crate) fn register_epoch(&self) -> u64 {
    self.register_epochs().current
  }

  pub(crate) fn notify_metadata_change(&self) {
    self.metadata_notify.notify_waiters();
  }

  /// Enable before reading the durable rows, so a racing commit is either
  /// observed by the read or wakes the wait.
  pub(crate) fn metadata_changed(&self) -> tokio::sync::futures::Notified<'_> {
    self.metadata_notify.notified()
  }

  /// Default key custody shares the same exclusive lifetime and crash domain.
  pub(crate) fn provider(&self) -> Arc<dyn Storage> {
    self.provider.clone()
  }

  pub(crate) fn crypto(&self) -> &CryptoRegistry {
    &self.crypto
  }

  pub(crate) fn set_crypto(&mut self, crypto: CryptoRegistry) {
    self.crypto = crypto;
  }

  pub(crate) async fn write_permit(&self) -> Result<WriterPermit<'_>> {
    let retired = self.writer_retired.lock().await;
    if *retired {
      return Err(Error::shutting_down("metadata writer"));
    }
    if self.is_blocked()? {
      return Err(Error::not_ready("metadata writer"));
    }
    Ok(WriterPermit { retired })
  }

  pub(crate) async fn snapshot(&self) -> Result<Box<dyn StoreSnapshot>> {
    let snapshot = self.provider.snapshot().await?;
    if snapshot.revision().as_bytes().len() > crate::protocol::MAX_BODY_BYTES {
      return Err(Error::provider(
        ProviderErrorKind::UnsupportedCapability,
        ProviderErrorContext::StorageSnapshot,
      ));
    }
    Ok(snapshot)
  }

  /// External-shape writes are restricted to families that explicitly
  /// admit them. An unknown namespace never grants write access.
  pub(crate) fn prepare_transaction(
    &self, id: TransactionId, base_revision: StoreRevision, operations: Vec<StoreOperation>,
  ) -> Result<PreparedTransaction> {
    for operation in &operations {
      let (StoreOperation::Check { namespace, .. }
      | StoreOperation::Put { namespace, .. }
      | StoreOperation::Delete { namespace, .. }) = operation;
      if !families::external_write_admitted(namespace).unwrap_or(false) {
        return Err(Error::permission_denied("metadata family admission"));
      }
    }
    self.prepare_core_verb_transaction(id, base_revision, operations)
  }

  pub(crate) fn prepare_core_verb_transaction(
    &self, id: TransactionId, base_revision: StoreRevision, operations: Vec<StoreOperation>,
  ) -> Result<PreparedTransaction> {
    Ok(PreparedTransaction {
      transaction: StoreTransaction::new(id, base_revision, operations)?,
      registers: Vec::new(),
    })
  }

  pub(crate) async fn commit(&self, prepared: PreparedTransaction) -> Result<CommitOutcome> {
    let PreparedTransaction {
      transaction,
      registers,
    } = prepared;
    {
      let mut state = self.lock_state()?;
      if *state != CommitState::Ready {
        return Err(Error::not_ready("metadata storage commit"));
      }
      *state = CommitState::Writing;
    }
    let mut call = ProviderCall {
      store: self,
      id: transaction.id().clone(),
      registers,
      settled: false,
    };
    let base = transaction.base_revision().clone();
    let result = self.provider.commit(transaction).await;
    match &result {
      Ok(CommitOutcome::Committed(revision)) => {
        validate_commit_revision(&base, revision)?;
        for namespace in &call.registers {
          self.note_local_write_in(namespace);
        }
      }
      Err(error) if error.kind() == ErrorKind::CommitUnknown => return result,
      _ => {}
    }
    *self.lock_state()? = CommitState::Ready;
    call.settled = true;
    result
  }

  /// Sweep deletes invalidate every affected lane, without claiming a
  /// business event or a successful deletion on a lost race.
  pub(crate) async fn commit_sweep_deletes(
    &self, mut prepared: PreparedTransaction,
  ) -> Result<bool> {
    for operation in prepared.transaction.operations() {
      if let StoreOperation::Delete { namespace, .. } = operation
        && !prepared.registers.contains(namespace)
      {
        prepared.registers.push(namespace.clone());
      }
    }
    Ok(matches!(
      self.commit(prepared).await?,
      CommitOutcome::Committed(_)
    ))
  }

  pub(crate) fn is_blocked(&self) -> Result<bool> {
    Ok(*self.lock_state()? == CommitState::Blocked)
  }

  /// Derive both counters from one observation: a blocked store always
  /// has an unsettled commit, never zero pending with storage unavailable.
  pub(crate) fn commit_status(&self) -> Result<(usize, bool)> {
    Ok(match *self.lock_state()? {
      CommitState::Ready => (0, true),
      CommitState::Writing => (1, true),
      CommitState::Blocked => (1, false),
    })
  }

  fn lock_state(&self) -> Result<MutexGuard<'_, CommitState>> {
    self
      .state
      .lock()
      .map_err(|_| Error::internal("metadata storage commit state"))
  }
}

/// A malformed success cannot authorize publishing any derived state,
/// including a cached signing key in the default custody adapter.
pub(crate) fn validate_commit_revision(
  base: &StoreRevision, revision: &StoreRevision,
) -> Result<()> {
  if revision == base || revision.as_bytes().len() > crate::protocol::MAX_BODY_BYTES {
    return Err(storage_corrupt(ProviderErrorContext::StorageCommit));
  }
  Ok(())
}

pub(crate) mod families;
pub(crate) mod row;
#[cfg(any(test, fuzzing))]
#[cfg_attr(fuzzing, allow(dead_code))]
pub(crate) mod test_util;
pub(crate) use row::{RegisterTuple, RowEnvelope, RowVersion};
#[cfg(any(test, fuzzing))]
pub(crate) mod contract;
pub(crate) mod contract_suite;
pub(crate) mod memory;
pub(crate) mod migration;
#[cfg(feature = "redb")]
pub(crate) mod redb;
#[cfg(test)]
mod tests;

pub(crate) fn storage_corrupt(context: ProviderErrorContext) -> Error {
  Error::provider(ProviderErrorKind::StorageCorrupt, context)
}
