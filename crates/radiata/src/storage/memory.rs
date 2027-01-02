//! The in-memory reference metadata provider: the crate's reference
//! implementation of the [`Storage`](crate::extension::Storage) contract
//! and the contract suite's oracle.
//!
//! Two roles, one implementation. As the memory store (see
//! [`crate::adapters::memory_store`]) it is the in-process debug/test
//! backend, not for production (the durable `adapters::redb_store` is
//! the production choice): state lives only as long as the factory or an
//! opened store. As the storage contract's oracle
//! it deliberately derives commit verdicts independently, so the suite's
//! cross-checks against the production adapters cannot drift in
//! lockstep with them.

use std::{
  collections::BTreeMap,
  ops::Bound,
  sync::{
    Arc, Mutex, MutexGuard,
    atomic::{AtomicUsize, Ordering},
  },
};

use crate::{
  BoxFuture, CommitOutcome, Error, ProviderErrorContext, ProviderErrorKind, Result,
  StoreCapabilities, StoreEntry, StoreExpectation, StoreKey, StoreNamespace, StoreOperation,
  StoreRequirements, StoreRevision, StoreTransaction, StoreValue,
  provider::{Storage, StorageFactory, StoreScan, StoreSnapshot},
};

#[derive(Debug)]
pub(crate) struct ReferenceState {
  pub(crate) generation: u64,
  open: bool,
  pub(crate) entries: BTreeMap<(StoreNamespace, StoreKey), StoreValue>,
}

#[derive(Debug)]
pub(crate) struct ReferenceFactory {
  capabilities: StoreCapabilities,
  pub(crate) state: Arc<Mutex<ReferenceState>>,
  pub(crate) commit_calls: Arc<AtomicUsize>,
}

impl ReferenceFactory {
  pub(crate) fn new(capabilities: StoreCapabilities) -> Self {
    Self {
      capabilities,
      state: Arc::new(Mutex::new(ReferenceState {
        generation: 1,
        open: false,
        entries: BTreeMap::new(),
      })),
      commit_calls: Arc::new(AtomicUsize::new(0)),
    }
  }
}

#[derive(Debug)]
struct ReferenceStorage {
  capabilities: StoreCapabilities,
  state: Arc<Mutex<ReferenceState>>,
  commit_calls: Arc<AtomicUsize>,
}

#[derive(Debug)]
struct ReferenceSnapshot {
  revision: StoreRevision,
  entries: BTreeMap<(StoreNamespace, StoreKey), StoreValue>,
}

#[derive(Debug)]
struct ReferenceScan<'a> {
  entries: std::collections::btree_map::Range<'a, (StoreNamespace, StoreKey), StoreValue>,
  namespace: &'a StoreNamespace,
  prefix: &'a [u8],
}

/// The store revision of one commit generation: the monotonically
/// advancing logical clock the reference provider commits against. The
/// bytes are the generation's fixed-width big-endian form, so the
/// revision constructor's grammar always accepts them; a failure there
/// is an implementation fault and surfaces as one.
fn generation_revision(generation: u64) -> Result<StoreRevision> {
  StoreRevision::new(Arc::from(generation.to_be_bytes()))
    .map_err(|_| Error::internal("reference store revision"))
}

/// The shared-state lock mapper: a poisoned reference-state mutex is an
/// implementation fault (the critical sections never panic) reported as
/// a typed error.
fn lock_state(state: &Mutex<ReferenceState>) -> Result<MutexGuard<'_, ReferenceState>> {
  state
    .lock()
    .map_err(|_| Error::poisoned("reference store state"))
}

impl StorageFactory for ReferenceFactory {
  fn metadata_requirements(&self) -> StoreRequirements {
    StoreRequirements::ephemeral_metadata()
  }

  fn open<'a>(
    &'a self, requirements: StoreRequirements,
  ) -> BoxFuture<'a, Result<Box<dyn Storage>>> {
    Box::pin(async move {
      if !self.capabilities.satisfies(&requirements) {
        return Err(Error::provider(
          ProviderErrorKind::UnsupportedCapability,
          ProviderErrorContext::StorageOpen,
        ));
      }
      {
        let mut state = lock_state(&self.state)?;
        if state.open {
          return Err(Error::provider(
            ProviderErrorKind::StorageLocked,
            ProviderErrorContext::StorageOpen,
          ));
        }
        state.open = true;
      }
      Ok(Box::new(ReferenceStorage {
        capabilities: self.capabilities,
        state: Arc::clone(&self.state),
        commit_calls: Arc::clone(&self.commit_calls),
      }) as Box<dyn Storage>)
    })
  }
}

impl Drop for ReferenceStorage {
  fn drop(&mut self) {
    // A poisoned mutex cannot be reported from Drop; the open flag only
    // gates a second concurrent open, and a poisoned state already
    // failed every operation that touched it.
    if let Ok(mut state) = self.state.lock() {
      state.open = false;
    }
  }
}

impl Storage for ReferenceStorage {
  fn capabilities(&self) -> StoreCapabilities {
    self.capabilities
  }

  fn snapshot<'a>(&'a self) -> BoxFuture<'a, Result<Box<dyn StoreSnapshot>>> {
    let snapshot = lock_state(&self.state).and_then(|state| {
      Ok(ReferenceSnapshot {
        revision: generation_revision(state.generation)?,
        entries: state.entries.clone(),
      })
    });
    Box::pin(async move { snapshot.map(|snapshot| Box::new(snapshot) as Box<dyn StoreSnapshot>) })
  }

  fn commit<'a>(&'a self, transaction: StoreTransaction) -> BoxFuture<'a, Result<CommitOutcome>> {
    self.commit_calls.fetch_add(1, Ordering::SeqCst);
    let outcome = reference_commit(&self.state, transaction);
    Box::pin(async move { outcome })
  }

  fn flush<'a>(&'a self) -> BoxFuture<'a, Result<()>> {
    Box::pin(async { Ok(()) })
  }
}

impl StoreSnapshot for ReferenceSnapshot {
  fn revision(&self) -> &StoreRevision {
    &self.revision
  }

  fn get<'a>(
    &'a self, namespace: &'a StoreNamespace, key: &'a StoreKey,
  ) -> BoxFuture<'a, Result<Option<StoreValue>>> {
    let value = self.entries.get(&(namespace.clone(), key.clone())).cloned();
    Box::pin(async move { Ok(value) })
  }

  fn scan<'a>(
    &'a self, namespace: &'a StoreNamespace, prefix: &'a [u8],
  ) -> BoxFuture<'a, Result<Box<dyn StoreScan + 'a>>> {
    self.scan_from(namespace, prefix, None)
  }

  fn scan_from<'a>(
    &'a self, namespace: &'a StoreNamespace, prefix: &'a [u8], from: Option<&'a [u8]>,
  ) -> BoxFuture<'a, Result<Box<dyn StoreScan + 'a>>> {
    // The map is keyed by (namespace, key) in the exact scan order, so
    // one range lower bound carries both the plain prefix start and the
    // strictly-greater positioned start; `next` filters namespace and
    // prefix, keeping out-of-bounds starts empty.
    let lower = match from {
      None => Bound::Included((namespace.clone(), StoreKey::new(Arc::from(prefix)))),
      Some(from) => Bound::Excluded((namespace.clone(), StoreKey::new(Arc::from(from)))),
    };
    let scan = ReferenceScan {
      entries: self.entries.range((lower, Bound::Unbounded)),
      namespace,
      prefix,
    };
    Box::pin(async move { Ok(Box::new(scan) as Box<dyn StoreScan + 'a>) })
  }
}

impl StoreScan for ReferenceScan<'_> {
  fn next<'a>(&'a mut self) -> BoxFuture<'a, Result<Option<StoreEntry>>> {
    let next = self.entries.find_map(|((namespace, key), value)| {
      (namespace == self.namespace && key.as_bytes().starts_with(self.prefix))
        .then(|| StoreEntry::new(namespace.clone(), key.clone(), value.clone()))
    });
    Box::pin(async move { Ok(next) })
  }
}

/// Derive the oracle directly from the `Storage` contract, independently of
/// the production `commit_precheck` and `condition_matches` helpers.
fn reference_commit(
  state: &Mutex<ReferenceState>, transaction: StoreTransaction,
) -> Result<CommitOutcome> {
  let mut state = lock_state(state)?;
  if transaction.base_revision() != &generation_revision(state.generation)? {
    return Ok(CommitOutcome::Conflict);
  }
  for operation in transaction.operations() {
    let expectation_holds = match operation {
      StoreOperation::Check {
        namespace,
        key,
        expected,
      }
      | StoreOperation::Put {
        namespace,
        key,
        expected,
        ..
      } => reference_entry_matches(
        state.entries.get(&(namespace.clone(), key.clone())),
        expected,
      ),
      StoreOperation::Delete {
        namespace,
        key,
        expected,
      } => state
        .entries
        .get(&(namespace.clone(), key.clone()))
        .is_some_and(|entry| entry.digest() == expected),
    };
    if !expectation_holds {
      return Ok(CommitOutcome::Conflict);
    }
  }

  let next_generation = state.generation.checked_add(1).ok_or_else(|| {
    Error::provider(
      ProviderErrorKind::ResourceExhausted,
      ProviderErrorContext::StorageCommit,
    )
  })?;
  let revision = generation_revision(next_generation)?;
  // All fallible work is complete. The lock publishes the entire batch
  // and its revision together to the next snapshot or commit.
  for operation in transaction.operations() {
    match operation {
      StoreOperation::Check { .. } => {}
      StoreOperation::Put {
        namespace,
        key,
        value,
        ..
      } => {
        state
          .entries
          .insert((namespace.clone(), key.clone()), value.clone());
      }
      StoreOperation::Delete { namespace, key, .. } => {
        state.entries.remove(&(namespace.clone(), key.clone()));
      }
    }
  }
  state.generation = next_generation;
  Ok(CommitOutcome::Committed(revision))
}

fn reference_entry_matches(entry: Option<&StoreValue>, expected: &StoreExpectation) -> bool {
  match expected {
    StoreExpectation::Absent => entry.is_none(),
    StoreExpectation::Exact(digest) => entry.is_some_and(|value| value.digest() == digest),
  }
}
