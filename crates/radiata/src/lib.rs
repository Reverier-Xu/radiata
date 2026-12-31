#![cfg_attr(
  not(test),
  deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::print_stdout,
    clippy::print_stderr,
    clippy::dbg_macro
  )
)]

//! The crate root of the radiata runtime: a deterministic relay node
//! library with identity, membership, resource metadata, storage, and a
//! routed packet data plane over pluggable transports. The facade exposes
//! deterministic foundation values, provider boundaries, and the node
//! lifecycle through this crate root and the [`extension`] module; every
//! implementation module remains private except the task-oriented [`guide`].
//!
//! All admitted members are equally trusted. Any member can issue a
//! signed departure for another member via [`NodeHandle::remove`]. The
//! host must ensure that members remain trustworthy: radiata has no
//! privileged roles and does not defend against malicious insiders.

mod api;
mod audit;
mod config;
mod crypto;
mod endpoint_selection;
mod error;
mod extension_registry;
pub mod guide;
mod hex;
mod identity;
mod keys;
mod label;
mod membership;
mod node;
mod operation;
mod packet;
mod paging;
mod protocol;
mod provider;
mod reconcile;
mod resource;
mod routing;
mod runtime;
mod session;
mod storage;
mod sync_common;
mod task;
mod time;
mod transport;
mod trigger;
mod view;

/// The bounded fuzz adapters for the canonical decoder/selector fuzz
/// targets. Hidden from every normal build: the corpus replay
/// suites use them under `cfg(test)` and the libFuzzer targets under
/// `cfg(fuzzing)`; nothing else consumes them.
#[cfg(any(test, fuzzing))]
#[doc(hidden)]
pub mod fuzz_adapters;

/// Behavioral checks for unsupported versions. The
/// production wire and record encoders own their formats.
#[cfg(test)]
mod compatibility;

pub use api::BoxFuture;
pub use config::{MergeAdmissionLimits, NodeConfig, RecoveryConfig};
pub use crypto::{
  CryptoRegistry, KemAlgorithmId, KemCiphertext, KemPublicKey, KemSecretKey, ML_DSA_65_ALGORITHM,
  ML_KEM_768_ALGORITHM, SharedSecret, SignatureAlgorithmId,
};
pub use endpoint_selection::{
  DialObservation, EndpointSelectionPolicy, EndpointSelector, OutcomeWeightedPolicy,
  PreferenceOrderPolicy, PublishedOrderPolicy,
};
pub use error::{Error, ErrorKind, ProviderErrorContext, ProviderErrorKind, Result};
pub use extension_registry::{ExtensionRegistry, PacketConsumer, ProtocolDefinition};
pub use identity::{
  CredentialIssued, Digest, IssuedMergeCredential, MergeCredential, PublicKey, Signature,
  leave::{IdentityReplaced, LeaveOutcome, ReplaceIdentityAndDeleteOldCoreMetadata},
  merge::MergeView,
  trust::{TrustPage, TrustedIdentityView},
};
pub use label::{LabelKey, LabelSet, LabelValue};
pub use membership::{
  ConnectivityStatus, MemberChanged, MemberPage, MemberStatus, MemberView, NodeMetadataPatch,
  TopologyEdgeView, TopologyPage,
  degree::{ConnectionDegreeState, ConnectionDegreeView},
};
pub use node::{
  Credentials, EventOptions, EventReceive, EventSubscription, Listeners, MemberRevision, Members,
  NodeBuilder, NodeHandle, NodeId, Resources, Routes, Sessions, SubscriptionPredicate, TaggedEvent,
  Tasks, Topology, Triggers, Trust,
};
pub use operation::Event;
pub use packet::{
  DeliveryAck, IncomingStream, OutboundStream, RouteHandle, RouteState, RouteStatusView,
  RoutingPolicy, StreamMetadata, StreamPolicy, StreamTarget,
};
pub use paging::PageCursor;
pub use protocol::{
  EventTag, FeatureDefinition, FeatureTag, ProtocolTag, QualifiedTag, TransportTag,
};
pub use provider::{
  CommitOutcome, CommitReceipt, CreatedKey, DurabilityLevel, KeyCapabilities, KeyCreateState,
  KeyDeleteState, KeyHandle, KeyOperationId, ReconcileOutcome, StoreCapabilities, StoreEntry,
  StoreExpectation, StoreKey, StoreNamespace, StoreOperation, StoreRequirements, StoreRevision,
  StoreTransaction, StoreValue, commit_precheck, condition_matches, store_scan_stream,
};
pub use resource::{
  ResourceChanged, ResourceLabels, ResourceMutationView, ResourceName, ResourceOrigin,
  ResourcePage, ResourceUri, ResourceVersion, ResourceView, ResourceWrite,
  feed::{
    ResourceChange, ResourceChangeKind, ResourceFeedError, ResourceWatch, ResourceWatchOptions,
  },
};
pub use routing::{
  CandidateNodeReader, DefaultLoadBalancer, DefaultNextHop, LoadBalancingPolicy, NextHopView,
  RouteChanged, RouteNextHop, Selector, TraceId,
};
pub use runtime::{
  ListenerId, ListenerPage, ListenerView, LocalNodeView, NodeStatus, ObservabilitySnapshot,
  ShutdownOutcome, ShutdownReason,
  recovery::{RecoveryChanged, RecoveryView},
};
pub use session::{SessionChanged, SessionFeatureView, SessionId, SessionPage, SessionView};
pub use storage::{
  TransactionId, pending::DeclareInterruptedTransactionUncommitted, receipt::ReceiptRetentionReport,
};
pub use task::{
  ActionHook, CustomTaskSpec, ReconcileContext, ReconcileDecision, ResourceHook, Task, TaskChanged,
  TaskError, TaskId, TaskKind, TaskOrdinal, TaskOutput, TaskPage, TaskPhase, TaskReconciler,
  TaskStatus, TaskTransition, TaskView,
};
pub use transport::{
  AcceptedStream, Endpoint, ProviderListener, TransportAdmission, TransportName, TransportProvider,
  TransportScheme, TransportStream,
};
pub use trigger::{TriggerFired, TriggerResource, TriggerSourceKind};
pub use view::PageSpec;

pub mod contract {
  //! The storage contract suite: the reference oracle a metadata backend
  //! author runs their own backend through. Opt-in by invocation:
  //! nothing in the crate runs it on its own backends' behalf, so a
  //! third-party [`Storage`](crate::extension::Storage) implementation
  //! calls [`run_storage_contract`] from its own tests and every clause
  //! of the provider contract (snapshots, conditional commits, receipts,
  //! reconciliation, scans) is asserted against it.

  pub use crate::storage::contract_suite::run_storage_contract;
}

pub mod extension {
  pub use crate::{
    api::Entropy,
    crypto::{KemKeyPair, KemScheme, SignatureScheme},
    provider::{KeyProvider, Storage, StorageFactory, StoreScan, StoreSnapshot},
  };
}

pub mod adapters {
  //! Explicit storage and key-custody adapter constructors.
  //!
  //! Storage backend selection is always an explicit caller choice; no
  //! feature selects a backend implicitly. [`memory_store`] is a
  //! debug/test-only in-memory backend; a production node uses the
  //! durable `redb_store` (enabled by default through the `redb`
  //! feature) or another durable
  //! [`StorageFactory`]. Key custody has a documented default (the
  //! node's metadata store) and these constructors exist for custody
  //! that must live elsewhere, or for tests.

  use std::{path::PathBuf, sync::Arc};

  use crate::extension::{KeyProvider, StorageFactory};

  /// Creates a production redb store factory rooted at the database file
  /// `path`.
  ///
  /// The file is created when missing and holds one exclusive lifetime
  /// lock per open store; a second concurrent open fails typed. Every
  /// commit is fsynced.
  #[cfg(feature = "redb")]
  pub fn redb_store(path: PathBuf) -> Arc<dyn StorageFactory> {
    Arc::new(crate::storage::redb::RedbStoreFactory::new(path))
  }

  /// Creates a fully in-memory metadata store factory: the crate's
  /// reference [`Storage`](crate::extension::Storage) implementation.
  ///
  /// This factory is for tests, debugging, and local experiments only; it
  /// is not a production backend. It requests
  /// [`crate::StoreRequirements::ephemeral_metadata`]. Commits are atomic
  /// and receipt-tracked, but **metadata is lost when both the factory
  /// and its opened store are dropped or the process exits**. An opened
  /// store can outlive its factory. As with file backends, a second
  /// concurrent open fails with a typed error.
  ///
  /// A production node needs a durable backend such as `redb_store`
  /// (enabled by default through the `redb` feature) or another durable
  /// [`StorageFactory`]. The same implementation is the storage contract
  /// suite's oracle, so a backend author can compare their own adapter
  /// against it by running
  /// [`crate::contract::run_storage_contract`] over both.
  pub fn memory_store() -> Arc<dyn StorageFactory> {
    Arc::new(crate::storage::memory::ReferenceFactory::new(
      crate::StoreCapabilities::full_metadata(crate::DurabilityLevel::Ephemeral),
    ))
  }

  /// Creates a durable file-backed ML-DSA-65 key store rooted at the
  /// directory `path` (created lazily on the first mutating operation).
  ///
  /// Custody for keys that must live outside the node's metadata
  /// storage: a separate volume, an operator-mounted directory, a
  /// compliance boundary. One directory holds one key file per operation
  /// id (the raw 32-byte seed, mode 0600 from the first byte on unix)
  /// plus one intent marker per in-flight or interrupted operation, and
  /// every write is fsynced with a directory-entry barrier before the
  /// operation reports. The crash contract is the trait's: a create is
  /// idempotent per [`KeyOperationId`](crate::KeyOperationId): the
  /// first secret that reaches durable storage wins across retries and
  /// concurrent creators, and the `reconcile_*` methods classify
  /// interrupted operations purely from durable evidence, failing closed
  /// (`Unknown`) on an artifact that cannot prove its key. A key file
  /// that exists but does not parse is never overwritten; delete it
  /// (through [`KeyProvider::delete`]) and use a fresh operation ID
  /// for any replacement.
  ///
  /// Every process sharing this directory must use the same advisory
  /// locking protocol. Even readers need write access to `.custody.lock`.
  /// Do not remove or replace this file or run older, non-locking adapters
  /// against the same directory during an upgrade.
  ///
  /// Platform notes: on unix, directory barriers use std's directory
  /// open + fsync and key files carry mode 0600 from creation. Minting
  /// a key requires readable, syncable directories along the resolved
  /// path to the filesystem root, including on retries. Keep the path
  /// and any symlinks stable and durably provisioned. On other
  /// platforms the directory barrier degrades to a no-op (the last
  /// crash window may lose a directory entry whose removal or creation
  /// was not yet persisted, every such state resolves to the same
  /// tri-state answers, never to a fabricated key) and key files take
  /// the volume's default permissions; custody on those platforms
  /// additionally depends on the operator mounting the directory under
  /// an access-controlled path.
  pub fn file_key_store(path: PathBuf) -> Arc<dyn KeyProvider> {
    Arc::new(crate::keys::file::FileKeyStore::new(path))
  }

  /// Creates a fully in-memory ML-DSA-65 key store.
  ///
  /// The same operation-id discipline as [`file_key_store`], held
  /// entirely in memory: every custody artifact is lost when this value
  /// is dropped or the process exits. **Identity bindings built on this
  /// store do not survive a restart**: a restarted node cannot sign,
  /// so a cluster joined with an ephemeral key must re-join from
  /// scratch. This constructor exists for tests and for nodes whose
  /// identity is deliberately ephemeral; nothing else. Keys are
  /// zeroized on removal and on drop.
  pub fn ephemeral_key_store() -> Arc<dyn KeyProvider> {
    Arc::new(crate::keys::ephemeral::EphemeralKeyStore::new())
  }
}
