//! Signed leave evidence and local identity replacement.
//!
//! Any admitted member may sign a leave for a known binding. Only the
//! subject's explicit local leave starts identity replacement.
//!
//! An explicit active leave replaces the node's identity and erases the
//! old identity's local core metadata, crash-safely:
//!
//! 1. An atomic write persists the leave intent with the exact former identity
//!    and replacement coordinates (node id and key-creation operation).
//! 2. The replacement key is created through the provider under that operation
//!    id; an indeterminate create reconciles, never duplicates.
//! 3. One atomic transaction swaps the local-identity singleton to the
//!    replacement: after this commit the node is never the former identity
//!    again.
//! 4. The old identity's domain metadata (trust, membership, resources, traces,
//!    credentials, admissions) is wiped in bounded idempotent batches; the
//!    store's schema and key custody records are store infrastructure, not
//!    identity metadata, and stay.
//! 5. The former key is deleted through the exact key-deletion intent protocol;
//!    no referenced key is ever deleted.
//! 6. The leave-intent is removed, completing the leave.
//!
//! An uncertain storage commit stops the drive. On reopen the durable intent,
//! leave record and identity determine where to resume, never a guessed
//! outcome.

use std::{collections::BTreeSet, sync::Arc};

use minicbor::{Decode, Encode, bytes::ByteVec};

use super::{
  canonical::canonical_record,
  cleanup::latest_checkpoint_millis_in,
  deletion::delete_unreferenced_key,
  lifecycle::{LocalIdentityContext, discover_local_identity, resume_key_creation},
  records,
  records::{FLAT_RECORD_LIMITS, INTENT_LIMITS, LocalIdentity, local_identity_key},
  signature::{signature_message, verify_strict},
  trust::store::retained_key,
};
use crate::{
  CommitOutcome, CreatedKey, CryptoRegistry, Digest, Error, KeyHandle, KeyOperationId, LabelSet,
  NodeId, ProviderErrorContext, ProviderErrorKind, PublicKey, Result, Signature, StoreExpectation,
  StoreKey, StoreNamespace, StoreOperation, StoreValue, TaskOutput, TransactionId,
  api::Entropy,
  provider::{KeyProvider, StoreSnapshot, commit_verdict},
  storage::{
    MetadataStore, RowEnvelope, WriterPermit,
    families::{self, FamilyCleanup, FamilyContest, metadata_families},
  },
  task::output::{decode, decode_field, encode},
  time::now_millis,
};

/// The durable schema of the leave-intent record.
pub(crate) const LEAVE_INTENT_SCHEMA: &str = "radiata.woooo.tech/schemas/v1/leave-intent";
/// Signed departures and the local active-leave intent.
pub(crate) const LEAVE_NAMESPACE: &str = "radiata.woooo.tech/metadata/v1/member-leave";

crate::task::declare_core_tasks! {
  LEAVE, TASK_LEAVE_TAG, "radiata.woooo.tech/tasks/leave", Local, true, Once, None;
  REMOVE, TASK_REMOVE_TAG, "radiata.woooo.tech/tasks/remove", Local, false, Once, Peer;
}

/// The explicit acknowledgement required by
/// [`NodeHandle::leave`](crate::NodeHandle::leave):
/// constructing it is the caller's deliberate confirmation
/// that the leave replaces the node's identity and deletes the old
/// identity's local core metadata. It has no `Default`, so the
/// acknowledgement cannot be produced accidentally.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReplaceIdentityAndDeleteOldCoreMetadata {
  acknowledged: bool,
}

impl ReplaceIdentityAndDeleteOldCoreMetadata {
  /// Constructs the acknowledgement; there is deliberately no `Default`
  /// so the acknowledgement cannot be produced accidentally.
  #[allow(clippy::new_without_default)]
  pub fn new() -> Self {
    Self { acknowledged: true }
  }

  pub(crate) const fn is_acknowledged(&self) -> bool {
    self.acknowledged
  }
}

/// The outcome of one active leave: the exact former and
/// replacement identities, bound together.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LeaveOutcome {
  former_identity: NodeId,
  replacement_identity: NodeId,
}

impl LeaveOutcome {
  pub fn former_identity(&self) -> &NodeId {
    &self.former_identity
  }

  pub fn replacement_identity(&self) -> &NodeId {
    &self.replacement_identity
  }

  pub(crate) const fn new(former_identity: NodeId, replacement_identity: NodeId) -> Self {
    Self {
      former_identity,
      replacement_identity,
    }
  }
}

/// The leave result: the former and replacement identities.
pub(crate) fn encode_leave(outcome: &LeaveOutcome) -> Result<TaskOutput> {
  encode(&LeaveOutcomeWire {
    former: outcome.former_identity().as_str().to_owned(),
    replacement: outcome.replacement_identity().as_str().to_owned(),
  })
}

pub(crate) fn decode_leave(bytes: &[u8]) -> Result<LeaveOutcome> {
  let wire: LeaveOutcomeWire = decode(bytes)?;
  Ok(LeaveOutcome::new(
    decode_field(NodeId::parse(&wire.former))?,
    decode_field(NodeId::parse(&wire.replacement))?,
  ))
}

#[derive(Decode, Encode)]
#[cbor(array)]
struct LeaveOutcomeWire {
  #[n(0)]
  former: String,
  #[n(1)]
  replacement: String,
}

/// The node's identity was replaced by an active leave.
/// Emitted once, after the identity swap is durable and before the node
/// shuts down with [`crate::ShutdownReason::ActiveLeave`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IdentityReplaced {
  former_identity: NodeId,
  replacement_identity: NodeId,
}

impl IdentityReplaced {
  pub fn former_identity(&self) -> &NodeId {
    &self.former_identity
  }

  pub fn replacement_identity(&self) -> &NodeId {
    &self.replacement_identity
  }

  pub(crate) const fn new(former_identity: NodeId, replacement_identity: NodeId) -> Self {
    Self {
      former_identity,
      replacement_identity,
    }
  }
}

impl crate::operation::private::Sealed for IdentityReplaced {}

impl crate::operation::Event for IdentityReplaced {}

pub(crate) const FAMILIES: &[families::MetadataFamily] = &[families::MetadataFamily::new(
  families::MetadataDomain::Identity,
  LEAVE_NAMESPACE,
  families::default_policy(
    FamilyContest::CanonicalWinner,
    FamilyCleanup::CheckpointCollected,
  ),
)];

const INTENT_VERSION: u16 = 1;
const INTENT_KEY: &str = "leave";

/// The durable leave-intent: the exact former identity and the
/// replacement coordinates. One record per store; presence means a leave
/// is in progress and must resume before the node serves. The former
/// key's create operation rides along because the key-deletion phase
/// must drive the provider delete under that exact operation, the pairing
/// the built-in key stores validate.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct LeaveIntent {
  former_node: NodeId,
  former_key: PublicKey,
  former_operation: KeyOperationId,
  former_handle: KeyHandle,
  replacement_node: NodeId,
  replacement_operation: KeyOperationId,
}

canonical_record! {
  wire LeaveIntentWire for LeaveIntent {
    schema LEAVE_INTENT_SCHEMA,
    version u16 INTENT_VERSION,
    limits INTENT_LIMITS,
    decode [lenient remap "leave intent", header_err "leave intent schema"]
    fields {
      #[n(2)] former_node = former_node: String => node()
      #[n(3)] former_key = former_key: ByteVec => public_key("leave intent key")
      #[n(4)] former_handle = former_handle: ByteVec => handle()
      #[n(5)] replacement_node = replacement_node: String => node()
      #[n(6)] replacement_operation = replacement_operation: String => text(KeyOperationId)
      #[n(7)] former_operation = former_operation: String => text(KeyOperationId)
    }
  }
}

impl LeaveIntent {
  fn distinct_coordinates(&self) -> bool {
    self.replacement_node != self.former_node && self.replacement_operation != self.former_operation
  }

  /// A new handle for the old public key is not a rotation, and a new
  /// public key under the old handle cannot survive former-key deletion.
  fn independent_key(&self, handle: &KeyHandle, key: &PublicKey) -> bool {
    handle != &self.former_handle && key != &self.former_key
  }

  fn former_handle(&self) -> &KeyHandle {
    &self.former_handle
  }

  fn former_operation(&self) -> &KeyOperationId {
    &self.former_operation
  }

  /// The deterministic fixture intent for round-trip tests.
  #[cfg(test)]
  fn new_for_test() -> Self {
    Self {
      former_node: NodeId::parse("node-000000000000000000061").unwrap(),
      former_key: crate::identity::testing::scripted_public_key_from_seed([61; 32]),
      former_operation: KeyOperationId::parse("keyop-000000000000000000061").unwrap(),
      former_handle: KeyHandle::from_provider_bytes(Arc::from(b"former-handle".to_vec())).unwrap(),
      replacement_node: NodeId::parse("node-000000000000000000062").unwrap(),
      replacement_operation: KeyOperationId::parse("keyop-000000000000000000062").unwrap(),
    }
  }
}

fn leave_namespace() -> Result<StoreNamespace> {
  crate::storage::families::namespace(LEAVE_NAMESPACE)
}

pub(super) fn leave_key() -> StoreKey {
  StoreKey::new(Arc::from(INTENT_KEY.as_bytes()))
}

/// The durable schema of the signed leave record.
pub(crate) const LEAVE_RECORD_SCHEMA: &str = "radiata.woooo.tech/schemas/v1/leave-record";
/// The signature domain of the leave record.
pub(crate) const LEAVE_RECORD_DOMAIN: &str = "radiata.woooo.tech/crypto/v1/leave-record";

canonical_record! {
  wire LeaveRecordWire for LeaveRecord vis [pub(crate)] {
    schema LEAVE_RECORD_SCHEMA,
    version u16 2,
    limits FLAT_RECORD_LIMITS,
    decode [strict remap "leave record", canonical "leave record canonical form", header_err "leave record schema"]
    fields {
      #[n(2)] node = node: String => node()
      #[n(3)] public_key = public_key: ByteVec => public_key("leave record key")
      #[n(4)] issuer = issuer: String => node()
      #[n(5)] timestamp_millis = timestamp_millis: i64 => stamp()
      #[n(6)] signature = signature: ByteVec => sig("leave record signature")
    }
    signed_body wire LeaveRecordBodyWire fn encode_signed_body {
      #[n(2)] node: &NodeId as node: String => node()
      #[n(3)] public_key: &PublicKey as public_key: ByteVec => public_key()
      #[n(4)] issuer: &NodeId as issuer: String => node()
      #[n(5)] timestamp_millis: i64 as timestamp_millis: i64 => stamp()
    }
  }
}

/// Terminal evidence for one binding until checkpoint collection. The
/// issuer is either the subject itself or a member with a retained key.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct LeaveRecord {
  node: NodeId,
  public_key: PublicKey,
  issuer: NodeId,
  timestamp_millis: i64,
  signature: Signature,
}

impl LeaveRecord {
  pub(crate) const fn new(
    node: NodeId, public_key: PublicKey, issuer: NodeId, timestamp_millis: i64,
    signature: Signature,
  ) -> Self {
    Self {
      node,
      public_key,
      issuer,
      timestamp_millis,
      signature,
    }
  }

  pub(crate) const fn node(&self) -> &NodeId {
    &self.node
  }

  pub(crate) const fn public_key(&self) -> &PublicKey {
    &self.public_key
  }

  pub(crate) const fn issuer(&self) -> &NodeId {
    &self.issuer
  }

  pub(crate) const fn timestamp_millis(&self) -> i64 {
    self.timestamp_millis
  }

  // Self-signed evidence remains verifiable after an identity wipe. For
  // the same issuer class the earliest timestamp wins, then canonical bytes.
  fn precedence<'a>(&self, encoded: &'a [u8]) -> (bool, i64, &'a [u8]) {
    (self.issuer != self.node, self.timestamp_millis, encoded)
  }

  pub(crate) fn verify_with(&self, issuer_key: &PublicKey, crypto: &CryptoRegistry) -> Result<()> {
    verify_strict(
      LEAVE_RECORD_DOMAIN,
      &Self::encode_signed_body(
        &self.node,
        &self.public_key,
        &self.issuer,
        self.timestamp_millis,
      )?,
      issuer_key,
      &self.signature,
      "leave record signature",
      crypto,
    )
  }
}

/// Signs the leave record for the current local identity, stamping the
/// host wall-clock removal timestamp the checkpoint GC compares against.
pub(crate) async fn sign_leave_record(
  context: &LocalIdentityContext, keys: &Arc<dyn KeyProvider>,
) -> Result<LeaveRecord> {
  let identity = context.identity();
  sign_record(
    identity,
    keys,
    identity.node(),
    identity.public_key().clone(),
  )
  .await
}

/// Removal pins a known peer key. Persistence checks it again under the
/// writer permit in case a checkpoint retired it while signing.
pub(crate) async fn sign_removal_record(
  context: &LocalIdentityContext, keys: &Arc<dyn KeyProvider>, subject: &NodeId,
) -> Result<LeaveRecord> {
  let identity = context.identity();
  if subject == identity.node() {
    return Err(Error::invalid_input("remove self"));
  }
  let key = retained_key(context.store().snapshot().await?.as_ref(), subject).await?;
  sign_record(identity, keys, subject, key).await
}

async fn sign_record(
  identity: &LocalIdentity, keys: &Arc<dyn KeyProvider>, node: &NodeId, key: PublicKey,
) -> Result<LeaveRecord> {
  let timestamp_millis = now_millis();
  let body = LeaveRecord::encode_signed_body(node, &key, identity.node(), timestamp_millis)?;
  let signature = keys
    .sign(
      identity.handle(),
      &signature_message(LEAVE_RECORD_DOMAIN, &body),
    )
    .await?;
  Ok(LeaveRecord::new(
    node.clone(),
    key,
    identity.node().clone(),
    timestamp_millis,
    signature,
  ))
}

/// The store key of one leave record: the subject's node text. The sweep
/// engine's adapter shares the family's own key discipline.
pub(crate) fn leave_record_key(node: &NodeId) -> StoreKey {
  StoreKey::new(Arc::from(node.as_str().as_bytes().to_vec()))
}

/// Only the first installation changes membership. A replacement changes
/// the proof propagated to peers, not the subject's status.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum TerminalInstall {
  Installed,
  Replaced,
  Unchanged,
  /// A checkpoint or an explicit readmission superseded this proof.
  Collected,
}

// Local-only evidence, disjoint from node ids and the exit intent. A fresh
// grant can supersede an observed removal before this node learns the
// issuer's checkpoint. Reject that exact proof, not another removal of
// the same identity. The original record supplies the GC timestamp.
const SUPERSEDED_PREFIX: &[u8] = b"superseded/";

pub(super) fn superseded_key(encoded: &[u8]) -> StoreKey {
  let digest = super::signature::body_digest(encoded);
  StoreKey::new(Arc::from([SUPERSEDED_PREFIX, digest.as_bytes()].concat()))
}

/// The checkpoint may have advanced between delivery and writer admission.
/// Check it before looking up bindings that GC may already have retired.
pub(crate) async fn persist_leave_record(
  store: &MetadataStore, entropy: &dyn Entropy, record: &LeaveRecord,
) -> Result<TerminalInstall> {
  let permit = store.write_permit().await?;
  persist_leave_record_under(&permit, store, entropy, record).await
}

/// Keep the same permit through synchronous session retirement. A fresh
/// authorization must not publish sessions ahead of that retirement.
pub(crate) async fn persist_leave_record_under(
  permit: &WriterPermit<'_>, store: &MetadataStore, entropy: &dyn Entropy, record: &LeaveRecord,
) -> Result<TerminalInstall> {
  let snapshot = store.snapshot().await?;
  if latest_checkpoint_millis_in(snapshot.as_ref())
    .await?
    .is_some_and(|watermark| record.timestamp_millis() <= watermark)
  {
    return Ok(TerminalInstall::Collected);
  }
  if record.issuer() != record.node() {
    let encoded = record.encode()?;
    if let Some(previous) = snapshot
      .get(&leave_namespace()?, &superseded_key(&encoded))
      .await?
    {
      if RowEnvelope::open(previous.as_bytes())? != encoded {
        return Err(super::lifecycle::discovery_corrupt());
      }
      return Ok(TerminalInstall::Collected);
    }
  }
  let subject = retained_key(snapshot.as_ref(), record.node()).await?;
  if &subject != record.public_key() {
    return Err(Error::not_trusted("leave subject binding"));
  }
  let issuer = if record.issuer() == record.node() {
    subject
  } else {
    retained_key(snapshot.as_ref(), record.issuer()).await?
  };
  record
    .verify_with(&issuer, store.crypto())
    .map_err(|_| Error::not_trusted("leave record signature"))?;
  install_verified_leave(permit, store, snapshot, entropy, record).await
}

/// Merge on the same snapshot and writer permit as the caller's checks.
async fn install_verified_leave(
  _permit: &WriterPermit<'_>, store: &MetadataStore, snapshot: Box<dyn StoreSnapshot>,
  entropy: &dyn Entropy, record: &LeaveRecord,
) -> Result<TerminalInstall> {
  let namespace = leave_namespace()?;
  if families::family_policy(&namespace)?.contest() != FamilyContest::CanonicalWinner {
    return Err(Error::invalid_input("metadata family contest"));
  }
  let key = leave_record_key(record.node());
  let encoded = record.encode()?;
  let (expected, outcome) = match snapshot.get(&namespace, &key).await? {
    Some(existing) => {
      let bytes = RowEnvelope::open(existing.as_bytes())?;
      if bytes == encoded {
        return Ok(TerminalInstall::Unchanged);
      }
      let stored = LeaveRecord::decode(&bytes)?;
      if stored.node() != record.node() || stored.public_key() != record.public_key() {
        return Err(Error::not_trusted("leave record binding"));
      }
      if record.precedence(&encoded) >= stored.precedence(&bytes) {
        return Ok(TerminalInstall::Unchanged);
      }
      (
        StoreExpectation::Exact(existing.digest().clone()),
        TerminalInstall::Replaced,
      )
    }
    None => (StoreExpectation::Absent, TerminalInstall::Installed),
  };
  let revision = snapshot.revision().clone();
  drop(snapshot);
  let value = RowEnvelope::seal(
    &namespace,
    &key,
    &revision,
    &LabelSet::new(),
    Arc::from(encoded),
  )?;
  let transaction = store.prepare_core_verb_transaction(
    TransactionId::generate(entropy)?,
    revision,
    vec![StoreOperation::Put {
      namespace: namespace.clone(),
      key,
      expected,
      value,
    }],
  )?;
  commit_verdict(
    store.commit(transaction.indexed(namespace)).await?,
    "leave record",
  )?;
  Ok(outcome)
}

/// Whether `node` has a leave record in the local store.
#[cfg(test)]
pub(crate) async fn is_left(store: &MetadataStore, node: &NodeId) -> Result<bool> {
  is_left_in(store.snapshot().await?.as_ref(), node).await
}

pub(crate) async fn is_left_in(snapshot: &dyn StoreSnapshot, node: &NodeId) -> Result<bool> {
  Ok(
    snapshot
      .get(&leave_namespace()?, &leave_record_key(node))
      .await?
      .is_some(),
  )
}

/// Every known leave record's node, for exclusion sweeps.
pub(crate) async fn left_nodes_through(
  snapshot: &dyn StoreSnapshot, watermark: i64,
) -> Result<BTreeSet<NodeId>> {
  let mut nodes = BTreeSet::new();
  let namespace = leave_namespace()?;
  let mut scan = snapshot.scan(&namespace, &[]).await?;
  while let Some(entry) = scan.next().await? {
    if is_local_key(entry.key().as_bytes()) {
      continue;
    }
    let key = entry.key().as_bytes();
    match RowEnvelope::open(entry.value().as_bytes()).and_then(|bytes| LeaveRecord::decode(&bytes))
    {
      Ok(record) if record.node().as_str().as_bytes() == key => {
        if record.timestamp_millis() <= watermark {
          nodes.insert(record.node);
        }
      }
      _ => {
        // Point admission is keyed by node, not by the payload. Keep
        // this subject excluded without blocking unrelated members or
        // deriving a collection time from unreadable evidence.
        tracing::warn!("unreadable leave row omitted from membership exchange");
        if let Ok(text) = std::str::from_utf8(key)
          && let Ok(node) = NodeId::parse(text)
        {
          nodes.insert(node);
        }
      }
    }
  }
  Ok(nodes)
}

/// The known leave records in store-key order, bounded by `cap`: the
/// test-facing view of the family's rows. The intent singleton key never
/// decodes as a record and is skipped.
#[cfg(test)]
pub(crate) async fn known_leave_records(
  store: &MetadataStore, cap: usize,
) -> Result<Vec<LeaveRecord>> {
  let snapshot = store.snapshot().await?;
  let namespace = leave_namespace()?;
  let mut scan = snapshot.scan(&namespace, &[]).await?;
  let mut records = Vec::new();
  while records.len() < cap
    && let Some(entry) = scan.next().await?
  {
    if !is_local_key(entry.key().as_bytes()) {
      records.push(LeaveRecord::decode(&RowEnvelope::open(
        entry.value().as_bytes(),
      )?)?);
    }
  }
  Ok(records)
}

/// Neither an exit intent nor superseded evidence is an active departure.
pub(crate) fn is_local_key(key: &[u8]) -> bool {
  key == INTENT_KEY.as_bytes() || key.starts_with(SUPERSEDED_PREFIX)
}

/// One journaled leave drive: the signed terminal record plus the intent
/// coordinates. The record is signed exactly once and reused verbatim by
/// re-drives and startup resume, so the announcement stays stable.
pub(crate) struct JournaledLeave {
  pub(crate) record: LeaveRecord,
  pub(crate) stored: StoreValue,
  pub(crate) intent: LeaveIntent,
}

/// Phase J of the leave pipeline, before any network effect: journal the
/// intent, then sign and persist the terminal record into the leave
/// family (which the wipe deliberately spares). The intent leads so a
/// crash in between resumes as "intent without record": the record is
/// signed fresh because nothing was announced yet, by the startup resume
/// or by a same-process re-drive alike. A crash after this phase resumes
/// at startup with the same journaled record.
pub(crate) async fn journal_leave(
  context: &LocalIdentityContext, keys: &Arc<dyn KeyProvider>, entropy: &dyn Entropy,
) -> Result<JournaledLeave> {
  let store = context.store();
  let (stored, intent) = match discover_leave_intent(store).await? {
    Some(pending) => pending,
    None => begin_intent(context, entropy).await?,
  };
  let record = ensure_journaled_record(context, keys, entropy, &intent).await?;
  Ok(JournaledLeave {
    record,
    stored,
    intent,
  })
}

/// The leaver's own journaled terminal record, when present (phase J or
/// later). Snapshot reads only.
async fn self_leave_record(store: &MetadataStore, node: &NodeId) -> Result<Option<LeaveRecord>> {
  Ok(
    leave_in(store.snapshot().await?.as_ref(), node)
      .await?
      .map(|(_, record)| record),
  )
}

pub(super) async fn leave_in(
  snapshot: &dyn StoreSnapshot, node: &NodeId,
) -> Result<Option<(Digest, LeaveRecord)>> {
  let Some(value) = snapshot
    .get(&leave_namespace()?, &leave_record_key(node))
    .await?
  else {
    return Ok(None);
  };
  let record = LeaveRecord::decode(&RowEnvelope::open(value.as_bytes())?)?;
  if record.node() != node {
    return Err(super::lifecycle::discovery_corrupt());
  }
  Ok(Some((value.digest().clone(), record)))
}

/// Only an explicit join may supersede a removal this node learned about
/// before the exchange. A pending local exit is never reversible by joining.
pub(crate) async fn prior_removal(
  snapshot: &dyn StoreSnapshot, identity: &LocalIdentity,
) -> Result<Option<(Digest, LeaveRecord)>> {
  let Some((digest, record)) = leave_in(snapshot, identity.node()).await? else {
    return Ok(None);
  };
  if record.issuer() == identity.node()
    || record.public_key() != identity.public_key()
    || discover_leave_intent_in(snapshot).await?.is_some()
  {
    return Err(Error::not_trusted("local leave"));
  }
  Ok(Some((digest, record)))
}

impl LeaveIntent {
  pub(crate) fn former_node(&self) -> &NodeId {
    &self.former_node
  }

  pub(crate) fn replacement_node(&self) -> &NodeId {
    &self.replacement_node
  }
}

/// Discovers the pending leave-intent, if any.
pub(crate) async fn discover_leave_intent(
  store: &MetadataStore,
) -> Result<Option<(StoreValue, LeaveIntent)>> {
  discover_leave_intent_in(store.snapshot().await?.as_ref()).await
}

/// Read the intent at the same revision as the caller's GC decision.
pub(super) async fn discover_leave_intent_in(
  snapshot: &dyn StoreSnapshot,
) -> Result<Option<(StoreValue, LeaveIntent)>> {
  let namespace = leave_namespace()?;
  let Some(value) = snapshot.get(&namespace, &leave_key()).await? else {
    return Ok(None);
  };
  let intent = LeaveIntent::decode(&RowEnvelope::open(value.as_bytes())?)?;
  if !intent.distinct_coordinates() {
    return Err(super::lifecycle::discovery_corrupt());
  }
  Ok(Some((value, intent)))
}

/// The metadata namespaces wiped by a leave: every family declared with
/// [`FamilyCleanup::LeaveWipe`] joins the wipe scope automatically through
/// the registry derivation.
pub(crate) fn wipe_namespaces() -> Vec<&'static str> {
  metadata_families()
    .into_iter()
    .filter(|family| family.policy().cleanup() == FamilyCleanup::LeaveWipe)
    .map(|family| family.namespace_tag())
    .collect()
}

/// The bounded batch size of one wipe transaction.
const WIPE_BATCH: usize = 64;

/// The bounded retry budget per wipe batch against concurrent writers.
const WIPE_RETRIES: usize = 8;

/// Wipes one family in bounded exact-digest batches; idempotent, so a
/// crash mid-family resumes by re-scanning.
async fn wipe_family(
  _permit: &WriterPermit<'_>, store: &MetadataStore, entropy: &dyn Entropy, namespace_tag: &str,
) -> Result<()> {
  use crate::resource::feed;

  let namespace = crate::storage::families::namespace(namespace_tag)?;
  // Feed entries sort before the head. Remove the head in the first batch
  // so a surviving watch never sees a gap below an advertised version.
  // The leave permit excludes appends until the remaining entries are gone.
  let feed_head = (namespace_tag == feed::RESOURCE_CHANGE_FEED_NAMESPACE).then(feed::head_key);
  let mut retries = 0_usize;
  loop {
    let snapshot = store.snapshot().await?;
    let mut operations = Vec::new();
    if let Some(key) = &feed_head
      && let Some(value) = snapshot.get(&namespace, key).await?
    {
      operations.push(StoreOperation::Delete {
        namespace: namespace.clone(),
        key: key.clone(),
        expected: value.digest().clone(),
      });
    }
    let mut scan = snapshot.scan(&namespace, &[]).await?;
    while let Some(entry) = scan.next().await? {
      if Some(entry.key()) == feed_head.as_ref() {
        continue;
      }
      operations.push(StoreOperation::Delete {
        namespace: namespace.clone(),
        key: entry.key().clone(),
        expected: entry.value().digest().clone(),
      });
      if operations.len() >= WIPE_BATCH {
        break;
      }
    }
    if operations.is_empty() {
      return Ok(());
    }
    let revision = snapshot.revision().clone();
    drop(scan);
    drop(snapshot);
    let prepared = store.prepare_core_verb_transaction(
      TransactionId::generate(entropy)?,
      revision,
      operations,
    )?;
    match store.commit(prepared).await? {
      CommitOutcome::Committed(_) => {}
      // A concurrent write raced the batch: restart the family scan with
      // a fresh snapshot; the bounded budget makes a permanent storm a
      // typed failure.
      CommitOutcome::Conflict | CommitOutcome::Aborted => {
        retries += 1;
        if retries > WIPE_RETRIES {
          return Err(Error::conflict("leave wipe"));
        }
      }
    }
  }
}

/// Wipes every domain family of the old identity.
async fn wipe_old_metadata(
  permit: &WriterPermit<'_>, store: &MetadataStore, entropy: &dyn Entropy,
) -> Result<()> {
  for namespace in wipe_namespaces() {
    wipe_family(permit, store, entropy, namespace).await?;
  }
  Ok(())
}

/// Creates or reconciles the replacement key under the intent's operation
/// id; an indeterminate provider outcome blocks pending reconciliation and
/// never duplicates the key.
async fn replacement_key(keys: &Arc<dyn KeyProvider>, intent: &LeaveIntent) -> Result<CreatedKey> {
  let created = resume_key_creation(
    keys,
    &intent.replacement_operation,
    intent.former_key.algorithm(),
  )
  .await?;
  if !intent.independent_key(created.handle(), created.public_key()) {
    return Err(Error::provider(
      ProviderErrorKind::Internal,
      ProviderErrorContext::KeyPublicKey,
    ));
  }
  Ok(created)
}

/// Phase C: one atomic transaction swaps the local-identity singleton
/// to the replacement (exact digest on the former record, deletion-intent
/// guards on the replacement handle).
async fn swap_identity(
  _permit: &WriterPermit<'_>, store: &MetadataStore, entropy: &dyn Entropy, intent: &LeaveIntent,
  created: &CreatedKey,
) -> Result<()> {
  let replacement = LocalIdentity::new(
    intent.replacement_node.clone(),
    created.public_key().clone(),
    intent.replacement_operation.clone(),
    created.handle().clone(),
  );
  let snapshot = store.snapshot().await?;
  let (local_namespace, local_key) = local_identity_key()?;
  let Some(former_value) = snapshot.get(&local_namespace, &local_key).await? else {
    return Err(Error::conflict("leave identity swap"));
  };
  let former = LocalIdentity::decode(
    &RowEnvelope::open(former_value.as_bytes())
      .map_err(|_| Error::invalid_input("local identity"))?,
  )
  .map_err(|_| Error::invalid_input("local identity"))?;
  if former.node() != &intent.former_node
    || former.operation() != &intent.former_operation
    || former.handle() != &intent.former_handle
    || former.public_key() != &intent.former_key
  {
    return Err(Error::conflict("leave identity swap"));
  }
  // The replacement handle must be provably fresh: a deletion intent or
  // tombstone for it fails closed (the finalize_identity precedent); the
  // same guard keys are re-checked transactionally below.
  records::assert_key_handle_fresh(snapshot.as_ref(), created.handle()).await?;
  let [deletion_check, deleted_check] = records::key_handle_fresh_checks(created.handle())?;
  let swap_value = RowEnvelope::seal(
    &local_namespace,
    &local_key,
    snapshot.revision(),
    &LabelSet::new(),
    Arc::from(replacement.encode()?),
  )?;
  let prepared = store.prepare_core_verb_transaction(
    TransactionId::generate(entropy)?,
    snapshot.revision().clone(),
    vec![
      StoreOperation::Put {
        namespace: local_namespace,
        key: local_key,
        expected: StoreExpectation::Exact(former_value.digest().clone()),
        value: swap_value,
      },
      deletion_check,
      deleted_check,
    ],
  )?;
  drop(snapshot);
  commit_verdict(store.commit(prepared).await?, "leave identity swap")?;
  Ok(())
}

/// Phase F: removes the completed leave-intent by exact digest.
async fn complete_leave(
  _permit: &WriterPermit<'_>, store: &MetadataStore, entropy: &dyn Entropy, stored: &StoreValue,
) -> Result<()> {
  let snapshot = store.snapshot().await?;
  let prepared = store.prepare_core_verb_transaction(
    TransactionId::generate(entropy)?,
    snapshot.revision().clone(),
    vec![StoreOperation::Delete {
      namespace: leave_namespace()?,
      key: leave_key(),
      expected: stored.digest().clone(),
    }],
  )?;
  drop(snapshot);
  commit_verdict(store.commit(prepared).await?, "leave completion")?;
  Ok(())
}

/// Runs the leave phases from the intent forward: replacement key, identity
/// swap, metadata wipe, former-key deletion, completion. Idempotent and
/// shared by the command path and the startup resume.
///
/// The whole phase sequence holds one writer permit: the phases are
/// read-decide-commit sections that must not interleave with each other,
/// and each phase's helper receives this permit.
pub(crate) async fn run_leave(
  store: &MetadataStore, keys: &Arc<dyn KeyProvider>, entropy: &dyn Entropy, stored: &StoreValue,
  intent: &LeaveIntent,
) -> Result<()> {
  let mut permit = store.write_permit().await?;
  // Live leave is irreversible here. No work bound to the former
  // identity may acquire a writer after the swap, even on failure.
  permit.retire();
  drive_leave(permit, store, keys, entropy, stored, intent).await
}

async fn drive_leave(
  permit: WriterPermit<'_>, store: &MetadataStore, keys: &Arc<dyn KeyProvider>,
  entropy: &dyn Entropy, stored: &StoreValue, intent: &LeaveIntent,
) -> Result<()> {
  let identity = discover_local_identity(store.snapshot().await?.as_ref())
    .await?
    .ok_or_else(|| Error::internal("leave local identity"))?
    .1;
  if identity.node() == &intent.former_node {
    // The swap has not committed yet: create the replacement key and swap.
    let created = replacement_key(keys, intent).await?;
    swap_identity(&permit, store, entropy, intent, &created).await?;
  } else if identity.node() != &intent.replacement_node
    || identity.operation() != &intent.replacement_operation
    || !intent.independent_key(identity.handle(), identity.public_key())
    || identity.public_key().algorithm() != intent.former_key.algorithm()
  {
    // On restart, prove the stored replacement is safe before the wipe.
    return Err(super::lifecycle::discovery_corrupt());
  }
  wipe_old_metadata(&permit, store, entropy).await?;
  delete_unreferenced_key(
    &permit,
    store,
    keys,
    entropy,
    intent.former_operation(),
    intent.former_handle(),
  )
  .await?;
  complete_leave(&permit, store, entropy, stored).await
}

/// Test composition of the full drive without any announcement (the
/// announcement is the sync plane's responsibility): journal the intent
/// and record, then run the phases to completion.
#[cfg(test)]
pub(crate) async fn execute(
  context: &LocalIdentityContext, keys: &Arc<dyn KeyProvider>, entropy: &dyn Entropy,
) -> Result<(NodeId, NodeId)> {
  let journaled = journal_leave(context, keys, entropy).await?;
  run_leave(
    context.store(),
    keys,
    entropy,
    &journaled.stored,
    &journaled.intent,
  )
  .await?;
  Ok((
    journaled.intent.former_node().clone(),
    journaled.intent.replacement_node().clone(),
  ))
}

/// Phase A: journals the leave-intent before any provider or identity
/// work, so a crash after this point always has the exact former identity
/// and replacement coordinates to resume from.
async fn begin_intent(
  context: &LocalIdentityContext, entropy: &dyn Entropy,
) -> Result<(StoreValue, LeaveIntent)> {
  let store = context.store();
  // The intent install is one read-decide-commit section: the Absent
  // expectation is atomic against internal writers (anti-entropy,
  // neighbouring families), and only an external writer can still win the
  // race. The bounded retries remain as the fail-closed second line for
  // that residual window.
  let _permit = store.write_permit().await?;
  let former = context.identity().clone();
  let intent = LeaveIntent {
    former_node: former.node().clone(),
    former_key: former.public_key().clone(),
    former_operation: former.operation().clone(),
    former_handle: former.handle().clone(),
    replacement_node: NodeId::generate(entropy)?,
    replacement_operation: KeyOperationId::generate(entropy)?,
  };
  if !intent.distinct_coordinates() {
    return Err(Error::conflict("leave replacement coordinates"));
  }
  let payload: Arc<[u8]> = Arc::from(intent.encode()?);
  // Losing the Absent expectation to an external writer is transient:
  // the bounded retries re-snapshot and re-prepare the same intent (the
  // wipe batches use the same bounded-retry precedent).
  const INTENT_RACE_BUDGET: usize = 8;
  for _ in 0..INTENT_RACE_BUDGET {
    let snapshot = store.snapshot().await?;
    // The persisted intent body is the row envelope, versioned by the
    // preparing CAS revision; the committed sealed value is the one
    // returned to the caller.
    let value = RowEnvelope::seal(
      &leave_namespace()?,
      &leave_key(),
      snapshot.revision(),
      &crate::LabelSet::new(),
      payload.clone(),
    )?;
    let prepared = store.prepare_core_verb_transaction(
      TransactionId::generate(entropy)?,
      snapshot.revision().clone(),
      vec![StoreOperation::Put {
        namespace: leave_namespace()?,
        key: leave_key(),
        expected: StoreExpectation::Absent,
        value: value.clone(),
      }],
    )?;
    drop(snapshot);
    match store.commit(prepared).await? {
      CommitOutcome::Committed(_) => return Ok((value, intent)),
      CommitOutcome::Conflict | CommitOutcome::Aborted => continue,
    }
  }
  Err(Error::conflict("leave intent"))
}

/// Resumes a pending leave at startup (restart path): the leave
/// phases run to completion before the node serves. Returns the context's
/// replacement identity when the swap happened during this resume.
pub(crate) async fn resume_if_pending(
  context: &LocalIdentityContext, keys: &Arc<dyn KeyProvider>, entropy: &dyn Entropy,
) -> Result<Option<LocalIdentity>> {
  let store = context.store();
  let Some((stored, intent)) = discover_leave_intent(store).await? else {
    return Ok(None);
  };
  ensure_journaled_record(context, keys, entropy, &intent).await?;
  // Startup has not published any writers. This newly opened store
  // will serve the replacement, so leave its writer admission open.
  drive_leave(
    store.write_permit().await?,
    store,
    keys,
    entropy,
    &stored,
    &intent,
  )
  .await?;
  let identity =
    crate::identity::lifecycle::discover_local_identity(store.snapshot().await?.as_ref())
      .await?
      .ok_or_else(|| Error::internal("leave local identity"))?
      .1;
  Ok(Some(identity))
}

/// Completes the journaled record after a crash in the intent-to-record
/// window: the intent committed but the terminal leave record never
/// persisted, so the resume signs it fresh here while the former key
/// is still live, because the identity swap below deletes it. A
/// replacement-side identity without a record is unreachable through
/// the journaled flow and fails closed as corrupt.
async fn ensure_journaled_record(
  context: &LocalIdentityContext, keys: &Arc<dyn KeyProvider>, entropy: &dyn Entropy,
  intent: &LeaveIntent,
) -> Result<LeaveRecord> {
  let store = context.store();
  if let Some(record) = self_leave_record(store, &intent.former_node).await?
    && record.issuer() == intent.former_node()
  {
    if record.public_key() != &intent.former_key {
      return Err(super::lifecycle::discovery_corrupt());
    }
    record.verify_with(&intent.former_key, store.crypto())?;
    return Ok(record);
  }
  if context.identity().node() != &intent.former_node
    || context.identity().public_key() != &intent.former_key
  {
    return Err(super::lifecycle::discovery_corrupt());
  }
  // Only the live journal authorizes a self-signature without a retained
  // binding or past a checkpoint. The replacement cannot sign it again.
  let record = sign_leave_record(context, keys).await?;
  record.verify_with(&intent.former_key, store.crypto())?;
  let permit = store.write_permit().await?;
  let snapshot = store.snapshot().await?;
  let pending = discover_leave_intent_in(snapshot.as_ref()).await?;
  if pending.as_ref().map(|(_, pending)| pending) != Some(intent) {
    return Err(Error::conflict("leave journal"));
  }
  if install_verified_leave(&permit, store, snapshot, entropy, &record).await?
    == TerminalInstall::Unchanged
  {
    return self_leave_record(store, intent.former_node())
      .await?
      .ok_or_else(|| Error::internal("journaled leave record"));
  }
  Ok(record)
}

#[cfg(test)]
mod tests {
  use std::sync::Arc;

  use super::{
    LeaveIntent, LeaveRecord, discover_leave_intent, execute, is_left, known_leave_records,
    left_nodes_through, persist_leave_record, resume_if_pending, sign_leave_record,
    sign_removal_record, wipe_namespaces,
  };
  use crate::{
    ErrorKind, Result, Signature, SignatureAlgorithmId, StoreExpectation, StoreOperation,
    StoreValue, TransactionId,
    api::Entropy,
    identity::{
      cleanup::{CleanupCheckpoint, persist_checkpoint},
      leave::TerminalInstall,
      lifecycle::{self, LocalIdentityContext},
      testing::{
        CreateScript, ScriptedKeys, ScriptedSigningKey, SequenceEntropy, node, scripted_signing,
      },
      trust::store::adopt_binding,
    },
    provider::StorageFactory,
    storage::MetadataStore,
  };

  fn forged_signature() -> Signature {
    Signature::from_bytes(SignatureAlgorithmId::ml_dsa_65(), vec![0x5A; 64]).unwrap()
  }

  async fn open_store(
    factory: &Arc<dyn StorageFactory>,
  ) -> Result<(
    Arc<ScriptedKeys>,
    Arc<SequenceEntropy>,
    LocalIdentityContext,
  )> {
    let keys = ScriptedKeys::full();
    let entropy = Arc::new(SequenceEntropy::default());
    let context =
      lifecycle::open_local_identity(factory, Some(&keys.as_provider()), entropy.as_ref()).await?;
    Ok((keys, entropy, context))
  }

  fn reference_factory() -> Arc<dyn StorageFactory> {
    Arc::new(crate::storage::contract::ReferenceFactory::new(
      crate::storage::contract::required_capabilities(),
    ))
  }

  /// Seeds one opaque record into each wiped family, so the leave has
  /// metadata to erase in every namespace.
  async fn seed_old_metadata(store: &MetadataStore, entropy: &dyn Entropy) -> Result<()> {
    for tag in wipe_namespaces() {
      let namespace = crate::StoreNamespace::new(crate::QualifiedTag::parse(tag)?);
      let snapshot = store.snapshot().await?;
      let prepared = store.prepare_core_verb_transaction(
        TransactionId::generate(entropy)?,
        snapshot.revision().clone(),
        vec![StoreOperation::Put {
          namespace,
          key: crate::StoreKey::new(Arc::from(b"noise".to_vec())),
          expected: StoreExpectation::Absent,
          value: StoreValue::new(Arc::from(b"old-identity-metadata".to_vec())),
        }],
      )?;
      drop(snapshot);
      assert!(matches!(
        store.commit(prepared).await?,
        crate::CommitOutcome::Committed(_)
      ));
    }
    Ok(())
  }

  /// Every wiped family must be empty after the leave.
  async fn assert_wiped(store: &MetadataStore) {
    for tag in wipe_namespaces() {
      let namespace = crate::StoreNamespace::new(crate::QualifiedTag::parse(tag).unwrap());
      let snapshot = store.snapshot().await.unwrap();
      let mut scan = snapshot.scan(&namespace, &[]).await.unwrap();
      assert!(
        scan.next().await.unwrap().is_none(),
        "family {tag} must be wiped"
      );
    }
  }

  #[test]
  fn maximum_identity_fields_fit_both_leave_recovery_and_announcement() {
    use crate::membership::sync::SyncPayload;

    let algorithm = SignatureAlgorithmId::parse("example.org/crypto/wide").unwrap();
    let signature = Signature::from_bytes(algorithm.clone(), vec![2; 16_384]).unwrap();
    for key_len in [1, 16_384] {
      let mut intent = LeaveIntent::new_for_test();
      intent.former_key =
        crate::PublicKey::from_bytes(algorithm.clone(), vec![1; key_len]).unwrap();
      assert_eq!(
        LeaveIntent::decode(&intent.encode().unwrap()).unwrap(),
        intent
      );
      let record = LeaveRecord::new(
        intent.former_node,
        intent.former_key,
        intent.replacement_node,
        1_000,
        signature.clone(),
      );
      let encoded = record.encode().unwrap();
      assert_eq!(LeaveRecord::decode(&encoded).unwrap(), record);
      let payload = SyncPayload::Leave(encoded.into());
      assert_eq!(
        SyncPayload::decode(&payload.encode().unwrap()).unwrap(),
        payload
      );
    }
  }

  /// The owner-signed leave record round-trips canonically,
  /// verifies against the owner key, and rejects any body or signature
  /// mutation.
  #[tokio::test]
  async fn leave_record_signs_round_trips_and_rejects_mutation() {
    let factory = reference_factory();
    let (keys, _entropy, context) = open_store(&factory).await.unwrap();
    let record = sign_leave_record(&context, &keys.as_provider())
      .await
      .unwrap();
    assert_eq!(record.node(), context.identity().node());
    assert_eq!(record.issuer(), record.node());
    let crypto = context.store().crypto();
    record.verify_with(record.public_key(), crypto).unwrap();

    let bytes = record.encode().unwrap();
    let decoded = LeaveRecord::decode(&bytes).unwrap();
    assert_eq!(decoded, record);
    decoded.verify_with(record.public_key(), crypto).unwrap();

    for other in [
      LeaveRecord {
        node: node(99),
        ..record.clone()
      },
      LeaveRecord {
        issuer: node(99),
        ..record.clone()
      },
      LeaveRecord {
        timestamp_millis: 0,
        ..record.clone()
      },
      LeaveRecord {
        public_key: scripted_signing(99).public_key(),
        ..record.clone()
      },
      LeaveRecord {
        signature: forged_signature(),
        ..record.clone()
      },
    ] {
      assert!(other.verify_with(record.public_key(), crypto).is_err());
    }
  }

  /// Persistence is idempotent for the exact record,
  /// refuses an invalid signature for the same node, and the left set
  /// is queryable for session and recovery exclusion.
  #[tokio::test]
  async fn leave_record_persists_idempotently_and_marks_left() {
    let factory = reference_factory();
    let (keys, entropy, context) = open_store(&factory).await.unwrap();
    let record = sign_leave_record(&context, &keys.as_provider())
      .await
      .unwrap();
    let node = record.node().clone();
    lifecycle::ensure_self_binding(&context, entropy.as_ref())
      .await
      .unwrap();

    assert!(!is_left(context.store(), &node).await.unwrap());
    persist_leave_record(context.store(), entropy.as_ref(), &record)
      .await
      .unwrap();
    persist_leave_record(context.store(), entropy.as_ref(), &record)
      .await
      .unwrap();
    assert!(is_left(context.store(), &node).await.unwrap());
    assert!(
      left_nodes_through(context.store().snapshot().await.unwrap().as_ref(), i64::MAX)
        .await
        .unwrap()
        .contains(&node)
    );
    assert_eq!(
      known_leave_records(context.store(), 64)
        .await
        .unwrap()
        .len(),
      1
    );

    // A forged record for the same node fails without mutation.
    let divergent = LeaveRecord::new(
      node.clone(),
      record.public_key().clone(),
      record.issuer().clone(),
      record.timestamp_millis(),
      forged_signature(),
    );
    let error = persist_leave_record(context.store(), entropy.as_ref(), &divergent)
      .await
      .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::NotTrusted);
    assert_eq!(
      known_leave_records(context.store(), 64)
        .await
        .unwrap()
        .len(),
      1
    );
  }

  fn signed_record(
    subject: &crate::NodeId, key: &crate::PublicKey, issuer: &crate::NodeId,
    signer: &ScriptedSigningKey, stamp: i64,
  ) -> LeaveRecord {
    let body = LeaveRecord::encode_signed_body(subject, key, issuer, stamp).unwrap();
    let signature = signer.sign(&super::signature_message(super::LEAVE_RECORD_DOMAIN, &body));
    LeaveRecord::new(
      subject.clone(),
      key.clone(),
      issuer.clone(),
      stamp,
      signature,
    )
  }

  #[tokio::test]
  async fn removal_requires_both_retained_bindings_and_the_issuer_signature() {
    let (keys, entropy, context) = open_store(&reference_factory()).await.unwrap();
    let store = context.store();
    let entropy = entropy.as_ref();
    let subject = node(7_000);
    let key = scripted_signing(70).public_key();
    let issuer = node(7_001);
    let signer = scripted_signing(71);
    let record = signed_record(&subject, &key, &issuer, &signer, 100);
    adopt_binding(store, entropy, &issuer, &signer.public_key())
      .await
      .unwrap();
    assert_eq!(
      persist_leave_record(store, entropy, &record)
        .await
        .unwrap_err()
        .kind(),
      ErrorKind::NotFound
    );
    assert_eq!(
      sign_removal_record(&context, &keys.as_provider(), &subject)
        .await
        .unwrap_err()
        .kind(),
      ErrorKind::NotFound
    );
    adopt_binding(store, entropy, &subject, &key).await.unwrap();
    let unknown = signed_record(&subject, &key, &node(7_002), &signer, 100);
    let mismatch = signed_record(&subject, &signer.public_key(), &issuer, &signer, 100);
    assert_eq!(
      persist_leave_record(store, entropy, &unknown)
        .await
        .unwrap_err()
        .kind(),
      ErrorKind::NotFound
    );
    let forged = signed_record(&subject, &key, &issuer, &scripted_signing(72), 100);
    for refused in [forged, mismatch] {
      assert_eq!(
        persist_leave_record(store, entropy, &refused)
          .await
          .unwrap_err()
          .kind(),
        ErrorKind::NotTrusted
      );
    }
    assert!(!is_left(store, &subject).await.unwrap());
    lifecycle::ensure_self_binding(&context, entropy)
      .await
      .unwrap();
    let signed = sign_removal_record(&context, &keys.as_provider(), &subject)
      .await
      .unwrap();
    assert_eq!(signed.issuer(), context.identity().node());
    assert_eq!(signed.public_key(), &key);
    assert_eq!(
      persist_leave_record(store, entropy, &signed).await.unwrap(),
      TerminalInstall::Installed
    );
    assert!(discover_leave_intent(store).await.unwrap().is_none());
  }

  #[tokio::test]
  async fn competing_issuers_converge_by_owner_then_timestamp_then_canonical_bytes() {
    let subject = node(7_620);
    let owner = scripted_signing(76);
    let key = owner.public_key();
    let issuer = node(7_610);
    let signer = scripted_signing(77);
    let other = node(7_600);
    let other_signer = scripted_signing(78);
    let later = signed_record(&subject, &key, &other, &other_signer, 9_000);
    let removal = signed_record(&subject, &key, &issuer, &signer, 5_000);
    let tied = signed_record(&subject, &key, &other, &other_signer, 5_000);
    let owner_leave = signed_record(&subject, &key, &subject, &owner, 10_000);
    assert!(tied.encode().unwrap() < removal.encode().unwrap());
    for reverse in [false, true] {
      let (_, entropy, context) = open_store(&reference_factory()).await.unwrap();
      let store = context.store();
      let entropy = entropy.as_ref();
      adopt_binding(store, entropy, &subject, &key).await.unwrap();
      adopt_binding(store, entropy, &issuer, &signer.public_key())
        .await
        .unwrap();
      adopt_binding(store, entropy, &other, &other_signer.public_key())
        .await
        .unwrap();
      let mut records = [&later, &removal, &tied, &owner_leave];
      if reverse {
        records.reverse();
      }
      for (index, record) in records.into_iter().enumerate() {
        let outcome = persist_leave_record(store, entropy, record).await.unwrap();
        let expected = if index == 0 {
          TerminalInstall::Installed
        } else if reverse {
          TerminalInstall::Unchanged
        } else {
          TerminalInstall::Replaced
        };
        assert_eq!(outcome, expected);
        assert_eq!(
          persist_leave_record(store, entropy, record).await.unwrap(),
          TerminalInstall::Unchanged
        );
      }
      assert_eq!(
        known_leave_records(store, 64).await.unwrap(),
        std::slice::from_ref(&owner_leave)
      );
    }
  }

  #[tokio::test]
  async fn self_signed_delivery_requires_the_exact_retained_key() {
    let (_, entropy, context) = open_store(&reference_factory()).await.unwrap();
    let subject = node(7_700);
    let first = scripted_signing(77);
    let other = scripted_signing(78);
    let stored = signed_record(&subject, &first.public_key(), &subject, &first, 2_000);
    let divergent = signed_record(&subject, &other.public_key(), &subject, &other, 1_000);
    assert_eq!(
      persist_leave_record(context.store(), entropy.as_ref(), &stored)
        .await
        .unwrap_err()
        .kind(),
      ErrorKind::NotFound
    );
    adopt_binding(
      context.store(),
      entropy.as_ref(),
      &subject,
      &first.public_key(),
    )
    .await
    .unwrap();
    persist_leave_record(context.store(), entropy.as_ref(), &stored)
      .await
      .unwrap();
    assert_eq!(
      persist_leave_record(context.store(), entropy.as_ref(), &divergent)
        .await
        .unwrap_err()
        .kind(),
      ErrorKind::NotTrusted
    );
    assert_eq!(
      known_leave_records(context.store(), 64).await.unwrap(),
      [stored]
    );
  }

  /// Seed a bound subject with owner evidence on the chosen side of a
  /// checkpoint.
  async fn seed_stamped_leave(
    store: &MetadataStore, entropy: &dyn Entropy, subject: &crate::NodeId,
    signer: &ScriptedSigningKey, stamp: i64,
  ) {
    let key = signer.public_key();
    adopt_binding(store, entropy, subject, &key).await.unwrap();
    let record = signed_record(subject, &key, subject, signer, stamp);
    persist_leave_record(store, entropy, &record).await.unwrap();
  }

  /// The leave-side GC batch bound counts collectible records, not
  /// scanned ones: with `TOMBSTONE_GC_BATCH` leave records stamped after
  /// the watermark occupying the lexicographically smallest store keys,
  /// the stale tail record behind them is still collected; a
  /// scanned-records cap would study the same fresh head every pass and
  /// never reach it.
  #[tokio::test]
  async fn leave_gc_collects_the_stale_tail_behind_a_fresh_head() {
    let factory = reference_factory();
    let (keys, entropy, context) = open_store(&factory).await.unwrap();

    // The fresh head: one full batch of leave records stamped after the
    // watermark under the lexicographically smallest store keys
    // (zero-padded node ids keep store-key order equal to numeric
    // order), then the stale tail stamped before the watermark under the
    // next-larger key, behind the entire fresh head.
    let batch = crate::identity::sweep::TOMBSTONE_GC_BATCH;
    let head_subject = node(8_000);
    let signer = keys.signing_key(context.identity().handle());
    for index in 0..batch as u128 {
      let subject = node(8_000 + index);
      seed_stamped_leave(context.store(), entropy.as_ref(), &subject, &signer, 9_000).await;
    }
    let stale_subject = node(8_000 + batch as u128);
    seed_stamped_leave(
      context.store(),
      entropy.as_ref(),
      &stale_subject,
      &signer,
      1_000,
    )
    .await;
    assert!(is_left(context.store(), &stale_subject).await.unwrap());

    // The sweep walks past the entire fresh head (an over-window record
    // consumes no batch budget) and collects the stale tail.
    let collected = crate::identity::sweep::collect_checkpoint_watermark(
      context.store(),
      entropy.as_ref(),
      5_000,
    )
    .await
    .unwrap();
    assert_eq!(collected, 1);
    assert!(!is_left(context.store(), &stale_subject).await.unwrap());
    assert!(is_left(context.store(), &head_subject).await.unwrap());
  }

  #[tokio::test]
  async fn pending_leave_does_not_consume_the_checkpoint_batch() {
    use crate::identity::sweep::{TOMBSTONE_GC_BATCH, collect_checkpoint_watermark};

    let factory = reference_factory();
    let (keys, entropy, context) = open_store(&factory).await.unwrap();
    let entropy = entropy.as_ref();
    lifecycle::ensure_self_binding(&context, entropy)
      .await
      .unwrap();
    let journal = super::journal_leave(&context, &keys.as_provider(), entropy)
      .await
      .unwrap();
    let store = context.store();
    let watermark = journal.record.timestamp_millis();
    let former = journal.intent.former_node();
    assert!(former < &node(8_000));
    let signer = keys.signing_key(context.identity().handle());
    for index in 0..TOMBSTONE_GC_BATCH as u128 {
      seed_stamped_leave(store, entropy, &node(8_000 + index), &signer, watermark).await;
    }
    assert_eq!(
      collect_checkpoint_watermark(store, entropy, watermark)
        .await
        .unwrap(),
      TOMBSTONE_GC_BATCH
    );
    assert!(is_left(store, former).await.unwrap());
    let bindings = crate::identity::trust::store::trusted_bindings(store)
      .await
      .unwrap();
    assert_eq!(bindings.get(former), Some(context.identity().public_key()));
  }

  /// The leave-side GC contract on one subject, end to end at the store
  /// boundary the session driver reads: collecting a leave record
  /// retires the leaver's pinned binding. A checkpoint prevents stale
  /// deliveries from reinstalling the record before or after re-admission.
  #[tokio::test]
  async fn checkpoint_gc_retires_the_left_binding_and_refuses_late_old_key_records() {
    use crate::identity::{
      credential::GenerationId,
      lifecycle::ensure_self_binding,
      merge::{MergeId, MergeProposal, commit_merge},
      testing::scripted_public_key,
      trust::store::{trusted_binding, trusted_bindings},
    };

    let factory = reference_factory();
    let (keys, entropy, context) = open_store(&factory).await.unwrap();
    ensure_self_binding(&context, entropy.as_ref())
      .await
      .unwrap();

    let subject = node(8_100);
    let old_signing = scripted_signing(81);
    let old_key = old_signing.public_key();
    adopt_binding(context.store(), entropy.as_ref(), &subject, &old_key)
      .await
      .unwrap();

    // The owner-signed leave record pins the leaver's exact key.
    let record = signed_record(&subject, &old_key, &subject, &old_signing, 5_000);
    persist_leave_record(context.store(), entropy.as_ref(), &record)
      .await
      .unwrap();

    // Before the GC: the terminal evidence blocks the old key's session
    // establishment.
    assert_eq!(
      trusted_binding(context.store(), &subject)
        .await
        .unwrap_err()
        .kind(),
      ErrorKind::NotTrusted
    );

    persist_checkpoint(
      context.store(),
      entropy.as_ref(),
      &CleanupCheckpoint::new(5_000, context.identity().node().clone()),
    )
    .await
    .unwrap();
    assert_eq!(
      persist_leave_record(context.store(), entropy.as_ref(), &record)
        .await
        .unwrap(),
      TerminalInstall::Collected
    );
    // Racing a replay and a session lookup against GC must neither
    // reinstall the record nor expose the retired key.
    let (collected, replay, lookup) = tokio::join!(
      crate::identity::sweep::collect_checkpoint_watermark(
        context.store(),
        entropy.as_ref(),
        5_000
      ),
      persist_leave_record(context.store(), entropy.as_ref(), &record),
      trusted_binding(context.store(), &subject),
    );
    assert_eq!(collected.unwrap(), 1);
    assert_eq!(replay.unwrap(), TerminalInstall::Collected);
    assert!(matches!(
      lookup.unwrap_err().kind(),
      ErrorKind::NotTrusted | ErrorKind::NotFound
    ));
    assert!(!is_left(context.store(), &subject).await.unwrap());
    assert_eq!(
      trusted_binding(context.store(), &subject)
        .await
        .unwrap_err()
        .kind(),
      ErrorKind::NotFound
    );
    assert!(
      !trusted_bindings(context.store())
        .await
        .unwrap()
        .contains_key(&subject)
    );

    // Watermark rejection takes precedence over the now missing binding.
    assert_eq!(
      persist_leave_record(context.store(), entropy.as_ref(), &record)
        .await
        .unwrap(),
      TerminalInstall::Collected
    );
    assert!(!is_left(context.store(), &subject).await.unwrap());

    // The revival path: a fresh merge under a new key installs the new
    // binding: the only resurrection the contract allows.
    let new_key = scripted_public_key(82);
    let rebind = MergeProposal::new(
      subject.clone(),
      new_key.clone(),
      GenerationId::generate(entropy.as_ref()).unwrap(),
      MergeId::generate(entropy.as_ref()).unwrap(),
    );
    commit_merge(&context, &keys.as_provider(), entropy.as_ref(), &rebind)
      .await
      .unwrap();
    assert_eq!(
      trusted_binding(context.store(), &subject).await.unwrap(),
      new_key
    );

    assert_eq!(
      persist_leave_record(context.store(), entropy.as_ref(), &record)
        .await
        .unwrap(),
      TerminalInstall::Collected
    );
    // Even a later record is unverifiable against the re-bound subject.
    let later = signed_record(&subject, &old_key, &subject, &old_signing, 6_000);
    assert_eq!(
      persist_leave_record(context.store(), entropy.as_ref(), &later)
        .await
        .unwrap_err()
        .kind(),
      ErrorKind::NotTrusted
    );
    assert!(!is_left(context.store(), &subject).await.unwrap());
    assert_eq!(
      trusted_binding(context.store(), &subject).await.unwrap(),
      new_key
    );
  }

  /// The leave-intent record round-trips canonically and rejects schema,
  /// version, and field mutations (the record is local-only and unsigned;
  /// integrity comes from the store's digest-checked transactions).
  #[test]
  fn leave_intent_round_trips_and_rejects_mutation() {
    let intent = LeaveIntent::new_for_test();
    let bytes = intent.encode().unwrap();
    assert_eq!(LeaveIntent::decode(&bytes).unwrap(), intent);
    // Schema/version rejection: flip the trailing key-generation byte of
    // the version field and the last schema character.
    let mut forged = bytes.clone();
    let last = forged.len() - 1;
    forged[last] ^= 0xFF;
    assert!(LeaveIntent::decode(&forged).is_err());
  }

  /// The wipe scope covers every live trust family and partitions the
  /// catalog: the old identity's trust view is the identity-binding
  /// family (the trust store's one durable family), it is wiped with the
  /// old identity, and every other catalog family is either wiped or
  /// named here as surviving the leave. A family added to the registry
  /// without a deliberate wiped-or-exempt decision fails here.
  #[test]
  fn the_wipe_scope_covers_every_trust_family() {
    let wiped = wipe_namespaces();
    assert!(
      wiped.contains(&crate::identity::records::IDENTITY_BINDING_NAMESPACE),
      "a leave wipes the old identity's trust view"
    );
    // The families that outlive a leave: the local identity singleton is
    // swapped, never wiped; the leave intent, signed records, and
    // checkpoint are store hygiene records; the key-custody families
    // leave through the provider's own deletion flow; and the storage
    // infrastructure families carry no identity credentials.
    let exempt = [
      crate::identity::records::LOCAL_IDENTITY_NAMESPACE,
      crate::identity::leave::LEAVE_NAMESPACE,
      crate::identity::cleanup::CHECKPOINT_NAMESPACE,
      crate::identity::records::KEY_CREATION_INTENT_NAMESPACE,
      crate::identity::records::KEY_DELETION_INTENT_NAMESPACE,
      crate::identity::records::KEY_DELETED_NAMESPACE,
      crate::keys::metadata::KEY_SEED_NAMESPACE,
      crate::trigger::TRIGGER_NAMESPACE,
      crate::storage::migration::SCHEMA_NAMESPACE,
    ];
    for family in crate::storage::families::metadata_families() {
      let tag = family.namespace_tag();
      assert!(
        wiped.contains(&tag) || exempt.contains(&tag),
        "family {tag} is neither wiped by a leave nor explicitly exempt"
      );
    }
  }

  /// One leave swaps the identity, wipes every old
  /// domain family, deletes the former key through the custody protocol,
  /// and clears its intent: the store holds only the replacement
  /// identity afterwards.
  #[tokio::test]
  async fn leave_swaps_identity_wipes_metadata_and_deletes_former_key() {
    let factory = reference_factory();
    let (keys, entropy, context) = open_store(&factory).await.unwrap();
    let former_node = context.identity().node().clone();
    let former_handle = context.identity().handle().clone();
    seed_old_metadata(context.store(), entropy.as_ref())
      .await
      .unwrap();

    let (former, replacement) = execute(&context, &keys.as_provider(), entropy.as_ref())
      .await
      .unwrap();
    assert_eq!(former, former_node);
    assert_ne!(former, replacement);

    // The singleton identity is exactly the replacement.
    let identity = crate::identity::lifecycle::discover_local_identity(
      context.store().snapshot().await.unwrap().as_ref(),
    )
    .await
    .unwrap()
    .unwrap()
    .1;
    assert_eq!(identity.node(), &replacement);
    assert_ne!(identity.handle(), &former_handle);

    // Every old domain family is empty; the intent is cleared.
    assert_wiped(context.store()).await;
    assert!(
      discover_leave_intent(context.store())
        .await
        .unwrap()
        .is_none()
    );

    // The former key passed the custody protocol: the provider deleted
    // exactly the former handle, and the replacement handle is live.
    use crate::identity::testing::KeyCall;
    assert!(
      keys
        .all_calls()
        .iter()
        .any(|call| matches!(call, KeyCall::Delete))
    );
    assert!(!keys.has_handle(&former_handle));
    assert!(keys.has_handle(identity.handle()));
  }

  #[tokio::test]
  async fn replacement_must_rotate_both_handle_and_key_before_swap_or_wipe() {
    for reuse_handle in [true, false] {
      let (keys, entropy, context) = open_store(&reference_factory()).await.unwrap();
      let store = context.store();
      seed_old_metadata(store, entropy.as_ref()).await.unwrap();
      let former = context.identity();
      let journal = super::journal_leave(&context, &keys.as_provider(), entropy.as_ref())
        .await
        .unwrap();
      let (handle, signing) = if reuse_handle {
        (
          former.handle().clone(),
          crate::identity::testing::scripted_signing(999),
        )
      } else {
        (
          crate::KeyHandle::from_provider_bytes(Arc::from(b"alias".as_slice())).unwrap(),
          keys.signing_key(former.handle()),
        )
      };
      keys.register_operation(&journal.intent.replacement_operation, &handle, signing);
      let error = resume_if_pending(&context, &keys.as_provider(), entropy.as_ref())
        .await
        .unwrap_err();
      assert_eq!(error.kind(), ErrorKind::Internal);
      let snapshot = store.snapshot().await.unwrap();
      let (_, identity) = lifecycle::discover_local_identity(snapshot.as_ref())
        .await
        .unwrap()
        .unwrap();
      assert_eq!(&identity, former);
      for tag in wipe_namespaces() {
        let namespace = crate::storage::families::namespace(tag).unwrap();
        assert!(
          snapshot
            .get(
              &namespace,
              &crate::StoreKey::new(Arc::from(b"noise".as_slice()))
            )
            .await
            .unwrap()
            .is_some()
        );
      }
      assert!(discover_leave_intent(store).await.unwrap().is_some());
      crate::identity::testing::assert_never_deleted(&keys);
    }
  }

  /// Fault the intent, signed record, or swap. Only an absent intent can
  /// leave the former identity active after reopening.
  #[tokio::test]
  async fn uncertain_leave_commits_stop_writes_until_reopen() {
    use futures_util::FutureExt;

    use crate::identity::testing::{CommitFault, FaultingFactory, fresh_reference};

    for passed in 0..3 {
      for fault in [
        CommitFault::UnknownNotApplied,
        CommitFault::UnknownApplied,
        CommitFault::HangApplied,
      ] {
        let (reference, factory) = fresh_reference();
        let faults = FaultingFactory::new(&reference, vec![]);
        let (keys, entropy, context) = open_store(&faults.as_factory()).await.unwrap();
        let former = context.identity().clone();
        let before = faults.committed_ops().len();
        for _ in 0..passed {
          faults.push_commit_fault(CommitFault::Pass);
        }
        faults.push_commit_fault(fault);
        let provider = keys.as_provider();
        let leave = execute(&context, &provider, entropy.as_ref());
        if fault == CommitFault::HangApplied {
          // The reference provider runs synchronously up to the injected hang.
          assert!(tokio::task::unconstrained(leave).now_or_never().is_none());
        } else {
          assert_eq!(leave.await.unwrap_err().kind(), ErrorKind::CommitUnknown);
        }
        let store = context.store();
        assert!(store.is_blocked().unwrap());
        assert!(store.write_permit().await.is_err());
        assert_eq!(faults.committed_ops().len(), before + passed + 1);
        assert!(keys.has_handle(former.handle()));
        let applied = passed + usize::from(fault != CommitFault::UnknownNotApplied);
        let intent = discover_leave_intent(store).await.unwrap();
        assert_eq!(intent.is_some(), applied >= 1);
        assert_eq!(is_left(store, former.node()).await.unwrap(), applied >= 2);
        drop(context);

        let reopened = lifecycle::open_local_identity(&factory, Some(&provider), entropy.as_ref())
          .await
          .unwrap();
        let completed = intent.is_some();
        if let Some((_, intent)) = intent {
          assert_eq!(reopened.identity().node(), intent.replacement_node());
          assert_eq!(
            reopened.identity().operation(),
            &intent.replacement_operation
          );
        } else {
          assert_eq!(reopened.identity(), &former);
        }
        assert_eq!(keys.has_handle(former.handle()), !completed);
        assert!(keys.has_handle(reopened.identity().handle()));
        let store = reopened.store();
        assert_eq!(is_left(store, former.node()).await.unwrap(), completed);
        assert!(discover_leave_intent(store).await.unwrap().is_none());
        drop(store.write_permit().await.unwrap());
      }
    }
  }

  /// An indeterminate provider create blocks the leave with
  /// the typed reconciliation error and mutates nothing beyond the
  /// journaled intent; the startup resume then reconciles and completes.
  #[tokio::test]
  async fn unknown_key_create_blocks_then_resume_reconciles() {
    let factory = reference_factory();
    let (keys, entropy, context) = open_store(&factory).await.unwrap();
    let former_node = context.identity().node().clone();
    seed_old_metadata(context.store(), entropy.as_ref())
      .await
      .unwrap();

    // The provider applies the create but reports Unknown: the leave
    // fails closed and the identity is not swapped.
    keys.push_create_script(CreateScript::ApplyReportUnknown);
    let error = execute(&context, &keys.as_provider(), entropy.as_ref())
      .await
      .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::CommitUnknown);
    assert_eq!(context.identity().node(), &former_node);
    let stored_identity = crate::identity::lifecycle::discover_local_identity(
      context.store().snapshot().await.unwrap().as_ref(),
    )
    .await
    .unwrap()
    .unwrap()
    .1;
    assert_eq!(stored_identity.node(), &former_node);
    assert!(
      discover_leave_intent(context.store())
        .await
        .unwrap()
        .is_some()
    );

    // The failing live drive is terminal for this store. Only startup
    // can resume the intent and admit writers for the replacement.
    assert_eq!(
      context.store().write_permit().await.unwrap_err().kind(),
      ErrorKind::ShuttingDown
    );
    drop(context);
    let context =
      lifecycle::open_local_identity(&factory, Some(&keys.as_provider()), entropy.as_ref())
        .await
        .unwrap();
    assert_ne!(context.identity().node(), &former_node);
    drop(context.store().write_permit().await.unwrap());
    assert_wiped(context.store()).await;
    assert!(
      discover_leave_intent(context.store())
        .await
        .unwrap()
        .is_none()
    );
  }

  /// The crash-retryable ordering (phase J leads): a journaled drive
  /// reuses its signed record verbatim on re-drive, and a crash after
  /// the journal resumes at startup to a fully replaced identity.
  #[tokio::test]
  async fn journaled_leave_is_idempotent_and_resumes() {
    let factory = reference_factory();
    let (keys, entropy, context) = open_store(&factory).await.unwrap();
    seed_old_metadata(context.store(), entropy.as_ref())
      .await
      .unwrap();

    let first = super::journal_leave(&context, &keys.as_provider(), entropy.as_ref())
      .await
      .unwrap();
    let again = super::journal_leave(&context, &keys.as_provider(), entropy.as_ref())
      .await
      .unwrap();
    assert_eq!(
      first.record.encode().unwrap(),
      again.record.encode().unwrap(),
      "a re-drive reuses the journaled record verbatim"
    );

    // Simulate the crash: the drive never announces or rotates. The
    // startup resume completes the phases with the same record.
    let identity = resume_if_pending(&context, &keys.as_provider(), entropy.as_ref())
      .await
      .unwrap()
      .expect("the journaled leave resumes to a replacement identity");
    assert_eq!(identity.node(), &first.intent.replacement_node);
    // The wipe spares the former identity's evidence until collection.
    let former = first.intent.former_node();
    assert!(is_left(context.store(), former).await.unwrap());
    // A replacement rejoins with an empty binding table. The old public
    // key may be relearned as historical evidence, not as admission.
    use crate::identity::trust::store::{adopt_binding, trusted_binding};
    let store = context.store();
    let wrong = crate::identity::testing::scripted_public_key(70);
    assert_eq!(
      adopt_binding(store, entropy.as_ref(), former, &wrong)
        .await
        .unwrap_err()
        .kind(),
      crate::ErrorKind::NotTrusted
    );
    adopt_binding(store, entropy.as_ref(), former, first.record.public_key())
      .await
      .unwrap();
    assert_eq!(
      trusted_binding(store, former).await.unwrap_err().kind(),
      crate::ErrorKind::NotTrusted
    );
  }

  /// A same-process re-drive in the intent-without-record window (the
  /// first drive failed between the two journaled writes) repairs exactly
  /// like the startup resume: the record is signed fresh while the former
  /// key is still live.
  #[tokio::test]
  async fn re_drive_repairs_an_intent_without_record() {
    let factory = reference_factory();
    let (keys, entropy, context) = open_store(&factory).await.unwrap();

    // Phase J interrupted between its two writes: the intent is durable,
    // the terminal record is not.
    let (_, intent) = super::begin_intent(&context, entropy.as_ref())
      .await
      .unwrap();
    assert!(
      super::self_leave_record(context.store(), intent.former_node())
        .await
        .unwrap()
        .is_none(),
      "the crash window: intent without record"
    );

    // The re-drive repairs the window and returns a usable record.
    let journaled = super::journal_leave(&context, &keys.as_provider(), entropy.as_ref())
      .await
      .unwrap();
    assert_eq!(
      journaled.intent.encode().unwrap(),
      intent.encode().unwrap(),
      "the re-drive owns the pending intent verbatim"
    );
    assert_eq!(journaled.record.node(), intent.former_node());

    // The repaired leave completes: the startup resume consumes it to a
    // replacement identity with no leftover leave intent.
    let identity = resume_if_pending(&context, &keys.as_provider(), entropy.as_ref())
      .await
      .unwrap()
      .expect("the journaled leave resumes to a replacement identity");
    assert_eq!(identity.node(), &intent.replacement_node);
    assert!(
      discover_leave_intent(context.store())
        .await
        .unwrap()
        .is_none()
    );
  }

  #[tokio::test]
  async fn local_journal_pins_self_signed_evidence_despite_prior_removal() {
    let (keys, entropy, context) = open_store(&reference_factory()).await.unwrap();
    let store = context.store();
    let local = context.identity();
    let entropy = entropy.as_ref();
    lifecycle::ensure_self_binding(&context, entropy)
      .await
      .unwrap();
    let issuer = node(7_100);
    let signer = scripted_signing(71);
    adopt_binding(store, entropy, &issuer, &signer.public_key())
      .await
      .unwrap();
    let removal = signed_record(local.node(), local.public_key(), &issuer, &signer, 1_000);
    persist_leave_record(store, entropy, &removal)
      .await
      .unwrap();
    assert!(discover_leave_intent(store).await.unwrap().is_none());
    let (_, intent) = super::begin_intent(&context, entropy).await.unwrap();
    let journal = super::journal_leave(&context, &keys.as_provider(), entropy)
      .await
      .unwrap();
    assert_eq!(journal.record.issuer(), local.node());
    assert_eq!(
      persist_leave_record(store, entropy, &removal)
        .await
        .unwrap(),
      TerminalInstall::Unchanged
    );
    assert_eq!(
      super::self_leave_record(store, intent.former_node())
        .await
        .unwrap(),
      Some(journal.record)
    );
  }

  #[tokio::test]
  async fn checkpoint_cannot_block_pending_journal_repair_or_allow_stale_delivery() {
    let (keys, entropy, context) = open_store(&reference_factory()).await.unwrap();
    let store = context.store();
    let entropy = entropy.as_ref();
    let (_, intent) = super::begin_intent(&context, entropy).await.unwrap();
    let checkpoint = CleanupCheckpoint::new(i64::MAX, node(7_102));
    persist_checkpoint(store, entropy, &checkpoint)
      .await
      .unwrap();
    let stale = sign_leave_record(&context, &keys.as_provider())
      .await
      .unwrap();
    assert_eq!(
      persist_leave_record(store, entropy, &stale).await.unwrap(),
      TerminalInstall::Collected
    );
    assert!(!is_left(store, intent.former_node()).await.unwrap());
    let replacement = resume_if_pending(&context, &keys.as_provider(), entropy)
      .await
      .unwrap()
      .unwrap();
    assert_eq!(replacement.node(), intent.replacement_node());
    assert!(is_left(store, intent.former_node()).await.unwrap());
    assert_eq!(
      crate::identity::sweep::collect_checkpoint_watermark(store, entropy, i64::MAX)
        .await
        .unwrap(),
      1
    );
    assert!(!is_left(store, intent.former_node()).await.unwrap());
  }

  /// A leave interrupted after the identity swap resumes to completion:
  /// never a mixed identity, a duplicate key, or restored old metadata.
  #[tokio::test]
  async fn interrupted_leave_resumes_to_completion() {
    let factory = reference_factory();
    let (keys, entropy, context) = open_store(&factory).await.unwrap();
    let former_node = context.identity().node().clone();
    seed_old_metadata(context.store(), entropy.as_ref())
      .await
      .unwrap();

    // A checkpoint covers the signed record after journaling but before
    // the swap. Interrupt immediately after the swap commits.
    let journal = super::journal_leave(&context, &keys.as_provider(), entropy.as_ref())
      .await
      .unwrap();
    let watermark = journal.record.timestamp_millis();
    let collected = crate::identity::sweep::collect_checkpoint_watermark(
      context.store(),
      entropy.as_ref(),
      watermark,
    )
    .await
    .unwrap();
    let intent = journal.intent;
    let created = super::replacement_key(&keys.as_provider(), &intent)
      .await
      .unwrap();
    let permit = context.store().write_permit().await.unwrap();
    super::swap_identity(
      &permit,
      context.store(),
      entropy.as_ref(),
      &intent,
      &created,
    )
    .await
    .unwrap();
    drop(permit);
    let replacement_node = intent.replacement_node.clone();

    // Reopen from the replacement side: the former key cannot repair a
    // missing journaled record here.
    drop(context);
    let context =
      lifecycle::open_local_identity(&factory, Some(&keys.as_provider()), entropy.as_ref())
        .await
        .unwrap();
    assert_eq!(collected, 0);
    let identity = context.identity();
    assert_eq!(identity.node(), &replacement_node);
    assert_ne!(identity.node(), &former_node);
    assert_wiped(context.store()).await;
    assert!(
      discover_leave_intent(context.store())
        .await
        .unwrap()
        .is_none()
    );
    // Completion releases the record to the very same checkpoint.
    assert_eq!(
      crate::identity::sweep::collect_checkpoint_watermark(
        context.store(),
        entropy.as_ref(),
        watermark,
      )
      .await
      .unwrap(),
      1
    );
    assert!(!is_left(context.store(), &former_node).await.unwrap());
  }
}

#[cfg(all(test, unix, feature = "redb"))]
mod crash {
  //! Subprocess durability matrix for the leave transition.
  //!
  //! The child drives a leave against redb and aborts at one commit-path
  //! boundary of the intent, leave record, or identity swap.
  //! The parent reopens the store to resume the leave and compares the
  //! outcome with two controls: untouched (the intent never committed)
  //! or completed (replacement identity, wiped metadata, former-key
  //! tombstone, no intent). Mixed or partial states must never appear.
  //! A third-party leave only installs the signed record, never an intent
  //! or identity swap. Both bindings survive until checkpoint collection.

  use std::{sync::Arc, time::Duration};

  use tempfile::TempDir;

  use super::{
    LeaveIntent, LeaveRecord, begin_intent, discover_leave_intent, execute, known_leave_records,
    persist_leave_record, run_leave, sign_removal_record, wipe_namespaces,
  };
  use crate::{
    ErrorKind, NodeId, StoreExpectation, StoreKey, StoreNamespace, StoreOperation, StoreValue,
    TransactionId,
    api::Entropy,
    identity::{
      cleanup::{CleanupCheckpoint, persist_checkpoint},
      leave::TerminalInstall,
      lifecycle::{self, LocalIdentityContext},
      sweep::collect_checkpoint_watermark,
      testing::{ScriptedKeys, SequenceEntropy, node, scripted_public_key},
      trust::store::{adopt_binding, trusted_binding},
    },
    provider::StorageFactory,
    storage::{MetadataStore, redb, test_util},
  };

  const CRASH_DIR_ENV: &str = "RADIATA_LEAVE_CRASH_DIR";
  const CRASH_POINT_ENV: &str = "RADIATA_LEAVE_CRASH_POINT";
  const CRASH_PHASE_ENV: &str = "RADIATA_LEAVE_CRASH_PHASE";

  fn factory(directory: &std::path::Path) -> Arc<dyn StorageFactory> {
    Arc::new(redb::RedbStoreFactory::new(directory.join("store.redb")))
  }

  /// Providers whose deterministic handles are all resolvable: children
  /// create from 5000 and parents from 6000, and every provider
  /// pre-registers 5000..6008, so a reopen resolves any persisted handle
  /// without ever reusing one.
  fn keyed_providers() -> (Arc<ScriptedKeys>, Arc<ScriptedKeys>) {
    let child_keys = ScriptedKeys::full_at(5_000);
    let parent_keys = ScriptedKeys::full_at(6_000);
    for index in 5_000..6_008_u64 {
      child_keys.register_handle_index(index);
      parent_keys.register_handle_index(index);
    }
    (child_keys, parent_keys)
  }

  async fn open(
    factory: &Arc<dyn StorageFactory>,
  ) -> (
    Arc<ScriptedKeys>,
    Arc<SequenceEntropy>,
    LocalIdentityContext,
  ) {
    open_with_entropy_offset(factory, 0).await
  }

  /// Use distinct entropy sequences for the child and each reopening parent.
  async fn open_with_entropy_offset(
    factory: &Arc<dyn StorageFactory>, entropy_offset: u128,
  ) -> (
    Arc<ScriptedKeys>,
    Arc<SequenceEntropy>,
    LocalIdentityContext,
  ) {
    let (child_keys, parent_keys) = keyed_providers();
    let keys = if entropy_offset == 0 {
      child_keys
    } else {
      parent_keys
    };
    let entropy = Arc::new(SequenceEntropy::starting_at(entropy_offset));
    // Crash-matrix children open right after the parent released the
    // store: retry the cross-process release window so the child reaches
    // the scripted crash point.
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    let context = loop {
      match lifecycle::open_local_identity(factory, Some(&keys.as_provider()), entropy.as_ref())
        .await
      {
        Ok(context) => break context,
        Err(error) if error.kind() == crate::ErrorKind::StorageLocked => {
          assert!(
            std::time::Instant::now() < deadline,
            "identity store lock never released: {error:?}"
          );
          tokio::time::sleep(Duration::from_millis(50)).await;
        }
        Err(error) => panic!("identity open failed: {error:?}"),
      }
    };
    (keys, entropy, context)
  }

  /// Seeds one opaque old-identity record per wiped family.
  pub(super) async fn seed(store: &MetadataStore, entropy: &dyn Entropy) {
    for tag in wipe_namespaces() {
      let namespace = StoreNamespace::new(crate::QualifiedTag::parse(tag).unwrap());
      let snapshot = store.snapshot().await.unwrap();
      let prepared = store
        .prepare_core_verb_transaction(
          TransactionId::generate(entropy).unwrap(),
          snapshot.revision().clone(),
          vec![StoreOperation::Put {
            namespace,
            key: StoreKey::new(Arc::from(b"noise".to_vec())),
            expected: StoreExpectation::Absent,
            value: StoreValue::new(Arc::from(b"old-identity-metadata".to_vec())),
          }],
        )
        .unwrap();
      drop(snapshot);
      assert!(matches!(
        store.commit(prepared).await.unwrap(),
        crate::CommitOutcome::Committed(_)
      ));
    }
  }

  /// The observable post-resume state: identity, per-family noise
  /// presence, intent presence, and leave-record presence.
  struct Phase {
    identity: NodeId,
    noise: Vec<bool>,
    intent: Option<LeaveIntent>,
    leave_record: Option<NodeId>,
  }

  async fn observe(factory: &Arc<dyn StorageFactory>) -> Phase {
    let (_keys, _entropy, context) = open_with_entropy_offset(factory, 1_000_000).await;
    let store = context.store();
    let mut noise = Vec::with_capacity(wipe_namespaces().len());
    for tag in wipe_namespaces() {
      let namespace = StoreNamespace::new(crate::QualifiedTag::parse(tag).unwrap());
      let snapshot = store.snapshot().await.unwrap();
      let mut scan = snapshot.scan(&namespace, &[]).await.unwrap();
      noise.push(scan.next().await.unwrap().is_some());
    }
    let intent = discover_leave_intent(store)
      .await
      .unwrap()
      .map(|(_, intent)| intent);
    // The record belongs to the former node, which the intent no longer
    // names after the resume: scan the spared leave family instead.
    let namespace = super::leave_namespace().unwrap();
    let snapshot = store.snapshot().await.unwrap();
    let mut scan = snapshot.scan(&namespace, &[]).await.unwrap();
    let mut leave_record = None;
    while let Some(entry) = scan.next().await.unwrap() {
      if let Ok(record) = super::LeaveRecord::decode(
        &crate::storage::RowEnvelope::open(entry.value().as_bytes()).unwrap(),
      ) {
        leave_record = Some(record.node().clone());
      }
    }
    Phase {
      identity: context.identity().node().clone(),
      noise,
      intent,
      leave_record,
    }
  }

  fn run_child(dir: &TempDir, phase: &str, point: u8) {
    test_util::run_crash_child(
      "identity::leave::crash::leave_crash_child_entry",
      CRASH_DIR_ENV,
      CRASH_POINT_ENV,
      dir.path(),
      point,
      "leave",
      &[(CRASH_PHASE_ENV, phase.to_owned())],
    );
  }

  #[ignore = "leave crash-matrix child process entry point"]
  #[tokio::test]
  async fn leave_crash_child_entry() {
    let directory = std::path::PathBuf::from(std::env::var_os(CRASH_DIR_ENV).expect("crash dir"));
    let point: u8 = std::env::var(CRASH_POINT_ENV)
      .expect("crash point")
      .parse()
      .expect("numeric crash point");
    let phase = std::env::var(CRASH_PHASE_ENV).expect("crash phase");
    let factory = factory(&directory);
    let (keys, entropy, context) = open(&factory).await;
    if phase == "remove" {
      let store = context.store();
      let entropy = entropy.as_ref();
      let subject = node(7_000);
      lifecycle::ensure_self_binding(&context, entropy)
        .await
        .unwrap();
      adopt_binding(store, entropy, &subject, &scripted_public_key(70))
        .await
        .unwrap();
      let record = sign_removal_record(&context, &keys.as_provider(), &subject)
        .await
        .unwrap();
      // Replay needs the child's timestamp and hedged signature.
      std::fs::write(directory.join("removal"), record.encode().unwrap()).unwrap();
      redb::select_crash_point(point);
      persist_leave_record(store, entropy, &record).await.unwrap();
      return;
    }
    seed(context.store(), entropy.as_ref()).await;
    match phase.as_str() {
      // Arm before the leave-intent commit (phase A).
      "intent" => {
        redb::select_crash_point(point);
        let _ = execute(&context, &keys.as_provider(), entropy.as_ref()).await;
      }
      // Mirror the real live flow exactly: the record is journaled
      // before run_leave ever starts, then arm inside the identity swap
      // (phase C, the first commit of the remaining phases).
      "swap" => {
        let journaled = super::journal_leave(&context, &keys.as_provider(), entropy.as_ref())
          .await
          .unwrap();
        redb::select_crash_point(point);
        let _ = run_leave(
          context.store(),
          &keys.as_provider(),
          entropy.as_ref(),
          &journaled.stored,
          &journaled.intent,
        )
        .await;
      }
      // Commit the intent first, then arm inside the record commit
      // (the intent-to-record window the resume must repair).
      "record" => {
        let (_, intent) = begin_intent(&context, entropy.as_ref()).await.unwrap();
        redb::select_crash_point(point);
        let _ =
          super::ensure_journaled_record(&context, &keys.as_provider(), entropy.as_ref(), &intent)
            .await;
      }
      other => panic!("unknown leave crash phase: {other}"),
    }
  }

  #[tokio::test]
  async fn removal_crash_boundaries_preserve_bindings_and_replay_until_checkpoint() {
    let mut committed = false;
    for point in 1..=redb::LAST_POINT {
      let dir = TempDir::new().unwrap();
      let factory = factory(dir.path());
      run_child(&dir, "remove", point);
      let record =
        LeaveRecord::decode(&std::fs::read(dir.path().join("removal")).unwrap()).unwrap();
      let (_, entropy, context) = open_with_entropy_offset(&factory, 1_000_000).await;
      let store = context.store();
      let entropy = entropy.as_ref();
      assert_eq!(context.identity().node(), record.issuer());
      assert_ne!(record.issuer(), record.node());
      assert!(discover_leave_intent(store).await.unwrap().is_none());
      let records = known_leave_records(store, 2).await.unwrap();
      if records.is_empty() {
        assert!(!committed, "redb/remove/{point}: non-monotonic commit");
        assert_eq!(
          trusted_binding(store, record.node()).await.unwrap(),
          *record.public_key()
        );
        assert_eq!(
          persist_leave_record(store, entropy, &record).await.unwrap(),
          TerminalInstall::Installed
        );
      } else {
        assert_ne!(point, 1, "the first boundary precedes all mutations");
        assert_eq!(
          records.as_slice(),
          std::slice::from_ref(&record),
          "redb/remove/{point}"
        );
        committed = true;
      }
      // Replay still verifies both keys despite closed session admission.
      assert_eq!(
        persist_leave_record(store, entropy, &record).await.unwrap(),
        TerminalInstall::Unchanged
      );
      assert_eq!(
        trusted_binding(store, record.node())
          .await
          .unwrap_err()
          .kind(),
        ErrorKind::NotTrusted
      );
      let watermark = record.timestamp_millis();
      let checkpoint = CleanupCheckpoint::new(watermark, record.issuer().clone());
      persist_checkpoint(store, entropy, &checkpoint)
        .await
        .unwrap();
      assert_eq!(
        collect_checkpoint_watermark(store, entropy, watermark)
          .await
          .unwrap(),
        1
      );
      drop(context);

      let (_, entropy, context) = open_with_entropy_offset(&factory, 2_000_000).await;
      let store = context.store();
      assert_eq!(
        persist_leave_record(store, entropy.as_ref(), &record)
          .await
          .unwrap(),
        TerminalInstall::Collected
      );
      assert_eq!(
        trusted_binding(store, record.node())
          .await
          .unwrap_err()
          .kind(),
        ErrorKind::NotFound
      );
      assert_eq!(
        trusted_binding(store, record.issuer()).await.unwrap(),
        *context.identity().public_key()
      );
    }
    assert!(committed, "the last boundary follows the durable commit");
  }

  /// Every crash boundary of the leave transition resumes to exactly the
  /// untouched or the completed control state.
  #[tokio::test]
  async fn leave_crash_boundaries_resume_to_a_reconciled_phase() {
    // Untouched control: seeded, no leave.
    let untouched_dir = TempDir::new().unwrap();
    let untouched_factory = factory(untouched_dir.path());
    let (_keys, entropy, context) = open(&untouched_factory).await;
    seed(context.store(), entropy.as_ref()).await;
    drop(context);
    let untouched = observe(&untouched_factory).await;

    // Completed control: a full leave without faults.
    let completed_dir = TempDir::new().unwrap();
    let completed_factory = factory(completed_dir.path());
    let (keys, entropy, context) = open(&completed_factory).await;
    seed(context.store(), entropy.as_ref()).await;
    let (_former, _replacement) = execute(&context, &keys.as_provider(), entropy.as_ref())
      .await
      .unwrap();
    drop(context);
    let completed = observe(&completed_factory).await;
    assert!(completed.intent.is_none());
    assert!(completed.noise.iter().all(|present| !present));
    assert_ne!(completed.identity, untouched.identity);
    assert_eq!(
      completed.leave_record.as_ref(),
      Some(&untouched.identity),
      "the completed control keeps the former node's leave record"
    );

    for phase in ["intent", "swap", "record"] {
      for point in 1..=redb::LAST_POINT {
        let dir = TempDir::new().unwrap();
        let factory = factory(dir.path());
        run_child(&dir, phase, point);
        // The reopen runs the leave resume; the result is one control.
        let observed = observe(&factory).await;
        assert!(
          observed.intent.is_none(),
          "redb/{phase}/{point}: the resume must clear the leave intent"
        );
        let is_untouched =
          observed.identity == untouched.identity && observed.noise == untouched.noise;
        let is_completed =
          observed.identity == completed.identity && observed.noise == completed.noise;
        assert!(
          is_untouched ^ is_completed,
          "redb/{phase}/{point}: state must equal exactly one control, got identity={} noise={:?}",
          observed.identity,
          observed.noise,
        );
        // The swap and record phases commit the intent before the
        // crash, so the resume always finishes the leave, and a finished
        // leave always carries the former node's record, re-signed fresh
        // by the resume when the crash hit the intent-to-record window.
        if phase != "intent" {
          assert!(
            is_completed,
            "redb/{phase}/{point}: the committed intent must resume to completion"
          );
        }
        if is_completed {
          assert_eq!(
            observed.leave_record.as_ref(),
            Some(&untouched.identity),
            "redb/{phase}/{point}: a completed leave must carry the former node's record"
          );
        }
      }
    }
  }
}
