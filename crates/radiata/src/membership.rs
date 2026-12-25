//! Owner-marked node descriptors (session-trust boundary).
//!
//! A [`NodeDescriptor`] is the node-owned revision record: it carries the
//! owning node's `NodeId` marking, its endpoint candidates, a strictly
//! increasing revision, and its capability labels. Entries are trusted
//! through the authenticated session that delivered them, so they carry
//! no per-entry signatures. Core accepts an update only at a strictly
//! higher revision; stale and repeated revisions cannot replace the
//! current record. Departure is not expressed here: a leaving node is
//! recorded by its signed leave and cleanup tombstones.
//!
//! The two write paths heal, the read path refuses. An undecodable stored
//! descriptor is non-evidence for [`store::store_descriptor`] and
//! [`store::apply_descriptor_batch`]: the verified incoming descriptor
//! installs over it through the normal exact-CAS Put.
//! [`store::read_descriptor`] reports it as an error, because the
//! register's content is genuinely unknown there. The accepted residual of
//! healing: a corrupt descriptor row is replaced by the verified incoming
//! descriptor, so a row written by a newer record version this binary
//! cannot read is discarded.

use std::time::SystemTime;

use minicbor::{Decode, Encode, bytes::ByteVec};

use crate::{
  Digest, Endpoint, Error, LabelKey, LabelSet, LabelValue, NodeId, PageCursor, PublicKey, Result,
  StoreNamespace, TaskOutput,
  identity::signature::body_digest,
  protocol::{CONTROL_CBOR_LIMITS, encode_canonical},
  storage::families,
  task::output::{decode, decode_field, encode},
  view::page_view,
};

/// The durable schema, namespace, and key of one node descriptor record.
pub(crate) const NODE_DESCRIPTOR_SCHEMA: &str = "radiata.woooo.tech/schemas/v1/node-descriptor";
/// Owner-revision-marked node descriptor per node.
pub(crate) const NODE_DESCRIPTOR_NAMESPACE: &str = "radiata.woooo.tech/metadata/v1/node-descriptor";

crate::task::declare_core_tasks! {
  PATCH_NODE_METADATA, TASK_PATCH_NODE_METADATA_TAG, "radiata.woooo.tech/tasks/patch-node-metadata", Local, false, Once, None;
}

/// The connectivity of one member as observed locally.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum ConnectivityStatus {
  /// No observation yet.
  Unknown,
  /// Has candidate endpoints but no authenticated session.
  Reachable,
  /// Has an authenticated session.
  Connected,
}

/// One public member observation: the exact owner-marked descriptor plus the
/// local connectivity view.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MemberView {
  node_id: NodeId,
  public_key: PublicKey,
  owner_revision: u64,
  digest: Digest,
  connectivity: ConnectivityStatus,
  status: MemberStatus,
  endpoints: Vec<Endpoint>,
  labels: LabelSet,
}

/// The node's membership-removal state as observed from the local
/// terminal records. A signed leave or cleanup record marks a member as
/// removed from the cluster even though its descriptor remains stored as
/// verification evidence, so the status is the authoritative liveness
/// signal.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum MemberStatus {
  /// No terminal removal record exists for the node.
  Active,
  /// The node owns a signed leave record.
  Left,
  /// An issuer-signed cleanup record removes the node.
  Cleaned,
}

impl MemberView {
  pub fn node_id(&self) -> &NodeId {
    &self.node_id
  }

  pub fn public_key(&self) -> &PublicKey {
    &self.public_key
  }

  pub fn owner_revision(&self) -> u64 {
    self.owner_revision
  }

  pub fn digest(&self) -> &Digest {
    &self.digest
  }

  pub fn connectivity(&self) -> ConnectivityStatus {
    self.connectivity
  }

  pub fn endpoints(&self) -> &[Endpoint] {
    &self.endpoints
  }

  /// The member's node-owned capability labels.
  pub fn labels(&self) -> &LabelSet {
    &self.labels
  }

  /// The node's membership-removal state. Left and cleaned members keep
  /// their descriptor as verification evidence; their record removes
  /// them from the cluster, so count only [`MemberStatus::Active`] entries
  /// when computing live membership from a member page.
  pub fn status(&self) -> MemberStatus {
    self.status
  }

  pub(crate) fn new(
    node_id: NodeId, public_key: PublicKey, owner_revision: u64, digest: Digest,
    connectivity: ConnectivityStatus, endpoints: Vec<Endpoint>, labels: LabelSet,
  ) -> Self {
    Self {
      node_id,
      public_key,
      owner_revision,
      digest,
      connectivity,
      status: MemberStatus::Active,
      endpoints,
      labels,
    }
  }

  /// Annotates the view with the node's removal state; the observation
  /// layer derives it from the terminal-record stores.
  pub(crate) fn with_status(mut self, status: MemberStatus) -> Self {
    self.status = status;
    self
  }
}

/// The caller-built patch behind the `UpdateNodeMetadata` command: the
/// owning node's bounded edits to its own descriptor, applied at a strictly
/// higher revision.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct NodeMetadataPatch {
  add_endpoints: Vec<Endpoint>,
  remove_endpoints: Vec<Endpoint>,
  set_labels: Vec<(LabelKey, LabelValue)>,
  remove_labels: Vec<LabelKey>,
}

/// The validated edits carried by one [`NodeMetadataPatch`].
pub(crate) struct PatchParts {
  pub(crate) add_endpoints: Vec<Endpoint>,
  pub(crate) remove_endpoints: Vec<Endpoint>,
  pub(crate) set_labels: Vec<(LabelKey, LabelValue)>,
  pub(crate) remove_labels: Vec<LabelKey>,
}

impl NodeMetadataPatch {
  pub fn new() -> Self {
    Self::default()
  }

  /// Adds one endpoint candidate. Duplicates within one patch are
  /// rejected.
  pub fn add_endpoint(mut self, endpoint: Endpoint) -> Result<Self> {
    if self.add_endpoints.contains(&endpoint) {
      return Err(Error::conflict("node metadata endpoint"));
    }
    self.add_endpoints.push(endpoint);
    Ok(self)
  }

  /// Removes one endpoint candidate; removing an unknown endpoint fails.
  /// Removals apply to the record as it exists after the additions.
  pub fn remove_endpoint(mut self, endpoint: Endpoint) -> Result<Self> {
    self.remove_endpoints.push(endpoint);
    Ok(self)
  }

  /// Sets one capability label. Setting the same key twice in one patch
  /// is rejected.
  pub fn set_capability(mut self, key: LabelKey, value: LabelValue) -> Result<Self> {
    if self.set_labels.iter().any(|(existing, _)| existing == &key) {
      return Err(Error::conflict("node metadata label"));
    }
    self.set_labels.push((key, value));
    Ok(self)
  }

  /// Removes one capability label; removing an unknown key fails at
  /// apply time against the current record.
  pub fn remove_capability(mut self, key: LabelKey) -> Result<Self> {
    self.remove_labels.push(key);
    Ok(self)
  }

  pub(crate) fn into_parts(self) -> PatchParts {
    PatchParts {
      add_endpoints: self.add_endpoints,
      remove_endpoints: self.remove_endpoints,
      set_labels: self.set_labels,
      remove_labels: self.remove_labels,
    }
  }
}

page_view!(
  /// One bounded page of member observations.
  MemberPage,
  MemberView
);

/// One public topology edge: a directed session between two members.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TopologyEdgeView {
  source: NodeId,
  destination: NodeId,
  connected: bool,
  observed_at: SystemTime,
}

impl TopologyEdgeView {
  pub fn source(&self) -> &NodeId {
    &self.source
  }

  pub fn destination(&self) -> &NodeId {
    &self.destination
  }

  pub fn connected(&self) -> bool {
    self.connected
  }

  pub fn observed_at(&self) -> SystemTime {
    self.observed_at
  }

  pub(crate) fn new(
    source: NodeId, destination: NodeId, connected: bool, observed_at: SystemTime,
  ) -> Self {
    Self {
      source,
      destination,
      connected,
      observed_at,
    }
  }
}

page_view!(
  /// One bounded page of topology edges.
  TopologyPage,
  TopologyEdgeView
);

/// The node-metadata result: the owner-marked descriptor observation.
pub(crate) fn encode_member(view: &MemberView) -> Result<TaskOutput> {
  encode(&MemberViewWire {
    node_id: view.node_id().as_str().to_owned(),
    public_key: crate::identity::value::encode_tagged_bytes(
      view.public_key().algorithm(),
      view.public_key().as_bytes(),
    ),
    owner_revision: view.owner_revision(),
    digest: view.digest().as_bytes().to_vec(),
    connectivity: connectivity_code(view.connectivity()),
    status: member_status_code(view.status()),
    endpoints: view
      .endpoints()
      .iter()
      .map(|endpoint| endpoint.as_str().to_owned())
      .collect(),
    labels: label_entries(view.labels()),
  })
}

pub(crate) fn decode_member(bytes: &[u8]) -> Result<MemberView> {
  let wire: MemberViewWire = decode(bytes)?;
  let endpoints = wire
    .endpoints
    .iter()
    .map(|endpoint| decode_field(Endpoint::parse(endpoint)))
    .collect::<Result<Vec<_>>>()?;
  let view = MemberView::new(
    decode_field(NodeId::parse(&wire.node_id))?,
    decode_field(public_key(&wire.public_key))?,
    wire.owner_revision,
    decode_field(digest(&wire.digest))?,
    connectivity(wire.connectivity)?,
    endpoints,
    labels(wire.labels)?,
  );
  Ok(view.with_status(member_status_from_code(wire.status)?))
}

#[derive(Decode, Encode)]
#[cbor(array)]
struct LabelWire {
  #[n(0)]
  key: String,
  #[n(1)]
  value: String,
}

#[derive(Decode, Encode)]
#[cbor(array)]
struct MemberViewWire {
  #[n(0)]
  node_id: String,
  #[n(1)]
  #[cbor(with = "minicbor::bytes")]
  public_key: Vec<u8>,
  #[n(2)]
  owner_revision: u64,
  #[n(3)]
  #[cbor(with = "minicbor::bytes")]
  digest: Vec<u8>,
  #[n(4)]
  connectivity: u8,
  #[n(5)]
  status: u8,
  #[n(6)]
  endpoints: Vec<String>,
  #[n(7)]
  labels: Vec<LabelWire>,
}

fn label_entries(labels: &LabelSet) -> Vec<LabelWire> {
  labels
    .entries()
    .map(|(key, value)| LabelWire {
      key: key.as_str().to_owned(),
      value: value.as_str().to_owned(),
    })
    .collect()
}

fn labels(entries: Vec<LabelWire>) -> Result<LabelSet> {
  let mut labels = LabelSet::new();
  for entry in entries {
    labels = decode_field(labels.insert(
      decode_field(LabelKey::parse(&entry.key))?,
      decode_field(LabelValue::parse(&entry.value))?,
    ))?;
  }
  Ok(labels)
}

fn digest(bytes: &[u8]) -> Result<Digest> {
  let bytes: [u8; 32] = bytes
    .try_into()
    .map_err(|_| Error::internal(crate::task::output::DECODE_FAILURE))?;
  Ok(Digest::from_bytes(bytes))
}

fn public_key(bytes: &[u8]) -> Result<PublicKey> {
  crate::identity::value::decode_public_key(bytes)
    .map_err(|_| Error::internal(crate::task::output::DECODE_FAILURE))
}

/// The connectivity codes: the wire is the closed set's index, so a
/// value outside it is a payload drift.
const CONNECTIVITY_UNKNOWN: u8 = 0;
const CONNECTIVITY_REACHABLE: u8 = 1;
const CONNECTIVITY_CONNECTED: u8 = 2;

fn connectivity_code(status: ConnectivityStatus) -> u8 {
  match status {
    ConnectivityStatus::Unknown => CONNECTIVITY_UNKNOWN,
    ConnectivityStatus::Reachable => CONNECTIVITY_REACHABLE,
    ConnectivityStatus::Connected => CONNECTIVITY_CONNECTED,
  }
}

fn connectivity(code: u8) -> Result<ConnectivityStatus> {
  match code {
    CONNECTIVITY_UNKNOWN => Ok(ConnectivityStatus::Unknown),
    CONNECTIVITY_REACHABLE => Ok(ConnectivityStatus::Reachable),
    CONNECTIVITY_CONNECTED => Ok(ConnectivityStatus::Connected),
    _ => Err(Error::internal(crate::task::output::DECODE_FAILURE)),
  }
}

/// The member-status codes: the wire is the closed set's index, so a
/// value outside it is a payload drift.
const MEMBER_ACTIVE: u8 = 0;
const MEMBER_LEFT: u8 = 1;
const MEMBER_CLEANED: u8 = 2;

fn member_status_code(status: MemberStatus) -> u8 {
  match status {
    MemberStatus::Active => MEMBER_ACTIVE,
    MemberStatus::Left => MEMBER_LEFT,
    MemberStatus::Cleaned => MEMBER_CLEANED,
  }
}

fn member_status_from_code(code: u8) -> Result<MemberStatus> {
  match code {
    MEMBER_ACTIVE => Ok(MemberStatus::Active),
    MEMBER_LEFT => Ok(MemberStatus::Left),
    MEMBER_CLEANED => Ok(MemberStatus::Cleaned),
    _ => Err(Error::internal(crate::task::output::DECODE_FAILURE)),
  }
}

/// A member's owner-revision descriptor changed: a local
/// update or a converged sync install. Transient: subscribers re-read the
/// member views for the current state.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MemberChanged {
  node_id: NodeId,
}

impl MemberChanged {
  pub fn node_id(&self) -> &NodeId {
    &self.node_id
  }

  pub(crate) const fn new(node_id: NodeId) -> Self {
    Self { node_id }
  }
}

impl crate::operation::private::Sealed for MemberChanged {}

impl crate::operation::Event for MemberChanged {}

pub(crate) const FAMILIES: &[families::MetadataFamily] = &[families::MetadataFamily::new(
  families::MetadataDomain::Node,
  NODE_DESCRIPTOR_NAMESPACE,
  families::default_policy(
    families::FamilyContest::MonotoneMax,
    families::FamilyCleanup::LeaveWipe,
  ),
)];

/// The descriptor family's store namespace: the single constructor for
/// every reader inside and outside the module (the families registry
/// applies the metadata-category invariant here).
pub(crate) fn descriptor_namespace() -> Result<StoreNamespace> {
  families::namespace(NODE_DESCRIPTOR_NAMESPACE)
}

/// One owner-marked node descriptor.
///
/// The record carries the owning node's capability labels (record
/// version 2); version 1 records omit labels and decode to an empty label
/// set.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct NodeDescriptor {
  node: NodeId,
  public_key: PublicKey,
  endpoints: Vec<Endpoint>,
  labels: LabelSet,
  revision: u64,
  version: u16,
}

#[derive(Encode, Decode)]
#[cbor(array)]
struct DescriptorWire {
  #[n(0)]
  schema: String,
  #[n(1)]
  record_version: u16,
  #[n(2)]
  node: String,
  #[n(3)]
  public_key: ByteVec,
  #[n(4)]
  endpoints: Vec<String>,
  #[n(5)]
  revision: u64,
  #[n(6)]
  version: u16,
  /// Canonical capability labels: key/value pairs sorted by key text,
  /// unique keys. Present from record version 2 on; version 1 records
  /// end at `version` and always decode to an empty label set.
  #[n(7)]
  labels: Vec<(String, String)>,
}

impl NodeDescriptor {
  pub(crate) fn new(
    node: NodeId, public_key: PublicKey, endpoints: Vec<Endpoint>, revision: u64, version: u16,
  ) -> Self {
    Self {
      node,
      public_key,
      endpoints,
      labels: LabelSet::new(),
      revision,
      version,
    }
  }

  /// Replaces this descriptor's capability labels (the owner-only label
  /// mutation path behind `UpdateNodeMetadata`).
  pub(crate) fn with_labels(mut self, labels: LabelSet) -> Self {
    self.labels = labels;
    self
  }

  pub(crate) const fn node(&self) -> &NodeId {
    &self.node
  }

  pub(crate) const fn revision(&self) -> u64 {
    self.revision
  }

  pub(crate) fn public_key(&self) -> &PublicKey {
    &self.public_key
  }

  pub(crate) fn endpoints(&self) -> &[Endpoint] {
    &self.endpoints
  }

  pub(crate) const fn labels(&self) -> &LabelSet {
    &self.labels
  }

  pub(crate) fn encode(&self) -> Result<Vec<u8>> {
    encode_canonical(&self.wire(), CONTROL_CBOR_LIMITS)
  }

  fn wire(&self) -> DescriptorWire {
    DescriptorWire {
      schema: NODE_DESCRIPTOR_SCHEMA.to_owned(),
      // Version 2 records carry capability labels; version 1 records omit
      // labels and decode to an empty label set.
      record_version: 2,
      node: self.node.as_str().to_owned(),
      public_key: ByteVec::from(crate::identity::value::encode_tagged_bytes(
        self.public_key.algorithm(),
        self.public_key.as_bytes(),
      )),
      endpoints: self
        .endpoints
        .iter()
        .map(|endpoint| endpoint.as_str().to_owned())
        .collect(),
      labels: self
        .labels
        .entries()
        .map(|(key, value)| (key.as_str().to_owned(), value.as_str().to_owned()))
        .collect(),
      revision: self.revision,
      version: self.version,
    }
  }
}

/// A record-version-1 descriptor wire shape with no capability-label map.
#[derive(Encode, Decode)]
#[cbor(array)]
struct PreviousDescriptorWire {
  #[n(0)]
  schema: String,
  #[n(1)]
  record_version: u16,
  #[n(2)]
  node: String,
  #[n(3)]
  public_key: ByteVec,
  #[n(4)]
  endpoints: Vec<String>,
  #[n(5)]
  revision: u64,
  #[n(6)]
  version: u16,
}

/// The digest of one descriptor's canonical encoding, for public views.
pub(crate) fn node_descriptor_digest(descriptor: &NodeDescriptor) -> Result<Digest> {
  Ok(body_digest(&descriptor.encode()?))
}

/// Applies one owner-only metadata patch to a descriptor and returns the
/// descriptor at the next revision (owner records): endpoint adds
/// must be new, endpoint removals must exist, label set/insert flows
/// through the label namespace rules, and label removals must exist.
/// Single-sourced here, next to the descriptor type it mutates, so every
/// writer (sync, recovery) merges with the same rules.
///
/// Endpoint edits are advisory until a listener publishes them: the
/// membership maintenance rewrite (`ensure_local_descriptor`) keeps the
/// descriptor's endpoint set equal to the bound listeners' published
/// endpoints, so an endpoint added here without a bound listener is
/// rolled back by that rewrite, and an endpoint removed here while its
/// listener stays bound is restored. Labels have no such interplay: the
/// rewrite always carries the labels this patch installed.
pub(crate) fn apply_metadata_patch(
  descriptor: &NodeDescriptor, patch: NodeMetadataPatch,
) -> Result<NodeDescriptor> {
  let parts = patch.into_parts();
  let mut endpoints: Vec<Endpoint> = descriptor.endpoints().to_vec();
  for endpoint in parts.add_endpoints {
    if endpoints.contains(&endpoint) {
      return Err(Error::conflict("node metadata endpoint"));
    }
    endpoints.push(endpoint);
  }
  for endpoint in parts.remove_endpoints {
    let Some(position) = endpoints
      .iter()
      .position(|candidate| *candidate == endpoint)
    else {
      return Err(Error::not_found("node metadata endpoint"));
    };
    endpoints.remove(position);
  }
  let mut labels = descriptor.labels().clone();
  for (key, value) in parts.set_labels {
    // "set" is an upsert: replacing an existing key's value is the
    // ordinary owner-revision edit, not a conflict.
    labels.remove(&key);
    labels = labels.insert(key, value)?;
  }
  for key in parts.remove_labels {
    if !labels.contains_key(&key) {
      return Err(Error::not_found("node metadata label"));
    }
    labels.remove(&key);
  }
  Ok(
    NodeDescriptor::new(
      descriptor.node().clone(),
      descriptor.public_key().clone(),
      endpoints,
      descriptor.revision().saturating_add(1),
      1,
    )
    .with_labels(labels),
  )
}

/// The single terminal-record -> member-status rule: a cleaned node's
/// tombstone wins over a leave, and anything else is active. The view
/// mapper and the recovery plane's departed exclusions both flow
/// through here so the precedence cannot drift.
pub(crate) fn member_status(cleaned: bool, left: bool) -> MemberStatus {
  if cleaned {
    MemberStatus::Cleaned
  } else if left {
    MemberStatus::Left
  } else {
    MemberStatus::Active
  }
}

/// The single session-table -> connectivity rule for member views: an
/// authenticated session is `Connected`, and every other observed
/// member is at least `Reachable`. The exact lookup and the paged
/// population read both flow through here so the decision cannot drift.
pub(crate) fn member_connectivity(connected: bool) -> ConnectivityStatus {
  if connected {
    ConnectivityStatus::Connected
  } else {
    ConnectivityStatus::Reachable
  }
}

/// The single descriptor -> public member view mapper: annotates the
/// owner-revision descriptor with the session-table connectivity decision.
/// Every public member view (exact lookup, paged population read, and
/// routed candidate reads) flows through here so the view shape cannot
/// drift between them.
pub(crate) fn member_view(
  descriptor: &NodeDescriptor, status: ConnectivityStatus,
) -> Result<MemberView> {
  Ok(MemberView::new(
    descriptor.node().clone(),
    descriptor.public_key().clone(),
    descriptor.revision(),
    node_descriptor_digest(descriptor)?,
    status,
    descriptor.endpoints().to_vec(),
    descriptor.labels().clone(),
  ))
}

/// The bounded descriptor observation store.
pub(crate) mod degree;
pub(crate) mod lane;
pub(crate) mod page;
pub(crate) mod recovery;
pub(crate) mod sync;
pub(crate) mod tombstone;

pub(crate) mod store {
  use std::{collections::HashMap, sync::Arc};

  use super::{NODE_DESCRIPTOR_NAMESPACE, NodeDescriptor, page};
  use crate::{
    CommitOutcome, Endpoint, Error, LabelSet, NodeId, PublicKey, Result, StoreKey, StoreOperation,
    StoreValue, TransactionId,
    api::Entropy,
    identity::records::identity_binding_key,
    provider::{commit_verdict, snapshot_expectation},
    storage::{MetadataStore, RowEnvelope, RowVersion, incumbent},
  };

  fn descriptor_key(node: &NodeId) -> StoreKey {
    StoreKey::new(Arc::from(node.as_str().as_bytes().to_vec()))
  }

  /// Reads the current descriptor for one node, if any, over the running
  /// node's metadata store.
  pub(crate) async fn read_descriptor(
    store: &MetadataStore, node: &NodeId,
  ) -> Result<Option<NodeDescriptor>> {
    let namespace = super::descriptor_namespace()?;
    let key = descriptor_key(node);
    let value = store.snapshot().await?.get(&namespace, &key).await?;
    let Some(value) = value else {
      return Ok(None);
    };
    Ok(Some(page::decode_stored_row(value.as_bytes())?))
  }

  /// Reads one stored descriptor row as an optional incumbent for a
  /// write. An undecodable row is non-evidence, so it reads as absent and
  /// the verified incoming descriptor installs over it through the normal
  /// exact-CAS Put (the expectation is the corrupt value's digest, so a
  /// concurrent change conflicts and the retry re-decodes). Both write
  /// paths resolve their incumbent here, so they cannot disagree about a
  /// corrupt row, and the consequence warning lives here once.
  fn decode_stored_descriptor(value: &StoreValue, node: &NodeId) -> Option<NodeDescriptor> {
    // `decode_stored_row` is total on success, so `None` means exactly
    // one thing: the stored row did not decode.
    let descriptor =
      incumbent::decode_or_absent(value.as_bytes(), page::decode_stored_row, node.as_str());
    if descriptor.is_none() {
      tracing::warn!(
        node = %node,
        "stored node descriptor is undecodable; the incoming descriptor will replace it, so a row written by a newer record version is discarded"
      );
    }
    descriptor
  }

  /// Stores one descriptor over the running node's metadata store. A
  /// record is replaced only by a strictly higher revision; the first
  /// record starts at revision 1. Same-revision and stale (lower)
  /// revisions are rejected. A skipped intermediate revision replaces the
  /// record, so anti-entropy heals a lost delivery; this includes a first
  /// install at a higher revision for a node whose trusted binding already
  /// exists (the member updated its labels before its first descriptor
  /// page arrived here).
  ///
  /// A stored row this binary cannot decode is non-evidence, exactly as
  /// it is for the page batch: the verified incoming descriptor installs
  /// over it, so a register whose stored bytes this binary cannot read
  /// stays writable. The overwrite stays atomic: the CAS expectation is the
  /// raw stored value's digest.
  pub(crate) async fn store_descriptor(
    store: &MetadataStore, entropy: &dyn Entropy, descriptor: &NodeDescriptor,
  ) -> Result<()> {
    let _permit = store.write_permit().await;
    let namespace = super::descriptor_namespace()?;
    let key = descriptor_key(descriptor.node());
    let snapshot = store.snapshot().await?;
    let existing = snapshot
      .get(&namespace, &key)
      .await?
      .as_ref()
      .and_then(|value| decode_stored_descriptor(value, descriptor.node()));
    // The adopted-binding probe only matters for a skipped-revision
    // first install (see `descriptor_skip_reason`).
    let adopted = if existing.is_none() && descriptor.revision() > 1 {
      let (binding_namespace, binding_key) = identity_binding_key(descriptor.node())?;
      snapshot
        .get(&binding_namespace, &binding_key)
        .await?
        .is_some()
    } else {
      false
    };
    if let Some(reason) = descriptor_skip_reason(existing.as_ref(), descriptor, adopted) {
      return Err(Error::conflict(reason));
    }
    // One snapshot view for both the per-key expectation and the CAS
    // revision, so a concurrent writer cannot make them disagree.
    let expected = snapshot_expectation(snapshot.as_ref(), &namespace, &key).await?;
    // The persisted body is the row envelope: the record bytes ride as
    // the payload element with the descriptor's own label vocabulary
    // beside them. The envelope version is the descriptor's own record
    // revision (the family's monotone-max ordering element), so a
    // converged descriptor row is byte-identical on every replica.
    let value = RowEnvelope::seal_versioned(
      &namespace,
      &key,
      RowVersion::record_revision(descriptor.revision()),
      descriptor.labels(),
      Arc::from(descriptor.encode()?),
    )?;
    let transaction = store.prepare_core_verb_transaction(
      TransactionId::generate(entropy)?,
      snapshot.revision().clone(),
      vec![StoreOperation::Put {
        namespace,
        key,
        expected,
        value,
      }],
    )?;
    // A discarded commit outcome would silently drop the descriptor: a
    // Conflict (the register moved under the CAS) or an Aborted commit
    // (definitively not applied) must surface so the anti-entropy page
    // applies on a later tick.
    commit_verdict(store.commit(transaction).await?, "node descriptor revision")?;
    // The committed descriptor belongs in some peer's diff: the write
    // epoch turns it into a next-tick push.
    store.note_local_write_tag(NODE_DESCRIPTOR_NAMESPACE);
    Ok(())
  }

  /// Why a page apply skips one descriptor. The reason strings are the
  /// single-record conflict contexts, so both apply paths report
  /// identical refusals: the single-record path maps `Some` to its typed
  /// conflict, the page batch maps it to a skip: the rules live here and
  /// only here.
  ///
  /// - an equal or higher stored revision wins (the register accepts only a
  ///   strictly greater revision, so skipped revisions heal);
  /// - the descriptor register starts at revision 1: a zero-revision descriptor
  ///   is never a legal first install, not even for a node whose binding is
  ///   already adopted;
  /// - a first install at a revision above 1 is only healable when the node is
  ///   already trusted (its adopted binding exists): the page arrived over an
  ///   authenticated session from a trusted member, so the skipped revisions
  ///   are lost deliveries, never fabrications.
  fn descriptor_skip_reason(
    existing: Option<&NodeDescriptor>, descriptor: &NodeDescriptor, adopted_binding: bool,
  ) -> Option<&'static str> {
    if let Some(existing) = existing {
      if descriptor.revision() <= existing.revision() {
        return Some("node descriptor revision");
      }
    } else if descriptor.revision() == 0 || (descriptor.revision() > 1 && !adopted_binding) {
      return Some("node descriptor revision");
    }
    None
  }

  /// The unified ensure path for this node's own descriptor: reads the
  /// register once, decides the endpoint rewrite (an empty candidate set
  /// never downgrades published endpoints and never bumps the revision;
  /// an unchanged set is a no-op; a change rewrites at the next revision
  /// carrying the descriptor's existing capability labels), stores
  /// through [`store_descriptor`], and recovers the raced writer's
  /// conflict in one place. The single owner of the ensure semantics: the
  /// maintenance tick, the listener transition, and the read views' lazy
  /// publication all drive their rewrites through here, so the
  /// endpoint-set rules and the race classification cannot drift from
  /// the register they act on. Returns whether the member set genuinely
  /// changed (a first install or an endpoint-set move): the caller fires
  /// the paired member-set notification so a watcher that subscribes
  /// before acting never misses the bump.
  pub(crate) async fn ensure_local_descriptor(
    store: &MetadataStore, entropy: &dyn Entropy, node: &NodeId, public_key: &PublicKey,
    endpoints: Vec<Endpoint>,
  ) -> Result<bool> {
    let existing = read_descriptor(store, node).await?;
    let changed = match &existing {
      Some(current) => {
        let same_endpoints = current.endpoints().len() == endpoints.len()
          && current
            .endpoints()
            .iter()
            .zip(&endpoints)
            .all(|(left, right)| left == right);
        if same_endpoints {
          false
        } else if endpoints.is_empty() {
          // An empty candidate set never downgrades published endpoints:
          // the startup tick fires before any listener exists and must not
          // bump the revision (descriptor endpoint stability).
          return Ok(false);
        } else {
          true
        }
      }
      None => true,
    };
    if !changed {
      return Ok(false);
    }
    let descriptor_revision = existing
      .as_ref()
      .map_or(1, |current| current.revision().saturating_add(1));
    // The endpoint rewrite carries the descriptor's existing capability
    // labels: labels mutate only through the owner patch path
    // ([`crate::membership::apply_metadata_patch`], which preserves them),
    // so an endpoint-set rewrite must not clear them. A rewrite that
    // dropped labels would publish an empty set at a higher revision and
    // propagate the loss to every peer.
    //
    // Endpoint-set semantics: the bound listeners' published endpoints
    // are the descriptor's endpoint truth. An endpoint patched in without
    // a bound listener is advisory and this rewrite rolls it back on the
    // next maintenance tick: from `(existing, published)` alone there is
    // no way to distinguish an owner-added unlistened endpoint from one
    // whose listener stopped, and resurrecting stopped listeners would
    // break the unpublish contract of `stop_listener`.
    let labels = existing
      .as_ref()
      .map_or_else(LabelSet::new, |current| current.labels().clone());
    let descriptor = NodeDescriptor::new(
      node.clone(),
      public_key.clone(),
      endpoints,
      descriptor_revision,
      1,
    )
    .with_labels(labels);
    if let Err(error) = store_descriptor(store, entropy, &descriptor).await {
      // A concurrent caller may have installed the same descriptor between
      // the read and the commit (every public operation ensures the local
      // descriptor first). The ensure is idempotent: the conflict is
      // acceptable only when the descriptor now exists at revision >= ours
      // for this exact node and key: another writer won the race, and the
      // next maintenance tick rewrites the endpoint set.
      let Some(current) = read_descriptor(store, node).await? else {
        return Err(error);
      };
      if current.revision() < descriptor_revision {
        return Err(error);
      }
      // The paired notification belongs to this call's own write only: the
      // stored record must be exactly the descriptor attempted here. A
      // concurrent writer's different record (endpoint set, labels, or a
      // higher revision from another flow) already fired its own
      // notification, so notifying from the losing call would bump the
      // member revision twice for one install. An identical record written
      // concurrently is indistinguishable from this call's own landed write,
      // and its content is exactly what this call wanted, so that bump
      // stands.
      if current != descriptor {
        return Ok(false);
      }
    }
    Ok(true)
  }

  /// The same-key page-order contest over one descriptor batch: per
  /// node, only a strictly greater revision displaces the incumbent and
  /// the first among equals stays: the exact ordering the single-record
  /// apply produces. Single-sourced here so the
  /// register's page batch and the reconcile plane's row apply cannot
  /// drift apart. Returns the winner positions in first-seen order and
  /// the loser positions in decision order (an arriving stale-or-equal
  /// row refuses at arrival; a displaced incumbent refuses when
  /// displaced).
  pub(crate) fn contest_descriptors(descriptors: &[&NodeDescriptor]) -> (Vec<usize>, Vec<usize>) {
    let mut winners: Vec<usize> = Vec::with_capacity(descriptors.len());
    let mut losers = Vec::new();
    let mut index_by_node: HashMap<&str, usize> = HashMap::with_capacity(descriptors.len());
    for (position, descriptor) in descriptors.iter().enumerate() {
      match index_by_node.get(descriptor.node().as_str()) {
        Some(&index) if descriptors[winners[index]].revision() >= descriptor.revision() => {
          losers.push(position);
        }
        Some(&index) => {
          losers.push(winners[index]);
          winners[index] = position;
        }
        None => {
          index_by_node.insert(descriptor.node().as_str(), winners.len());
          winners.push(position);
        }
      }
    }
    (winners, losers)
  }

  /// Applies one received descriptor page as ONE durable transaction: the
  /// per-descriptor decisions mirror [`store_descriptor`] exactly
  /// (older revisions, illegal first revisions, and
  /// unadopted skipped-revision installs skip; everything else
  /// installs), and the page costs one permit hold, one snapshot, and one
  /// fsync-bound commit. At join fan-out a leaf applies hundreds of
  /// descriptors, so per-row commits through the single-commit state
  /// machine stretch roster convergence into a minutes-long tail. Returns
  /// the installed node ids and the refused node ids (the deterministic
  /// skips above: the caller needs the split to gate its derived view,
  /// because a row the store refuses must not enter it or the refusal
  /// re-delivers forever); a raced register (a non-permit writer moved
  /// under one of the batch's CAS expectations) landed nothing and retries
  /// once from a fresh snapshot before failing the page to the anti-entropy
  /// cadence.
  pub(crate) async fn apply_descriptor_batch(
    store: &MetadataStore, entropy: &dyn Entropy, page: &super::page::MembershipPage,
  ) -> Result<(Vec<NodeId>, Vec<NodeId>)> {
    let _permit = store.write_permit().await;
    let namespace = super::descriptor_namespace()?;
    // Page-order contest for repeated nodes: the highest revision wins,
    // first among equals, exactly the ordering the single-record apply
    // produces, and the transaction's keys stay distinct.
    let page_rows: Vec<&NodeDescriptor> = page.descriptors().iter().collect();
    // The page invariant is one row per node (`MembershipPage::new`), so
    // the batch needs no page-order contest: the reconciliation plane
    // dedups wire rows with the shared contest before it builds a page.
    let contenders = page_rows;
    let mut attempt = 0_u8;
    loop {
      let snapshot = store.snapshot().await?;
      let mut operations = Vec::new();
      let mut applied = Vec::new();
      let mut skipped = Vec::new();
      for descriptor in contenders.iter().copied() {
        let key = descriptor_key(descriptor.node());
        // A corrupt stored descriptor reads as absent, so the verified
        // incoming descriptor installs over it (see
        // `decode_stored_descriptor`).
        let existing = snapshot
          .get(&namespace, &key)
          .await?
          .as_ref()
          .and_then(|value| decode_stored_descriptor(value, descriptor.node()));
        // The adopted-binding probe only matters for a skipped-revision
        // first install (see `descriptor_skip_reason`).
        let adopted = if existing.is_none() && descriptor.revision() > 1 {
          let (binding_namespace, binding_key) = identity_binding_key(descriptor.node())?;
          snapshot
            .get(&binding_namespace, &binding_key)
            .await?
            .is_some()
        } else {
          false
        };
        if let Some(reason) = descriptor_skip_reason(existing.as_ref(), descriptor, adopted) {
          tracing::debug!(
            node = %descriptor.node(),
            revision = descriptor.revision(),
            reason,
            "membership page descriptor skipped"
          );
          skipped.push(descriptor.node().clone());
          continue;
        }
        let expected = snapshot_expectation(snapshot.as_ref(), &namespace, &key).await?;
        // The persisted body is the row envelope: the record bytes ride
        // as the payload element with the descriptor's own label
        // vocabulary beside them. The envelope version is the
        // descriptor's own record revision (the family's monotone-max
        // ordering element), so a converged descriptor row is
        // byte-identical on every replica.
        let value = RowEnvelope::seal_versioned(
          &namespace,
          &key,
          RowVersion::record_revision(descriptor.revision()),
          descriptor.labels(),
          Arc::from(descriptor.encode()?),
        )?;
        operations.push(StoreOperation::Put {
          namespace: namespace.clone(),
          key,
          expected,
          value,
        });
        applied.push(descriptor.node().clone());
      }
      if operations.is_empty() {
        return Ok((applied, skipped));
      }
      let transaction = store.prepare_core_verb_transaction(
        TransactionId::generate(entropy)?,
        snapshot.revision().clone(),
        operations,
      )?;
      let outcome = store.commit(transaction).await?;
      match outcome {
        CommitOutcome::Committed(_) => {
          // The committed descriptors belong in some peer's diff: the
          // write epoch turns them into a next-tick push.
          store.note_local_write_tag(NODE_DESCRIPTOR_NAMESPACE);
          return Ok((applied, skipped));
        }
        // A conflict landed nothing: one re-decide from a fresh snapshot
        // is safe, a second one surfaces to the cadence.
        CommitOutcome::Conflict | CommitOutcome::Aborted if attempt == 0 => {
          tracing::debug!("membership page batch conflicted; re-deciding from a fresh snapshot");
          attempt += 1;
        }
        outcome => {
          commit_verdict(outcome, "membership page")?;
        }
      }
    }
  }
}

/// The offline descriptor harness: one standalone store open per call, so
/// every step re-opens storage like a fresh process. Production code
/// always carries the running node's store; only the crate's unit tests
/// compose the descriptor family over a bare factory handle.
#[cfg(test)]
pub(crate) mod testing {
  use std::{sync::Arc, time::Duration};

  use super::{NodeDescriptor, store};
  use crate::{
    NodeId, Result, api::SystemEntropy, provider::StorageFactory, storage::MetadataStore,
  };

  /// Opens one standalone store over `factory`.
  pub(crate) async fn open_store(factory: &Arc<dyn StorageFactory>) -> Result<MetadataStore> {
    MetadataStore::open(factory, Duration::from_secs(10)).await
  }

  /// Reads one node's descriptor over a standalone factory handle.
  pub(crate) async fn read_descriptor(
    factory: &Arc<dyn StorageFactory>, node: &NodeId,
  ) -> Result<Option<NodeDescriptor>> {
    let store = open_store(factory).await?;
    store::read_descriptor(&store, node).await
  }

  /// Stores one descriptor over a standalone factory handle.
  pub(crate) async fn store_descriptor(
    factory: &Arc<dyn StorageFactory>, descriptor: &NodeDescriptor,
  ) -> Result<()> {
    let store = open_store(factory).await?;
    store::store_descriptor(&store, &SystemEntropy, descriptor).await
  }
}

#[cfg(test)]
mod tests {
  use std::{
    collections::VecDeque,
    sync::{Arc, Mutex},
  };

  use super::{NodeDescriptor, store, testing};
  use crate::{
    BoxFuture, CommitOutcome, Endpoint, ErrorKind, NodeId, ReconcileOutcome, StoreCapabilities,
    StoreRequirements, StoreTransaction,
    provider::{Storage, StorageFactory, StoreSnapshot},
  };

  fn node(value: u8) -> NodeId {
    NodeId::parse(&format!("node-{value:021}")).unwrap()
  }

  fn key(value: u8) -> crate::PublicKey {
    crate::identity::testing::scripted_public_key(value.into())
  }

  fn endpoint(host: &str) -> Endpoint {
    Endpoint::parse(&format!("wss://{host}:9000")).unwrap()
  }

  fn descriptor(revision: u64, owner_index: u8, endpoints: Vec<&str>) -> NodeDescriptor {
    NodeDescriptor::new(
      node(owner_index),
      key(owner_index),
      endpoints.into_iter().map(endpoint).collect(),
      revision,
      1,
    )
  }

  fn factory() -> Arc<dyn StorageFactory> {
    Arc::new(crate::storage::contract::ReferenceFactory::new(
      crate::storage::contract::required_capabilities(),
    ))
  }

  /// Test-only storage wrapper that aborts the first scripted commit:
  /// the reference factory is otherwise always-committed, so this is the
  /// only way to drive an `Aborted` outcome into the descriptor store.
  #[derive(Debug)]
  struct AbortingOnceFactory {
    reference: Arc<dyn StorageFactory>,
  }

  #[derive(Debug)]
  struct AbortingOnceStorage {
    reference: Box<dyn Storage>,
    pending: Mutex<VecDeque<()>>,
  }

  impl StorageFactory for AbortingOnceFactory {
    fn open<'a>(
      &'a self, requirements: StoreRequirements,
    ) -> BoxFuture<'a, crate::Result<Box<dyn Storage>>> {
      Box::pin(async move {
        let reference = self.reference.open(requirements).await?;
        Ok(Box::new(AbortingOnceStorage {
          reference,
          pending: Mutex::new(VecDeque::from([()])),
        }) as Box<dyn Storage>)
      })
    }
  }

  impl Storage for AbortingOnceStorage {
    fn capabilities(&self) -> StoreCapabilities {
      self.reference.capabilities()
    }

    fn snapshot<'a>(&'a self) -> BoxFuture<'a, crate::Result<Box<dyn StoreSnapshot>>> {
      self.reference.snapshot()
    }

    fn commit<'a>(
      &'a self, transaction: StoreTransaction,
    ) -> BoxFuture<'a, crate::Result<CommitOutcome>> {
      let abort = self.pending.lock().unwrap().pop_front().is_some();
      Box::pin(async move {
        if abort {
          Ok(CommitOutcome::Aborted)
        } else {
          self.reference.commit(transaction).await
        }
      })
    }

    fn reconcile<'a>(
      &'a self, transaction: &'a crate::TransactionId, digest: &'a crate::Digest,
    ) -> BoxFuture<'a, crate::Result<ReconcileOutcome>> {
      self.reference.reconcile(transaction, digest)
    }

    fn flush<'a>(&'a self) -> BoxFuture<'a, crate::Result<()>> {
      self.reference.flush()
    }
  }

  /// The shared page-order contest: per node the strictly greater
  /// revision displaces the incumbent, the first among equals stays,
  /// and nodes keep their first-seen order: the ruleset both the
  /// register's page batch and the reconcile plane's row apply commit.
  #[test]
  fn descriptor_contest_picks_first_seen_strictly_greater_winners() {
    let rows = [
      descriptor(1, 1, vec!["one.example"]),
      descriptor(3, 2, vec!["two.example"]),
      descriptor(3, 1, vec!["one-again.example"]),
      descriptor(2, 2, vec!["two-stale.example"]),
      descriptor(4, 1, vec!["one-final.example"]),
      descriptor(5, 3, vec!["three.example"]),
      descriptor(5, 3, vec!["three-equal.example"]),
    ];
    let refs: Vec<&NodeDescriptor> = rows.iter().collect();
    let (winners, losers) = store::contest_descriptors(&refs);
    assert_eq!(winners, vec![4, 1, 5], "winners in first-seen node order");
    assert_eq!(losers, vec![0, 3, 2, 6], "losers in decision order");
    assert_eq!(
      refs[winners[0]].endpoints()[0].host(),
      Some("one-final.example")
    );
    assert_eq!(
      refs[winners[2]].endpoints()[0].host(),
      Some("three.example")
    );
  }

  /// A record is replaced only by a strictly higher revision, and a
  /// skipped intermediate revision still heals the gap.
  #[tokio::test]
  async fn descriptor_store_enforces_monotonic_revisions() {
    let factory = factory();
    testing::store_descriptor(&factory, &descriptor(1, 1, vec!["one.example"]))
      .await
      .unwrap();

    // Same revision rejected.
    assert!(
      testing::store_descriptor(&factory, &descriptor(1, 1, vec!["one.example"]))
        .await
        .is_err()
    );
    // Lower revision rejected (no rollback).
    let stale = descriptor(0, 1, vec!["stale.example"]);
    assert!(testing::store_descriptor(&factory, &stale).await.is_err());

    // A skipped intermediate revision heals the gap: anti-entropy must
    // converge a peer that missed revision 2.
    testing::store_descriptor(&factory, &descriptor(3, 1, vec!["three.example"]))
      .await
      .unwrap();
    let current = testing::read_descriptor(&factory, &node(1))
      .await
      .unwrap()
      .unwrap();
    assert_eq!(current.revision(), 3);
    assert_eq!(current.endpoints()[0].host(), Some("three.example"));

    // Rollback to an older revision after the heal is still rejected.
    assert!(
      testing::store_descriptor(&factory, &descriptor(2, 1, vec!["two.example"]))
        .await
        .is_err()
    );
  }

  /// A corrupt stored descriptor is non-evidence: the verified incoming
  /// descriptor installs over it through the normal exact CAS, so the
  /// lane self-heals (a skip would leave the receiver's fingerprint
  /// without the key the sender keeps re-offering, a permanent divergence
  /// loop).
  #[tokio::test]
  async fn undecodable_stored_descriptor_is_replaced_by_the_incoming_row() {
    let store = crate::storage::MetadataStore::open(&factory(), std::time::Duration::from_secs(10))
      .await
      .unwrap();
    // A revision-2 first install is healable only for an already trusted
    // node, so adopt the binding the corrupt incumbent's row belongs to.
    crate::identity::trust::store::adopt_binding(
      &store,
      &crate::api::SystemEntropy,
      &node(1),
      &key(1),
    )
    .await
    .unwrap();
    let namespace = super::descriptor_namespace().unwrap();
    let key = crate::StoreKey::new(Arc::from(node(1).as_str().as_bytes().to_vec()));
    let snapshot = store.snapshot().await.unwrap();
    let transaction = store
      .prepare_core_verb_transaction(
        crate::TransactionId::generate(&crate::api::SystemEntropy).unwrap(),
        snapshot.revision().clone(),
        vec![crate::StoreOperation::Put {
          namespace: namespace.clone(),
          key: key.clone(),
          expected: crate::StoreExpectation::Absent,
          value: crate::StoreValue::new(Arc::from(b"not a descriptor".to_vec())),
        }],
      )
      .unwrap();
    drop(snapshot);
    store.commit(transaction).await.unwrap();

    let incoming = descriptor(2, 1, vec!["one.example"]);
    let page = crate::membership::page::MembershipPage::new(vec![incoming.clone()], None).unwrap();
    let (applied, skipped) =
      store::apply_descriptor_batch(&store, &crate::api::SystemEntropy, &page)
        .await
        .unwrap();
    assert_eq!(applied, vec![node(1)]);
    assert!(skipped.is_empty(), "the corrupt incumbent is not a skip");

    // The corrupt incumbent is replaced by the verified descriptor; the
    // stored row is the envelope, so the assertion compares payloads.
    let snapshot = store.snapshot().await.unwrap();
    let stored = snapshot.get(&namespace, &key).await.unwrap().unwrap();
    assert_eq!(
      crate::membership::page::decode_stored_row(stored.as_bytes()).unwrap(),
      incoming
    );
  }

  /// The single-record twin of the page-batch case: the same corrupt
  /// stored descriptor is non-evidence for `store_descriptor`, so the
  /// verified incoming descriptor installs over it, and both write paths
  /// agree on the corrupt-row policy.
  #[tokio::test]
  async fn undecodable_stored_descriptor_is_replaced_by_the_single_record_store() {
    let store = crate::storage::MetadataStore::open(&factory(), std::time::Duration::from_secs(10))
      .await
      .unwrap();
    // A revision-2 first install is healable only for an already trusted
    // node, so adopt the binding the corrupt incumbent's row belongs to.
    crate::identity::trust::store::adopt_binding(
      &store,
      &crate::api::SystemEntropy,
      &node(1),
      &key(1),
    )
    .await
    .unwrap();
    let namespace = super::descriptor_namespace().unwrap();
    let key = crate::StoreKey::new(Arc::from(node(1).as_str().as_bytes().to_vec()));
    let snapshot = store.snapshot().await.unwrap();
    let transaction = store
      .prepare_core_verb_transaction(
        crate::TransactionId::generate(&crate::api::SystemEntropy).unwrap(),
        snapshot.revision().clone(),
        vec![crate::StoreOperation::Put {
          namespace: namespace.clone(),
          key: key.clone(),
          expected: crate::StoreExpectation::Absent,
          value: crate::StoreValue::new(Arc::from(b"not a descriptor".to_vec())),
        }],
      )
      .unwrap();
    drop(snapshot);
    store.commit(transaction).await.unwrap();

    let incoming = descriptor(2, 1, vec!["one.example"]);
    store::store_descriptor(&store, &crate::api::SystemEntropy, &incoming)
      .await
      .unwrap();

    // The corrupt incumbent is replaced by the verified descriptor, and
    // the read path now sees it. The stored row is the envelope; the
    // assertion compares payloads.
    let snapshot = store.snapshot().await.unwrap();
    let stored = snapshot.get(&namespace, &key).await.unwrap().unwrap();
    assert_eq!(
      crate::membership::page::decode_stored_row(stored.as_bytes()).unwrap(),
      incoming
    );
    assert_eq!(
      store::read_descriptor(&store, &node(1)).await.unwrap(),
      Some(incoming)
    );
  }

  /// Two owner patches based on one observed revision (the
  /// window: read -> patch -> commit) resolve to exactly one commit: the
  /// descriptor register's commit boundary accepts only a strictly
  /// higher revision, so the second patch's same-next-revision record
  /// conflicts.
  #[tokio::test]
  async fn raced_metadata_patches_resolve_to_one_commit() {
    let factory = factory();
    testing::store_descriptor(&factory, &descriptor(1, 1, vec!["one.example"]))
      .await
      .unwrap();
    let observed = testing::read_descriptor(&factory, &node(1))
      .await
      .unwrap()
      .unwrap();
    assert_eq!(observed.revision(), 1);

    let tier = crate::LabelKey::parse("example.org/labels/tier").unwrap();
    let gold = crate::LabelValue::parse("gold").unwrap();
    // Both patches are applied to the SAME observed revision.
    let first = super::apply_metadata_patch(
      &observed,
      crate::NodeMetadataPatch::new()
        .add_endpoint(endpoint("two.example"))
        .unwrap(),
    )
    .unwrap();
    let second = super::apply_metadata_patch(
      &observed,
      crate::NodeMetadataPatch::new()
        .set_capability(tier.clone(), gold.clone())
        .unwrap(),
    )
    .unwrap();
    assert_eq!(first.revision(), 2);
    assert_eq!(second.revision(), 2);

    testing::store_descriptor(&factory, &first).await.unwrap();
    let error = testing::store_descriptor(&factory, &second)
      .await
      .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Conflict);

    // The register holds exactly the first patch; the loser's labels
    // never landed.
    let stored = testing::read_descriptor(&factory, &node(1))
      .await
      .unwrap()
      .unwrap();
    assert_eq!(stored.revision(), 2);
    assert_eq!(stored.endpoints().len(), 2);
    assert_eq!(stored.labels().get(&tier), None);
  }

  /// A first install at revision 0 is rejected even when the node's
  /// binding is already adopted: the register starts at revision 1, so
  /// the first-install escape hatch for skipped revisions never extends
  /// to the illegal zero revision.
  #[tokio::test]
  async fn descriptor_store_rejects_revision_zero_first_install() {
    let store = crate::storage::MetadataStore::open(&factory(), std::time::Duration::from_secs(10))
      .await
      .unwrap();
    crate::identity::trust::store::adopt_binding(
      &store,
      &crate::api::SystemEntropy,
      &node(3),
      &key(3),
    )
    .await
    .unwrap();

    let error = store::store_descriptor(
      &store,
      &crate::api::SystemEntropy,
      &descriptor(0, 3, vec!["zero.example"]),
    )
    .await
    .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Conflict);
    assert!(
      store::read_descriptor(&store, &node(3))
        .await
        .unwrap()
        .is_none(),
      "the rejected install must not land"
    );
  }

  /// An aborted commit is definitively not applied: the descriptor store
  /// fails closed (the anti-entropy page then applies on a later tick
  /// through the normal error path).
  #[tokio::test]
  async fn descriptor_store_fails_closed_on_aborted_commit() {
    let factory: Arc<dyn StorageFactory> = Arc::new(AbortingOnceFactory {
      reference: factory(),
    });
    let store = crate::storage::MetadataStore::open(&factory, std::time::Duration::from_secs(10))
      .await
      .unwrap();
    let error = store::store_descriptor(
      &store,
      &crate::api::SystemEntropy,
      &descriptor(1, 1, vec!["one.example"]),
    )
    .await
    .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Conflict);
    // The aborted write never landed.
    assert!(
      store::read_descriptor(&store, &node(1))
        .await
        .unwrap()
        .is_none()
    );
  }

  /// Descriptors round-trip to their canonical values; unknown versions
  /// fail closed.
  #[test]
  fn descriptor_round_trips_and_unknown_version_fails_closed() {
    // Round-trip produces the expected canonical values.
    let descriptor = descriptor(7, 3, vec!["alpha.example", "beta.example"]);
    let decoded =
      crate::membership::page::decode_descriptor(&descriptor.encode().unwrap()).unwrap();
    assert_eq!(decoded, descriptor);
    assert_eq!(decoded.revision(), 7);
    assert_eq!(decoded.node(), &node(3));
    assert_eq!(decoded.endpoints().len(), 2);

    // Unknown version fails closed.
    let mut unknown = descriptor.clone();
    unknown.version = 99;
    let bytes = unknown.encode().unwrap();
    assert!(crate::membership::page::decode_descriptor(&bytes).is_err());
  }
}
