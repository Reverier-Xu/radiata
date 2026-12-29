//! Owner-marked node descriptors (session-trust boundary).
//!
//! A [`NodeDescriptor`] is the node-owned revision record: it carries the
//! owning node's `NodeId` marking, its endpoint candidates, a strictly
//! increasing revision, and its capability labels. Entries are trusted
//! through the authenticated session that delivered them, so they carry
//! no per-entry signatures. A durable binding fixes the owner whose
//! revisions compete: a different key's record cannot block or replace
//! that owner's descriptor. Departure is not expressed here: a leaving node is
//! recorded by its signed leave and cleanup tombstones.
//!
//! Both write paths repair corrupt descriptors through an exact-CAS Put,
//! but refuse to overwrite unsupported descriptor versions. The read path
//! reports either failure because the register's content is unknown.

use std::time::SystemTime;

use minicbor::{Decode, Encode, bytes::ByteVec};

use crate::{
  Digest, Endpoint, Error, LabelKey, LabelSet, LabelValue, NodeId, PageCursor, PublicKey, Result,
  StoreNamespace, TaskOutput,
  identity::signature::body_digest,
  protocol::{CONTROL_CBOR_LIMITS, encode_canonical},
  storage::families,
  task::output::{
    LabelWire, decode_digest, decode_field, decode_with_limits, encode_with_limits, label_entries,
  },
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
/// removed from the cluster. Its descriptor remains visible as evidence
/// until checkpoint collection retires that identity's descriptor.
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
  /// their descriptor until checkpoint collection; their record removes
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

/// One directed adjacency observed locally or reported by its source.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TopologyEdgeView {
  source: NodeId,
  destination: NodeId,
  connected: bool,
  cost: u16,
  observed_at: SystemTime,
}

impl TopologyEdgeView {
  pub fn source(&self) -> &NodeId {
    &self.source
  }

  pub fn destination(&self) -> &NodeId {
    &self.destination
  }

  /// Local session liveness, or the source's last report for a learned edge.
  pub fn connected(&self) -> bool {
    self.connected
  }

  /// Positive relative link cost, not a latency measurement in milliseconds.
  pub fn cost(&self) -> u16 {
    self.cost
  }

  pub fn observed_at(&self) -> SystemTime {
    self.observed_at
  }

  pub(crate) fn new(
    source: NodeId, destination: NodeId, connected: bool, cost: u16, observed_at: SystemTime,
  ) -> Self {
    Self {
      source,
      destination,
      connected,
      cost,
      observed_at,
    }
  }
}

page_view!(
  /// One bounded page of topology edges.
  TopologyPage,
  TopologyEdgeView
);

/// Use the descriptor's CBOR budget in both directions. The variable
/// fields, including endpoints and labels, have the same wire shape;
/// the digest and two status codes cost less than the omitted schema
/// string and version fields.
pub(crate) fn encode_member(view: &MemberView) -> Result<TaskOutput> {
  let wire = MemberViewWire {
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
  };
  encode_with_limits(&wire, CONTROL_CBOR_LIMITS)
}

pub(crate) fn decode_member(bytes: &[u8]) -> Result<MemberView> {
  let wire: MemberViewWire = decode_with_limits(bytes, CONTROL_CBOR_LIMITS)?;
  let endpoints = wire
    .endpoints
    .iter()
    .map(|endpoint| decode_field(Endpoint::parse(endpoint)))
    .collect::<Result<Vec<_>>>()?;
  let view = MemberView::new(
    decode_field(NodeId::parse(&wire.node_id))?,
    decode_field(public_key(&wire.public_key))?,
    wire.owner_revision,
    decode_digest(&wire.digest)?,
    connectivity(wire.connectivity)?,
    endpoints,
    labels(wire.labels)?,
  );
  Ok(view.with_status(member_status_from_code(wire.status)?))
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

fn labels(entries: Vec<LabelWire>) -> Result<LabelSet> {
  let mut labels = LabelSet::new();
  for entry in entries {
    let (key, value) = entry.decode_entry()?;
    labels = decode_field(labels.insert(key, value))?;
  }
  Ok(labels)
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

/// A member's descriptor or departure records changed, including during
/// checkpoint collection. Transient: re-read the member view for its
/// current state; a collected member may no longer be present.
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

const DESCRIPTOR_RECORD_VERSION: u16 = 2;

/// One owner-marked node descriptor with capability labels.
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
  /// unique keys.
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

  fn belongs_to(&self, node: &NodeId, key: &PublicKey) -> bool {
    self.node() == node && self.public_key() == key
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
      record_version: DESCRIPTOR_RECORD_VERSION,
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
    CommitOutcome, Endpoint, Error, LabelSet, NodeId, PublicKey, Result, StoreExpectation,
    StoreKey, StoreNamespace, StoreOperation, StoreValue, TransactionId,
    api::Entropy,
    identity::records::{IdentityBinding, identity_binding_key},
    provider::{StoreSnapshot, commit_verdict},
    storage::{MetadataStore, RowEnvelope, RowVersion},
  };

  fn descriptor_key(node: &NodeId) -> StoreKey {
    StoreKey::new(Arc::from(node.as_str().as_bytes().to_vec()))
  }

  /// Retire only the descriptor of the removed identity. The node id may
  /// already belong to a new key. Use the collector's snapshot and digest
  /// so a concurrent replacement cannot be deleted with the old evidence.
  pub(crate) async fn descriptor_retirement(
    snapshot: &dyn crate::provider::StoreSnapshot, node: &NodeId, owner: &PublicKey,
  ) -> Result<Option<StoreOperation>> {
    let namespace = super::descriptor_namespace()?;
    let key = descriptor_key(node);
    let Some(stored) = snapshot.get(&namespace, &key).await? else {
      return Ok(None);
    };
    let descriptor = page::decode_stored_row(stored.as_bytes())?;
    if !descriptor.belongs_to(node, owner) {
      return Ok(None);
    }
    Ok(Some(StoreOperation::Delete {
      namespace,
      key,
      expected: stored.digest().clone(),
    }))
  }

  /// Reads the current descriptor for one node, if any, over the running
  /// node's metadata store.
  pub(crate) async fn read_descriptor(
    store: &MetadataStore, node: &NodeId,
  ) -> Result<Option<NodeDescriptor>> {
    read_descriptor_in(store.snapshot().await?.as_ref(), node).await
  }

  pub(crate) async fn read_descriptor_in(
    snapshot: &dyn crate::provider::StoreSnapshot, node: &NodeId,
  ) -> Result<Option<NodeDescriptor>> {
    let namespace = super::descriptor_namespace()?;
    let key = descriptor_key(node);
    let value = snapshot.get(&namespace, &key).await?;
    let Some(value) = value else {
      return Ok(None);
    };
    Ok(Some(page::decode_stored_row(value.as_bytes())?))
  }

  /// Unknown versions are not corruption: neither write path may repair
  /// them by replacing a record whose revision it cannot interpret.
  fn decode_stored_descriptor(
    value: Option<StoreValue>, node: &NodeId,
  ) -> Result<Option<NodeDescriptor>> {
    let Some(value) = value else {
      return Ok(None);
    };
    match page::decode_stored_row(value.as_bytes()) {
      Ok(descriptor) => Ok(Some(descriptor)),
      Err(error) if error.kind() == crate::ErrorKind::UnsupportedSchema => Err(error),
      Err(error) => {
        tracing::warn!(node = %node, %error, "corrupt stored descriptor; treating it as absent");
        Ok(None)
      }
    }
  }

  /// Use the durable owner, not the session admission gate: a departed
  /// member's descriptor remains evidence until checkpoint collection.
  async fn descriptor_binding(
    snapshot: &dyn StoreSnapshot, node: &NodeId,
  ) -> Result<Option<IdentityBinding>> {
    let (namespace, key) = identity_binding_key(node)?;
    let Some(value) = snapshot.get(&namespace, &key).await? else {
      return Ok(None);
    };
    let binding = IdentityBinding::decode(&RowEnvelope::open(value.as_bytes())?)?;
    if binding.node() != node {
      return Err(Error::invalid_input("descriptor identity binding"));
    }
    Ok(Some(binding))
  }

  /// Both writers decide against the same snapshot as the binding. Reuse
  /// the raw digest for exact CAS even when repairing a corrupt incumbent.
  async fn descriptor_put(
    snapshot: &dyn StoreSnapshot, namespace: &StoreNamespace, descriptor: &NodeDescriptor,
    binding: Option<&IdentityBinding>,
  ) -> Result<Option<StoreOperation>> {
    let key = descriptor_key(descriptor.node());
    let stored = snapshot.get(namespace, &key).await?;
    let expected = StoreExpectation::from_snapshot_value(stored.as_ref());
    let existing = decode_stored_descriptor(stored, descriptor.node())?;
    if let Some(reason) = descriptor_skip_reason(existing.as_ref(), descriptor, binding) {
      tracing::debug!(node = %descriptor.node(), revision = descriptor.revision(), reason, "descriptor skipped");
      return Ok(None);
    }
    // The persisted body is the row envelope: the record bytes ride as
    // the payload element with the descriptor's own label vocabulary
    // beside them. The envelope version is the descriptor's own record
    // revision (the family's monotone-max ordering element), so a
    // converged descriptor row is byte-identical on every replica.
    let value = RowEnvelope::seal_versioned(
      namespace,
      &key,
      RowVersion::record_revision(descriptor.revision()),
      descriptor.labels(),
      Arc::from(descriptor.encode()?),
    )?;
    Ok(Some(StoreOperation::Put {
      namespace: namespace.clone(),
      key,
      expected,
      value,
    }))
  }

  pub(crate) async fn store_descriptor(
    store: &MetadataStore, entropy: &dyn Entropy, descriptor: &NodeDescriptor,
  ) -> Result<()> {
    let _permit = store.write_permit().await?;
    let namespace = super::descriptor_namespace()?;
    let snapshot = store.snapshot().await?;
    let binding = descriptor_binding(snapshot.as_ref(), descriptor.node()).await?;
    let put = descriptor_put(snapshot.as_ref(), &namespace, descriptor, binding.as_ref())
      .await?
      .ok_or_else(|| Error::conflict("node descriptor owner or revision"))?;
    let transaction = store.prepare_core_verb_transaction(
      TransactionId::generate(entropy)?,
      snapshot.revision().clone(),
      vec![put],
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

  /// An unrelated key has no comparable revision once the owner is known.
  fn owner_revision(row: &NodeDescriptor, binding: Option<&IdentityBinding>) -> Option<u64> {
    binding
      .is_none_or(|owner| row.belongs_to(owner.node(), owner.public_key()))
      .then_some(row.revision())
  }

  /// Before adoption the register starts at one and advances by revision.
  /// Once bound, the owner may heal missed revisions, including replacing
  /// a pre-binding descriptor whose unrelated revision is not a floor.
  fn descriptor_skip_reason(
    existing: Option<&NodeDescriptor>, descriptor: &NodeDescriptor,
    binding: Option<&IdentityBinding>,
  ) -> Option<&'static str> {
    let Some(revision) = owner_revision(descriptor, binding) else {
      return Some("node descriptor owner");
    };
    let incumbent = existing.and_then(|row| owner_revision(row, binding));
    if revision == 0
      || incumbent.is_some_and(|current| revision <= current)
      || (incumbent.is_none() && binding.is_none() && revision > 1)
    {
      return Some("node descriptor revision");
    }
    None
  }

  /// The unified ensure path for this node's own descriptor: reads the
  /// register once, decides the endpoint rewrite (`None` preserves any
  /// existing endpoints, `Some([])` explicitly withdraws them;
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
    endpoints: Option<&[Endpoint]>,
  ) -> Result<bool> {
    // Startup established this exact self binding. A prior owner's row
    // supplies neither a publication acknowledgement nor labels to carry.
    let existing = read_descriptor(store, node)
      .await?
      .filter(|row| row.belongs_to(node, public_key));
    if let Some(current) = &existing
      && endpoints.is_none_or(|set| set == current.endpoints())
    {
      return Ok(false);
    }
    let withdrawing = matches!(endpoints, Some([]));
    let endpoints = endpoints.unwrap_or_default().to_vec();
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
      // A one-shot withdrawal must stay pending if a racing metadata
      // patch won without dropping the endpoints. Unlike bound listeners,
      // it has no periodic rewrite once acknowledged.
      if !current.belongs_to(node, public_key)
        || current.revision() < descriptor_revision
        || (withdrawing && !current.endpoints().is_empty())
      {
        return Err(error);
      }
      // A conflict proves *this* write did not land, even when the winner
      // installed byte-identical content. Only that winner owns the event
      // and revision bump. For an uncertain outcome retain the exact-record
      // check before attributing the install to this call.
      if error.kind() == crate::ErrorKind::Conflict || current != descriptor {
        return Ok(false);
      }
    }
    Ok(true)
  }

  /// Preserve first-seen node order and first among equals. Read each
  /// binding once for both the wire contest and the stored incumbent.
  pub(super) async fn contest_descriptors(
    snapshot: &dyn StoreSnapshot, descriptors: &[NodeDescriptor],
  ) -> Result<(Vec<(usize, Option<IdentityBinding>)>, Vec<usize>)> {
    let mut winners: Vec<(usize, Option<IdentityBinding>)> = Vec::with_capacity(descriptors.len());
    let mut losers = Vec::new();
    let mut by_node: HashMap<&NodeId, usize> = HashMap::with_capacity(descriptors.len());
    for (position, descriptor) in descriptors.iter().enumerate() {
      if let Some(&index) = by_node.get(descriptor.node()) {
        let (winner, binding) = &mut winners[index];
        if owner_revision(descriptor, binding.as_ref())
          > owner_revision(&descriptors[*winner], binding.as_ref())
        {
          losers.push(*winner);
          *winner = position;
        } else {
          losers.push(position);
        }
      } else {
        by_node.insert(descriptor.node(), winners.len());
        winners.push((
          position,
          descriptor_binding(snapshot, descriptor.node()).await?,
        ));
      }
    }
    Ok((winners, losers))
  }

  /// Applies one received descriptor page as ONE durable transaction: the
  /// per-descriptor decisions mirror [`store_descriptor`] exactly,
  /// and the page costs one permit hold, one snapshot, and one
  /// fsync-bound commit. At join fan-out a leaf applies hundreds of
  /// descriptors, so per-row commits through the single-commit state
  /// machine stretch roster convergence into a minutes-long tail. Returns
  /// the installed and refused row positions so the caller can keep
  /// refusals out of the derived view. A raced register (a non-permit writer
  /// moved under one of the batch's CAS expectations) landed nothing and
  /// retries once from a fresh snapshot before failing the page to the
  /// anti-entropy cadence.
  pub(crate) async fn apply_descriptor_batch(
    store: &MetadataStore, entropy: &dyn Entropy, descriptors: &[NodeDescriptor],
  ) -> Result<(Vec<usize>, Vec<usize>)> {
    crate::paging::check_page_shape(
      descriptors.len(),
      page::MAX_PAGE_DESCRIPTORS,
      "membership page",
    )?;
    let _permit = store.write_permit().await?;
    let namespace = super::descriptor_namespace()?;
    let mut attempt = 0_u8;
    loop {
      let snapshot = store.snapshot().await?;
      let (winners, mut skipped) = contest_descriptors(snapshot.as_ref(), descriptors).await?;
      let mut operations = Vec::new();
      let mut applied = Vec::new();
      for (index, binding) in winners {
        let descriptor = &descriptors[index];
        if let Some(put) =
          descriptor_put(snapshot.as_ref(), &namespace, descriptor, binding.as_ref()).await?
        {
          operations.push(put);
          applied.push(index);
        } else {
          skipped.push(index);
        }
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
    api::SystemEntropy,
    identity::trust::store::adopt_binding,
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
  #[tokio::test]
  async fn descriptor_contest_picks_first_seen_strictly_greater_winners() {
    let rows = [
      descriptor(1, 1, vec!["one.example"]),
      descriptor(3, 2, vec!["two.example"]),
      descriptor(3, 1, vec!["one-again.example"]),
      descriptor(2, 2, vec!["two-stale.example"]),
      descriptor(4, 1, vec!["one-final.example"]),
      descriptor(5, 3, vec!["three.example"]),
      descriptor(5, 3, vec!["three-equal.example"]),
    ];
    let store = testing::open_store(&factory()).await.unwrap();
    let snapshot = store.snapshot().await.unwrap();
    let (winners, losers) = store::contest_descriptors(snapshot.as_ref(), &rows)
      .await
      .unwrap();
    let winners: Vec<_> = winners.into_iter().map(|(i, _)| i).collect();
    assert_eq!(winners, vec![4, 1, 5], "winners in first-seen node order");
    assert_eq!(losers, vec![0, 3, 2, 6], "losers in decision order");
    assert_eq!(
      rows[winners[0]].endpoints()[0].host(),
      Some("one-final.example")
    );
    assert_eq!(
      rows[winners[2]].endpoints()[0].host(),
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

  #[tokio::test]
  async fn descriptor_binding_refuses_a_late_higher_revision_from_another_key() {
    let store = testing::open_store(&factory()).await.unwrap();
    adopt_binding(&store, &SystemEntropy, &node(1), &key(1))
      .await
      .unwrap();
    let current = descriptor(1, 1, vec![]);
    let late = NodeDescriptor::new(node(1), key(2), vec![], 9, 1);
    store::store_descriptor(&store, &SystemEntropy, &current)
      .await
      .unwrap();
    let page = [late.clone()];
    assert_eq!(
      store::apply_descriptor_batch(&store, &SystemEntropy, &page)
        .await
        .unwrap(),
      (vec![], vec![0])
    );
    assert_eq!(
      store::store_descriptor(&store, &SystemEntropy, &late)
        .await
        .unwrap_err()
        .kind(),
      ErrorKind::Conflict
    );
    assert_eq!(
      store::read_descriptor(&store, &node(1)).await.unwrap(),
      Some(current)
    );
  }

  #[tokio::test]
  async fn descriptor_binding_corrects_a_pre_binding_incumbent_on_redelivery() {
    let store = testing::open_store(&factory()).await.unwrap();
    // Without a binding the first install still requires revision one,
    // and subsequent rows compete by revision alone.
    let old = NodeDescriptor::new(node(1), key(2), vec![], 9, 1);
    assert!(
      store::store_descriptor(&store, &SystemEntropy, &old)
        .await
        .is_err()
    );
    let current = descriptor(1, 1, vec![]);
    store::store_descriptor(&store, &SystemEntropy, &current)
      .await
      .unwrap();
    store::store_descriptor(&store, &SystemEntropy, &old)
      .await
      .unwrap();
    adopt_binding(&store, &SystemEntropy, &node(1), &key(1))
      .await
      .unwrap();
    let page = [current.clone()];
    assert_eq!(
      store::apply_descriptor_batch(&store, &SystemEntropy, &page)
        .await
        .unwrap(),
      (vec![0], vec![])
    );
    assert_eq!(
      store::read_descriptor(&store, &node(1)).await.unwrap(),
      Some(current)
    );
  }

  #[tokio::test]
  async fn ensure_local_descriptor_does_not_reuse_another_owners_labels_or_revision() {
    use crate::{LabelKey, LabelSet, LabelValue};

    let store = testing::open_store(&factory()).await.unwrap();
    let labels = LabelSet::new()
      .insert(
        LabelKey::parse("example.org/labels/tier").unwrap(),
        LabelValue::parse("gold").unwrap(),
      )
      .unwrap();
    let old = NodeDescriptor::new(node(1), key(2), vec![], 1, 1).with_labels(labels);
    store::store_descriptor(&store, &SystemEntropy, &old)
      .await
      .unwrap();
    adopt_binding(&store, &SystemEntropy, &node(1), &key(1))
      .await
      .unwrap();
    assert!(
      store::ensure_local_descriptor(&store, &SystemEntropy, &node(1), &key(1), None)
        .await
        .unwrap()
    );
    assert_eq!(
      store::read_descriptor(&store, &node(1)).await.unwrap(),
      Some(descriptor(1, 1, vec![]))
    );
  }

  #[tokio::test]
  async fn descriptor_binding_selects_the_owner_before_comparing_wire_revisions() {
    let store = testing::open_store(&factory()).await.unwrap();
    adopt_binding(&store, &SystemEntropy, &node(1), &key(1))
      .await
      .unwrap();
    let old = NodeDescriptor::new(node(1), key(2), vec![], 9, 1);
    let first = descriptor(1, 1, vec![]);
    let second = descriptor(2, 1, vec![]);
    let rows = [old.clone(), first, second.clone(), old];
    let (installed, refused) = store::apply_descriptor_batch(&store, &SystemEntropy, &rows)
      .await
      .unwrap();
    assert_eq!(installed, vec![2]);
    assert_eq!(refused, vec![0, 1, 3]);
    assert_eq!(
      store::read_descriptor(&store, &node(1)).await.unwrap(),
      Some(second)
    );
  }

  #[tokio::test]
  async fn descriptor_binding_checks_the_key_even_before_first_install() {
    let store = testing::open_store(&factory()).await.unwrap();
    adopt_binding(&store, &SystemEntropy, &node(1), &key(1))
      .await
      .unwrap();
    for revision in [1, 9] {
      let wrong = NodeDescriptor::new(node(1), key(2), vec![], revision, 1);
      assert_eq!(
        store::store_descriptor(&store, &SystemEntropy, &wrong)
          .await
          .unwrap_err()
          .kind(),
        ErrorKind::Conflict
      );
    }
    store::store_descriptor(&store, &SystemEntropy, &descriptor(9, 1, vec![]))
      .await
      .unwrap();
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
    let page = [incoming.clone()];
    let (applied, skipped) =
      store::apply_descriptor_batch(&store, &crate::api::SystemEntropy, &page)
        .await
        .unwrap();
    assert_eq!(applied, vec![0]);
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
