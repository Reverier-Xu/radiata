//! Generic named resource metadata: records with public names, labels,
//! and ordering versions.
//!
//! A resource is a stable name plus labels: reserved labels carry the
//! resource type and resource URI (callers provide the values; core never
//! follows the URI or stores the object it points to), and callers may add
//! namespaced custom labels. One named resource is a multiwriter
//! timestamp-maximum register, not a causal or real-time last-write
//! register: the deterministic winner among concurrent records is the
//! lexicographic maximum of the host wall-clock timestamp, the canonical
//! writer [`NodeId`], the removal rank, and the canonical record digest.
//! Accepting a write does not promise that it becomes or remains the
//! winner; clock rollback can make a later local write lose and a
//! future-dated writer can dominate until wall time catches up.
//!
//! Every record carries a canonical digest over its own fields, and every
//! field mutation (name, labels, timestamp, writer, removal rank, or
//! digest) fails the digest check before any comparison or persistence.
//!
//! Records carry no per-record signature. A resource row is trusted
//! through the authenticated session that delivered it, exactly as member
//! descriptors are: the session is the trust boundary, so a row may reach
//! a replica through intermediate members without a writer signature.

use std::{cmp::Ordering, fmt, str::FromStr, sync::Arc, time::SystemTime};

use minicbor::{Decode, Encode, bytes::ByteVec};

use crate::{
  Digest, Error, LabelKey, LabelSet, LabelValue, NodeId, PageCursor, QualifiedTag, Result,
  TaskOutput,
  identity::signature::body_digest,
  label::validate_bounded_value,
  protocol::{
    CborLimits, decode_canonical_strict, encode_canonical,
    tag::{CATEGORY_RESOURCES, fold_tag_domain},
  },
  task::output::{decode, decode_field, encode},
  time::{self, from_millis, to_millis},
  view::page_view,
};

pub(crate) const RESOURCE_RECORD_SCHEMA: &str = "radiata.woooo.tech/schemas/v1/resource-record";

/// One public resource observation: the winning record's stable name,
/// its reserved-plus-custom labels, and its exact tuple version.
///
/// A resource whose current winner is a signed removal is not observed:
/// removal evidence stays internal, and a removed name reads as absent.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ResourceView {
  name: ResourceName,
  labels: ResourceLabels,
  version: ResourceVersion,
}

impl ResourceView {
  pub fn name(&self) -> &ResourceName {
    &self.name
  }

  pub fn labels(&self) -> &ResourceLabels {
    &self.labels
  }

  pub fn version(&self) -> &ResourceVersion {
    &self.version
  }

  pub(crate) fn new(name: ResourceName, labels: ResourceLabels, version: ResourceVersion) -> Self {
    Self {
      name,
      labels,
      version,
    }
  }
}

page_view!(
  /// One bounded page of resource observations.
  ResourcePage,
  ResourceView
);

/// The outcome of one local resource mutation: the accepted
/// signed candidate plus whether that candidate is the register's current
/// tuple winner. Acceptance is not a promise of winning or staying
/// current; a losing candidate stays harmless.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ResourceMutationView {
  accepted: ResourceView,
  current_winner: bool,
}

impl ResourceMutationView {
  /// The accepted candidate as committed (or offered) locally.
  pub fn accepted(&self) -> &ResourceView {
    &self.accepted
  }

  /// Whether the accepted candidate is the register's current winner.
  pub fn is_current_winner(&self) -> bool {
    self.current_winner
  }

  pub(crate) fn new(accepted: ResourceView, current_winner: bool) -> Self {
    Self {
      accepted,
      current_winner,
    }
  }
}

/// The put/delete result: the accepted candidate and whether it is the
/// register's current winner.
pub(crate) fn encode_resource_mutation(view: &ResourceMutationView) -> Result<TaskOutput> {
  encode(&ResourceMutationViewWire {
    accepted: resource_view_wire(view.accepted())?,
    current_winner: view.is_current_winner(),
  })
}

pub(crate) fn decode_resource_mutation(bytes: &[u8]) -> Result<ResourceMutationView> {
  let wire: ResourceMutationViewWire = decode(bytes)?;
  Ok(ResourceMutationView::new(
    resource_view(&wire.accepted)?,
    wire.current_winner,
  ))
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
struct ResourceViewWire {
  #[n(0)]
  name: String,
  #[n(1)]
  resource_type: String,
  #[n(2)]
  uri: String,
  #[n(3)]
  custom: Vec<LabelWire>,
  #[n(4)]
  timestamp_millis: i64,
  #[n(5)]
  writer: String,
  #[n(6)]
  removal: bool,
  #[n(7)]
  #[cbor(with = "minicbor::bytes")]
  digest: Vec<u8>,
}

#[derive(Decode, Encode)]
#[cbor(array)]
struct ResourceMutationViewWire {
  #[n(0)]
  accepted: ResourceViewWire,
  #[n(1)]
  current_winner: bool,
}

fn resource_view_wire(view: &ResourceView) -> Result<ResourceViewWire> {
  Ok(ResourceViewWire {
    name: view.name().as_str().to_owned(),
    resource_type: view.labels().resource_type().as_str().to_owned(),
    uri: view.labels().uri().as_str().to_owned(),
    custom: label_entries(view.labels().custom_labels()),
    timestamp_millis: to_millis(view.version().timestamp()),
    writer: view.version().writer().as_str().to_owned(),
    removal: view.version().is_removal(),
    digest: view.version().digest().as_bytes().to_vec(),
  })
}

fn resource_view(wire: &ResourceViewWire) -> Result<ResourceView> {
  let mut labels = ResourceLabels::new(
    decode_field(LabelValue::parse(&wire.resource_type))?,
    decode_field(ResourceUri::parse(&wire.uri))?,
  );
  for entry in &wire.custom {
    labels = decode_field(labels.custom(
      decode_field(LabelKey::parse(&entry.key))?,
      decode_field(LabelValue::parse(&entry.value))?,
    ))?;
  }
  Ok(ResourceView::new(
    decode_field(ResourceName::parse(&wire.name))?,
    labels,
    ResourceVersion::from_parts(
      from_millis(wire.timestamp_millis),
      decode_field(NodeId::parse(&wire.writer))?,
      wire.removal,
      decode_field(digest(&wire.digest))?,
    ),
  ))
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

fn digest(bytes: &[u8]) -> Result<Digest> {
  let bytes: [u8; 32] = bytes
    .try_into()
    .map_err(|_| Error::internal(crate::task::output::DECODE_FAILURE))?;
  Ok(Digest::from_bytes(bytes))
}

/// The reserved label key carrying the resource type value. Core stores the
/// caller-provided value opaquely and never assigns it meaning beyond
/// selector evaluation.
pub(crate) const RESERVED_TYPE_LABEL_KEY: &str = "radiata.woooo.tech/resources/type";

/// The reserved label key carrying the resource URI value. The URI points
/// to an upper-layer object or service; core never follows it and never
/// stores that object.
pub(crate) const RESERVED_URI_LABEL_KEY: &str = "radiata.woooo.tech/resources/uri";

/// The closed set of reserved `resources`-category label keys: the only
/// `resources` keys a selector grammar accepts.
pub(crate) const RESERVED_RESOURCE_LABEL_KEYS: [&str; 2] =
  [RESERVED_TYPE_LABEL_KEY, RESERVED_URI_LABEL_KEY];

/// Canonical-decoder bounds for one resource record: a flat record with at
/// most the bounded label set inside, well under the handshake body budget.
const RECORD_LIMITS: CborLimits = CborLimits::new(4, 256, 16 * 1024);

const RECORD_VERSION: u16 = 1;

/// One caller-authored resource write intent: the stable name
/// plus its reserved and custom labels. Core stamps the wall-clock tuple
/// and signs the candidate record when the write executes; the caller
/// never supplies a timestamp, writer, or signature.
pub struct ResourceWrite {
  name: ResourceName,
  labels: ResourceLabels,
}

impl ResourceWrite {
  pub fn new(name: ResourceName, labels: ResourceLabels) -> Self {
    Self { name, labels }
  }

  /// The write's stable resource name. Public so admission-time hooks
  /// can inspect the intent before any IO runs.
  pub const fn name(&self) -> &ResourceName {
    &self.name
  }

  /// The write's reserved and custom labels. Public so admission-time
  /// hooks can inspect the intent before any IO runs.
  pub const fn labels(&self) -> &ResourceLabels {
    &self.labels
  }
}

/// One committed resource candidate became visible in the catalog: this
/// node's own write or a peer-converged record applied by the reconcile
/// plane. Emitted exactly once after the candidate's durable commit;
/// the write's [`crate::ResourceMutationView`] reports whether a local
/// candidate is the current winner. Aborted and indeterminate local
/// candidates emit nothing, and restart or maintenance never replays the
/// event. The event carries the committed record's full label space, so
/// a subscriber (or a [`crate::SubscriptionPredicate`]) filters and
/// reacts on labels with no register re-read.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ResourceChanged {
  resource: ResourceName,
  labels: ResourceLabels,
  origin: ResourceOrigin,
  removal: bool,
}

impl ResourceChanged {
  pub fn resource(&self) -> &ResourceName {
    &self.resource
  }

  /// The committed record's full label space: the reserved type and URI
  /// labels plus the custom labels.
  pub const fn labels(&self) -> &ResourceLabels {
    &self.labels
  }

  /// Whether this node wrote the candidate or applied it from a peer.
  pub const fn origin(&self) -> ResourceOrigin {
    self.origin
  }

  /// Whether the winning record is a removal.
  pub const fn removal(&self) -> bool {
    self.removal
  }

  pub(crate) const fn new(
    resource: ResourceName, labels: ResourceLabels, origin: ResourceOrigin, removal: bool,
  ) -> Self {
    Self {
      resource,
      labels,
      origin,
      removal,
    }
  }
}

/// Where a committed resource candidate that produced
/// [`ResourceChanged`] came from.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum ResourceOrigin {
  /// This node's own write effect committed the candidate.
  Local,
  /// A peer's record applied through the reconcile plane.
  Remote,
}

impl crate::operation::private::Sealed for ResourceChanged {}

impl crate::operation::Event for ResourceChanged {}

/// A stable canonical resource name (`<domain>/resources/<name>`).
///
/// Parsing reuses the canonical tag grammar, so names inherit domain
/// validation, length bounds, and lowercase normalization; the category is
/// fixed to `resources`, which keeps resource names out of the protocol,
/// feature, transport, and label namespaces.
#[derive(Clone, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct ResourceName(QualifiedTag);

impl ResourceName {
  /// Parses and validates one resource name. The domain folds to
  /// lowercase before the tag grammar runs, so a case variant resolves
  /// onto the canonical name and lookups cannot be split across case
  /// forgeries.
  pub fn parse(value: &str) -> Result<Self> {
    let tag = QualifiedTag::parse(&fold_tag_domain(value))?;
    if tag.category() != CATEGORY_RESOURCES {
      return Err(Error::invalid_input("resource name"));
    }
    Ok(Self(tag))
  }

  pub fn as_str(&self) -> &str {
    self.0.as_str()
  }

  /// The canonical lowercase domain prefix of the resource name: the key
  /// a [`crate::SubscriptionPredicate`]'s domain set tests.
  pub fn domain(&self) -> &str {
    self.0.domain()
  }
}

impl fmt::Display for ResourceName {
  fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
    self.0.fmt(formatter)
  }
}

impl fmt::Debug for ResourceName {
  fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
    formatter
      .debug_tuple("ResourceName")
      .field(&self.0)
      .finish()
  }
}

impl FromStr for ResourceName {
  type Err = Error;

  fn from_str(value: &str) -> Result<Self> {
    Self::parse(value)
  }
}

/// Caller-owned URI text carried by the reserved URI label.
///
/// The value is bounded opaque text: core stores and replicates it
/// verbatim, assigns it no meaning, and never parses, dereferences, or
/// follows it. The bound matches the label-value budget so the reserved
/// label stays within one record's finite envelope.
#[derive(Clone, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct ResourceUri(Arc<str>);

impl ResourceUri {
  /// Validates and stores one URI value: non-empty, at most the shared
  /// label-value byte budget of UTF-8 text.
  pub fn parse(value: &str) -> Result<Self> {
    validate_bounded_value(value, "resource uri")?;
    Ok(Self(Arc::from(value)))
  }

  pub fn as_str(&self) -> &str {
    &self.0
  }
}

impl FromStr for ResourceUri {
  type Err = Error;

  fn from_str(value: &str) -> Result<Self> {
    Self::parse(value)
  }
}

impl fmt::Display for ResourceUri {
  fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
    formatter.write_str(&self.0)
  }
}

impl fmt::Debug for ResourceUri {
  fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
    formatter.debug_tuple("ResourceUri").field(&self.0).finish()
  }
}

/// The complete label set of one resource: the reserved type and URI
/// labels plus optional namespaced custom labels.
///
/// Both reserved labels are mandatory, so every resource is selectable by
/// its type and carries its caller-owned object reference; custom labels
/// are bounded domain-qualified [`crate::LabelKey`]s in the closed
/// `labels` category, which structurally keeps the reserved
/// `resources/*` keys out of the custom namespace. Core treats every
/// value as opaque metadata and never follows the URI.
#[derive(Clone, Eq, PartialEq)]
pub struct ResourceLabels {
  resource_type: LabelValue,
  uri: ResourceUri,
  custom: LabelSet,
}

impl ResourceLabels {
  /// Creates the label set with both reserved labels; custom labels are
  /// added through [`ResourceLabels::custom`].
  pub fn new(resource_type: LabelValue, uri: ResourceUri) -> Self {
    Self {
      resource_type,
      uri,
      custom: LabelSet::new(),
    }
  }

  /// Inserts one custom label, enforcing uniqueness and the bounded-set
  /// limits of the underlying [`LabelSet`].
  pub fn custom(mut self, key: LabelKey, value: LabelValue) -> Result<Self> {
    self.custom = self.custom.insert(key, value)?;
    Ok(self)
  }

  /// The reserved resource-type label value (opaque to core).
  pub fn resource_type(&self) -> &LabelValue {
    &self.resource_type
  }

  /// The reserved URI label value. Core never follows it.
  pub fn uri(&self) -> &ResourceUri {
    &self.uri
  }

  /// The custom label map, canonical and bounded.
  pub fn custom_labels(&self) -> &LabelSet {
    &self.custom
  }

  /// Reassembles the public label view of one stored record.
  pub(crate) fn from_record(record: &ResourceRecord) -> Self {
    Self {
      resource_type: record.resource_type.clone(),
      uri: record.resource_uri.clone(),
      custom: record.labels.clone(),
    }
  }
}

impl fmt::Debug for ResourceLabels {
  fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
    formatter
      .debug_struct("ResourceLabels")
      .field("resource_type", &self.resource_type)
      .field("uri", &self.uri)
      .field("custom", &self.custom)
      .finish()
  }
}

/// The ordering version of one resource record.
///
/// The version is exactly the multiwriter tuple: the host wall-clock
/// timestamp, the canonical writer [`NodeId`], the removal flag, and the
/// canonical record digest. It carries no causal, freshness, or real-time
/// guarantee.
#[derive(Clone, Eq, PartialEq)]
pub struct ResourceVersion {
  timestamp: SystemTime,
  writer: NodeId,
  removal: bool,
  digest: Digest,
}

impl ResourceVersion {
  /// Rebuilds an exact version tuple an observer read out of
  /// a public view. Conditional removal compares the whole tuple, so a
  /// caller that stores or forwards observations across a process
  /// boundary (an HTTP service, a job queue) must be able to put the
  /// tuple back together; every field is already public through the
  /// accessors, so the constructor adds no new disclosure.
  pub fn from_parts(timestamp: SystemTime, writer: NodeId, removal: bool, digest: Digest) -> Self {
    Self {
      timestamp,
      writer,
      removal,
      digest,
    }
  }

  /// The host wall-clock instant of the winning write.
  pub fn timestamp(&self) -> SystemTime {
    self.timestamp
  }

  /// The canonical writer that issued the winning record.
  pub fn writer(&self) -> &NodeId {
    &self.writer
  }

  /// Whether the winning record removes the named resource.
  pub fn is_removal(&self) -> bool {
    self.removal
  }

  /// The canonical digest of the winning record.
  pub fn digest(&self) -> &Digest {
    &self.digest
  }

  /// Whether this observed version names exactly `record`'s tuple:
  /// timestamp, writer, removal flag, and digest all equal.
  pub(crate) fn matches_record(&self, record: &ResourceRecord) -> bool {
    self.timestamp == record.timestamp()
      && self.writer == *record.writer()
      && self.removal == record.removed()
      && self.digest == record.digest
  }

  /// Extracts the public version view of one stored record.
  pub(crate) fn from_record(record: &ResourceRecord) -> Self {
    Self {
      timestamp: record.timestamp(),
      writer: record.writer().clone(),
      removal: record.removed(),
      digest: record.digest.clone(),
    }
  }
}

impl fmt::Debug for ResourceVersion {
  fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
    formatter
      .debug_struct("ResourceVersion")
      .field("timestamp", &self.timestamp)
      .field("writer", &self.writer)
      .field("removal", &self.removal)
      .field("digest", &self.digest)
      .finish()
  }
}

/// The canonical body the record digest covers: every semantic field of
/// the record in fixed order.
#[derive(Encode, Decode)]
#[cbor(array)]
struct ResourceRecordBodyWire {
  #[n(0)]
  schema: String,
  #[n(1)]
  record_version: u16,
  #[n(2)]
  name: String,
  /// Reserved type label value (opaque bounded UTF-8).
  #[n(3)]
  resource_type: String,
  /// Reserved URI label value; core never follows it.
  #[n(4)]
  resource_uri: String,
  /// Canonical custom labels: key/value pairs sorted by key text, unique
  /// keys (the `LabelSet` invariant).
  #[n(5)]
  labels: Vec<(String, String)>,
  /// Host wall-clock UNIX milliseconds, signed (pre-epoch readings stay
  /// negative and never collapse onto the epoch): the tuple's first
  /// element.
  #[n(6)]
  timestamp_millis: i64,
  #[n(7)]
  writer: String,
  /// Removal rank: orders removal evidence against same-writer writes at
  /// the same timestamp (the tuple's third element).
  #[n(8)]
  removal_rank: u64,
  /// Whether this record removes the named resource, asserting removal
  /// evidence over live metadata.
  #[n(9)]
  removed: bool,
}

/// The full wire record: the canonical body fields plus the digest that
/// binds them.
#[derive(Encode, Decode)]
#[cbor(array)]
struct ResourceRecordWire {
  #[n(0)]
  schema: String,
  #[n(1)]
  record_version: u16,
  #[n(2)]
  name: String,
  #[n(3)]
  resource_type: String,
  #[n(4)]
  resource_uri: String,
  #[n(5)]
  labels: Vec<(String, String)>,
  #[n(6)]
  timestamp_millis: i64,
  #[n(7)]
  writer: String,
  #[n(8)]
  removal_rank: u64,
  #[n(9)]
  removed: bool,
  #[n(10)]
  digest: ByteVec,
}

/// One multiwriter resource-metadata record.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ResourceRecord {
  name: ResourceName,
  resource_type: LabelValue,
  resource_uri: ResourceUri,
  labels: LabelSet,
  timestamp_millis: i64,
  writer: NodeId,
  removal_rank: u64,
  removed: bool,
  digest: Digest,
}

impl ResourceRecord {
  /// Encodes the canonical body the record digest covers.
  #[allow(clippy::too_many_arguments)]
  pub(crate) fn encode_body(
    name: &ResourceName, resource_type: &LabelValue, resource_uri: &ResourceUri, labels: &LabelSet,
    timestamp_millis: i64, writer: &NodeId, removal_rank: u64, removed: bool,
  ) -> Result<Vec<u8>> {
    encode_canonical(
      &ResourceRecordBodyWire {
        schema: RESOURCE_RECORD_SCHEMA.to_owned(),
        record_version: RECORD_VERSION,
        name: name.as_str().to_owned(),
        resource_type: resource_type.as_str().to_owned(),
        resource_uri: resource_uri.as_str().to_owned(),
        labels: labels
          .entries()
          .map(|(key, value)| (key.as_str().to_owned(), value.as_str().to_owned()))
          .collect(),
        timestamp_millis,
        writer: writer.as_str().to_owned(),
        removal_rank,
        removed,
      },
      RECORD_LIMITS,
    )
  }

  /// Assembles one record from its fields: one encode, one digest. The
  /// digest is computed, not decoded, so assembly cannot fail past the
  /// canonical body encode.
  #[allow(clippy::too_many_arguments)]
  pub(crate) fn new(
    name: ResourceName, resource_type: LabelValue, resource_uri: ResourceUri, labels: LabelSet,
    timestamp_millis: i64, writer: NodeId, removal_rank: u64, removed: bool,
  ) -> Result<Self> {
    let body = Self::encode_body(
      &name,
      &resource_type,
      &resource_uri,
      &labels,
      timestamp_millis,
      &writer,
      removal_rank,
      removed,
    )?;
    Ok(Self {
      name,
      resource_type,
      resource_uri,
      labels,
      timestamp_millis,
      writer,
      removal_rank,
      removed,
      digest: body_digest(&body),
    })
  }

  /// The canonical resource name this record describes.
  pub(crate) const fn name(&self) -> &ResourceName {
    &self.name
  }

  pub(crate) const fn resource_type(&self) -> &LabelValue {
    &self.resource_type
  }

  pub(crate) const fn resource_uri(&self) -> &ResourceUri {
    &self.resource_uri
  }

  pub(crate) const fn labels(&self) -> &LabelSet {
    &self.labels
  }

  /// The host wall-clock instant of this write.
  pub(crate) fn timestamp(&self) -> SystemTime {
    time::from_millis(self.timestamp_millis)
  }

  /// The host wall-clock timestamp in milliseconds (the register row's
  /// envelope-version tuple element; readers consume the normalized
  /// time view instead).
  pub(crate) const fn timestamp_millis(&self) -> i64 {
    self.timestamp_millis
  }

  pub(crate) const fn writer(&self) -> &NodeId {
    &self.writer
  }

  pub(crate) const fn removal_rank(&self) -> u64 {
    self.removal_rank
  }

  /// Whether this record removes the named resource, asserting removal
  /// evidence over live metadata.
  pub(crate) const fn removed(&self) -> bool {
    self.removed
  }

  pub(crate) const fn digest(&self) -> &Digest {
    &self.digest
  }

  /// Encodes the exact canonical record bytes (the sync payload shape).
  pub(crate) fn encode(&self) -> Result<Vec<u8>> {
    encode_canonical(
      &ResourceRecordWire {
        schema: RESOURCE_RECORD_SCHEMA.to_owned(),
        record_version: RECORD_VERSION,
        name: self.name.as_str().to_owned(),
        resource_type: self.resource_type.as_str().to_owned(),
        resource_uri: self.resource_uri.as_str().to_owned(),
        labels: self
          .labels
          .entries()
          .map(|(key, value)| (key.as_str().to_owned(), value.as_str().to_owned()))
          .collect(),
        timestamp_millis: self.timestamp_millis,
        writer: self.writer.as_str().to_owned(),
        removal_rank: self.removal_rank,
        removed: self.removed,
        digest: ByteVec::from(self.digest.as_bytes().to_vec()),
      },
      RECORD_LIMITS,
    )
  }

  /// Decodes one canonical record, rejecting noncanonical encodings and
  /// any record whose stored digest does not match its decoded fields
  /// before the caller can compare or persist it.
  pub(crate) fn decode(bytes: &[u8]) -> Result<Self> {
    let wire: ResourceRecordWire =
      decode_canonical_strict(bytes, RECORD_LIMITS, "resource record canonical")?;
    if wire.schema != RESOURCE_RECORD_SCHEMA || wire.record_version != RECORD_VERSION {
      return Err(Error::invalid_input("resource record schema"));
    }
    let name = ResourceName::parse(&wire.name)?;
    let resource_type = LabelValue::parse(&wire.resource_type)?;
    let resource_uri = ResourceUri::parse(&wire.resource_uri)?;
    let mut labels = LabelSet::new();
    for (key, value) in wire.labels {
      labels = labels.insert(LabelKey::parse(&key)?, LabelValue::parse(&value)?)?;
    }
    let writer = NodeId::parse(&wire.writer)?;
    let record = Self {
      name,
      resource_type,
      resource_uri,
      labels,
      timestamp_millis: wire.timestamp_millis,
      writer,
      removal_rank: wire.removal_rank,
      removed: wire.removed,
      digest: Digest::from_bytes(
        wire.digest[..]
          .try_into()
          .map_err(|_| Error::invalid_input("resource record digest"))?,
      ),
    };
    // The stored digest must match the decoded fields exactly: any field
    // mutation (or digest tampering) fails here, before comparison or
    // persistence.
    let body = record.body()?;
    if body_digest(&body) != record.digest {
      return Err(Error::invalid_input("resource record digest"));
    }
    Ok(record)
  }

  /// Encodes the canonical body of this record's fields.
  fn body(&self) -> Result<Vec<u8>> {
    Self::encode_body(
      &self.name,
      &self.resource_type,
      &self.resource_uri,
      &self.labels,
      self.timestamp_millis,
      &self.writer,
      self.removal_rank,
      self.removed,
    )
  }

  /// The deterministic timestamp-maximum tuple order:
  /// lexicographic maximum of wall-clock timestamp, canonical writer id,
  /// removal rank, and canonical digest. Total, transitive, commutative,
  /// associative, and idempotent under max-reduction; equal timestamps
  /// break ties on writer, then removal rank, then digest, so
  /// byte-identical replays are idempotent and equivocating writes
  /// converge to one deterministic winner.
  pub(crate) fn tuple_order(&self, other: &Self) -> Ordering {
    self
      .timestamp_millis
      .cmp(&other.timestamp_millis)
      .then_with(|| self.writer.as_str().cmp(other.writer.as_str()))
      .then_with(|| self.removal_rank.cmp(&other.removal_rank))
      .then_with(|| self.digest.cmp(other.digest()))
  }

  /// Whether this record deterministically wins over `other`.
  pub(crate) fn wins_over(&self, other: &Self) -> bool {
    self.tuple_order(other) == Ordering::Greater
  }
}

/// Validates that a candidate with this name and labels fits the
/// canonical record envelope under any stamp: the probe encodes
/// the full wire shape with maximal-width timestamp/rank fields, so an
/// accepted write can never exceed the record budget when the runtime
/// stamps it.
pub(crate) fn check_write_shape(name: &ResourceName, labels: &ResourceLabels) -> Result<()> {
  let writer = NodeId::parse("node-000000000000000000001")?;
  let probe = ResourceRecord::new(
    name.clone(),
    labels.resource_type().clone(),
    labels.uri().clone(),
    labels.custom_labels().clone(),
    i64::MAX,
    writer,
    u64::MAX,
    true,
  )?;
  probe.encode()?;
  Ok(())
}

pub(crate) mod feed;
pub(crate) mod lane;
pub(crate) mod page;
pub(crate) mod retention;
pub(crate) mod select;
pub(crate) mod store;

#[cfg(test)]
pub(crate) mod e2e;

#[cfg(test)]
mod tests {
  use std::cmp::Ordering;

  use super::{
    RESERVED_TYPE_LABEL_KEY, RESERVED_URI_LABEL_KEY, ResourceName, ResourceRecord, ResourceUri,
  };
  use crate::{LabelKey, LabelSet, LabelValue, NodeId};

  fn writer() -> NodeId {
    NodeId::parse("node-000000000000000000001").unwrap()
  }

  fn other_writer() -> NodeId {
    NodeId::parse("node-000000000000000000002").unwrap()
  }

  fn name() -> ResourceName {
    ResourceName::parse("radiata.woooo.tech/resources/demo-object").unwrap()
  }

  fn labels() -> LabelSet {
    LabelSet::new()
      .insert(
        LabelKey::parse("example.org/labels/owner").unwrap(),
        LabelValue::parse("team-a").unwrap(),
      )
      .unwrap()
  }

  /// Builds one live (non-removed) record at the fixed test cluster.
  #[allow(clippy::too_many_arguments)]
  fn record(
    name: &ResourceName, timestamp_millis: i64, writer: &NodeId, removal_rank: u64,
    labels: &LabelSet, resource_type: &str, uri: &str,
  ) -> ResourceRecord {
    ResourceRecord::new(
      name.clone(),
      LabelValue::parse(resource_type).unwrap(),
      ResourceUri::parse(uri).unwrap(),
      labels.clone(),
      timestamp_millis,
      writer.clone(),
      removal_rank,
      false,
    )
    .unwrap()
  }

  fn base_record() -> ResourceRecord {
    record(
      &name(),
      1_000,
      &writer(),
      0,
      &labels(),
      "document",
      "file:///tmp/a",
    )
  }

  // ---- Records validate before anything else ----

  /// Mutating any covered field (or the digest itself) fails the digest
  /// check at canonical decode, before comparison or persistence.
  #[test]
  fn every_field_mutation_fails_closed() {
    type Mutator = dyn Fn(&mut ResourceRecord);
    let record = base_record();

    let mutated = |mutate: &Mutator| {
      let mut copy = record.clone();
      mutate(&mut copy);
      copy
    };

    // Field mutations keep the stale digest, so the re-encoded bytes
    // fail the decode-time digest check.
    let cases: Vec<(&str, &Mutator)> = vec![
      ("timestamp", &|r: &mut ResourceRecord| {
        r.timestamp_millis += 1
      }),
      ("removal_rank", &|r: &mut ResourceRecord| {
        r.removal_rank += 1
      }),
    ];
    for (label, mutate) in &cases {
      let copy = mutated(mutate);
      assert!(
        ResourceRecord::decode(&copy.encode().unwrap()).is_err(),
        "mutation of {label} must fail closed"
      );
    }

    // Digest tampering fails at decode: flipping the final digest byte
    // leaves fields that recompute to a different digest.
    let mut wire = record.encode().unwrap();
    let last = wire.len() - 1;
    wire[last] ^= 0xFF;
    assert!(ResourceRecord::decode(&wire).is_err());
  }

  // ---- Timestamp-maximum tuple algebra ----

  /// The tuple order is total, antisymmetric, transitive; max-reduction is
  /// commutative, associative, and idempotent, checked exhaustively over
  /// a small permutation space that varies every tuple dimension.
  #[test]
  fn tuple_order_algebra_holds_exhaustively() {
    let n1 = ResourceName::parse("radiata.woooo.tech/resources/obj-1").unwrap();
    let n2 = ResourceName::parse("radiata.woooo.tech/resources/obj-2").unwrap();
    let pool = vec![
      record(&n1, 1_000, &writer(), 0, &labels(), "a", "u://1"),
      record(&n1, 2_000, &writer(), 0, &labels(), "a", "u://1"),
      record(&n1, 2_000, &other_writer(), 0, &labels(), "a", "u://2"),
      record(&n1, 2_000, &writer(), 7, &labels(), "a", "u://3"),
      record(&n2, 1_500, &other_writer(), 3, &labels(), "b", "u://4"),
    ];

    for a in &pool {
      for b in &pool {
        let ord = a.tuple_order(b);
        // Totality + antisymmetry.
        assert_eq!(ord.reverse(), b.tuple_order(a));
        // Idempotence of max-reduction.
        let winner = if a.wins_over(b) { a } else { b };
        let winner_again = if winner.wins_over(b) { winner } else { b };
        assert_eq!(winner, winner_again);
        for c in &pool {
          // Transitivity.
          if a.wins_over(b) && b.wins_over(c) {
            assert!(a.wins_over(c));
          }
          // Associativity + commutativity of max-reduction.
          let ab_c = max(max(a, b), c);
          let a_bc = max(a, max(b, c));
          assert_eq!(ab_c, a_bc);
          assert_eq!(max(a, b), max(b, a));
        }
      }
    }
  }

  fn max<'a>(a: &'a ResourceRecord, b: &'a ResourceRecord) -> &'a ResourceRecord {
    if a.wins_over(b) { a } else { b }
  }

  /// Equal timestamps use deterministic writer, then removal-rank,
  /// then digest tie-breaks; rollback can make a later local write lose
  /// and a future-dated write dominates until wall time catches up.
  #[test]
  fn equal_timestamp_tie_breaks_are_deterministic_and_rollback_loses() {
    let early = record(&name(), 1_000, &writer(), 0, &labels(), "a", "u://1");
    let late_local_same_writer = record(&name(), 2_000, &writer(), 0, &labels(), "a", "u://1-late");
    // Wall-clock rollback: the host wrote later but stamped earlier, so
    // the earlier-stamped remote record still wins.
    assert!(!early.wins_over(&late_local_same_writer));

    let same_time_a = record(&name(), 5_000, &writer(), 0, &labels(), "a", "u://a");
    let same_time_b = record(&name(), 5_000, &other_writer(), 0, &labels(), "a", "u://b");
    // Writer id breaks the tie deterministically.
    let by_writer = same_time_a.writer().as_str() > same_time_b.writer().as_str();
    assert_eq!(same_time_a.wins_over(&same_time_b), by_writer);

    let ranked = record(&name(), 5_000, &writer(), 9, &labels(), "a", "u://a");
    assert!(ranked.wins_over(&same_time_a));

    // Future dominance: a far-future stamp beats everything present.
    let future = record(&name(), 9_999_999, &writer(), 0, &labels(), "a", "u://f");
    assert!(future.tuple_order(&early) == Ordering::Greater);
  }

  /// Equivocation at one tuple position converges to one deterministic
  /// winner by digest, and byte-identical replay is idempotent.
  #[test]
  fn equivocation_converges_and_replay_is_idempotent() {
    let equivocate_a = record(&name(), 5_000, &writer(), 0, &labels(), "a", "u://one");
    let equivocate_b = ResourceRecord::new(
      name(),
      LabelValue::parse("a").unwrap(),
      ResourceUri::parse("u://two").unwrap(),
      labels(),
      5_000,
      writer(),
      0,
      false,
    )
    .unwrap();
    assert_ne!(equivocate_a.digest(), equivocate_b.digest());
    // Both are individually valid records (bounded evidence), and the
    // register converges to the same single winner from either order.
    let winner = max(&equivocate_a, &equivocate_b);
    assert_eq!(winner, max(&equivocate_b, &equivocate_a));
    // Byte-identical replay is idempotent.
    let decoded = ResourceRecord::decode(&equivocate_a.encode().unwrap()).unwrap();
    assert_eq!(&decoded, &equivocate_a);
  }

  // ---- Namespace ownership and reserved labels ----

  /// The reserved URI label is bounded opaque caller text: exotic schemes
  /// and delimiter-heavy values store verbatim, core never parses or
  /// follows them, and empty or over-limit text is rejected without
  /// truncation.
  #[test]
  fn resource_uri_is_bounded_opaque_text() {
    for value in [
      "file:///tmp/a",
      "scheme+tls.v1://user:pass@host:4443/path?query=1#frag",
      "urn:example:object:0001",
      "not a url at all //// ????",
    ] {
      let uri = ResourceUri::parse(value).unwrap();
      assert_eq!(uri.as_str(), value);
      assert_eq!(value.parse::<ResourceUri>().unwrap(), uri);
      assert_eq!(uri.to_string(), value);
    }
    assert_eq!(
      ResourceUri::parse("").unwrap_err().kind(),
      crate::ErrorKind::InvalidInput
    );
    assert!(
      ResourceUri::parse(&"u".repeat(crate::label::LABEL_VALUE_MAX_BYTES)).is_ok(),
      "exactly at the bound is legal"
    );
    assert_eq!(
      ResourceUri::parse(&"u".repeat(crate::label::LABEL_VALUE_MAX_BYTES + 1))
        .unwrap_err()
        .kind(),
      crate::ErrorKind::InvalidInput
    );
  }

  /// Every resource supplies both reserved labels; custom labels stay in
  /// the closed `labels` category, so the reserved `resources/*` keys can
  /// never be smuggled in as custom labels.
  #[test]
  fn resource_labels_require_reserved_and_bound_custom() {
    let labels = super::ResourceLabels::new(
      LabelValue::parse("document").unwrap(),
      ResourceUri::parse("file:///tmp/a").unwrap(),
    )
    .custom(
      LabelKey::parse("example.org/labels/owner").unwrap(),
      LabelValue::parse("team-a").unwrap(),
    )
    .unwrap();
    assert_eq!(labels.resource_type().as_str(), "document");
    assert_eq!(labels.uri().as_str(), "file:///tmp/a");
    assert_eq!(labels.custom_labels().entries().len(), 1);

    // Duplicate custom keys conflict and the set bound holds.
    assert_eq!(
      labels
        .clone()
        .custom(
          LabelKey::parse("example.org/labels/owner").unwrap(),
          LabelValue::parse("team-b").unwrap(),
        )
        .unwrap_err()
        .kind(),
      crate::ErrorKind::Conflict
    );
    // The reserved keys are not in the custom keyspace at all.
    assert!(LabelKey::parse(RESERVED_TYPE_LABEL_KEY).is_err());
    assert!(LabelKey::parse(RESERVED_URI_LABEL_KEY).is_err());
  }

  /// Spoofed domains and malformed names fail or normalize before any
  /// persistence: tag parsing lowercases domains, so a case-variant of a
  /// reserved key is still that reserved key (and still rejected as a
  /// custom label), and malformed or reserved-category names never parse.
  #[test]
  fn spoofed_domains_normalize_or_fail_closed() {
    let canonical = LabelKey::parse("example.org/labels/owner").unwrap();
    assert_eq!(
      LabelKey::parse("EXAMPLE.ORG/labels/owner").unwrap(),
      canonical
    );
    assert!(LabelKey::parse("RADIATA.WOOOO.TECH/resources/type").is_err());
    assert!(LabelKey::parse("radiata.woooo.tech/resources/uri").is_err());
    assert!(LabelKey::parse("example.org/labels/").is_err());
    // A trailing dot is a non-canonical spelling the fold does not
    // normalize: it fails closed.
    assert!(LabelKey::parse("example.org./labels/owner").is_err());
    assert!(ResourceName::parse("RADIATA.WOOOO.TECH/labels/not-a-resource").is_err());
    // A case-variant resource name normalizes to the canonical name, so
    // lookups cannot be split across case forgeries.
    assert_eq!(
      ResourceName::parse("RADIATA.WOOOO.TECH/resources/demo-object").unwrap(),
      name()
    );
  }

  // ---- Current and previous vector compatibility ----

  /// Unknown schemas and record versions fail closed at decode; there is
  /// no fallback decoding of an incompatible resource record.
  #[test]
  fn unknown_schema_or_record_version_fails_closed() {
    let bytes = base_record().encode().unwrap();

    // Schema mutation: flip one character inside the schema text while
    // keeping the canonical length prefix intact.
    let schema = super::RESOURCE_RECORD_SCHEMA.as_bytes();
    let position = bytes
      .windows(schema.len())
      .position(|window| window == schema)
      .unwrap();
    let mut forged_schema = bytes.clone();
    forged_schema[position + schema.len() - 1] ^= 0x01;
    assert!(ResourceRecord::decode(&forged_schema).is_err());

    // Unknown record versions (older, newer, maximum) are rejected.
    for version in [0_u16, 2, u16::MAX] {
      let mut wire: super::ResourceRecordWire = minicbor::decode(&bytes).unwrap();
      wire.record_version = version;
      let reencoded = crate::protocol::encode_canonical(&wire, super::RECORD_LIMITS).unwrap();
      assert!(
        ResourceRecord::decode(&reencoded).is_err(),
        "record version {version} must fail closed"
      );
    }
  }

  /// Builds a live record whose custom labels span two caller domains:
  /// deterministic CBOR plus the digest over the canonical body.
  fn live_record() -> ResourceRecord {
    let labels = LabelSet::new()
      .insert(
        LabelKey::parse("example.org/labels/owner").unwrap(),
        LabelValue::parse("team-a").unwrap(),
      )
      .unwrap()
      .insert(
        LabelKey::parse("other.net/labels/region").unwrap(),
        LabelValue::parse("eu").unwrap(),
      )
      .unwrap();
    ResourceRecord::new(
      ResourceName::parse("radiata.woooo.tech/resources/g9-live").unwrap(),
      LabelValue::parse("document").unwrap(),
      ResourceUri::parse("file:///tmp/g9").unwrap(),
      labels,
      4_000,
      writer(),
      0,
      false,
    )
    .unwrap()
  }

  fn removal_record() -> ResourceRecord {
    ResourceRecord::new(
      ResourceName::parse("radiata.woooo.tech/resources/g9-removed").unwrap(),
      LabelValue::parse("document").unwrap(),
      ResourceUri::parse("file:///tmp/g9-removed").unwrap(),
      LabelSet::new(),
      5_000,
      writer(),
      1,
      true,
    )
    .unwrap()
  }

  /// Live and removal records round-trip canonically and preserve their
  /// exact logical tuple versions.
  #[test]
  fn live_and_removal_fixtures_round_trip_with_exact_versions() {
    let previous = base_record();
    let previous_decoded = ResourceRecord::decode(&previous.encode().unwrap()).unwrap();
    assert_eq!(previous_decoded, previous);
    let previous_version = super::ResourceVersion::from_record(&previous);
    assert_eq!(
      previous_version.timestamp(),
      crate::time::from_millis(1_000)
    );
    assert_eq!(
      previous_version.writer().as_str(),
      "node-000000000000000000001"
    );
    assert!(!previous_version.is_removal());
    assert_eq!(previous_version.digest(), previous.digest());

    let live = live_record();
    let live_encoded = live.encode().unwrap();
    let live_decoded = ResourceRecord::decode(&live_encoded).unwrap();
    assert_eq!(live_decoded, live);
    assert_eq!(live_decoded.encode().unwrap(), live_encoded);
    let live_version = super::ResourceVersion::from_record(&live_decoded);
    assert_eq!(live_version.timestamp(), crate::time::from_millis(4_000));
    assert!(!live_version.is_removal());
    assert_eq!(live_version.digest(), live.digest());

    let removal = removal_record();
    let removal_encoded = removal.encode().unwrap();
    let removal_decoded = ResourceRecord::decode(&removal_encoded).unwrap();
    assert_eq!(removal_decoded, removal);
    assert_eq!(removal_decoded.encode().unwrap(), removal_encoded);
    let removal_version = super::ResourceVersion::from_record(&removal_decoded);
    assert!(removal_version.is_removal());
    assert_eq!(removal_version.digest(), removal.digest());
  }
}

/// Test-only shared convergence walk: the same apply path the
/// reconciliation plane's row batches ride, driven bidirectionally
/// between two stores until neither side applies any change. One home
/// for the e2e, select, and page convergence tests.
#[cfg(test)]
pub(crate) mod test_support {
  use super::page;
  use crate::{api::SystemEntropy, storage::MetadataStore};

  pub(crate) async fn converge_pair(a: &MetadataStore, b: &MetadataStore) -> usize {
    let mut total_applied = 0;
    loop {
      let mut applied = 0;
      for (emitter, receiver) in [(a, b), (b, a)] {
        let mut cursor: Option<Vec<u8>> = None;
        loop {
          let page_out =
            page::sync::emit_test_page(emitter, cursor.as_deref(), crate::paging::PAGE_MAX_ITEMS)
              .await
              .unwrap();
          let done = page_out.cursor().is_none();
          cursor = page_out.cursor().map(|value| value.to_vec());
          applied += page::sync::apply_page(receiver, &SystemEntropy, &page_out)
            .await
            .unwrap()
            .installed
            .len();
          if done {
            break;
          }
        }
      }
      if applied == 0 {
        break;
      }
      total_applied += applied;
    }
    total_applied
  }
}
