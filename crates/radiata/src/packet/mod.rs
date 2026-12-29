//! Opaque directed packet streams.
//!
//! The data-plane unit is an opaque packet stream; core carries no
//! application request or response semantics for it.
//! [`crate::NodeHandle::open_stream`] allocates the
//! core-generated [`TraceId`] synchronously and performs no body delivery;
//! [`OutboundStream::send_sync`] waits only for the destination's
//! current-process admission acknowledgement, while
//! [`OutboundStream::send_async`] returns a [`RouteHandle`] immediately and
//! exposes in-memory route status through the `GetRoute` query.
//!
//! Bodies are standard [`Stream`]s of ordered chunks. Core frames and
//! forwards body chunks with constant memory and backpressure over one
//! authenticated session, preserves byte order, never persists payload
//! bytes, and never replays or resumes an interrupted stream: route or
//! session interruption ends the stream with `StreamInterrupted`.

pub(crate) mod observe;
pub(crate) mod wire;

use std::{
  cell::OnceCell,
  collections::BTreeMap,
  fmt, future,
  pin::Pin,
  sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
  },
  task::{Context, Poll},
  time::SystemTime,
};

use futures_core::{Stream, stream::BoxStream};
use futures_util::StreamExt as _;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, oneshot};
use tokio_stream::wrappers::ReceiverStream;

use crate::{
  Error, ErrorKind, NodeId, ProtocolTag, QualifiedTag, Result, Selector, TraceId,
  api::BoxFuture,
  extension_registry::ExtensionRegistry,
  routing::{path_entry_bound, validate_path_shape},
  runtime::RuntimeClient,
  time::now,
};

/// The caller-selected routing policy for one stream: the canonical tag
/// of a policy registered in the node's
/// [`ExtensionRegistry`](crate::ExtensionRegistry). The tag resolves at
/// admission, so an unregistered policy fails there with its typed
/// error.
///
/// The built-in [`RoutingPolicy::DIRECT`] policy never relays: a stream
/// under it is delivered over the authenticated session to the exact
/// destination node, and the node's configured route policy plans the
/// route when the destination is not directly connected. Any other
/// registered policy plans the route for its stream itself, and its plan
/// is carried in the packet's route envelope.
/// Selection among label-matching members is a separate concern:
/// [`StreamTarget::MatchingNodes`] with the registered load balancer.
#[derive(Clone, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct RoutingPolicy(QualifiedTag);

pub(crate) const DIRECT_POLICY_TAG: &str = "radiata.woooo.tech/route-policies/direct";

impl RoutingPolicy {
  /// The built-in direct policy: the stream carries no relay policy of
  /// its own, so the node's configured route policy keeps planning the
  /// route to a destination that is not directly connected.
  pub const DIRECT: Self = Self(QualifiedTag::from_static(DIRECT_POLICY_TAG));

  /// Parses one routing-policy tag: any canonical qualified tag. The
  /// built-in policies live under the built-in domain's
  /// `route-policies` category; a caller-defined policy is any tag under
  /// a caller-owned domain: exactly the registration key of the
  /// caller's [`crate::RouteNextHop`] implementation.
  pub fn parse(value: &str) -> Result<Self> {
    Ok(Self(QualifiedTag::parse(value)?))
  }

  /// The canonical tag text.
  pub fn as_str(&self) -> &str {
    self.0.as_str()
  }

  /// The policy's qualified tag: the extension registry's lookup key.
  pub const fn tag(&self) -> &QualifiedTag {
    &self.0
  }
}

impl From<QualifiedTag> for RoutingPolicy {
  fn from(tag: QualifiedTag) -> Self {
    Self(tag)
  }
}

impl fmt::Display for RoutingPolicy {
  fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
    formatter.write_str(self.as_str())
  }
}

impl fmt::Debug for RoutingPolicy {
  fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
    formatter
      .debug_tuple("RoutingPolicy")
      .field(&self.as_str())
      .finish()
  }
}

/// The maximum number of metadata entries in one stream.
pub(crate) const METADATA_MAX_ENTRIES: usize = 256;

/// The maximum summed metadata key and value bytes in one stream.
pub(crate) const METADATA_MAX_BYTES: usize = 32 * 1_024;

/// The per-chunk streaming quantum in bytes. Total stream length is not a
/// public limit; core chunks large caller writes stay constant-memory.
pub(crate) const MAX_CHUNK_BYTES: usize = 32 * 1_024;

/// The maximum number of hops one caller-named path may carry. Admission
/// validates every hop, so the bound keeps that work finite independently
/// of the caller's hop budget.
pub(crate) const STREAM_PATH_MAX_HOPS: usize = 64;

/// A stream destination: an exact authenticated node, one node selected
/// by the registered load balancer from the members whose owned labels
/// match the selector, or an ordered path the caller names itself.
#[non_exhaustive]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum StreamTarget {
  /// Delivers to exactly this authenticated node.
  Exact(NodeId),
  /// Delivers to the single node a registered load-balancing policy
  /// selects among the label-matching members.
  MatchingNodes(Selector),
  /// Delivers along the caller's ordered path: `path` lists the nodes the
  /// stream is forwarded through, excluding this node and ending at
  /// `destination`. Admission validates the path and then every hop
  /// follows it exactly; no routing policy decides a hop of it.
  Path {
    /// The final node of `path`: the stream's destination.
    destination: NodeId,
    /// The ordered hops from the origin to `destination`, ending at
    /// `destination`.
    path: Vec<NodeId>,
  },
}

/// Validates the caller-named path shape before any delivery work: it
/// must be non-empty, duplicate-free, end at the destination, and carry at
/// most `max_hops` relays, which is at most `max_hops + 1` entries, since
/// the origin's dispatch consumes no budget and arrival is checked before
/// it; the core path bound also applies. Admission then validates
/// reachability: every hop must be a known member, and the first hop a
/// live session this node can send over.
pub(crate) fn validate_caller_path(
  destination: &NodeId, path: &[NodeId], max_hops: u32,
) -> Result<()> {
  validate_path_shape(
    path,
    STREAM_PATH_MAX_HOPS.min(path_entry_bound(max_hops)),
    "stream path",
  )?;
  if path.last() != Some(destination) {
    return Err(Error::invalid_input("stream path"));
  }
  Ok(())
}

/// The caller-selected routing policy for one stream.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StreamPolicy {
  routing_policy: RoutingPolicy,
  load_balancing: Option<QualifiedTag>,
  max_hops: u32,
}

impl StreamPolicy {
  /// Selects a routing policy and a nonzero hop budget. The policy tag is
  /// resolved against the extension registry at admission, so a tag no
  /// registration names is rejected there.
  pub fn new(routing_policy: RoutingPolicy, max_hops: u32) -> Result<Self> {
    if max_hops == 0 {
      return Err(Error::invalid_input("stream hop budget"));
    }
    Ok(Self {
      routing_policy,
      load_balancing: None,
      max_hops,
    })
  }

  /// The built-in direct policy with a nonzero hop budget: the
  /// convenience form of [`StreamPolicy::new`] for the common case.
  pub fn direct(max_hops: u32) -> Result<Self> {
    Self::new(RoutingPolicy::DIRECT, max_hops)
  }

  /// Selects a load-balancing policy for matching-node targets. Exact-node
  /// targets reject a load balancer at `open_stream`.
  pub fn load_balancer(mut self, value: QualifiedTag) -> Self {
    self.load_balancing = Some(value);
    self
  }

  pub fn routing_policy(&self) -> &RoutingPolicy {
    &self.routing_policy
  }

  pub fn load_balancing_policy(&self) -> Option<&QualifiedTag> {
    self.load_balancing.as_ref()
  }

  pub fn max_hops(&self) -> u32 {
    self.max_hops
  }
}

/// A bounded canonical metadata label map carried by one stream.
///
/// Bounds are enforced at [`StreamMetadata::insert`]: at most
/// `METADATA_MAX_ENTRIES` entries and `METADATA_MAX_BYTES` summed key
/// and value bytes. Keys are unique and ordered by canonical tag text, so
/// the wire encoding is deterministic.
#[derive(Clone, Default, Eq, PartialEq)]
pub struct StreamMetadata {
  entries: BTreeMap<QualifiedTag, Arc<[u8]>>,
  total_bytes: usize,
}

impl StreamMetadata {
  pub fn new() -> Self {
    Self::default()
  }

  /// Inserts one label, enforcing uniqueness and the bounded-map limits.
  pub fn insert(mut self, key: QualifiedTag, value: Arc<[u8]>) -> Result<Self> {
    if self.entries.contains_key(&key) {
      return Err(Error::conflict("stream metadata"));
    }
    let added = key.as_str().len() + value.len();
    if self.entries.len() >= METADATA_MAX_ENTRIES || self.total_bytes + added > METADATA_MAX_BYTES {
      return Err(Error::resource_exhausted("stream metadata"));
    }
    self.total_bytes += added;
    self.entries.insert(key, value);
    Ok(self)
  }

  pub fn get(&self, key: &QualifiedTag) -> Option<&[u8]> {
    self.entries.get(key).map(AsRef::as_ref)
  }

  pub fn entries(&self) -> impl ExactSizeIterator<Item = (&QualifiedTag, &[u8])> {
    self
      .entries
      .iter()
      .map(|(key, value)| (key, value.as_ref()))
  }
}

impl fmt::Debug for StreamMetadata {
  fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
    formatter
      .debug_struct("StreamMetadata")
      .field("entries", &self.entries.len())
      .field("total_bytes", &self.total_bytes)
      .finish()
  }
}

/// A caller-owned stream body: the standard [`Stream`] of ordered
/// chunks with the crate's typed error. Core pulls chunks with
/// backpressure; a `None` item ends the stream.
///
/// The erased form core carries across the runtime boundary.
pub(crate) type BodyStream = BoxStream<'static, Result<Arc<[u8]>>>;

/// A one-shot body that yields exactly one bounded chunk (core sync and
/// control streams).
#[derive(Debug)]
pub(crate) struct StaticBody {
  bytes: Option<Arc<[u8]>>,
}

impl StaticBody {
  pub(crate) const fn new(bytes: Arc<[u8]>) -> Self {
    Self { bytes: Some(bytes) }
  }
}

impl Stream for StaticBody {
  type Item = Result<Arc<[u8]>>;

  fn poll_next(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
    Poll::Ready(self.bytes.take().map(Ok))
  }
}

/// An outbound stream with its core-allocated [`TraceId`], created by
/// [`crate::NodeHandle::open_stream`] before any delivery work starts.
pub struct OutboundStream {
  trace_id: TraceId,
  target: StreamTarget,
  routing_policy: RoutingPolicy,
  load_balancer: Option<QualifiedTag>,
  max_hops: u32,
  protocol: ProtocolTag,
  metadata: StreamMetadata,
  runtime: RuntimeClient,
  return_slot: Option<Arc<Semaphore>>,
}

impl OutboundStream {
  pub(crate) fn new(
    trace_id: TraceId, target: StreamTarget, policy: StreamPolicy, protocol: ProtocolTag,
    metadata: StreamMetadata, runtime: RuntimeClient,
  ) -> Self {
    Self {
      trace_id,
      target,
      routing_policy: policy.routing_policy().clone(),
      load_balancer: policy.load_balancing_policy().cloned(),
      max_hops: policy.max_hops(),
      protocol,
      metadata,
      runtime,
      return_slot: None,
    }
  }

  /// The trace ID allocated synchronously at creation, readable before
  /// either send path starts consuming the body.
  pub fn trace_id(&self) -> &TraceId {
    &self.trace_id
  }

  /// Streams the body and waits only for the destination's current-process
  /// admission acknowledgement: the returned [`DeliveryAck`]
  /// proves authenticated admission to the destination's bounded incoming
  /// stream, never durable retention, processing, or success. The pump
  /// bounds first-hop exploration and admission, not time spent waiting
  /// for submission or a caller's policy. A caller timeout stops waiting;
  /// it does not revoke an already submitted stream.
  pub fn send_sync<S>(self, body: S) -> BoxFuture<'static, Result<DeliveryAck>>
  where
    S: Stream<Item = Result<Arc<[u8]>>> + Send + 'static, {
    Box::pin(async move {
      let trace_id = self.trace_id.clone();
      let (request, outcome) = self.into_request(Box::pin(body))?;
      request.runtime.send_packet(request.inner).await?;
      if let Some(permit) = request.return_permit {
        permit.forget();
      }
      match outcome.await {
        Ok(Ok(admission)) => Ok(DeliveryAck::new(
          trace_id,
          admission.by,
          admission.admitted_at,
        )),
        Ok(Err(kind)) => Err(Error::from_parts(kind, "packet admission")),
        Err(_) => Err(Error::stream_interrupted("packet stream")),
      }
    })
  }

  /// Queues the stream without waiting for destination admission. On
  /// success, `node.routes().get(&handle)` can observe the route immediately,
  /// even before a destination is selected. Terminal records may be evicted.
  /// A full queue returns [`ErrorKind::Overloaded`]; a route table full of
  /// active streams returns [`ErrorKind::ResourceExhausted`].
  pub fn send_async<S>(self, body: S) -> Result<RouteHandle>
  where
    S: Stream<Item = Result<Arc<[u8]>>> + Send + 'static, {
    let handle = RouteHandle {
      trace_id: self.trace_id.clone(),
    };
    let (request, _) = self.into_request(Box::pin(body))?;
    request.runtime.try_send_packet(request.inner)?;
    if let Some(permit) = request.return_permit {
      permit.forget();
    }
    Ok(handle)
  }

  fn into_request(
    self, body: BodyStream,
  ) -> Result<(SendRequest, oneshot::Receiver<RoutedAckOutcome>)> {
    // An ACK identifies only the session and trace. The return right
    // must outlive eviction of this trace from bounded route history.
    // Cancelling or failing before publication releases the permit.
    let return_permit = self
      .return_slot
      .map(Semaphore::try_acquire_owned)
      .transpose()
      .map_err(|_| Error::conflict("packet return stream"))?;
    let (notify, outcome) = oneshot::channel();
    let inner = OutboundRequest {
      replyable: return_permit.is_none(),
      trace_id: self.trace_id,
      target: self.target,
      routing_policy: self.routing_policy,
      load_balancer: self.load_balancer,
      max_hops: self.max_hops,
      protocol: self.protocol,
      metadata: self.metadata,
      body,
      ack_notify: notify,
    };
    Ok((
      SendRequest {
        inner,
        runtime: self.runtime,
        return_permit,
      },
      outcome,
    ))
  }
}

impl fmt::Debug for OutboundStream {
  fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
    formatter
      .debug_struct("OutboundStream")
      .field("trace_id", &self.trace_id)
      .field("target", &self.target)
      .field("protocol", &self.protocol)
      .finish_non_exhaustive()
  }
}

/// Helper pairing an [`OutboundRequest`] with the runtime client that owns
/// its delivery.
struct SendRequest {
  inner: OutboundRequest,
  runtime: RuntimeClient,
  return_permit: Option<OwnedSemaphorePermit>,
}

/// The reply context an admitted incoming stream needs to derive a
/// caller-owned return stream: the registry that gates protocol labels and
/// the runtime client that routes outbound streams.
pub(crate) struct PacketReplyContext {
  registry: Arc<ExtensionRegistry>,
  runtime: RuntimeClient,
  slot: Option<OnceCell<Arc<Semaphore>>>,
}

impl PacketReplyContext {
  pub(crate) fn new(
    registry: Arc<ExtensionRegistry>, runtime: RuntimeClient, replyable: bool,
  ) -> Self {
    Self {
      registry,
      runtime,
      slot: replyable.then(OnceCell::new),
    }
  }
}

/// An admitted incoming packet stream handed to the registered
/// [`crate::PacketConsumer`]. `source` is the origin the frame claims and
/// `destination` is this node; each hop authenticates its immediate
/// predecessor, so the origin identity is hop-attested and unverified end
/// to end. The body preserves wire order.
pub struct IncomingStream {
  source: NodeId,
  destination: NodeId,
  trace_id: TraceId,
  protocol: ProtocolTag,
  metadata: StreamMetadata,
  body: BodyStream,
  reply: PacketReplyContext,
}

impl IncomingStream {
  pub(crate) fn new(
    source: NodeId, destination: NodeId, trace_id: TraceId, protocol: ProtocolTag,
    metadata: StreamMetadata, body: BodyStream, reply: PacketReplyContext,
  ) -> Self {
    Self {
      source,
      destination,
      trace_id,
      protocol,
      metadata,
      body,
      reply,
    }
  }

  /// The reply half of the admitting node: consumers derive addressed
  /// internal-plane signals (e.g. the leave-applied receipt) through it.
  pub(crate) fn reply_runtime(&self) -> RuntimeClient {
    self.reply.runtime.clone()
  }

  pub fn source(&self) -> &NodeId {
    &self.source
  }

  pub fn destination(&self) -> &NodeId {
    &self.destination
  }

  pub fn trace_id(&self) -> &TraceId {
    &self.trace_id
  }

  pub fn protocol(&self) -> &ProtocolTag {
    &self.protocol
  }

  pub fn metadata(&self) -> &StreamMetadata {
    &self.metadata
  }

  /// The admitted body stream in wire order. A channel that closes
  /// without an end item yields one `StreamInterrupted` error; there is
  /// no replay and no continuation.
  pub fn body(&mut self) -> Pin<&mut (dyn Stream<Item = Result<Arc<[u8]>>> + Send)> {
    self.body.as_mut()
  }

  /// Derives a caller-owned return stream to the authenticated source:
  /// the endpoints are swapped and the incoming `TraceId` is reused. Core
  /// assigns no return meaning, never completes another stream by
  /// correlation, and the derived stream targets the exact source node
  /// with the caller-supplied protocol and metadata. Both reply variants
  /// share **one submission per request**. A second send conflicts even
  /// after delivery or eviction: late failures carry no attempt identifier.
  /// Cancellation or rejection before local enqueue leaves the slot available.
  /// A return stream cannot itself be answered with the same trace. Neither
  /// can an unmarked stream received via a hop that did not negotiate the
  /// return-stream feature. Derivation then returns [`ErrorKind::Conflict`].
  /// A live, failed, or still ACK-addressable outbound route also conflicts.
  /// Use [`crate::NodeHandle::open_stream`] for further messages or retries.
  ///
  /// The reply carries a single-hop budget: it is delivered directly
  /// whenever the source is directly connected, and it may pass through
  /// at most one relay (a path of the relay plus the source, which is
  /// exactly what a one-relay budget carries). This is the convenience
  /// variant for the common request/reply hop; a reply whose source sits
  /// more than one relay away needs
  /// [`Self::derive_return_stream_with_hops`].
  pub fn derive_return_stream(
    &self, protocol: ProtocolTag, metadata: StreamMetadata,
  ) -> Result<OutboundStream> {
    self.derive_reply(protocol, metadata, 1)
  }

  /// Derives a caller-owned return stream to the authenticated source
  /// under an explicit relay budget: the endpoints are swapped, the
  /// incoming `TraceId` is reused, and exactly like
  /// [`Self::derive_return_stream`] the caller owns every reply meaning:
  /// the protocol, the body, and any correlation between the two
  /// directions. Both variants share the same single submission slot.
  ///
  /// `max_hops` is the number of relays the reply may traverse (at least
  /// one, rejected as `InvalidInput` otherwise). The routing plane still
  /// delivers directly whenever the source is directly connected and
  /// plans the route through the node's next-hop policy only for a
  /// destination that is not, so the same call is correct on direct and
  /// relayed return paths. Use
  /// this variant when the source of the incoming stream is not a direct
  /// peer, since a request that arrived over a relay chain must be
  /// answered over one. Keep [`Self::derive_return_stream`] when the
  /// source is directly connected or a single relay away, where the
  /// implicit one-hop budget already covers the return path.
  ///
  /// An exhausted budget ends the reply with a typed delivery failure at
  /// this node; core never continues a reply past the caller's budget.
  ///
  /// With the built-in policies, a confirmed dead end before admission
  /// can trigger a bounded search for another first hop under the same
  /// trace. The library never replays the body after admission or retries
  /// an ambiguous outcome. As with any stream, use an application receipt
  /// to confirm consumption. See the [`guide`](crate::guide).
  ///
  /// ```
  /// use futures_util::StreamExt;
  /// use radiata::{BoxFuture, IncomingStream, PacketConsumer, Result, StreamMetadata};
  ///
  /// /// A consumer for an application request protocol.
  /// #[derive(Debug)]
  /// struct Replying;
  ///
  /// impl PacketConsumer for Replying {
  ///     fn accept<'a>(&'a self, mut packet: IncomingStream) -> BoxFuture<'a, Result<()>> {
  ///         Box::pin(async move {
  ///             // Finish the request before sending a return through its relays.
  ///             while let Some(chunk) = packet.body().next().await {
  ///                 let _bytes = chunk?;
  ///             }
  ///             let reply = packet.derive_return_stream_with_hops(
  ///                 packet.protocol().clone(),
  ///                 StreamMetadata::new(),
  ///                 4,
  ///             )?;
  ///             // The reply body and its meaning are the application's.
  ///             let _ = reply;
  ///             Ok(())
  ///         })
  ///     }
  /// }
  /// ```
  pub fn derive_return_stream_with_hops(
    &self, protocol: ProtocolTag, metadata: StreamMetadata, max_hops: u32,
  ) -> Result<OutboundStream> {
    self.derive_reply(protocol, metadata, max_hops)
  }

  /// The one derivation both reply variants share: the registry gate and
  /// the reply's target, trace, and budget wiring. A reply carries the
  /// built-in direct routing policy: it is addressed to the exact
  /// authenticated source, so no stream-level relay policy applies.
  fn derive_reply(
    &self, protocol: ProtocolTag, metadata: StreamMetadata, max_hops: u32,
  ) -> Result<OutboundStream> {
    let slot = self
      .reply
      .slot
      .as_ref()
      .ok_or_else(|| Error::conflict("packet return stream"))?;
    if !self.reply.registry.has_protocol(&protocol)? {
      return Err(Error::unsupported("packet protocol"));
    }
    if max_hops == 0 {
      return Err(Error::invalid_input("stream hop budget"));
    }
    let mut reply = OutboundStream::new(
      self.trace_id.clone(),
      StreamTarget::Exact(self.source.clone()),
      StreamPolicy::direct(max_hops)?,
      protocol,
      metadata,
      self.reply.runtime.clone(),
    );
    reply.return_slot = Some(Arc::clone(slot.get_or_init(|| Arc::new(Semaphore::new(1)))));
    Ok(reply)
  }
}

impl fmt::Debug for IncomingStream {
  fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
    formatter
      .debug_struct("IncomingStream")
      .field("source", &self.source)
      .field("destination", &self.destination)
      .field("trace_id", &self.trace_id)
      .field("protocol", &self.protocol)
      .field("metadata", &self.metadata)
      .finish_non_exhaustive()
  }
}

/// The destination's current-process admission acknowledgement.
/// It carries no durable-retention, processing, or success claim.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DeliveryAck {
  trace_id: TraceId,
  destination: NodeId,
  admitted_at: SystemTime,
}

impl DeliveryAck {
  pub(crate) const fn new(trace_id: TraceId, destination: NodeId, admitted_at: SystemTime) -> Self {
    Self {
      trace_id,
      destination,
      admitted_at,
    }
  }

  pub fn trace_id(&self) -> &TraceId {
    &self.trace_id
  }

  pub fn destination(&self) -> &NodeId {
    &self.destination
  }

  pub fn admitted_at(&self) -> SystemTime {
    self.admitted_at
  }
}

/// A handle to one in-flight or completed route, returned by
/// [`OutboundStream::send_async`] and accepted by the `GetRoute` query.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct RouteHandle {
  trace_id: TraceId,
}

impl RouteHandle {
  pub fn trace_id(&self) -> &TraceId {
    &self.trace_id
  }

  /// Rebuilds the handle of one known route record (event emission).
  pub(crate) const fn from_trace_id(trace_id: TraceId) -> Self {
    Self { trace_id }
  }
}

/// One observed route state. Terminal states are `Delivered` and `Failed`.
#[non_exhaustive]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RouteState {
  Routing,
  Streaming,
  Delivered,
  Failed(ErrorKind),
}

/// One bounded in-memory observation of a route: trace metadata only,
/// never payload bytes, and no durability claim.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RouteStatusView {
  handle: RouteHandle,
  selected_node: Option<NodeId>,
  state: RouteState,
  bytes_forwarded: u64,
  updated_at: SystemTime,
}

impl RouteStatusView {
  pub fn handle(&self) -> &RouteHandle {
    &self.handle
  }

  /// The route trace id; the handle already carries the same identity, so
  /// this accessor derives from it and keeps no duplicate field.
  pub fn trace_id(&self) -> &TraceId {
    self.handle.trace_id()
  }

  pub fn selected_node(&self) -> Option<&NodeId> {
    self.selected_node.as_ref()
  }

  pub fn state(&self) -> &RouteState {
    &self.state
  }

  pub fn bytes_forwarded(&self) -> u64 {
    self.bytes_forwarded
  }

  pub fn updated_at(&self) -> SystemTime {
    self.updated_at
  }
}

/// The per-session internal admission fact: the admitting session's
/// wall-clock time or the typed rejection kind. The pump binds the selected
/// destination when forwarding to the synchronous waiter.
pub(crate) type AckOutcome = Result<SystemTime, ErrorKind>;

/// The admission outcome delivered to a synchronous sender: the selected
/// destination plus its admission wall-clock time.
pub(crate) struct RoutedAck {
  pub(crate) by: NodeId,
  pub(crate) admitted_at: SystemTime,
}

pub(crate) type RoutedAckOutcome = Result<RoutedAck, ErrorKind>;

/// One outbound send request flowing from the facade to the supervisor.
pub(crate) struct OutboundRequest {
  pub(crate) replyable: bool,
  pub(crate) trace_id: TraceId,
  pub(crate) target: StreamTarget,
  /// The stream's routing policy tag: resolved in the extension registry
  /// at admission, before the node-level route policy decides a first
  /// hop.
  pub(crate) routing_policy: RoutingPolicy,
  pub(crate) load_balancer: Option<QualifiedTag>,
  pub(crate) max_hops: u32,
  pub(crate) protocol: ProtocolTag,
  pub(crate) metadata: StreamMetadata,
  pub(crate) body: BodyStream,
  pub(crate) ack_notify: oneshot::Sender<RoutedAckOutcome>,
}

impl OutboundRequest {
  /// Rejects the request before routing, notifying a synchronous waiter.
  pub(crate) fn reject(self, kind: ErrorKind) {
    let _ = self.ack_notify.send(Err(kind));
  }
}

/// One item of an admitted incoming stream.
pub(crate) enum StreamItem {
  Chunk(Arc<[u8]>),
  End,
  /// A relay-synthesized truncated terminal: the sending leg died
  /// mid-stream. Ends the body prefix without the completed sentinel,
  /// so the body stream surfaces exactly one typed `StreamInterrupted`,
  /// the same shape as a dropped channel.
  Interrupted,
}

/// The body [`Stream`] over one admitted incoming stream's bounded
/// channel: the standard [`ReceiverStream`] adapter plus the explicit
/// `End` sentinel. A channel that closes without an `End` item is an
/// interrupted stream and yields exactly one `StreamInterrupted` error;
/// an [`StreamItem::Interrupted`] terminal ends the prefix the same way
/// while the channel itself stays open for the reader's teardown.
pub(crate) fn channel_body(receiver: tokio::sync::mpsc::Receiver<StreamItem>) -> BodyStream {
  let ended = Arc::new(AtomicBool::new(false));
  let observed = Arc::clone(&ended);
  let body = ReceiverStream::new(receiver)
    .map(move |item| match item {
      StreamItem::Chunk(bytes) => Some(Ok(bytes)),
      StreamItem::End => {
        observed.store(true, Ordering::SeqCst);
        None
      }
      // A truncated terminal ends the prefix without the completed
      // flag: the tail below turns that into exactly one typed error.
      StreamItem::Interrupted => None,
    })
    .take_while(|item| future::ready(item.is_some()))
    .filter_map(future::ready);
  let tail = futures_util::stream::once(async move {
    (!ended.load(Ordering::SeqCst)).then(|| Err(Error::stream_interrupted("packet stream")))
  })
  .filter_map(future::ready);
  Box::pin(body.chain(tail))
}

/// One in-memory route record (bounded trace metadata, never payload).
#[derive(Debug)]
pub(crate) struct RouteRecord {
  pub(crate) trace_id: TraceId,
  pub(crate) selected_node: Option<NodeId>,
  pub(crate) state: RouteState,
  pub(crate) bytes_forwarded: u64,
  pub(crate) updated_at: SystemTime,
  /// Only the first hop that admitted the open can report a later failure,
  /// even after the origin has enqueued the end frame.
  pub(crate) admitted_by: crate::session::pending::AdmissionSource,
  /// Held only while streaming. Closing the channel releases a pump
  /// blocked on the caller's body or the session queue.
  streaming: Option<oneshot::Sender<()>>,
}

impl RouteRecord {
  #[cfg(test)]
  pub(crate) fn new(trace_id: TraceId, selected_node: NodeId) -> Self {
    Self {
      selected_node: Some(selected_node),
      ..Self::unselected(trace_id)
    }
  }

  pub(crate) fn unselected(trace_id: TraceId) -> Self {
    Self {
      trace_id,
      selected_node: None,
      admitted_by: Default::default(),
      streaming: None,
      state: RouteState::Routing,
      bytes_forwarded: 0,
      updated_at: now(),
    }
  }

  pub(crate) fn select(&mut self, destination: NodeId) {
    self.selected_node = Some(destination);
    self.updated_at = now();
  }

  pub(crate) fn start_streaming(&mut self) -> oneshot::Receiver<()> {
    let (sender, stopped) = oneshot::channel();
    self.update(RouteState::Streaming);
    self.streaming = Some(sender);
    stopped
  }

  pub(crate) fn update(&mut self, state: RouteState) {
    self.state = state;
    self.updated_at = now();
    self.streaming = None;
  }

  pub(crate) fn forward(&mut self, bytes: u64) {
    self.bytes_forwarded = self.bytes_forwarded.saturating_add(bytes);
    self.updated_at = now();
  }

  pub(crate) fn view(&self) -> RouteStatusView {
    RouteStatusView {
      handle: RouteHandle {
        trace_id: self.trace_id.clone(),
      },
      selected_node: self.selected_node.clone(),
      state: self.state.clone(),
      bytes_forwarded: self.bytes_forwarded,
      updated_at: self.updated_at,
    }
  }
}

#[cfg(test)]
mod tests {
  use std::sync::Arc;

  use futures_util::StreamExt as _;

  use super::{
    IncomingStream, METADATA_MAX_BYTES, METADATA_MAX_ENTRIES, PacketReplyContext, StreamItem,
    StreamMetadata, StreamTarget, channel_body,
  };
  use crate::{ErrorKind, QualifiedTag};

  fn node(value: u8) -> crate::NodeId {
    crate::NodeId::parse(&format!("node-{value:021}")).unwrap()
  }

  /// One admitted stream stand-in for reply derivation: the derivation
  /// only reads the authenticated endpoints, the trace, and the protocol
  /// registry, so the body channel and the routing-only runtime client
  /// stay unused.
  fn incoming(
    source: &crate::NodeId, destination: &crate::NodeId, protocol: &crate::ProtocolTag,
  ) -> IncomingStream {
    #[derive(Debug)]
    struct Silent;

    impl crate::PacketConsumer for Silent {
      fn accept<'a>(&'a self, _packet: IncomingStream) -> crate::BoxFuture<'a, crate::Result<()>> {
        Box::pin(async { Ok(()) })
      }
    }

    let mut registry = crate::ExtensionRegistry::new();
    registry
      .register_protocol(
        crate::ProtocolDefinition::new(
          protocol.clone(),
          crate::FeatureTag::parse("radiata.woooo.tech/features/reply-test").unwrap(),
        ),
        Arc::new(Silent),
      )
      .unwrap();
    let (packets, _receiver) = tokio::sync::mpsc::channel(1);
    let runtime = crate::runtime::RuntimeClient::routing_only(
      packets,
      Arc::new(std::sync::Mutex::new(std::collections::BTreeMap::new())),
      1,
    );
    let (_, body) = tokio::sync::mpsc::channel(1);
    IncomingStream::new(
      source.clone(),
      destination.clone(),
      crate::TraceId::parse("trace-000000000000000000001").unwrap(),
      protocol.clone(),
      StreamMetadata::new(),
      channel_body(body),
      PacketReplyContext::new(Arc::new(registry), runtime, true),
    )
  }

  /// The convenience variant keeps its exact-source target, its reused
  /// trace, and its single-hop budget; the explicit variant carries the
  /// caller's budget over the same reply shape.
  #[test]
  fn return_stream_variants_differ_only_in_the_hop_budget() {
    let (source, destination) = (node(1), node(2));
    let protocol = crate::ProtocolTag::parse("example.org/protocols/reply-test").unwrap();
    let packet = incoming(&source, &destination, &protocol);

    let direct = packet
      .derive_return_stream(protocol.clone(), StreamMetadata::new())
      .unwrap();
    let budgeted = packet
      .derive_return_stream_with_hops(protocol, StreamMetadata::new(), 4)
      .unwrap();

    for reply in [&direct, &budgeted] {
      assert_eq!(reply.target, StreamTarget::Exact(source.clone()));
      assert_eq!(reply.trace_id(), packet.trace_id());
    }
    assert_eq!(direct.max_hops, 1);
    assert_eq!(budgeted.max_hops, 4);
  }

  #[tokio::test]
  async fn a_second_return_cannot_reopen_an_evicted_wire_trace() {
    let protocol = crate::ProtocolTag::parse("example.org/protocols/reply-test").unwrap();
    let mut packet = incoming(&node(1), &node(2), &protocol);
    let (tx, mut rx) = tokio::sync::mpsc::channel(1);
    let routes = crate::routing::RouteTable::default();
    packet.reply.runtime = crate::runtime::RuntimeClient::routing_only(tx, routes.clone(), 1);
    let first = packet
      .derive_return_stream(protocol.clone(), StreamMetadata::new())
      .unwrap();
    let second = packet
      .derive_return_stream_with_hops(protocol, StreamMetadata::new(), 4)
      .unwrap();
    let handle = first.send_async(futures_util::stream::empty()).unwrap();
    let request = rx.try_recv().unwrap();
    assert_eq!(request.trace_id, *handle.trace_id());
    let session = crate::session::pending::PendingAdmissions::new(1);
    crate::routing::update_route(&routes, handle.trace_id(), |record| {
      record.admitted_by = session.source();
      record.update(crate::RouteState::Delivered);
    })
    .unwrap();
    let another = crate::TraceId::parse("trace-000000000000000000002").unwrap();
    let mut replacement = super::RouteRecord::new(another, node(3));
    replacement.update(crate::RouteState::Delivered);
    crate::routing::insert_route(&routes, 1, replacement).unwrap();
    assert!(!routes.lock().unwrap().contains_key(handle.trace_id()));
    assert_eq!(
      second
        .send_async(futures_util::stream::empty())
        .unwrap_err()
        .kind(),
      ErrorKind::Conflict
    );
    assert!(rx.try_recv().is_err());
  }

  #[tokio::test]
  async fn unsuccessful_submission_does_not_consume_the_return_stream() {
    let protocol = crate::ProtocolTag::parse("example.org/protocols/reply-test").unwrap();
    let mut packet = incoming(&node(1), &node(2), &protocol);
    let (tx, mut rx) = tokio::sync::mpsc::channel(1);
    let slot = tx.try_reserve().unwrap();
    packet.reply.runtime =
      crate::runtime::RuntimeClient::routing_only(tx.clone(), Default::default(), 1);
    let reply = || {
      packet
        .derive_return_stream(protocol.clone(), StreamMetadata::new())
        .unwrap()
    };
    assert_eq!(
      reply()
        .send_async(futures_util::stream::empty())
        .unwrap_err()
        .kind(),
      ErrorKind::Overloaded
    );
    let mut waiting = reply().send_sync(futures_util::stream::empty());
    assert!(futures_util::poll!(&mut waiting).is_pending());
    drop(waiting);
    drop(slot);
    let sent = reply().send_async(futures_util::stream::empty()).unwrap();
    assert_eq!(&rx.try_recv().unwrap().trace_id, sent.trace_id());
    assert_eq!(
      reply()
        .send_sync(futures_util::stream::empty())
        .await
        .unwrap_err()
        .kind(),
      ErrorKind::Conflict
    );
  }

  /// A zero-hop budget is not a routable reply: the explicit variant
  /// rejects it at the derivation gate.
  #[test]
  fn derive_return_stream_with_hops_rejects_a_zero_budget() {
    let protocol = crate::ProtocolTag::parse("example.org/protocols/reply-test").unwrap();
    let packet = incoming(&node(1), &node(2), &protocol);
    let error = packet
      .derive_return_stream_with_hops(protocol, StreamMetadata::new(), 0)
      .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::InvalidInput);
  }

  /// Both variants share the registry gate: a reply may only carry a
  /// protocol this node registered for admission.
  #[test]
  fn derive_return_stream_with_hops_keeps_the_protocol_registry_gate() {
    let registered = crate::ProtocolTag::parse("example.org/protocols/reply-test").unwrap();
    let packet = incoming(&node(1), &node(2), &registered);
    let unregistered = crate::ProtocolTag::parse("example.org/protocols/unregistered").unwrap();
    let error = packet
      .derive_return_stream_with_hops(unregistered, StreamMetadata::new(), 4)
      .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Unsupported);
  }

  fn key(name: &str) -> QualifiedTag {
    QualifiedTag::parse(&format!("radiata.woooo.tech/labels/{name}")).unwrap()
  }

  #[test]
  fn stream_metadata_insert_enforces_byte_bound() {
    let metadata = StreamMetadata::new();
    let value: Arc<[u8]> = Arc::from(vec![0_u8; METADATA_MAX_BYTES]);
    let error = metadata.insert(key("oversize"), value).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::ResourceExhausted);

    let metadata = StreamMetadata::new()
      .insert(key("small"), Arc::from(&b"value"[..]))
      .unwrap();
    assert_eq!(metadata.get(&key("small")), Some(&b"value"[..]));
  }

  #[test]
  fn stream_metadata_insert_enforces_entry_bound_and_uniqueness() {
    let mut metadata = StreamMetadata::new();
    for index in 0..METADATA_MAX_ENTRIES {
      let name = format!("entry-{index:04}");
      metadata = metadata.insert(key(&name), Arc::from(&b""[..])).unwrap();
    }
    let error = metadata
      .clone()
      .insert(key("one-too-many"), Arc::from(&b""[..]))
      .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::ResourceExhausted);
    let error = metadata
      .insert(key("entry-0000"), Arc::from(&b""[..]))
      .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Conflict);
  }

  #[test]
  fn stream_metadata_entries_are_canonical_ordered() {
    let metadata = StreamMetadata::new()
      .insert(key("zeta"), Arc::from(&b"1"[..]))
      .unwrap()
      .insert(key("alpha"), Arc::from(&b"2"[..]))
      .unwrap();
    let names: Vec<&str> = metadata.entries().map(|(key, _)| key.name()).collect();
    assert_eq!(names, ["alpha", "zeta"]);
    assert_eq!(metadata.entries().len(), 2);
  }

  /// The receiver-stream body yields chunks in order and
  /// ends cleanly at the explicit end sentinel.
  #[tokio::test]
  async fn channel_body_yields_chunks_in_order_and_ends_at_the_sentinel() {
    let (sender, receiver) = tokio::sync::mpsc::channel(4);
    sender
      .send(StreamItem::Chunk(Arc::from(&b"one"[..])))
      .await
      .unwrap();
    sender
      .send(StreamItem::Chunk(Arc::from(&b"two"[..])))
      .await
      .unwrap();
    sender.send(StreamItem::End).await.unwrap();
    drop(sender);

    let collected: Vec<Arc<[u8]>> = channel_body(receiver)
      .map(|item| item.unwrap())
      .collect()
      .await;
    assert_eq!(
      collected,
      vec![Arc::from(&b"one"[..]) as Arc<[u8]>, Arc::from(&b"two"[..])]
    );
  }

  /// A channel that closes without the end sentinel is an
  /// interrupted stream: exactly one typed error, then the stream ends.
  #[tokio::test]
  async fn channel_body_close_without_end_is_one_typed_interruption() {
    let (sender, receiver) = tokio::sync::mpsc::channel(4);
    sender
      .send(StreamItem::Chunk(Arc::from(&b"held"[..])))
      .await
      .unwrap();
    drop(sender);

    let items: Vec<crate::Result<Arc<[u8]>>> = channel_body(receiver).collect().await;
    assert_eq!(items.len(), 2);
    assert_eq!(items[0].as_ref().unwrap(), &Arc::from(&b"held"[..]));
    let error = items[1].as_ref().unwrap_err();
    assert_eq!(error.kind(), ErrorKind::StreamInterrupted);
  }

  /// A relay-synthesized interrupted terminal (a mid-stream death on the
  /// sending leg) truncates the body with exactly one typed error, the
  /// same shape as the dropped channel above, and emits no completed
  /// sentinel.
  #[tokio::test]
  async fn channel_body_interrupted_terminal_is_one_typed_interruption() {
    let (sender, receiver) = tokio::sync::mpsc::channel(4);
    sender
      .send(StreamItem::Chunk(Arc::from(&b"partial"[..])))
      .await
      .unwrap();
    sender.send(StreamItem::Interrupted).await.unwrap();
    drop(sender);

    let items: Vec<crate::Result<Arc<[u8]>>> = channel_body(receiver).collect().await;
    assert_eq!(items.len(), 2);
    assert_eq!(items[0].as_ref().unwrap(), &Arc::from(&b"partial"[..]));
    let error = items[1].as_ref().unwrap_err();
    assert_eq!(error.kind(), ErrorKind::StreamInterrupted);
  }

  /// Items after the end sentinel are never yielded.
  #[tokio::test]
  async fn channel_body_never_yields_after_the_end_sentinel() {
    let (sender, receiver) = tokio::sync::mpsc::channel(4);
    sender.send(StreamItem::End).await.unwrap();
    sender
      .send(StreamItem::Chunk(Arc::from(&b"late"[..])))
      .await
      .unwrap();
    drop(sender);

    assert!(channel_body(receiver).next().await.is_none());
  }
}
