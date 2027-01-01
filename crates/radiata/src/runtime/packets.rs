//! The outbound packet plane: the admission state that resolves one
//! request's destination and first hop, updates its reserved route, and
//! records terminal route failures so asynchronous senders can observe
//! them, all off the supervisor's control loop. A request whose resolved
//! destination is the local node resolves to the pump's local delivery
//! leg: the node admits it through the same body an inbound open uses and
//! consumes it in-process, with no session and no first hop.

use std::sync::Arc;

use tracing::{debug, info};

use super::{recovery::ExclusionCache, supervisor::Supervisor, views::member_projection};
use crate::{
  Error, ErrorKind, ExtensionRegistry, NodeId, QualifiedTag, Result, RouteChanged, RouteHandle,
  RouteNextHop, RouteState, Selector, StreamTarget, TraceId,
  identity::{leave::is_left_in, lifecycle::LocalIdentityContext, trust::store::require_not_left},
  membership::store as membership_store,
  node::EventHub,
  packet::{OutboundRequest, observe::TARGET, validate_caller_path},
  routing::{PlannedRoute, RouteTable, plan_of, resolve_plan, update_route},
  session::{
    DeliveryLeg, LocalLeg,
    stream::{SessionEntry, SessionPacketContext, SessionTable},
  },
  sync_common::alive_peers,
};

/// One admitted route handed back to the control loop: the loop owns the
/// outbound pump `JoinSet`, so the admission task that resolved and
/// recorded the route returns the ready request and the loop spawns the
/// pump. The route record already landed when the handoff exists,
/// which is what preserves record-before-pump ordering across the
/// handoff.
pub(super) struct PumpHandoff {
  /// The resolved delivery leg: the stream's next hop. A session leg
  /// rides the resolved first-hop session's frame queue; the local leg
  /// admits and consumes the stream in-process: no session, no first
  /// hop, and no route envelope.
  pub(super) leg: DeliveryLeg,
  pub(super) request: OutboundRequest,
  /// The decided route (the planned path and the topology graph that
  /// observes its outcome), or `None` for a direct delivery (a local
  /// destination, or a remote one over its own session).
  pub(super) route: Option<PlannedRoute>,
}

/// The supervisor aborts outstanding admissions on shutdown. Until a
/// handoff takes the request, dropping the policy future must also close
/// its route record and notify the sender.
struct PendingAdmission<'a> {
  admission: &'a PacketAdmission,
  request: Option<OutboundRequest>,
}

impl PendingAdmission<'_> {
  fn take(&mut self) -> Result<OutboundRequest> {
    self
      .request
      .take()
      .ok_or_else(|| Error::internal("missing pending admission"))
  }
}

impl Drop for PendingAdmission<'_> {
  fn drop(&mut self) {
    if let Some(request) = self.request.take() {
      let kind = if std::thread::panicking() {
        ErrorKind::Internal
      } else {
        ErrorKind::ShuttingDown
      };
      self.admission.reject(request, kind);
    }
  }
}

/// The admission plane's collaborators, cloned off the supervisor so one
/// request's target resolution, descriptor validation, first-hop
/// selection, and route record run in a spawned admission task, keeping
/// the control loop free: a caller-supplied policy that never resolves
/// parks one bounded admission slot while control reads, other packets'
/// admission, and shutdown keep flowing.
///
/// The node's identity context deliberately does not live here: it
/// carries the store handle, and a long-lived clone would outlast the
/// shutdown path's storage drain and completion barrier. Each admission
/// task receives its own clone and drops it when the task ends, and every
/// admission task is aborted and awaited before that barrier runs.
#[derive(Clone)]
pub(super) struct PacketAdmission {
  /// The node's effective next-hop route policy tag, resolved in the
  /// registration channel (the node builder) and shipped with the
  /// runtime dependencies.
  route_policy: QualifiedTag,
  extensions: Arc<ExtensionRegistry>,
  sessions: SessionTable,
  exclusion_cache: ExclusionCache,
  local: NodeId,
  routes: RouteTable,
  events: Arc<EventHub>,
}

impl PacketAdmission {
  /// Clones the collaborators one admission needs off `supervisor`.
  pub(super) fn new(supervisor: &Supervisor) -> Self {
    Self {
      route_policy: supervisor.dependencies.route_policy.clone(),
      extensions: Arc::clone(&supervisor.dependencies.extensions),
      sessions: supervisor.dependencies.sessions.clone(),
      exclusion_cache: supervisor.exclusion_cache.clone(),
      local: supervisor.packet.local().clone(),
      routes: supervisor.dependencies.routes.clone(),
      events: Arc::clone(&supervisor.dependencies.events),
    }
  }

  /// Resolves and validates one registered outbound request off the
  /// control loop. `Ok(Some(handoff))` means the request is ready for the
  /// loop's pump; `Ok(None)` means admission failed and the request was
  /// rejected in place. `packet` is cloned into the local delivery leg,
  /// never held by this admission plane.
  pub(super) async fn admit(
    &self, context: &Arc<LocalIdentityContext>, packet: &Arc<SessionPacketContext>,
    request: OutboundRequest,
  ) -> Result<Option<PumpHandoff>> {
    let trace_id = request.trace_id.clone();
    let mut pending = PendingAdmission {
      admission: self,
      request: Some(request),
    };
    let request = pending
      .request
      .as_mut()
      .ok_or_else(|| Error::internal("missing pending admission"))?;
    // A caller-named path is the stream's own routing decision: it is
    // validated here and then followed hop by hop.
    let caller_path = match &request.target {
      StreamTarget::Path { path, .. } => Some(path.clone()),
      StreamTarget::Exact(_) | StreamTarget::MatchingNodes(_) => None,
    };
    // Resolve matching-node targets to exactly one eligible destination
    // before any frame moves: candidates stream from the descriptor store,
    // the caller's policy picks one, and core re-validates the pick.
    let resolved = match &request.target {
      StreamTarget::Exact(destination) => Ok(destination.clone()),
      StreamTarget::Path { destination, .. } => Ok(destination.clone()),
      StreamTarget::MatchingNodes(selector) => {
        self
          .select_matching_destination(context, selector, request.load_balancer.as_ref())
          .await
      }
    };
    let destination = match resolved {
      Ok(destination) => {
        // The resolved target drives the rest of the pump.
        request.target = StreamTarget::Exact(destination.clone());
        destination
      }
      Err(error) => {
        // A failed selection records bounded terminal route metadata
        // only: identity and typed failure, never a body or a fabricated
        // selected node.
        self.reject(pending.take()?, error.kind());
        return Ok(None);
      }
    };
    if update_route(&self.routes, &trace_id, |record| {
      record.select(destination.clone());
    })
    .is_none()
    {
      pending.take()?.reject(ErrorKind::Internal);
      return Err(Error::internal("missing pending route"));
    }
    // The stream's routing policy resolves here, before the node-level
    // route policy plans a path: an unregistered tag fails typed at
    // admission.
    let Some(stream_policy) = self
      .extensions
      .routing()
      .routing_policy(request.routing_policy.tag())
    else {
      self.reject(pending.take()?, ErrorKind::InvalidInput);
      return Ok(None);
    };
    self
      .events
      .emit(RouteChanged::new(RouteHandle::from_trace_id(
        trace_id.clone(),
      )));
    // The local node is both endpoints: the stream rides the pump's local
    // leg (admitted through the same body an inbound open uses and
    // consumed in-process), so no session lookup, first-hop selection, or
    // route envelope applies. A local target therefore works on an
    // isolated node with no sessions at all.
    if destination == self.local && caller_path.is_none() {
      debug!(destination = %destination, "routing packet to the local node");
      return Ok(Some(PumpHandoff {
        leg: DeliveryLeg::Local(LocalLeg::new(packet, trace_id.clone())),
        request: pending.take()?,
        route: None,
      }));
    }
    let max_hops = request.max_hops;
    let direct = request.routing_policy == crate::RoutingPolicy::DIRECT;
    let selected = match caller_path {
      Some(path) => self
        .caller_route(context, &destination, &path, max_hops)
        .await
        .map(|path| (Some(path), false)),
      None => {
        self
          .select_route(
            &trace_id,
            &destination,
            stream_policy.as_ref(),
            max_hops,
            direct,
          )
          .await
      }
    };
    // Recheck the session after policy and descriptor awaits. Both lookup
    // errors and an unavailable hop follow the same rejection path.
    let resolved = selected
      .and_then(|(path, explore)| self.resolve_first_hop(&trace_id, &destination, path, explore));
    let request = pending.take()?;
    match resolved {
      Ok((entry, route)) => Ok(Some(PumpHandoff {
        leg: DeliveryLeg::Session(entry),
        request,
        route,
      })),
      Err(error) => {
        self.reject(request, error.kind());
        Ok(None)
      }
    }
  }

  fn resolve_first_hop(
    &self, trace_id: &TraceId, destination: &NodeId, mut path: Option<Vec<NodeId>>, explore: bool,
  ) -> Result<(SessionEntry, Option<PlannedRoute>)> {
    let first = path
      .as_ref()
      .and_then(|path| path.first())
      .unwrap_or(destination);
    let sessions = self
      .sessions
      .lock()
      .map_err(|_| Error::poisoned("session table"))?;
    let entry = match sessions.get(first).filter(|entry| entry.alive()) {
      Some(entry) => entry.clone(),
      None if explore => {
        // Nothing has been enqueued. Pick a live replacement under the
        // same lock, discarding any suffix that depended on the lost hop.
        let (next, entry) = sessions
          .get_key_value(destination)
          .filter(|(_, entry)| entry.alive())
          .or_else(|| sessions.iter().find(|(_, entry)| entry.alive()))
          .ok_or_else(|| Error::route_unavailable("route hop"))?;
        let (next, entry) = (next.clone(), entry.clone());
        drop(sessions);
        info!(target: TARGET, %trace_id, node = %self.local, role = "source", %destination,
          stage = "reroute", reason = "first_hop_lost", previous = %first, next_hop = %next,
          "replaced unavailable first hop before dispatch");
        path = (&next != destination).then(|| vec![next]);
        entry
      }
      None => return Err(Error::route_unavailable("route hop")),
    };
    let route = (path.is_some() || explore).then(|| PlannedRoute {
      path: path.unwrap_or_default(),
      graph: Arc::clone(self.extensions.routing().graph()),
      fallback: explore.then(|| self.sessions.clone()),
    });
    Ok((entry, route))
  }

  fn live_entry(&self, peer: &NodeId) -> Result<Option<SessionEntry>> {
    Ok(
      self
        .sessions
        .lock()
        .map_err(|_| Error::poisoned("session table"))?
        .get(peer)
        .filter(|entry| entry.alive())
        .cloned(),
    )
  }

  /// Validates one caller-named path at admission: the shape again (the
  /// request may be built internally), every hop a known remote member,
  /// and the first hop a live session this node can actually send over. The
  /// remaining hops are the caller's claim; each is checked by the node
  /// that has to forward to it.
  async fn caller_route(
    &self, context: &Arc<LocalIdentityContext>, destination: &NodeId, path: &[NodeId],
    max_hops: u32,
  ) -> Result<Vec<NodeId>> {
    validate_caller_path(destination, path, max_hops)?;
    if path.contains(&self.local) {
      return Err(Error::invalid_input("stream path"));
    }
    let Some(first) = path.first() else {
      return Err(Error::invalid_input("stream path"));
    };
    if self.live_entry(first)?.is_none() {
      return Err(Error::route_unavailable("stream path"));
    }
    let snapshot = context.store().snapshot().await?;
    for hop in path {
      require_not_left(snapshot.as_ref(), hop).await?;
      if membership_store::read_descriptor_in(snapshot.as_ref(), hop)
        .await?
        .is_none()
      {
        return Err(Error::not_found("stream path hop"));
      }
    }
    Ok(path.to_vec())
  }

  /// Terminates a handoff the control loop can no longer start because
  /// it is going away: the recorded route becomes the typed shutdown
  /// failure and the awaiting sender observes the same kind.
  pub(super) fn reject_shutdown(&self, handoff: PumpHandoff) {
    self.reject(handoff.request, ErrorKind::ShuttingDown);
  }

  /// The loop is alive but too busy to take the handoff inside the
  /// bounded wait: the request observes typed backpressure so the
  /// admission slot never parks behind a stalled loop.
  pub(super) fn reject_overloaded(&self, handoff: PumpHandoff) {
    self.reject(handoff.request, ErrorKind::Overloaded);
  }

  /// Fail the reserved route without fabricating a destination or
  /// replacing an earlier failure.
  pub(super) fn reject(&self, request: OutboundRequest, kind: ErrorKind) {
    let trace_id = &request.trace_id;
    let destination = match &request.target {
      StreamTarget::Exact(node)
      | StreamTarget::Path {
        destination: node, ..
      } => Some(node.as_str()),
      StreamTarget::MatchingNodes(_) => None,
    };
    let changed = update_route(&self.routes, trace_id, |record| {
      record.update(RouteState::Failed(kind));
    });
    info!(target: TARGET, %trace_id, node = %self.local, role = "source", destination,
      protocol = %request.protocol, stage = "terminal", phase = if destination.is_some() { "admission" } else { "selection" },
      result = "failed", bytes = 0, error = ?kind, "outbound admission rejected");
    if changed.is_some() {
      self
        .events
        .emit(RouteChanged::new(RouteHandle::from_trace_id(
          trace_id.clone(),
        )));
    }
    request.reject(kind);
  }

  /// Resolves one route plan for a routed first hop. The stream's own
  /// routing policy plans it; a policy that defers (`Ok(None)`, the
  /// built-in direct policy's whole behavior) hands the plan back to the
  /// direct session or, if absent, the node-level route policy. A direct
  /// session has no envelope; a missing plan is an error. Only a defer
  /// to the built-in node policy allows exploration.
  async fn select_route(
    &self, trace: &TraceId, destination: &NodeId, stream_policy: &dyn RouteNextHop, max_hops: u32,
    direct: bool,
  ) -> Result<(Option<Vec<NodeId>>, bool)> {
    let default_policy = self.route_policy.as_str() == crate::DefaultNextHop::TAG;
    // Only the built-in stream policy always defers. Keep its common
    // direct case a point lookup, not an allocation of every live peer.
    if direct && self.live_entry(destination)?.is_some() {
      return Ok((None, default_policy));
    }
    let local = &self.local;
    let peers = alive_peers(&self.sessions)?;
    let plan = plan_of(stream_policy, trace, destination, local, &peers, max_hops).await?;
    let (path, explore) = match plan {
      Some(path) => (path, false),
      None if peers.contains(destination) => return Ok((None, default_policy)),
      None => {
        let Some(path) = resolve_plan(
          self.extensions.routing(),
          &self.route_policy,
          trace,
          destination,
          local,
          &peers,
          max_hops,
        )
        .await?
        else {
          return Err(Error::route_unavailable("route plan"));
        };
        (path, default_policy)
      }
    };
    if !path.first().is_some_and(|first| peers.contains(first)) {
      // A plan that leaves along a node without a live session cannot
      // carry the frame; policies returning such paths fail closed here.
      return Err(Error::route_unavailable("route hop"));
    }
    debug!(hops = path.len(), "route plan resolved");
    Ok((Some(path), explore))
  }

  /// Resolves one matching-node target to exactly one eligible
  /// destination: the registered load-balancing policy selects among the
  /// incrementally streamed candidates, and core independently validates
  /// the pick against the authoritative descriptors: an unknown or
  /// nonmatching node fails closed before any frame moves.
  async fn select_matching_destination(
    &self, context: &Arc<LocalIdentityContext>, selector: &Selector,
    load_balancer: Option<&QualifiedTag>,
  ) -> Result<NodeId> {
    let Some(load_balancer) = load_balancer else {
      return Err(Error::invalid_input("packet load balancer"));
    };
    let policy = self
      .extensions
      .load_balancer(load_balancer)
      .ok_or_else(|| Error::invalid_input("packet load balancer"))?;
    let selected = {
      let reader = member_projection(
        context.store().snapshot().await?,
        &self.local,
        &self.sessions,
        &self.extensions,
        &self.exclusion_cache,
      )
      .await?;
      policy.select(selector, &reader).await?
    };
    // Revalidate both facts on a single fresh snapshot after the policy
    // returns.
    let snapshot = context.store().snapshot().await?;
    let descriptor = membership_store::read_descriptor_in(snapshot.as_ref(), &selected).await?;
    let Some(descriptor) = descriptor else {
      return Err(Error::not_found("packet destination"));
    };
    if !selector.matches(descriptor.labels()) || is_left_in(snapshot.as_ref(), &selected).await? {
      return Err(Error::not_trusted("packet destination"));
    }
    Ok(selected)
  }
}

#[cfg(test)]
mod tests {
  use tokio::sync::oneshot;

  use super::*;
  use crate::{
    BoxFuture, CandidateNodeReader, DefaultLoadBalancer, LoadBalancingPolicy, NextHopView,
    RoutingPolicy,
    api::SystemEntropy,
    identity::{
      leave::{persist_leave_record, sign_leave_record, sign_removal_record},
      lifecycle::ensure_self_binding,
    },
    packet::{RouteRecord, RoutedAckOutcome, StaticBody},
    routing::insert_route,
    runtime::supervisor::test_support::{
      insert_live_session, install_member, member_id, reference_and_config, supervisor_over,
    },
    session::stream::DialClass,
  };

  fn request(
    admission: &PacketAdmission, target: StreamTarget,
  ) -> (OutboundRequest, oneshot::Receiver<RoutedAckOutcome>) {
    let (ack_notify, ack) = oneshot::channel();
    let request = OutboundRequest {
      replyable: true,
      trace_id: TraceId::generate(&SystemEntropy).unwrap(),
      target,
      routing_policy: RoutingPolicy::DIRECT,
      load_balancer: Some(DefaultLoadBalancer::tag().unwrap()),
      max_hops: 1,
      protocol: crate::ProtocolTag::parse("example.com/protocols/probe").unwrap(),
      metadata: crate::StreamMetadata::new(),
      body: Box::pin(StaticBody::new(Arc::from(&b"probe"[..]))),
      ack_notify,
    };
    insert_route(
      &admission.routes,
      8,
      RouteRecord::unselected(request.trace_id.clone()),
    )
    .unwrap();
    (request, ack)
  }

  fn matching() -> Selector {
    Selector::parse("!radiata.woooo.tech/labels/gpu").unwrap()
  }

  #[tokio::test]
  async fn matching_skips_removed_first_candidate_before_limit_and_routes_via_relay() {
    let (reference, config) = reference_and_config();
    let (supervisor, entropy, sessions) = supervisor_over(reference.clone(), config).await;
    let context = supervisor.context().unwrap();
    ensure_self_binding(&context, entropy.as_ref())
      .await
      .unwrap();
    for seed in [7, 8] {
      install_member(&supervisor, &reference, seed, &[9443]).await;
    }
    let record = sign_removal_record(&context, context.keys(), &member_id(7))
      .await
      .unwrap();
    persist_leave_record(context.store(), entropy.as_ref(), &record)
      .await
      .unwrap();
    insert_live_session(&sessions, member_id(3), entropy.as_ref(), DialClass::Caller);
    let admission = PacketAdmission::new(&supervisor);
    let (request, _ack) = request(&admission, StreamTarget::MatchingNodes(matching()));
    let handoff = admission
      .admit(&context, &supervisor.packet, request)
      .await
      .unwrap()
      .unwrap();
    assert_eq!(handoff.request.target, StreamTarget::Exact(member_id(8)));
    assert_eq!(
      admission.routes.lock().unwrap()[&handoff.request.trace_id].selected_node,
      Some(member_id(8))
    );
    let route = handoff.route.unwrap();
    assert_eq!(route.path, vec![member_id(3)]);
    assert!(route.fallback.is_some());
  }

  #[derive(Debug)]
  struct LeaveDuringSelection(Arc<LocalIdentityContext>);

  impl LoadBalancingPolicy for LeaveDuringSelection {
    fn select<'a>(
      &'a self, selector: &'a Selector, candidates: &'a dyn CandidateNodeReader,
    ) -> BoxFuture<'a, Result<NodeId>> {
      Box::pin(async move {
        let node = DefaultLoadBalancer.select(selector, candidates).await?;
        let record = sign_leave_record(&self.0, self.0.keys()).await?;
        persist_leave_record(self.0.store(), &SystemEntropy, &record).await?;
        Ok(node)
      })
    }
  }

  #[tokio::test]
  async fn selection_rechecks_departure_and_fresh_pages_exclude_left_members() {
    let (reference, config) = reference_and_config();
    let (supervisor, entropy, _) = supervisor_over(reference, config).await;
    let context = supervisor.context().unwrap();
    ensure_self_binding(&context, entropy.as_ref())
      .await
      .unwrap();
    let identity = context.identity();
    membership_store::ensure_local_descriptor(
      context.store(),
      entropy.as_ref(),
      identity.node(),
      identity.public_key(),
      Some(&[crate::Endpoint::parse("wss://127.0.0.1:9443").unwrap()]),
    )
    .await
    .unwrap();
    let mut admission = PacketAdmission::new(&supervisor);
    let mut extensions = ExtensionRegistry::new();
    let tag = QualifiedTag::parse("example.com/policies/leave").unwrap();
    extensions
      .register_load_balancer(tag.clone(), Arc::new(LeaveDuringSelection(context.clone())))
      .unwrap();
    admission.extensions = Arc::new(extensions);
    let result = admission
      .select_matching_destination(&context, &matching(), Some(&tag))
      .await;
    assert_eq!(result.unwrap_err().kind(), ErrorKind::NotTrusted);
    let reader = member_projection(
      context.store().snapshot().await.unwrap(),
      &admission.local,
      &admission.sessions,
      &admission.extensions,
      &admission.exclusion_cache,
    )
    .await
    .unwrap();
    assert!(
      reader
        .next_matching_nodes(&matching(), None, 1)
        .await
        .unwrap()
        .items()
        .is_empty()
    );
  }

  #[derive(Debug)]
  enum StreamPlan {
    Path(Vec<NodeId>),
    Defer,
    Pending,
  }

  impl RouteNextHop for StreamPlan {
    fn plan<'a>(&'a self, _: NextHopView<'a>) -> BoxFuture<'a, Result<Option<Vec<NodeId>>>> {
      match self {
        Self::Path(path) => Box::pin(async { Ok(Some(path.clone())) }),
        Self::Defer => Box::pin(async { Ok(None) }),
        Self::Pending => Box::pin(std::future::pending()),
      }
    }
  }

  fn stream_policy(
    admission: &mut PacketAdmission, request: &mut OutboundRequest, plan: StreamPlan,
  ) {
    let mut registry = ExtensionRegistry::new();
    let tag = QualifiedTag::parse("example.com/route-policies/test").unwrap();
    registry
      .register_default()
      .unwrap()
      .register_routing_policy(tag.clone(), Arc::new(plan))
      .unwrap();
    admission.extensions = Arc::new(registry);
    request.routing_policy = tag.into();
  }

  #[tokio::test]
  async fn explicit_stream_plan_takes_precedence_over_a_live_direct_session() {
    let (reference, config) = reference_and_config();
    let (supervisor, entropy, sessions) = supervisor_over(reference, config).await;
    let context = supervisor.context().unwrap();
    let mut admission = PacketAdmission::new(&supervisor);
    for peer in [member_id(2), member_id(3)] {
      insert_live_session(&sessions, peer, entropy.as_ref(), DialClass::Caller);
    }
    for path in [vec![member_id(2)], vec![member_id(2), member_id(3)]] {
      let (mut request, _ack) = request(&admission, StreamTarget::Exact(member_id(3)));
      stream_policy(&mut admission, &mut request, StreamPlan::Path(path.clone()));
      let handoff = admission
        .admit(&context, &supervisor.packet, request)
        .await
        .unwrap()
        .unwrap();
      let route = handoff.route.unwrap();
      assert_eq!(route.path, path);
      assert!(route.fallback.is_none());
    }
  }

  #[tokio::test]
  async fn invalid_stream_plan_is_not_replaced_with_a_direct_session() {
    let (reference, config) = reference_and_config();
    let (supervisor, entropy, sessions) = supervisor_over(reference, config).await;
    let context = supervisor.context().unwrap();
    let mut admission = PacketAdmission::new(&supervisor);
    insert_live_session(&sessions, member_id(3), entropy.as_ref(), DialClass::Caller);
    insert_live_session(&sessions, member_id(2), entropy.as_ref(), DialClass::Caller);
    for path in [
      Vec::new(),
      vec![member_id(2), admission.local.clone()],
      vec![member_id(3), member_id(2)],
    ] {
      let (mut request, ack) = request(&admission, StreamTarget::Exact(member_id(3)));
      stream_policy(&mut admission, &mut request, StreamPlan::Path(path));
      assert!(
        admission
          .admit(&context, &supervisor.packet, request)
          .await
          .unwrap()
          .is_none()
      );
      assert!(matches!(ack.await, Ok(Err(ErrorKind::InvalidInput))));
    }
  }

  #[tokio::test]
  async fn deferred_stream_policy_keeps_default_exploration_for_direct_and_relay_delivery() {
    let (reference, config) = reference_and_config();
    let (supervisor, entropy, sessions) = supervisor_over(reference, config).await;
    let context = supervisor.context().unwrap();
    let mut admission = PacketAdmission::new(&supervisor);
    insert_live_session(&sessions, member_id(2), entropy.as_ref(), DialClass::Caller);
    for (destination, expected) in [(member_id(2), vec![]), (member_id(3), vec![member_id(2)])] {
      let (mut request, _ack) = request(&admission, StreamTarget::Exact(destination));
      stream_policy(&mut admission, &mut request, StreamPlan::Defer);
      let handoff = admission
        .admit(&context, &supervisor.packet, request)
        .await
        .unwrap()
        .unwrap();
      let route = handoff.route.unwrap();
      assert_eq!(route.path, expected);
      assert!(route.fallback.is_some());
    }
  }

  #[tokio::test]
  async fn a_retained_descriptor_does_not_authorize_a_departed_transit_hop() {
    let (reference, config) = reference_and_config();
    let (supervisor, entropy, sessions) = supervisor_over(reference.clone(), config).await;
    let context = supervisor.context().unwrap();
    ensure_self_binding(&context, entropy.as_ref())
      .await
      .unwrap();
    for seed in [2, 3, 4] {
      install_member(&supervisor, &reference, seed, &[9443]).await;
    }
    insert_live_session(&sessions, member_id(2), entropy.as_ref(), DialClass::Caller);
    let admission = PacketAdmission::new(&supervisor);
    let path = [member_id(2), member_id(3), member_id(4)];
    let route = async || admission.caller_route(&context, &path[2], &path, 4).await;
    assert_eq!(route().await.unwrap(), path);
    let record = sign_removal_record(&context, context.keys(), &path[1])
      .await
      .unwrap();
    persist_leave_record(context.store(), entropy.as_ref(), &record)
      .await
      .unwrap();
    assert_eq!(route().await.unwrap_err().kind(), ErrorKind::NotTrusted);
  }

  #[tokio::test]
  async fn caller_path_cannot_return_to_the_origin() {
    let (reference, config) = reference_and_config();
    let (supervisor, entropy, sessions) = supervisor_over(reference.clone(), config).await;
    let context = supervisor.context().unwrap();
    let admission = PacketAdmission::new(&supervisor);
    membership_store::ensure_local_descriptor(
      context.store(),
      entropy.as_ref(),
      &admission.local,
      context.identity().public_key(),
      None,
    )
    .await
    .unwrap();
    for seed in [2, 3, 4] {
      install_member(&supervisor, &reference, seed, &[9443]).await;
    }
    insert_live_session(&sessions, member_id(2), entropy.as_ref(), DialClass::Caller);

    // A -> B -> A -> C -> D repeats only the implicit origin, not a named hop.
    let (mut request, ack) = request(
      &admission,
      StreamTarget::Path {
        destination: member_id(4),
        path: vec![
          member_id(2),
          admission.local.clone(),
          member_id(3),
          member_id(4),
        ],
      },
    );
    request.load_balancer = None;
    request.max_hops = 3;
    assert!(
      admission
        .admit(&context, &supervisor.packet, request)
        .await
        .unwrap()
        .is_none()
    );
    assert!(matches!(ack.await, Ok(Err(ErrorKind::InvalidInput))));
  }

  #[tokio::test]
  async fn caller_path_never_allows_exploration() {
    let (reference, config) = reference_and_config();
    let (supervisor, entropy, sessions) = supervisor_over(reference.clone(), config).await;
    let context = supervisor.context().unwrap();
    let admission = PacketAdmission::new(&supervisor);
    install_member(&supervisor, &reference, 3, &[9443]).await;
    insert_live_session(&sessions, member_id(3), entropy.as_ref(), DialClass::Caller);
    let (request, _ack) = request(
      &admission,
      StreamTarget::Path {
        destination: member_id(3),
        path: vec![member_id(3)],
      },
    );
    let handoff = admission
      .admit(&context, &supervisor.packet, request)
      .await
      .unwrap()
      .unwrap();
    let route = handoff.route.unwrap();
    assert_eq!(route.path, vec![member_id(3)]);
    assert!(route.fallback.is_none());
  }

  #[tokio::test]
  async fn only_default_routing_can_replace_a_first_hop_lost_after_selection() {
    let (reference, config) = reference_and_config();
    let (supervisor, entropy, sessions) = supervisor_over(reference, config).await;
    let admission = PacketAdmission::new(&supervisor);
    let destination = member_id(3);
    let relay = member_id(4);
    for peer in [&destination, &relay] {
      insert_live_session(&sessions, peer.clone(), entropy.as_ref(), DialClass::Caller);
    }
    let (request, _ack) = request(&admission, StreamTarget::Exact(destination.clone()));
    let direct = admission
      .extensions
      .routing()
      .routing_policy(request.routing_policy.tag())
      .unwrap();
    let (path, explore) = admission
      .select_route(
        &request.trace_id,
        &destination,
        direct.as_ref(),
        request.max_hops,
        true,
      )
      .await
      .unwrap();
    assert!(path.is_none());
    sessions.lock().unwrap().remove(&destination);
    let trace = &request.trace_id;
    assert!(
      matches!(admission.resolve_first_hop(trace, &destination, Some(vec![destination.clone()]), false), Err(error) if error.kind() == ErrorKind::RouteUnavailable)
    );
    assert!(
      admission
        .resolve_first_hop(trace, &destination, None, false)
        .is_err()
    );
    let (_, route) = admission
      .resolve_first_hop(trace, &destination, path, explore)
      .unwrap();
    let route = route.unwrap();
    assert_eq!(route.path, vec![relay]);
    assert!(route.fallback.is_some());
  }

  #[tokio::test]
  async fn poisoned_session_lookup_rejects_and_finishes_the_inserted_route() {
    let (reference, config) = reference_and_config();
    let (supervisor, _, sessions) = supervisor_over(reference, config).await;
    let context = supervisor.context().unwrap();
    let admission = PacketAdmission::new(&supervisor);
    let (request, ack) = request(&admission, StreamTarget::Exact(member_id(3)));
    let trace = request.trace_id.clone();
    let _ = std::thread::spawn(move || {
      let _guard = sessions.lock().unwrap();
      panic!("poison session table");
    })
    .join();
    let _ = admission.admit(&context, &supervisor.packet, request).await;
    assert_eq!(
      admission.routes.lock().unwrap()[&trace].state,
      RouteState::Failed(ErrorKind::Internal)
    );
    assert!(matches!(ack.await, Ok(Err(ErrorKind::Internal))));
  }

  #[derive(Debug)]
  struct PendingSelection;

  impl LoadBalancingPolicy for PendingSelection {
    fn select<'a>(
      &'a self, _: &'a Selector, _: &'a dyn CandidateNodeReader,
    ) -> BoxFuture<'a, Result<NodeId>> {
      Box::pin(std::future::pending())
    }
  }

  #[tokio::test]
  async fn cancelling_destination_selection_finishes_the_unselected_route() {
    let (reference, config) = reference_and_config();
    let (supervisor, ..) = supervisor_over(reference, config).await;
    let context = supervisor.context().unwrap();
    let mut admission = PacketAdmission::new(&supervisor);
    let tag = QualifiedTag::parse("example.com/policies/pending").unwrap();
    let mut registry = ExtensionRegistry::new();
    registry
      .register_load_balancer(tag.clone(), Arc::new(PendingSelection))
      .unwrap();
    admission.extensions = Arc::new(registry);
    let (mut request, ack) = request(&admission, StreamTarget::MatchingNodes(matching()));
    request.load_balancer = Some(tag);
    let trace = request.trace_id.clone();
    let mut pending = Box::pin(admission.admit(&context, &supervisor.packet, request));
    assert!(futures_util::poll!(&mut pending).is_pending());
    drop(pending);
    assert!(matches!(ack.await, Ok(Err(ErrorKind::ShuttingDown))));
    let routes = admission.routes.lock().unwrap();
    assert_eq!(
      routes[&trace].state,
      RouteState::Failed(ErrorKind::ShuttingDown)
    );
    assert!(routes[&trace].selected_node.is_none());
  }

  #[tokio::test]
  async fn cancelling_admission_during_policy_planning_rejects_and_finishes_the_route() {
    let (reference, config) = reference_and_config();
    let (supervisor, ..) = supervisor_over(reference, config).await;
    let context = supervisor.context().unwrap();
    let mut admission = PacketAdmission::new(&supervisor);
    let (mut request, ack) = request(&admission, StreamTarget::Exact(member_id(3)));
    stream_policy(&mut admission, &mut request, StreamPlan::Pending);
    let trace = request.trace_id.clone();
    let mut pending = Box::pin(admission.admit(&context, &supervisor.packet, request));
    assert!(futures_util::poll!(&mut pending).is_pending());
    drop(pending);
    assert_eq!(
      admission.routes.lock().unwrap()[&trace].state,
      RouteState::Failed(ErrorKind::ShuttingDown)
    );
    assert!(matches!(ack.await, Ok(Err(ErrorKind::ShuttingDown))));
  }
}
