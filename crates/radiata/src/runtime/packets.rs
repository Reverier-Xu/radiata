//! The outbound packet plane: the admission state that resolves one
//! request's destination and first hop, records the route, and records
//! bounded terminal route failures so asynchronous senders can observe
//! them — all off the supervisor's control loop. A request whose resolved
//! destination is the local node resolves to the pump's local delivery
//! leg: the node admits it through the same body an inbound open uses and
//! consumes it in-process, with no session and no first hop.

use std::sync::Arc;

use tracing::debug;

use super::supervisor::Supervisor;
use crate::{
  Error, ErrorKind, ExtensionRegistry, NodeId, QualifiedTag, Result, RouteChanged, RouteHandle,
  RouteNextHop, Selector, StreamTarget, TraceId,
  identity::lifecycle::LocalIdentityContext,
  membership::store as membership_store,
  node::EventHub,
  packet::{OutboundRequest, RouteRecord, validate_caller_path},
  routing::{
    PlannedRoute, RouteTable, StoreCandidateReader, insert_route, plan_of, record_terminal_failure,
    resolve_plan, validate_planned_path,
  },
  session::{
    DeliveryLeg, LocalLeg,
    stream::{SessionEntry, SessionPacketContext, SessionTable},
  },
  sync_common::alive_peers,
};

/// One admitted route handed back to the control loop: the loop owns the
/// outbound pump `JoinSet`, so the admission task that resolved and
/// recorded the route returns the ready request instead of spawning the
/// pump itself. The route record already landed when the handoff exists,
/// which is what preserves record-before-pump ordering across the
/// handoff.
/// One admitted route handed back to the control loop: the loop owns the
/// outbound pump `JoinSet`, so the admission task that resolved and
/// recorded the route returns the ready request instead of spawning the
/// pump itself. The route record already landed when the handoff exists,
/// which is what preserves record-before-pump ordering across the
/// handoff.
pub(super) struct PumpHandoff {
  /// The resolved delivery leg: the stream's next hop. A session leg
  /// rides the resolved first-hop session's frame queue; the local leg
  /// admits and consumes the stream in-process — no session, no first
  /// hop, and no route envelope.
  pub(super) leg: DeliveryLeg,
  pub(super) request: OutboundRequest,
  /// The decided route — the planned path and the topology graph that
  /// observes its outcome — or `None` for a direct delivery (a local
  /// destination, or a remote one over its own session).
  pub(super) route: Option<PlannedRoute>,
}

/// The admission plane's collaborators, cloned off the supervisor so one
/// request's target resolution, descriptor validation, first-hop
/// selection, and route record run in a spawned admission task instead
/// of the control loop: a caller-supplied policy that never resolves parks
/// one bounded admission slot — never a
/// control read, another packet's admission, or shutdown.
///
/// The node's identity context deliberately does not live here: it
/// carries the store handle, and a long-lived clone would outlast the
/// shutdown path's storage drain and completion barrier. Each admission
/// task receives its own clone and drops it when the task ends, and every
/// admission task is aborted and
/// awaited before that barrier runs. The node-local id stands in for the
/// packet context for the same reason: that context holds the durable
/// trace sink, which itself carries the identity context.
#[derive(Clone)]
pub(super) struct PacketAdmission {
  /// The node's effective next-hop route policy tag, resolved in the
  /// registration channel (the node builder) and shipped with the
  /// runtime dependencies.
  route_policy: QualifiedTag,
  extensions: Arc<ExtensionRegistry>,
  sessions: SessionTable,
  local: NodeId,
  routes: RouteTable,
  route_capacity: usize,
  events: Arc<EventHub>,
}

impl PacketAdmission {
  /// Clones the collaborators one admission needs off `supervisor`.
  pub(super) fn new(supervisor: &Supervisor) -> Self {
    Self {
      route_policy: supervisor.dependencies.route_policy.clone(),
      extensions: Arc::clone(&supervisor.dependencies.extensions),
      sessions: supervisor.dependencies.sessions.clone(),
      local: supervisor.packet.local().clone(),
      routes: supervisor.dependencies.routes.clone(),
      route_capacity: supervisor.route_capacity,
      events: Arc::clone(&supervisor.dependencies.events),
    }
  }

  /// Resolves, validates, and records one outbound request off the
  /// control loop. `Ok(Some(handoff))` means the route record landed
  /// (record-before-pump) and the request is ready for the loop's pump;
  /// `Ok(None)` means a terminal admission failure already recorded the
  /// bounded route failure and rejected the request in place. `packet` is
  /// the node-shared packet context the local delivery leg pumps through;
  /// it is cloned into the leg, never held by this admission plane.
  pub(super) async fn admit(
    &self, context: &Arc<LocalIdentityContext>, packet: &Arc<SessionPacketContext>,
    mut request: OutboundRequest,
  ) -> Result<Option<PumpHandoff>> {
    let trace_id = request.trace_id.clone();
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
        // A failed selection records bounded terminal trace metadata
        // only: identity and typed failure, never a body or a fabricated
        // selected node.
        self.record_route_failure(&trace_id, error.kind());
        request.reject(error.kind());
        return Ok(None);
      }
    };
    if let Err(error) = insert_route(
      &self.routes,
      self.route_capacity,
      RouteRecord::new(trace_id.clone(), destination.clone()).with_internal(request.internal),
    ) {
      request.reject(error.kind());
      return Err(error);
    }
    // The stream's routing policy resolves here, before the node-level
    // route policy plans a path: an unregistered tag fails typed at
    // admission instead of silently routing direct. A poisoned registry
    // lock is an internal fault, not a routing refusal, so it propagates.
    let stream_policy = match self.extensions.routing_policy(request.routing_policy.tag()) {
      Ok(Some(policy)) => policy,
      Ok(None) => {
        self.record_route_failure(&trace_id, ErrorKind::InvalidInput);
        request.reject(ErrorKind::InvalidInput);
        return Ok(None);
      }
      Err(error) => return Err(error),
    };
    self
      .events
      .emit(RouteChanged::new(RouteHandle::from_trace_id(
        trace_id.clone(),
      )));
    // The local node is both endpoints: the stream rides the pump's local
    // leg — admitted through the same body an inbound open uses and
    // consumed in-process — so no session lookup, first-hop selection, or
    // route envelope applies. A local target therefore works on an
    // isolated node with no sessions at all.
    if destination == self.local {
      debug!(destination = %destination, "routing packet to the local node");
      return Ok(Some(PumpHandoff {
        leg: DeliveryLeg::Local(LocalLeg::new(packet, trace_id.clone())),
        request,
        route: None,
      }));
    }
    let fail = |request: OutboundRequest, kind: ErrorKind| {
      self.record_route_failure(&trace_id, kind);
      request.reject(kind);
    };
    let entry = self
      .sessions
      .lock()
      .map_err(|_| Error::poisoned("session table"))?
      .get(&destination)
      .cloned();
    // A direct path is preferred for an exact target; without one, the
    // stream's routing policy (or the node-level route policy for the
    // built-in direct policy) plans the route. A caller-named path is
    // authoritative either way: the caller already decided the route.
    let direct = entry.filter(|entry| entry.alive());
    debug!(
      destination = %destination,
      direct = direct.is_some(),
      caller_path = caller_path.is_some(),
      routing_policy = %request.routing_policy,
      "routing packet toward destination"
    );
    let route = match caller_path {
      Some(path) => match self
        .caller_route(context, &destination, &path, request.max_hops)
        .await
      {
        Ok(path) => path,
        Err(error) => {
          debug!(
            destination = %destination,
            kind = ?error.kind(),
            "caller-named path rejected at admission"
          );
          self.record_route_failure(&trace_id, error.kind());
          request.reject(ErrorKind::RouteUnavailable);
          return Ok(None);
        }
      },
      None => match direct {
        Some(entry) => {
          return Ok(Some(PumpHandoff {
            leg: DeliveryLeg::Session(entry),
            request,
            route: None,
          }));
        }
        None => match self
          .select_route(&trace_id, &destination, stream_policy, request.max_hops)
          .await
        {
          Ok(Some(path)) => path,
          // No eligible hop exists: the caller observes the typed refusal
          // through the request's rejection and the recorded route
          // failure, so the dispatch outcome itself is not interesting.
          Ok(None) => {
            fail(request, ErrorKind::RouteUnavailable);
            return Ok(None);
          }
          // A failed route resolution still ends the route explicitly:
          // bounded terminal trace metadata records the resolution
          // failure's own kind, while the caller sees the stable
          // route-unavailable dispatch outcome (a policy's internal
          // rejection kind is not a caller-facing ack status).
          Err(error) => {
            self.record_route_failure(&trace_id, error.kind());
            request.reject(ErrorKind::RouteUnavailable);
            return Ok(None);
          }
        },
      },
    };
    let Some(entry) = self.first_hop_entry(&route)? else {
      debug!(
        destination = %destination,
        hops = route.len(),
        "route's first hop has no live session"
      );
      fail(request, ErrorKind::RouteUnavailable);
      return Ok(None);
    };
    Ok(Some(PumpHandoff {
      leg: DeliveryLeg::Session(entry),
      request,
      route: Some(PlannedRoute {
        path: route,
        graph: Arc::clone(self.extensions.routing().graph()),
      }),
    }))
  }

  /// The live session of one route's first hop; `None` when the hop has no
  /// usable session, which fails the route explicitly at the caller.
  fn first_hop_entry(&self, path: &[NodeId]) -> Result<Option<SessionEntry>> {
    let Some(first) = path.first() else {
      return Ok(None);
    };
    Ok(
      self
        .sessions
        .lock()
        .map_err(|_| Error::poisoned("session table"))?
        .get(first)
        .filter(|entry| entry.alive())
        .cloned(),
    )
  }

  /// Validates one caller-named path at admission: the shape again (the
  /// request may be built internally), every hop a known member, and the
  /// first hop a live session this node can actually send over. The
  /// remaining hops are the caller's claim; each is checked by the node
  /// that has to forward to it.
  async fn caller_route(
    &self, context: &Arc<LocalIdentityContext>, destination: &NodeId, path: &[NodeId],
    max_hops: u32,
  ) -> Result<Vec<NodeId>> {
    validate_caller_path(destination, path, max_hops)?;
    let peers = alive_peers(&self.sessions)?;
    let Some(first) = path.first() else {
      return Err(Error::invalid_input("stream path"));
    };
    if !peers.contains(first) {
      return Err(Error::route_unavailable("stream path"));
    }
    for hop in path {
      if membership_store::read_descriptor_ctx(context.store(), hop)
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
  /// failure and the awaiting sender observes the same kind instead of a
  /// dangling admission decision.
  pub(super) fn reject_shutdown(&self, handoff: PumpHandoff) {
    let request = handoff.request;
    self.record_route_failure(&request.trace_id, ErrorKind::ShuttingDown);
    request.reject(ErrorKind::ShuttingDown);
  }

  /// The loop is alive but too busy to take the handoff inside the
  /// bounded wait: the request observes typed backpressure instead of
  /// parking its admission slot behind a stalled loop.
  pub(super) fn reject_overloaded(&self, handoff: PumpHandoff) {
    let request = handoff.request;
    self.record_route_failure(&request.trace_id, ErrorKind::Overloaded);
    request.reject(ErrorKind::Overloaded);
  }

  /// Records one bounded terminal route failure for an outbound trace so
  /// asynchronous senders can observe it through `GetRoute`: identity and
  /// typed failure only, never a body or a fabricated selected node. An
  /// already-tracked route keeps its real selected node — only the state
  /// moves to the typed failure.
  fn record_route_failure(&self, trace_id: &TraceId, kind: ErrorKind) {
    record_terminal_failure(&self.routes, self.route_capacity, trace_id, kind);
    self
      .events
      .emit(RouteChanged::new(RouteHandle::from_trace_id(
        trace_id.clone(),
      )));
  }

  /// Resolves one route plan for a routed first hop. The stream's own
  /// routing policy plans it; a policy that defers (`Ok(None)` — the
  /// built-in direct policy's whole behavior) hands the plan back to the
  /// node-level route policy. The returned path is validated at this
  /// boundary: non-empty, duplicate-free, inside the hop budget, ending
  /// at the destination, and starting at a live peer. `Ok(None)` means no
  /// eligible plan exists and the caller fails the route explicitly.
  async fn select_route(
    &self, trace: &TraceId, destination: &NodeId, stream_policy: Arc<dyn RouteNextHop>,
    max_hops: u32,
  ) -> Result<Option<Vec<NodeId>>> {
    let local = self.local.clone();
    let peers = alive_peers(&self.sessions)?;
    let path = match plan_of(
      stream_policy.as_ref(),
      trace,
      destination,
      &local,
      &peers,
      max_hops,
    )
    .await?
    {
      Some(path) => path,
      // The stream's policy deferred: the node-level route policy keeps
      // planning (the direct policy's lane — no tag is special-cased).
      None => {
        let tag = self.route_policy.clone();
        match resolve_plan(
          self.extensions.routing(),
          &tag,
          trace,
          destination,
          &local,
          &peers,
          max_hops,
        )
        .await
        {
          Ok(Some(path)) => path,
          Ok(None) => {
            tracing::warn!(tag = %tag, "configured route policy is not registered");
            return Ok(None);
          }
          Err(error) => return Err(error),
        }
      }
    };
    validate_planned_path(&path, max_hops)?;
    if !path.first().is_some_and(|first| peers.contains(first)) {
      // A plan that leaves along a node without a live session cannot
      // carry the frame; policies returning such paths fail closed here.
      return Err(Error::route_unavailable("route hop"));
    }
    debug!(hops = path.len(), "route plan resolved");
    Ok(Some(path))
  }

  /// Resolves one matching-node target to exactly one eligible
  /// destination: the registered load-balancing policy selects among the
  /// incrementally streamed candidates, and core independently validates
  /// the pick against the authoritative descriptors — an unknown or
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
      .load_balancer(load_balancer)?
      .ok_or_else(|| Error::invalid_input("packet load balancer"))?;
    let snapshot = context.store().snapshot().await?;
    let reader = StoreCandidateReader::new(snapshot);
    let selected = policy.select(selector, &reader).await?;
    // Authoritative re-validation of the selected destination.
    let descriptor = membership_store::read_descriptor_ctx(context.store(), &selected).await?;
    let Some(descriptor) = descriptor else {
      return Err(Error::not_found("packet destination"));
    };
    if !selector.matches(descriptor.labels()) {
      return Err(Error::not_trusted("packet destination"));
    }
    Ok(selected)
  }
}
