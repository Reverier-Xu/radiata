//! The task-oriented integration guide: the decisions every business
//! integration makes before the first node boots, each with a
//! compiling example. The deeper reference material lives on the
//! involved types; the two `examples/` directories (cluster, chat)
//! are the end-to-end proof that these patterns work over real
//! transports and storage.
//!
//! # Contents
//!
//! 1. [Resource versions across process
//!    boundaries](#1-resource-versions-across-process-boundaries)
//! 2. [The any-one-route connectivity
//!    contract](#2-the-any-one-route-connectivity-contract)
//! 3. [How state converges: the reconciliation
//!    contract](#3-how-state-converges-the-reconciliation-contract)
//! 4. [Routing packets: `RouteNextHop`](#4-routing-packets-routenexthop)
//! 5. [Receiving packets:
//!    `PacketConsumer`](#5-receiving-packets-packetconsumer)
//! 6. [Holding identity keys:
//!    `KeyProvider`](#6-holding-identity-keys-keyprovider)
//! 7. [Leaving the cluster: `node.leave` and
//!    `node.remove`](#7-leaving-the-cluster-nodeleave-and-noderemove)
//! 8. [Operations are tasks](#8-operations-are-tasks)
//! 9. [Deploying on low-performance
//!    devices](#9-deploying-on-low-performance-devices)
//!
//! # 1. Resource versions across process boundaries
//!
//! Every resource is a last-writer-wins register ordered by the
//! [`ResourceVersion`](crate::ResourceVersion) tuple: wall-clock
//! timestamp, writer [`NodeId`](crate::NodeId), removal flag, record
//! digest. A plain
//! [`Resources::put`](crate::Resources::put) carries no expected-version
//! precondition: the candidate is always admitted, but acceptance never
//! promises it becomes or stays the winner, so a concurrent
//! read-modify-write can silently lose its update. A caller that must
//! know reads the mutation view the task's `wait` returns
//! ([`accepted`](crate::ResourceMutationView::accepted) versus
//! [`is_current_winner`](crate::ResourceMutationView::is_current_winner)),
//! or pins the observed tuple as a precondition.
//!
//! Business read-modify-write therefore pins the exact observed tuple
//! as a precondition. The tuple survives process boundaries: read it
//! off a [`ResourceView`](crate::ResourceView), store or forward the
//! four parts (an HTTP body, a job queue message), rebuild it with
//! [`ResourceVersion::from_parts`](crate::ResourceVersion::from_parts),
//! and commit conditionally. A raced write fails as
//! [`ErrorKind::Conflict`](crate::ErrorKind::Conflict) from the admitted
//! task's `wait`; removal is conditional the
//! same way through [`node.leave`](crate::NodeHandle::leave)'s
//! resource-plane sibling [`Resources::delete`](crate::Resources::delete).
//!
//! Scope the comparison honestly: the precondition protects **this
//! node's one observation**, the expected tuple re-verified against
//! the stored winner inside the commit's own snapshot. It is a local
//! check: no cluster-wide serialization order exists, and nothing like a
//! globally
//! monotonic resourceVersion exists. Two partitioned writers can each
//! pin the same observed tuple and each commit on their own side; the
//! register's timestamp-maximum tuple still
//! elects one winner every replica converges to. The ordering tolerates
//! the clock anomalies wall time itself settles: a rolled-back clock
//! makes a later local write lose (harmlessly accepted), and a
//! future-dated writer dominates until wall time catches up. An
//! accepted candidate that is not the winner (the **accepted loser**)
//! is exactly what
//! [`ResourceMutationView`](crate::ResourceMutationView) reports, and
//! the correction path is ordinary convergence: read the current view,
//! rebase the intended change on its tuple, and commit conditionally
//! again.
//!
//! Removal memory is deliberately bounded. A removal record is
//! evidence with a finite retention window: the retention pass drops a
//! removal once its own timestamp ages past the window, and the
//! removal population is capacity-bounded with the oldest evicted
//! first. Both halves are one configured policy
//! ([`NodeConfig::with_resource_removal_retention`](crate::NodeConfig::with_resource_removal_retention)),
//! defaulting to one month and a quarter-million rows per node. While
//! the evidence survives anywhere an exchange reaches, it
//! beats a late-arriving live value by tuple order and anti-entropy
//! re-establishes the removal. A replica that reconnects after more
//! than a window offline may therefore re-introduce its pre-removal
//! rows, and already-deleted data can surface again briefly,
//! re-converged away wherever the evidence still survives, while past
//! a reclaimed window the cluster does not remember the deletion at
//! all and a reappearing row can stay. An integration whose offline
//! tolerance exceeds the window treats remote removals as expiring. The window
//! is also the basis on which a node treats a gone register key as reclaimed
//! knowledge, so it is a cluster-wide contract: keep it uniform across a
//! cluster, and raise it when peers may be offline longer than it.
//!
//! ```
//! use radiata::{
//!     NodeHandle, ResourceLabels, ResourceMutationView, ResourceName, ResourceVersion,
//!     ResourceWrite,
//! };
//!
//! /// Commits the conditional write a worker performs after the
//! /// observed version traveled through a queue: the tuple is rebuilt
//! /// exactly, admission accepts the compare-and-swap, and the effect is
//! /// awaited through the task: a raced write surfaces as
//! /// `ErrorKind::Conflict` from `wait`.
//! async fn commit_update(
//!     node: &NodeHandle,
//!     observed: &ResourceVersion,
//!     name: ResourceName,
//!     labels: ResourceLabels,
//! ) -> radiata::Result<ResourceMutationView> {
//!     let expected = ResourceVersion::from_parts(
//!         observed.timestamp(),
//!         observed.writer().clone(),
//!         observed.is_removal(),
//!         observed.digest().clone(),
//!     );
//!     let task = node
//!         .resources()
//!         .put_expected(ResourceWrite::new(name, labels), expected)
//!         .await?;
//!     task.wait().await
//! }
//! ```
//!
//! ## Atomic metadata commits and recovery
//!
//! A [`Storage`](crate::extension::Storage) provider must check the base
//! revision and all conditions and apply the whole batch atomically. A
//! conflict or abort changes nothing. [`TransactionId`](crate::TransactionId)
//! correlates operations; it is not a durable deduplication key. Test a
//! custom provider with [`run_storage_contract`](crate::contract::run_storage_contract).
//!
//! [`ErrorKind::CommitUnknown`](crate::ErrorKind::CommitUnknown) means the
//! batch may or may not have committed. The node neither infers a verdict
//! nor replays the batch. An unknown outcome or dropping a pending commit
//! future blocks further metadata writes and pauses metadata synchronization
//! until you shut down and reopen the store. An explicit `Cancelled` error
//! returned by the store, in contrast, guarantees the write did not land.
//! On restart the node reads authoritative records and resumes key and leave
//! operations from their specific intents. Check the resulting state before
//! deciding whether another write is needed.
//!
//! # 2. The any-one-route connectivity contract
//!
//! A node is connected when **at least one** authenticated path to the
//! cluster exists. Connectivity never requires a specific topology to be
//! up. The
//! recovery plane never expands the topology of a connected node; it
//! dials candidates from the member table only while the node is fully
//! isolated, with bounded fan-out and backoff. That verdict is a local
//! one: a single authenticated path joins the node to its component and
//! quiesces recovery, and it says nothing about how far the component
//! reaches. From one route to a converged cluster the stages stay
//! distinct: bridge discovery (below), each dial under its bounded
//! connect and authentication deadlines, whatever transfer size and
//! relay-path length the route carries, and only then the
//! reconciliation plane
//! ([chapter 3](#3-how-state-converges-the-reconciliation-contract))
//! spreading membership descriptors, issuer
//! trust bindings, resource rows, and removal tombstones as
//! receiver-evidenced exchanges hop by hop, so a wider topology only
//! shortens paths; it is never a convergence requirement.
//!
//! A newly initialized node is a one-member cluster. Two clusters can
//! merge even when **both already have multiple members**. One
//! node issues a credential; a node in the other cluster calls
//! [`merge`](crate::NodeHandle::merge) with that node's endpoint and
//! credential. One authorization suffices. The task identifies the two
//! peers, not a cluster-wide atomic commit. The clusters exchange their
//! metadata asynchronously over authenticated paths. Neither participant is
//! a permanent gateway. After learning the necessary bindings and endpoints,
//! peers can reconnect across the original boundary without another merge.
//! Local task implementations and schedules do not migrate.
//!
//! **Cleanup checkpoints on merge.** The merged cluster adopts the greatest
//! existing checkpoint timestamp from either side, regardless of who dials
//! or which record arrives last. If only one side has a checkpoint, it applies
//! to both histories. If neither does, merging does not create one. Ordinary
//! metadata sync propagates the watermark; `wait()` does not wait for GC.
//!
//! For example, if A has watermark 100 and B has 200, both histories are
//! subject to 200, including A's departures stamped exactly 200. Before
//! merging, make sure each cluster has converged on its covered departures
//! and retire stale replicas. Otherwise an offline member can miss a Leave
//! and bring a removed identity back into the directory.
//!
//! [`members()`](crate::NodeHandle::members) shows members known locally.
//! [`MemberStatus`](crate::MemberStatus) reports whether this node currently
//! observes a path to a member (`Reachable` or `Unreachable`). Loss of a
//! path does not end membership, and callers need not establish a direct
//! session before addressing a member. Use [`leave`](crate::NodeHandle::leave)
//! to leave the cluster, not to simulate a temporary network outage.
//!
//! A member can publish no endpoints and still participate via outbound
//! sessions. It counts towards the degree target but is not a dial candidate.
//! Departed identities do not count towards
//! the degree target and are not candidates for automatic dialing.
//! Recovery, degree maintenance and bridge probes share one endpoint sweep
//! per member. For a stable published list, every built-in policy tries each
//! address once per sweep, even if feedback changes their preference order.
//!
//! The **connection-degree maintenance plane** complements that
//! contract: while a node's live session count sits below its target
//! degree, a periodic tick (30 seconds, purely local) dials uniformly
//! random unconnected members until the target is reached. The target
//! is the derived `k(n)` for a cluster of `n` active members (the
//! smallest `k` keeping the expected number of isolated vertices under
//! the ten-percent connectivity threshold), and
//! [`with_connection_degree`](crate::NodeConfig::with_connection_degree)
//! overrides it for topologies the library cannot know (a single
//! public-IP relay needs one link). The degree is a
//! maintenance target: below target everything
//! keeps working, the maintenance plane itself never prunes, and only a
//! fully offline node falls back to the recovery plane's high-frequency
//! backoff. **Healthy is a local observation**, not a guarantee of
//! cluster connectivity. Both sides of a partition can meet their degree
//! targets, leaving neither a deficit to fill nor an offline node to
//! recover. A healthy node can therefore probe a uniformly random
//! unconnected member at most once per five minutes.
//!
//! A node keeps at most **two locally initiated probe sessions**. After
//! the normal five-minute interval, a lone probe session must survive
//! another 120 eligible maintenance ticks (about an hour) before the
//! node can try a second. A failed attempt can be retried after the
//! usual interval. Neither age nor a successful second dial proves an
//! alternate path to the first peer, so neither the maintenance nor the
//! recovery plane prunes probe sessions.
//!
//! With both slots occupied, probing stops until a session ends. Both
//! peers may be on the same side of a partition, so this bounded probe
//! cannot guarantee continued discovery or reconnection. To target a
//! known peer on the other side, use `node.connect`.
//!
//! Which transport carries a route is never inferred: every dial and
//! bind resolves its transport from the endpoint's scheme alone: the
//! built-in `tls://`, `wss://`, and `tcp://` forms, or the registered
//! scheme name of a custom transport provider. The default policy rotates
//! in published order without scoring. An explicitly configured policy can
//! prefer schemes or rank them by observed dial outcomes.
//! The endpoints an integration publishes and dials are the explicit
//! transport choice, and confidentiality rides the same choice: the
//! session handshake always authenticates identities over whatever
//! medium the endpoint names, but a plaintext-class endpoint (`tcp://`,
//! a custom medium) encrypts nothing: business encryption
//! requirements are the caller's responsibility, discharged by
//! choosing TLS-class endpoints or a transport provider that ciphers
//! its own stream.
//!
//! [`RecoveryView`](crate::RecoveryView) reports the any-one-route
//! contract: `is_connected` means "at least one path", and
//! `unreachable_members` is a bounded diagnostic counter of members the
//! recovery plane has not reached yet.
//! [`node.connection_degree()`](crate::NodeHandle::connection_degree)
//! reports the
//! degree contract: the effective target, the live session count, and
//! whether the mesh is `Healthy`. A node stuck `Unhealthy` below target
//! is the operator's signal that the network (or the peers' published
//! endpoints) cannot carry the mesh the degree contract asks for.
//! Convergence after a partition is bounded by whichever stage is the
//! bottleneck. A fully isolated node
//! redials the member table on the recovery backoff until one route
//! lands, and a node still below target adds one deficit-sized top-up
//! batch per 30 seconds; two sub-partitions each already meshed at or
//! above target wait on the bridge probe's five-minute bracket
//! instead. From there the bounds stack: the successful dial finishes
//! inside the bounded connect and authentication deadlines, the
//! rejoined session opens with a whole-lane summary exchange, changes
//! ride the tick-debounced hints, and whatever no message ever
//! observed heals at the quiet detection cadence of [chapter
//! 3](#3-how-state-converges-the-reconciliation-contract).
//!
//! ```no_run
//! # async fn demo(node: &radiata::NodeHandle) -> radiata::Result<()> {
//! let view = node.recovery().await?;
//! if view.is_connected() {
//!     // At least one authenticated path exists: business traffic
//!     // flows, and state converges over it. Members that path has
//!     // not reached yet still show up in `unreachable_members` until
//!     // the bridge probes or a top-up dials them.
//! } else {
//!     // Fully isolated: recovery is dialing the member table with
//!     // bounded fan-out; `unreachable_members` tracks its progress.
//! }
//! # Ok(())
//! # }
//! ```
//!
//! Storage-backed queries through a node handle can complete out of order.
//! At most 32 such reads are in flight per node. Further reads can return
//! [`ErrorKind::Overloaded`](crate::ErrorKind::Overloaded). Cancelling a
//! query releases its slot without waiting for the provider to finish.
//! In-memory status queries and shutdown do not require a read slot.
//!
//! # 3. How state converges: the reconciliation contract
//!
//! Membership descriptors, issuer trust bindings, resource rows, and
//! removal tombstones converge under one contract, the reconciliation
//! plane: peers compare **range fingerprints** over their row sets and
//! exchange row bytes only where the receiving side proves it lacks
//! them (the one bounded exception is the eager piggyback below). A
//! push to a peer that may already hold a row is exactly the per-edge
//! duplication this contract exists to eliminate, so a changed row
//! crosses each edge at most once per lacking receiver, whatever the
//! mesh looks like. There is nothing to configure: the plane runs over
//! the authenticated sessions the connection planes maintain.
//!
//! Each converged key space (a **lane**) is indexed by content: every
//! row's `(key, content)` pair is hashed by a frozen digest function
//! (the first eight bytes of SHA-256 over the canonical CBOR encoding
//! of the pair, a wire-contract constant), and any digest range
//! aggregates to the pair `(count, xor of digests)`. The pair forms a
//! commutative group, so any range's fingerprint is the difference of two
//! prefix fingerprints, and two peers that agree on a range's fingerprint hold
//! the same rows there (the remaining disagreement needs a digest collision
//! *and* a matching count, bounded far below any operational catalog). Merge
//! semantics live in the lane's row content and its apply path, so
//! reconciliation decides how rows travel and the lane decides who wins.
//!
//! One protocol stream carries six message kinds, every message naming
//! its lane:
//!
//! - `ROOT` - the sender's whole-lane aggregate, exchanged when a session is
//!   established and on the quiet detection cadence.
//! - `HINT` - a best-effort notice that these ranges changed. Hints may be
//!   lost, duplicated, or ignored; one that matches the local fingerprints is
//!   answered with silence.
//! - `OFFER` - the sender's fingerprints for negotiated subranges.
//! - `NEED` - the ranges whose rows the sender lacks: the side that observes
//!   itself lacking asks, the other side answers.
//! - `ROWS` - row payloads, applied idempotently through the lane's merge
//!   semantics.
//! - `DONE` - the round-close receipt: the sender's whole-lane state digest.
//!   Matching tokens when both sides close the same round are a cheap agreement
//!   proof; completeness is always re-established by fingerprint evidence,
//!   never by counting messages.
//!
//! Divergence is isolated by multi-way search: each OFFER round splits
//! a divergent range into four children (the fan-out `b = 4`, a
//! fixed constant), so every divergence
//! isolates in a bounded logarithmic descent: the whole digest space
//! isolates in 32 OFFER rounds, and any narrower range in at most 34
//! (the last split child inherits the division remainder). Two short circuits
//! skip the search entirely: a side whose range is empty sends its rows
//! directly (the peer's empty fingerprint is itself proof of lack),
//! and a side holding nothing in the range sends NEED. Those two
//! paths are the only ways row bytes cross a session: the
//! **receiver-evidenced payload rule**.
//!
//! Concurrency is bounded on both sides of an edge. Each session
//! holds at most one negotiated round per lane in flight, and each
//! node serializes further: while any engine of a lane has a round
//! open, the node holds sibling sessions' hints and its own queued
//! root initiations (the prime and cadence drives), while a peer's
//! inbound ROOT arriving mid-round is dropped (a
//! stale whole-lane claim must not initiate; the cadence refresh
//! replaces it), with all holds bounded at eight entries per lane;
//! responses are never held, because a peer's initiation must always
//! answer, or two nodes holding each other's hints would deadlock. Whole-lane
//! initiations are ordered: the data-poorer side of an edge (the `(count,
//! xor)`-lesser root) initiates, so the richer side never pushes
//! from a stale claim. Lost messages always recover through the
//! cadence ROOT exchange; payloads are never re-sent.
//!
//! ## Triggers and adaptation
//!
//! The plane is change-driven, with a quiet backstop:
//!
//! - **Local writes** note their store namespace; the next sync tick rescans
//!   only the lanes whose key spaces changed (a quiet steady state scans
//!   nothing) and leaves each peer's engine as one coalesced HINT. Rows a
//!   consumer applies fan out to the sibling engines at apply time, so a change
//!   propagates hop by hop as hints: the epidemic wave carries summaries, never
//!   payloads.
//! - **Eager-delta**: on a healthy link, the originator's local-write path
//!   piggybacks the changed rows onto the HINT under a 4 KiB budget; applied
//!   idempotently, it usually makes the negotiation unnecessary. It is the
//!   plane's only unsolicited payload: bounded, and disabled on links the
//!   profile distrusts.
//! - **The quiet cadence**: every 32 sync ticks (32 seconds at the default
//!   one-second tick) a bounded rotation of peers exchanges ROOTs: the
//!   loss-recovery backstop that heals any drift no message ever observed. On a
//!   weak link the cadence runs four times as often, every 8 ticks.
//! - **Link profiles**: each session tracks an EWMA of admission round-trip
//!   time and dispatch loss. A link is *weak* when loss reaches 10% or RTT
//!   reaches 1.5 s, and the verdict drives exactly three knobs: the cadence
//!   multiplier above, an undelivered hint's retry on a doubling backoff of 1,
//!   2, 4, 8 ticks (then the cadence absorbs the loss), and the eager-delta
//!   toggle. All three spend summary redundancy only: the payload path stays
//!   fixed, and a weak link's premium is retry latency.
//! - **Pruning and the epoch index**: the incremental scan also prunes engine
//!   rows the store superseded (a revision bump, a lost last-writer-wins race)
//!   and tombstones the cleanup checkpoint already collected, so a newly
//!   connected peer receives the lane's current truth, never its history.
//!
//! The name is plain [`ResourceName`](crate::ResourceName) parsing:
//! pure setup with no node involved, so it doubles as an executed
//! doctest: the category is fixed to `resources`, and any other
//! category fails the parse with
//! [`ErrorKind::InvalidInput`](crate::ErrorKind::InvalidInput).
//!
//! ```
//! use radiata::ResourceName;
//!
//! let name = ResourceName::parse("example.woooo.tech/resources/edge")?;
//! assert_eq!(name.as_str(), "example.woooo.tech/resources/edge");
//! // Any other category, such as `config`, is `InvalidInput`.
//! assert!(ResourceName::parse("example.woooo.tech/config/edge").is_err());
//! # Ok::<(), radiata::Error>(())
//! ```
//!
//! ```no_run
//! # async fn demo(node: &radiata::NodeHandle) -> radiata::Result<()> {
//! # use radiata::ResourceName;
//! // A resource another member wrote arrives through the plane: from
//! // the business side it is a plain read once converged. Convergence
//! // needs no verb: `node.sync()` exists to drive one round now (for
//! // deterministic tests); a bounded poll like this is the integration's own
//! // deadline.
//! let name = ResourceName::parse("example.woooo.tech/resources/edge")?;
//! let mut waited = 0;
//! let view = loop {
//!   if let Some(view) = node.resources().get(name.clone()).await? {
//!     break view;
//!   }
//!   waited += 1;
//!   if waited == 120 {
//!     return Err(radiata::Error::caller("the edge never converged"));
//!   }
//!   tokio::time::sleep(std::time::Duration::from_secs(1)).await;
//! };
//! # let _ = view;
//! # Ok(())
//! # }
//! ```
//!
//! # 4. Routing packets: `RouteNextHop`
//!
//! The routing plane delivers a packet to a destination the sender may
//! not hold a session with. Direct delivery to a connected destination
//! is resolved before any policy runs; the registered
//! [`RouteNextHop`](crate::RouteNextHop) plans the route for everything
//! else, under bounded work, and the plan is carried in the packet's
//! route envelope so every hop follows it.
//!
//! A plan is the ordered path from the planning node to the destination:
//! the nodes the packet is forwarded through, excluding the planning node
//! and ending at the destination. It must be non-empty, duplicate-free,
//! inside [`NextHopView::remaining_hops`](crate::NextHopView::remaining_hops),
//! and start at one of [`NextHopView::peers`](crate::NextHopView::peers);
//! anything else fails closed at the route boundary. A plan may also stop
//! short of the destination: the node holding its last entry then plans
//! the remainder from itself.
//!
//! [`DefaultNextHop`](crate::DefaultNextHop) prefers a direct connection.
//! Otherwise it minimizes the sum of link costs within the relay budget.
//! Each hop has a base cost plus a smoothed, bucketed estimate of recent
//! heartbeat round-trip time. The estimate includes queueing and is not
//! a bandwidth measurement. With no fresh samples, equal-cost links
//! reduce the choice to fewest hops. A recent failed first hop for this
//! destination receives a temporary penalty, not a permanent exclusion.
//!
//! The optional `link-state` feature exchanges directed neighbour lists
//! on authenticated sessions during sync rounds. Each origin replaces
//! its own list on change and refreshes it periodically. Reports are
//! hop-trusted like other relayed metadata, not proof of membership or
//! reachability. They expire from memory and are not persisted. Use
//! [`Topology::list`](crate::Topology::list) for current direct sessions
//! and [`Topology::learned`](crate::Topology::learned) for this node's
//! latest view, which may be incomplete during churn, under queue pressure,
//! at capacity or when a neighbour did not negotiate the feature.
//!
//! Only the next hop of a computed route is used. Each relay chooses
//! among its own live, unvisited neighbours. Without a known route,
//! prefer a recent successful first hop or rank peers by a trace-keyed
//! hash. A confirmed dead end can move the same trace to another peer
//! before admission. Implement the trait to replace the default:
//!
//! ```
//! use radiata::{BoxFuture, NextHopView, NodeId, Result, RouteNextHop};
//!
//! /// Relays every unconnected destination through the first live
//! /// peer in canonical order: a deterministic plan spelled out as
//! /// a starting point.
//! #[derive(Debug)]
//! struct LowestPeerFirst;
//!
//! impl RouteNextHop for LowestPeerFirst {
//!     fn plan<'a>(
//!         &'a self, view: NextHopView<'a>,
//!     ) -> BoxFuture<'a, Result<Option<Vec<NodeId>>>> {
//!         Box::pin(async move {
//!             view.peers()
//!                 .first()
//!                 .cloned()
//!                 .map(|peer| Some(vec![peer]))
//!                 .ok_or_else(|| radiata::Error::caller("no live peer as next hop"))
//!         })
//!     }
//! }
//! ```
//!
//! Replacing the default is two steps: install the implementation under
//! a qualified tag, then select that tag in the node configuration.
//! Startup fails with [`crate::ErrorKind::InvalidInput`] if the selected
//! tag is not registered as a next-hop policy.
//!
//! ```no_run
//! # use radiata::{ExtensionRegistry, QualifiedTag, RouteNextHop};
//! # use std::sync::Arc;
//! # fn demo() -> radiata::Result<()> {
//! let mut registry = ExtensionRegistry::new();
//! let tag = QualifiedTag::parse("example.woooo.tech/route-policies/lowest")?;
//! // Arc::new(LowestPeerFirst), or the built-in DefaultNextHop:
//! let policy: Arc<dyn RouteNextHop> = Arc::new(radiata::DefaultNextHop::default());
//! registry.register_next_hop(tag.clone(), policy)?;
//! // NodeConfig::new().with_route_policy(tag) selects it at build time;
//! // without a selection the built-in DefaultNextHop stays the default.
//! // NodeBuilder::extensions(registry) installs the registry.
//! # Ok(())
//! # }
//! ```
//!
//! The node-level policy above is the node's default. A stream may also
//! carry a routing policy of its own:
//! [`StreamPolicy`](crate::StreamPolicy) names a
//! [`RoutingPolicy`](crate::RoutingPolicy) tag, and admission resolves it
//! in the same registry before the node-level policy plans the route. The
//! built-in [`RoutingPolicy::DIRECT`](crate::RoutingPolicy::DIRECT)
//! is the built-in defer lane: its implementation returns the trait's
//! explicit defer signal, so such a stream keeps the node-level behavior;
//! any other registered policy plans the route for its stream and is
//! authoritative for it (its rejection fails the route). A caller policy may
//! defer the same way to hand a stream back to the node-level policy.
//!
//! ```no_run
//! # use radiata::{ExtensionRegistry, QualifiedTag, RouteNextHop, RoutingPolicy, StreamPolicy};
//! # use std::sync::Arc;
//! # fn demo() -> radiata::Result<()> {
//! let mut registry = ExtensionRegistry::new();
//! let tag = QualifiedTag::parse("example.woooo.tech/route-policies/shard")?;
//! let policy: Arc<dyn RouteNextHop> = Arc::new(radiata::DefaultNextHop::default());
//! registry.register_routing_policy(tag.clone(), policy)?;
//! let stream = StreamPolicy::new(RoutingPolicy::from(tag), 8)?;
//! // StreamPolicy::direct(8) is the same policy under the built-in tag.
//! # let _ = stream;
//! # Ok(())
//! # }
//! ```
//!
//! ## Label-addressed delivery: `MatchingNodes` and the load balancer
//!
//! A target does not have to name a node. [`StreamTarget::MatchingNodes
//!`](crate::StreamTarget::MatchingNodes) carries a
//! [`Selector`](crate::Selector) instead: the members whose owned labels
//! satisfy it stream to the sender incrementally, in canonical node order, and
//! a registered load-balancing policy selects exactly one eligible destination
//! from them. Core independently re-validates the pick against the
//! authoritative descriptor and Leave records on one fresh snapshot before
//! sending. Eligibility depends on membership and matching labels, not which
//! pages the policy read or whether topology has converged.
//!
//! The built-in [`DefaultLoadBalancer`](crate::DefaultLoadBalancer) picks
//! the first matching candidate: the default lane for label-addressed
//! delivery, installed by the same default path as the routing policies.
//! A different selection rule (spread the load, prefer a same-zone peer)
//! is one registration away, and builtin and caller policies have no
//! functional difference:
//!
//! ```
//! use radiata::{BoxFuture, CandidateNodeReader, LoadBalancingPolicy, NodeId, Result, Selector};
//!
//! /// Spreads matching destinations by a stable per-selector shuffle:
//! /// a sketch spelled out as a starting point.
//! #[derive(Debug)]
//! struct Shuffled;
//!
//! impl LoadBalancingPolicy for Shuffled {
//!     fn select<'a>(
//!         &'a self, selector: &'a Selector, candidates: &'a dyn CandidateNodeReader,
//!     ) -> BoxFuture<'a, Result<NodeId>> {
//!         Box::pin(async move {
//!             let page = candidates.next_matching_nodes(selector, None, 64).await?;
//!             let mut picks: Vec<NodeId> =
//!                 page.items().iter().map(|view| view.node_id().clone()).collect();
//!             picks.sort_by_key(|node| node.as_str().len());
//!             picks.into_iter().next().ok_or_else(|| {
//!                 radiata::Error::provider(
//!                     radiata::ProviderErrorKind::Unsupported,
//!                     radiata::ProviderErrorContext::LoadBalancingPolicy,
//!                 )
//!             })
//!         })
//!     }
//! }
//! ```
//!
//! The sender names the policy tag on the stream itself; the built-in
//! first-match lane needs no registration at all:
//!
//! ```no_run
//! # use radiata::{NodeHandle, ProtocolTag, Selector, StreamMetadata, StreamPolicy, StreamTarget};
//! # fn demo(handle: &NodeHandle) -> radiata::Result<()> {
//! let stream = handle.open_stream(
//!     StreamTarget::MatchingNodes(
//!         Selector::parse("example.woooo.tech/labels/role=worker")?,
//!     ),
//!     ProtocolTag::parse("example.woooo.tech/protocols/demo")?,
//!     StreamPolicy::direct(1)?.load_balancer(
//!         radiata::QualifiedTag::parse(radiata::DefaultLoadBalancer::TAG)?,
//!     ),
//!     StreamMetadata::new(),
//! )?;
//! # let _ = stream;
//! # Ok(())
//! # }
//! ```
//!
//! ## Naming the path yourself
//!
//! A caller that already knows the route names it in the target:
//! [`StreamTarget::Path`](crate::StreamTarget::Path) carries the ordered
//! hops, excluding the sender and ending at the destination. Admission
//! validates it (non-empty, duplicate-free, inside the hop budget, every
//! hop a known member, the first hop a live session, the last one the
//! destination) and then every hop follows it exactly; no policy decides
//! a hop of a caller-named path. Validation is reachability only: the
//! origin checks what it can see, and each hop is verified by the node
//! that has to forward to it.
//!
//! ```no_run
//! # use radiata::{NodeHandle, ProtocolTag, StreamMetadata, StreamPolicy, StreamTarget};
//! # fn demo(handle: &NodeHandle, relay: radiata::NodeId, destination: radiata::NodeId)
//! #   -> radiata::Result<()> {
//! let target = StreamTarget::Path {
//!     destination: destination.clone(),
//!     path: vec![relay, destination],
//! };
//! let stream = handle.open_stream(
//!     target,
//!     ProtocolTag::parse("example.woooo.tech/protocols/demo")?,
//!     StreamPolicy::direct(4)?,
//!     StreamMetadata::new(),
//! )?;
//! # let _ = stream;
//! # Ok(())
//! # }
//! ```
//!
//! ## The delivery contract: bounded discovery before admission
//!
//! Routed delivery is best-effort, and deliberately so: the library
//! never promises a packet arrives exactly once, or that any single
//! attempt arrives at all. The split of recovery labor is the contract.
//! [`RouteState::Delivered`](crate::RouteState::Delivered) means the origin
//! enqueued the complete stream, not that the receiver consumed it. After
//! admission a relay reports a broken downstream link upstream on a
//! best-effort basis. If the upstream queue is full, that report can be
//! lost. Use an application-level receipt when delivery must be confirmed.
//!
//! For self-delivery, dropping the incoming body before the end is queued
//! interrupts the producer even if it is waiting for more input. Returning
//! from the consumer callback does not interrupt a body handed off to
//! another task. Neither outcome changes the original admission ACK.
//!
//! With the built-in stream and node policies, the origin tries the
//! preferred path first. If the first session dies before the open is
//! queued, or a relay explicitly reports no route before admission, the
//! origin can try the other live neighbours in turn, once each. They
//! share one admission deadline, trace, destination and hop limit. A
//! relay planning its own next hop can likewise try unvisited branches
//! within its hop deadline. Exhaustion yields
//! [`ErrorKind::RouteUnavailable`](crate::ErrorKind::RouteUnavailable).
//! Neither caller-named paths nor plugin choices are replaced by this
//! search.
//!
//! The pump starts reading the body only after admission. Refusal,
//! overload, timeout or a lost acknowledgement does not trigger another
//! open. A timeout or interruption can mean the destination already
//! admitted the stream. If your application sends again, use an
//! idempotent operation or reconcile the result first.
//!
//! Dial, authentication and hop admission deadlines bound those stages,
//! not the total duration of the body. Radiata bounds queued messages and
//! bytes per session and propagates downstream backpressure. A relay can
//! continue forwarding other traces while one downstream waits for space,
//! up to a separate read-ahead window using the same message and byte
//! limits. A full window stalls the shared transport; there is no per-stream
//! bandwidth guarantee. Network congestion control belongs to the transport
//! (TCP for all built-in transports). Route acknowledgements signal admission,
//! not a byte window or a request to retransmit data.
//!
//! ## Returning a stream
//!
//! A fresh stream can carry one return on its original trace. Use
//! [`IncomingStream::derive_return_stream`](crate::IncomingStream::derive_return_stream)
//! or its explicit-hop variant. Both share one successful local submission;
//! a return cannot itself be answered on that trace. Open a fresh stream for
//! subsequent messages and carry any application correlation in metadata.
//! Drain the request before replying through its relays: until the End passes,
//! a relay can still own the trace and refuse a second Open.
//!
//! The optional `return-stream` feature must be negotiated on every hop of
//! the request. A hop without it keeps the original Open format and still
//! forwards the body. An unmarked Open cannot be distinguished from a
//! return, so this receiver does not grant a same-trace reply for it.
//! Derivation fails with [`ErrorKind::Conflict`](crate::ErrorKind::Conflict)
//! even when the original route has already left the bounded history.
//!
//! ## Inspecting a route
//!
//! Capture the stream's `trace_id` before sending so failures can also be
//! correlated. At `INFO`, the `radiata::route` tracing target reports
//! routing decisions, admission and the local outcome without dumping
//! application metadata values or body bytes. To inspect the data too,
//! use e.g. `radiata=info,radiata::route=trace` with an `EnvFilter`.
//!
//! **`TRACE` includes complete, unredacted application data**, including
//! at relays. Group `Chunk` events by trace, node, direction and attempt,
//! then decode `data_hex` in sequence order. Do not concatenate copies
//! observed at different hops. The host controls filtering, log access,
//! retention and output backpressure. Missing events are not delivery
//! receipts; the in-memory route view does not store the body.
//!
//! # 5. Receiving packets: `PacketConsumer`
//!
//! A protocol is one wire contract: a [`ProtocolTag`](crate::ProtocolTag)
//! plus the [`PacketConsumer`](crate::PacketConsumer) that receives its
//! streams. `accept` runs once per admitted stream, after the session's
//! authentication and admission control: everything inside is
//! application meaning. Failing `accept` rejects that delivery; origin
//! failures are caller errors, raised through
//! [`Error::caller`](crate::Error::caller) (or the typed
//! [`Error::provider`](crate::Error::provider) form) so the runtime
//! never mistakes them for its own faults.
//!
//! The consumer runs until the body's terminal item is consumed, while
//! the session frees the admission slot when the end frame arrives; a
//! delivered body is always drained, never truncated mid-stream.
//!
//! ```
//! use radiata::{BoxFuture, IncomingStream, PacketConsumer, Result};
//!
//! /// Audits one admitted stream and hands the body to application
//! /// logic. The consumer owns all meaning of the packet.
//! #[derive(Debug)]
//! struct AuditConsumer;
//!
//! impl PacketConsumer for AuditConsumer {
//!     fn accept<'a>(&'a self, packet: IncomingStream) -> BoxFuture<'a, Result<()>> {
//!         Box::pin(async move {
//!             let source = packet.source().clone();
//!             let protocol = packet.protocol().clone();
//!             let _ = (source, protocol, packet); // deliver to your logic
//!             Ok(())
//!         })
//!     }
//! }
//! ```
//!
//! Register the pair before building the node:
//! [`ExtensionRegistry::register_protocol`](crate::ExtensionRegistry::register_protocol)
//! takes the [`ProtocolDefinition`](crate::ProtocolDefinition) (tag and
//! owning feature) and the consumer; the runtime starts dispatching
//! streams once the first matching session admits them.
//!
//! # 6. Holding identity keys: the built-in custody and `KeyProvider`
//!
//! Identity is only as durable as its private keys. By default you never
//! touch key custody at all: the node stores its identity seed inside the
//! metadata storage you already provide, in a reserved namespace that is
//! never synced and never exposed to features, so keys and metadata share
//! one backup, one exclusive lifetime lock, and one restart story.
//!
//! ```no_run
//! # use radiata::extension::StorageFactory;
//! # async fn demo(
//! #   storage: std::sync::Arc<dyn StorageFactory>,
//! # ) -> radiata::Result<()> {
//! // Default custody: the identity key lives in the metadata store.
//! let node = radiata::NodeBuilder::new(storage).start().await?;
//! # let _ = node;
//! # Ok(())
//! # }
//! ```
//!
//! The node's own custody follows the same crash contract as everything
//! else in the runtime: creates and deletions are conditional commits
//! whose durable evidence answers `reconcile_*` exactly, so an
//! interrupted bootstrap or leave resumes from storage. A new creation
//! intent records the requested signature algorithm before contacting the
//! provider. To resume an older intent without this field, restore the
//! original creation default; a returned key cannot prove what was requested.
//! Each [`KeyHandle`](crate::KeyHandle) identifies one generation, not a
//! reusable physical slot.
//!
//! ## Injecting a different custody provider
//!
//! When the key must live outside the metadata storage (on a separate
//! volume, in an HSM, or in a cloud KMS), inject a provider on the
//! builder. The same provider must back every restart of the node, or
//! the persisted identity cannot sign.
//!
//! ```no_run
//! # use radiata::extension::StorageFactory;
//! # async fn demo(
//! #   storage: std::sync::Arc<dyn StorageFactory>,
//! # ) -> radiata::Result<()> {
//! # let data_dir = std::path::PathBuf::from("/data");
//! // Built-in file custody rooted wherever the operator mounts it.
//! let keys = radiata::adapters::file_key_store(data_dir.join("keys"));
//! let node = radiata::NodeBuilder::new(storage).keys(keys).start().await?;
//! # let _ = node;
//! # Ok(())
//! # }
//! ```
//!
//! Built-in constructors:
//! [`adapters::file_key_store`](crate::adapters::file_key_store) is the
//! durable file-backed store (one directory, fsynced writes, mode-0600
//! seeds from creation on unix, evidence-based reconciliation after
//! crashes). [`adapters::ephemeral_key_store`](crate::adapters::ephemeral_key_store)
//! holds keys in memory for tests and deliberately ephemeral nodes:
//! identity bindings built on it do **not** survive a restart.
//!
//! ## The `KeyProvider` extension point
//!
//! The [`KeyProvider`](crate::extension::KeyProvider) trait hands the
//! node creation, signing, and deletion over your keystore; the two
//! `reconcile_*` methods are the crash-recovery contract: after a
//! restart they report what actually committed, without assuming the
//! outcome of an interrupted operation. Errors mean "this provider
//! cannot answer right now": the runtime fails the operation closed
//! and the caller retries; they never mean "the key is gone".
//!
//! A real keystore (HSM, cloud KMS, OS keychain) implements the trait
//! over its operations, keeping the same idempotency per operation id.
//! The skeleton below shows the shape every implementation fills in:
//!
//! ```no_run
//! # use radiata::extension::KeyProvider;
//! # use radiata::{
//! #     BoxFuture, Error, KeyCapabilities, KeyCreateState, KeyDeleteState, KeyHandle,
//! #     KeyOperationId, PublicKey, Result, Signature, SignatureAlgorithmId,
//! # };
//! /// A provider skeleton: replace each body with keystore calls.
//! /// `create` is idempotent per operation id; the `reconcile_*`
//! /// paths report durable truth after a crash.
//! #[derive(Debug)]
//! struct MyKeyProvider;
//!
//! impl KeyProvider for MyKeyProvider {
//!     fn capabilities(&self) -> KeyCapabilities {
//!         KeyCapabilities::new()
//!             .signature_algorithm(SignatureAlgorithmId::ml_dsa_65())
//!             .reconciliation(true)
//!     }
//!
//!     fn create<'a>(
//!         &'a self, _operation: &'a KeyOperationId, _algorithm: SignatureAlgorithmId,
//!     ) -> BoxFuture<'a, Result<KeyCreateState>> {
//!         Box::pin(async { Err(Error::caller("key create not wired")) })
//!     }
//!
//!     fn reconcile_create<'a>(
//!         &'a self, _operation: &'a KeyOperationId,
//!     ) -> BoxFuture<'a, Result<KeyCreateState>> {
//!         Box::pin(async { Err(Error::caller("key create reconcile not wired")) })
//!     }
//!
//!     fn public_key<'a>(&'a self, _handle: &'a KeyHandle) -> BoxFuture<'a, Result<PublicKey>> {
//!         Box::pin(async { Err(Error::caller("public key not wired")) })
//!     }
//!
//!     fn sign<'a>(
//!         &'a self, _handle: &'a KeyHandle, _message: &'a [u8],
//!     ) -> BoxFuture<'a, Result<Signature>> {
//!         Box::pin(async { Err(Error::caller("sign not wired")) })
//!     }
//!
//!     fn delete<'a>(
//!         &'a self, _operation: &'a KeyOperationId, _handle: &'a KeyHandle,
//!     ) -> BoxFuture<'a, Result<KeyDeleteState>> {
//!         Box::pin(async { Err(Error::caller("key delete not wired")) })
//!     }
//!
//!     fn reconcile_delete<'a>(
//!         &'a self, _operation: &'a KeyOperationId, _handle: &'a KeyHandle,
//!     ) -> BoxFuture<'a, Result<KeyDeleteState>> {
//!         Box::pin(async { Err(Error::caller("key delete reconcile not wired")) })
//!     }
//! }
//! ```
//!
//! Pass the provider to
//! [`NodeBuilder::keys`](crate::NodeBuilder::keys); the same provider
//! must back every restart of the node, or the persisted identity cannot
//! sign. For `file_key_store` that means the same directory,
//! durably mounted.
//!
//! ## Public-key algorithms
//!
//! The default identity signature algorithm is ML-DSA-65
//! (`radiata.woooo.tech/crypto/ml-dsa-65`) and the default key-encapsulation
//! algorithm is ML-KEM-768 (`radiata.woooo.tech/crypto/ml-kem-768`), both
//! provided by the bundled `aws-lc-rs` stack. The built-in custody adapters
//! implement the ML-DSA-65 default; a node selects another registered
//! algorithm with [`crate::NodeConfig::with_signature_algorithm`].
//!
//! Implement [`SignatureScheme`](crate::extension::SignatureScheme) or
//! [`KemScheme`](crate::extension::KemScheme) and register the implementation
//! under your own algorithm domain through
//! [`ExtensionRegistry::register_signature_scheme`](crate::ExtensionRegistry::register_signature_scheme)
//! or
//! [`ExtensionRegistry::register_kem_scheme`](crate::ExtensionRegistry::register_kem_scheme).
//! The builtin `radiata.woooo.tech/` algorithm domain is reserved for the
//! built-in schemes. Custom signature algorithms require a matching
//! [`KeyProvider`](crate::extension::KeyProvider) implementation for custody;
//! the protocol layer dispatches signature verification and record binding
//! through the node's crypto registry.
//!
//! Custom KEMs can return [`KemKeyPair::new`](crate::extension::KemKeyPair::new)
//! from `generate_keypair` with matching secret and public algorithm IDs.
//! KEM registration affects only the node's [`crate::CryptoRegistry`];
//! it does not change the TLS provider or its cipher suites.
//!
//! # 7. Leaving the cluster: `node.leave` and `node.remove`
//!
//! All admitted members are equally trusted. Each can sign a leave record
//! for itself or another member. The host must ensure that members remain
//! trustworthy: there are no privileged roles or protections against a
//! malicious member.
//!
//! ## Leaving locally
//!
//! An active leave is three effects behind one verb: the node's
//! identity is replaced with a fresh node id and key, the old
//! identity's local core metadata is deleted, and the node shuts down
//! with the active-leave reason. Constructing the
//! [`ReplaceIdentityAndDeleteOldCoreMetadata`](crate::ReplaceIdentityAndDeleteOldCoreMetadata)
//! acknowledgement is the confirmation: it has no `Default`, so the
//! replacement cannot be issued by accident.
//!
//! The leave is journaled before any network effect, and once the
//! journal commits there is no abort: a crash or a restart mid-leave
//! resumes from the durable record and completes the replacement, so
//! the node never boots as the former identity again. Treat
//! [`node.leave`](crate::NodeHandle::leave) as the point of no return for
//! that node slot: the returned
//! [`LeaveOutcome`](crate::LeaveOutcome) names the exact former and
//! replacement identities, and the same storage restarted afterwards
//! boots the replacement.
//!
//! ```no_run
//! # async fn demo(node: &radiata::NodeHandle) -> radiata::Result<()> {
//! let task = node
//!     .leave(radiata::ReplaceIdentityAndDeleteOldCoreMetadata::new())
//!     .await?;
//! // The runtime publishes the outcome before signaling shutdown.
//! // On the next start the node uses the replacement identity.
//! let outcome = task.wait().await?;
//! # let _ = (outcome.former_identity(), outcome.replacement_identity());
//! # Ok(())
//! # }
//! ```
//!
//! ## Removing another member
//!
//! To remove a decommissioned node, call [`node.remove`](crate::NodeHandle::remove)
//! on a remaining member. The caller signs the same kind of leave record,
//! naming the other member and its bound key. The task completes locally;
//! it does not wait for cluster-wide convergence. It cannot erase the
//! subject's data, replace its identity, or shut it down.
//!
//! ```no_run
//! # async fn demo(node: &radiata::NodeHandle, subject: radiata::NodeId) -> radiata::Result<()> {
//! node.remove(subject).await?.wait().await?;
//! # Ok(())
//! # }
//! ```
//!
//! For either operation, receivers check the issuer's signature and the
//! subject's binding. Once a peer applies the record, `members().get`
//! returns `None` for the subject and `members().list` omits it. Absence
//! alone does not prove departure: the peer may never have learned the
//! member. Check the key binding in `trust().list` instead:
//! [`has_leave`](crate::TrustedIdentityView::has_leave) reports whether
//! the peer retains a leave record for it. While it does, local dials to
//! that subject fail with [`NotTrusted`](crate::ErrorKind::NotTrusted).
//! A refusal by the remote endpoint can instead appear as a generic
//! authentication failure. A removed node that learns of its own departure
//! closes its sessions; it does not need to be reachable for removal to work.
//!
//! ## Cleanup checkpoints
//!
//! Once all remaining members are online, have converged, and their clocks
//! agree within one second, the operator can call
//! [`node.issue_cleanup_checkpoint`](crate::NodeHandle::issue_cleanup_checkpoint).
//! The operator must verify convergence: a live session does not prove
//! that a peer has applied every removal. Stop using departed replicas and
//! allow the issuing clock to pass all completed departure timestamps,
//! including decisions signed by members who have since left.
//!
//! The task returns a wall-clock watermark. Each peer adopts the highest
//! watermark it sees. Automatic GC deletes leave records stamped at or
//! before it and retires the matching descriptors and bindings. Records
//! arriving at or below the watermark count as already collected, even
//! if a slow clock caused a new departure to carry an old timestamp.
//!
//! After collection the cluster forgets the departure. There is no
//! permanent ban. For readmission, rotate the receiving node's credential
//! and explicitly [`merge`](crate::NodeHandle::merge) with the new credential.
//! GC does not erase historical credential uses and grants. Replaying one
//! is not fresh authorization. A new grant supersedes the returning node's
//! local copy of its removal, not an active local leave intent or a removal
//! that arrived during the merge. Ordinary reconnects cannot do this.
//! Until the checkpoint catches up, the returning node keeps that exact
//! superseded proof locally so delayed copies cannot undo the new grant.
//! A different, valid removal still takes effect.
//! Advancing the watermark too early risks stale replicas restoring old
//! descriptors or bindings.
//!
//! **Pre-release format boundary.** Upgrade all members together. The
//! signed leave layout now includes its issuer (record version 2). Stores
//! with prior departure, cleanup, or revocation records, including a
//! previous-format leave in progress, fail to open with `UnsupportedSchema`.
//! Finish outstanding exits and resolve old records with the originating
//! version first; this library never re-signs or silently drops them.
//!
//! # 8. Operations are tasks
//!
//! Every mutating verb (`merge`, `leave`, `connect`,
//! `remove`, `issue_cleanup_checkpoint`, the resource writes, `patch_metadata`,
//! the listener and credential verbs) has the same two-step shape:
//! **admission** is fast and does no IO, and the **effect** runs as an
//! admitted task on the node's task manager.
//!
//! ```no_run
//! # async fn demo(node: &radiata::NodeHandle) -> radiata::Result<()> {
//! // Admission: pure validation plus hooks, no dial, no store commit.
//! // An `Err` here is a bad request (a stopped node, a malformed write,
//! // a rejected hook) and means nothing was enqueued.
//! let task = node
//!     .listeners()
//!     .create(radiata::Endpoint::parse("tls://0.0.0.0:9443")?)
//!     .await?;
//! // The effect: `wait` resolves with the verb's typed success type
//! // (here a `ListenerView`) and its typed errors.
//! let listener = task.wait().await?;
//! # let _ = listener;
//! # Ok(())
//! # }
//! ```
//!
//! `wait` is value-based: an already-terminal task resolves immediately,
//! so a caller that admitted a task and only later reads its outcome
//! never misses the transition. It is the only per-operation await:
//! nothing polls and nothing sleeps. A task the node's shutdown cancels
//! before it settles fails with
//! [`ErrorKind::ShuttingDown`](crate::ErrorKind::ShuttingDown). A journaled
//! `leave` still resolves with its real outcome because shutdown awaits it.
//!
//! ## Three ways to observe the same operation
//!
//! Pick by *who needs the outcome*, not by the verb:
//!
//! - **`task.wait()`**: this caller wants this one operation's result before
//!   moving on. It hands back the verb's typed success type, so a
//!   read-modify-write (a conditional resource write, a descriptor revision
//!   CAS) checks its typed [`ErrorKind::Conflict`](crate::ErrorKind::Conflict)
//!   right here and retries. This is the primary pattern: admit, then wait.
//! - **`node.tasks().get` / `node.tasks().list`**: this caller wants a status
//!   snapshot without blocking: the phase, the attempt count, the time bounds,
//!   the typed terminal error, and the payload of a succeeded task. Both read
//!   the node-local table directly (no supervisor round trip) over the bounded
//!   live-plus-terminal history; an unknown or evicted id reads as `None`. Use
//!   them for a dashboard, an operator surface, or the "did it finish while I
//!   was away" question.
//! - **`node.watch::<TaskChanged>(...)`**: this caller wants to react to
//!   *every* task transition of the node, streaming. It is a transient event
//!   like the rest of the hub: a lagging subscriber observes
//!   [`EventReceive::Lagged`](crate::EventReceive::Lagged) and re-reads through
//!   `tasks().get/list`.
//!
//! ```no_run
//! # async fn demo(node: &radiata::NodeHandle) -> radiata::Result<()> {
//! use radiata::{EventOptions, EventReceive, TaskChanged};
//!
//! let mut changes = node.watch::<TaskChanged>(EventOptions::new())?;
//! while let EventReceive::Item(changed) = changes.recv().await? {
//!     if changed.phase().is_terminal() {
//!         // Re-read the table for the payload or the typed error: the
//!         // event is a pointer, never the record.
//!         let _ = node.tasks().get(changed.task().clone()).await?;
//!     }
//! }
//! # Ok(())
//! # }
//! ```
//!
//! The three compose: a caller may wait on the tasks it admitted while a
//! node-local observer watches `TaskChanged` for the operator surface,
//! and a caller that resubscribed can re-read `tasks().get` for any task
//! still inside the bounded terminal history.
//!
//! All of that observes memory, deliberately: the task table, the
//! bounded terminal history, and `TaskChanged` live in the running
//! process, and a restart loses the observation. Durability is each
//! effect's own footprint: a journaled leave
//! resumes from its durable record, an admitted resource write
//! survives as its committed candidate, a removal as its leave record.
//! Whatever an effect never committed existed only as intent, and
//! uncommitted business intent (a task admitted but not terminal when
//! the process died) is the application's own to retain and re-drive
//! after a restart.
//!
//! Custom kinds extend the same surface: register a
//! [`TaskReconciler`](crate::TaskReconciler) under a caller-owned
//! qualified tag, then submit it through `node.tasks().submit`; the
//! returned `Task<()>` waits exactly like a core kind. The reserved
//! builtin domain is refused, so custom kinds never shadow core ones.
//! Keep an external node handle while work should run. The handle passed
//! to a reconciler can query the node and submit core operations, but
//! cloning it does not keep the node running. Use an external handle for
//! [`shutdown()`](crate::NodeHandle::shutdown).
//!
//! A [`Triggers`](crate::Triggers) declaration can target the same kind by
//! schedule or on a resource change observed on this node. Waiting for
//! registration, replacement or removal confirms the durable change only.
//! After an initial load attempt, refreshes target a one-second cadence,
//! not a one-second activation deadline. Until a refresh installs the
//! change, the old declaration can still fire. Events are matched against
//! the cache when processed and are not replayed on refresh.
//!
//! A time window is a batch of admission attempts, not a guarantee of
//! execution. Stale windows are not replayed. Overlap for
//! the same name is skipped, and ordinary task admission limits still
//! apply. [`TriggerFired`](crate::TriggerFired) identifies each admitted
//! task; use its task id to check the result.
//!
//! ## Publishing your own events
//!
//! The event hub also carries a caller-owned, tag-keyed channel: choose
//! an [`EventTag`](crate::EventTag) (a qualified tag, whose built-in
//! domain is reserved; the crate's own events are the sealed types
//! above), then [`publish`](crate::NodeHandle::publish) opaque bytes
//! under it and hand
//! [`subscribe`](crate::NodeHandle::subscribe) receivers the same tag.
//! Every item is a [`TaggedEvent`](crate::TaggedEvent) carrying the
//! publishing tag and the payload. There is no wildcard subscription:
//! on a running node `watch::<TaggedEvent>` returns
//! [`InvalidInput`](crate::ErrorKind::InvalidInput).
//! The channel keeps the hub's contract: bounded per-subscriber channels (a
//! slow subscriber lags, so the publisher never blocks), no replay
//! of publishes made before the subscription, and nothing retained
//! across a restart: it is an in-process signaling surface. For durable
//! state, write it through the resource plane and
//! let the tagged channel point at it.
//!
//! ```no_run
//! # async fn demo(node: &radiata::NodeHandle) -> radiata::Result<()> {
//! use std::sync::Arc;
//!
//! use radiata::{EventOptions, EventReceive, EventTag};
//!
//! let tag = EventTag::parse("example.com/events/secrets-rotated")?;
//! let mut events = node.subscribe(tag.clone(), EventOptions::new())?;
//! node.publish(tag, Arc::from(b"key-42".as_slice()))?;
//! while let EventReceive::Item(event) = events.recv().await? {
//!     let payload = event.payload();
//! }
//! # Ok(())
//! # }
//! ```
//!
//! # 9. Deploying on low-performance devices
//!
//! **There is nothing to configure.** Build the node, form the
//! cluster, send data: the defaults are the deployment. The library
//! ships exactly one timing profile and it is calibrated for the
//! slowest supported device (slow flash, one or two cores, duty-cycled
//! peers): a mixed cluster of fast and slow nodes runs on the same
//! defaults with no per-device profiles, because every timing constant
//! is peer-visible and timing divergence is what breaks mixed
//! clusters.
//!
//! Two sizes are worth knowing, and the defaults already answer both:
//!
//! - **Memory** is roughly `queue bytes * live sessions` plus local diagnostics
//!   and storage. The degree target shapes the steady-state count: about `k(n)`
//!   maintenance sessions (seven at 64 members, growing with the logarithm of
//!   the cluster), plus at most two locally initiated bridge-probe sessions.
//!   Application-initiated and inbound (hub-side) sessions stay on top of that.
//!   Plan against `k(n) + 2` sessions of queue bytes plus the caller's own
//!   edges, and, for the live number, the session count
//!   [`node.connection_degree()`](crate::NodeHandle::connection_degree)
//!   reports: a 64-node member at the defaults holds roughly `8 MiB` of
//!   outbound queue capacity per live session, so seven maintenance sessions
//!   plus two probes hold about `72 MiB`, more on a hub.
//!   [`with_session_queue_limits`](crate::NodeConfig::with_session_queue_limits)
//!   and the degree override are the two knobs that change it materially.
//! - **Background load** is the reconciliation plane ([chapter
//!   3](#3-how-state-converges-the-reconciliation-contract)) riding the sync
//!   tick (one second by default,
//!   [`with_anti_entropy_schedule`](crate::NodeConfig::with_anti_entropy_schedule)):
//!   the tick's store scan is incremental (only lanes whose key spaces were
//!   written since the last pass rescan, so a quiet node scans nothing), and a
//!   change costs one coalesced summary hint per live session plus the changed
//!   rows themselves, which cross an edge only under the receiver-evidenced
//!   rule or as the bounded eager piggyback, never as a whole-catalog re-send
//!   or a per-edge duplicate. The quiet steady state is one tens-of-bytes
//!   whole-lane summary per peer per 32 ticks, dispatched through a bounded
//!   rotation window (two peers per tick), so the per-tick cost is independent
//!   of the connection degree: a denser node spreads its cadence exchanges
//!   across consecutive ticks. The tick settles delivery verdicts off the tick
//!   path, so a hub's per-tick hold-down stays at the dispatch cost. The
//!   degree-maintenance tick adds bounded work on two cadences: one
//!   deficit-sized dial batch per 30 seconds while a node heals below target,
//!   and at most one bridge-probe dial per five minutes while healthy and
//!   eligible (see [chapter 2](#2-the-any-one-route-connectivity-contract)). A
//!   fully connected node or one with both probe slots occupied makes no
//!   bridge-probe dials.
//!
//! Delivery across restarts stays the application's job (the data
//! plane is at-most-once): a `Failed` or interrupted stream is a
//! typed, bounded observation, not a silent loss. The chat example
//! ships the reference pattern: queue locally, re-drive on the typed
//! outcome, and let the bounded budgets turn congestion into fast
//! failures.
//!
//! The setters on [`NodeConfig`](crate::NodeConfig) are operator
//! escape hatches for *measured* problems: the
//! timing ones are cluster-wide contracts and must move together; the
//! resource ones (queues, diagnostics budget, dial deadline) are safe
//! to scale per device. Their contracts live on the type.
//!
//! # Storage
//!
//! Storage selection is explicit: `adapters::redb_store` is the
//! production backend (enabled by default through the `redb` feature);
//! `adapters::memory_store` is an ephemeral in-process store for tests and
//! debugging only, not production; or bring your own
//! [`StorageFactory`](crate::extension::StorageFactory) for other durable
//! backends. Custom adapters that scan the store directly bridge
//! through [`store_scan_stream`](crate::store_scan_stream).
