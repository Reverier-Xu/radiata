//! The inbound read-loop test suites, split out of `inbound.rs` so the
//! production read loop stays readable (the `connection`/`connection/tests`
//! file layout).

use std::{collections::BTreeMap, sync::Arc, time::Duration};

use tokio::sync::mpsc;

use super::SessionPacketContext;
use crate::{NodeId, TraceId, identity::testing::SequenceEntropy};

fn node(value: u8) -> NodeId {
  NodeId::parse(&format!("node-{value:021}")).unwrap()
}

fn trace(seed: u32) -> TraceId {
  TraceId::parse(&format!("trace-{seed:021}")).unwrap()
}

/// Builds one read-loop packet context from the collaborators the suites
/// share: the session-owned defaults (the bounded queue policy, the
/// routing-only runtime client, the sequence entropy, the empty tracked
/// task vec) and the caller's overrides: the registry under test, the
/// injected clock, and the route table. The routing plane uses the
/// built-in default next-hop policy and bounded route capacities.
fn test_context(
  registry: crate::ExtensionRegistry, clock: Arc<dyn crate::time::WallClock>,
  routes: crate::routing::RouteTable,
) -> SessionPacketContext {
  let entropy: Arc<dyn crate::api::Entropy> = Arc::new(SequenceEntropy::default());
  SessionPacketContext::new(
    node(1),
    Arc::new(registry),
    crate::session::stream::SessionPolicy::new(
      8,
      1 << 20,
      Duration::from_secs(30),
      None,
      Duration::from_secs(15),
      Duration::from_millis(200),
    ),
    crate::runtime::RuntimeClient::routing_only(
      mpsc::channel(4).0,
      Arc::new(std::sync::Mutex::new(BTreeMap::new())),
      4,
    ),
    clock,
    entropy,
    Arc::new(crate::node::EventHub::new()),
    Arc::new(std::sync::Mutex::new(BTreeMap::new())),
    crate::session::stream::RoutingPlaneContext::new(
      crate::routing::DefaultNextHop::tag().unwrap(),
      routes,
      8,
      16,
      Duration::from_secs(5),
    ),
    crate::protocol::CONTROL_CBOR_LIMITS,
  )
}

mod admission_tests {
  use std::{collections::BTreeMap, sync::Arc};

  use super::{node, trace};
  use crate::{
    ProtocolTag, QualifiedTag, StreamMetadata,
    routing::{RouteTable, table::record_unsupported_open},
    session::inbound::opening_context_digest,
  };

  fn protocol(name: &str) -> ProtocolTag {
    ProtocolTag::parse(&format!("radiata.woooo.tech/protocols/{name}")).unwrap()
  }

  fn metadata(entries: &[(&str, &[u8])]) -> StreamMetadata {
    let mut md = StreamMetadata::new();
    for (name, value) in entries {
      let key: QualifiedTag = format!("radiata.woooo.tech/labels/{name}").parse().unwrap();
      md = md.insert(key, Arc::from(*value)).unwrap();
    }
    md
  }

  // ---- Identical duplicates report status; conflicts fail ----

  /// The immutable context digest is stable across identical retransmissions
  /// and changes with any mutation of source, destination, protocol, or
  /// canonical metadata.
  #[test]
  fn opening_context_digest_binds_every_immutable_field() {
    let base = opening_context_digest(
      &node(1),
      &node(2),
      &protocol("test-echo"),
      &metadata(&[("zone", b"edge")]),
    );

    let same = opening_context_digest(
      &node(1),
      &node(2),
      &protocol("test-echo"),
      &metadata(&[("zone", b"edge")]),
    );
    assert_eq!(base, same, "identical contexts share one digest");

    let mutated_source = opening_context_digest(
      &node(3),
      &node(2),
      &protocol("test-echo"),
      &metadata(&[("zone", b"edge")]),
    );
    let mutated_destination = opening_context_digest(
      &node(1),
      &node(4),
      &protocol("test-echo"),
      &metadata(&[("zone", b"edge")]),
    );
    let mutated_protocol = opening_context_digest(
      &node(1),
      &node(2),
      &protocol("test-other"),
      &metadata(&[("zone", b"edge")]),
    );
    let mutated_metadata = opening_context_digest(
      &node(1),
      &node(2),
      &protocol("test-echo"),
      &metadata(&[("zone", b"core")]),
    );
    for (what, digest) in [
      ("source", mutated_source),
      ("destination", mutated_destination),
      ("protocol", mutated_protocol),
      ("metadata", mutated_metadata),
    ] {
      assert_ne!(base, digest, "mutating the {what} must change the context");
    }
  }

  /// Metadata values are arbitrary wire bytes that may contain the
  /// separator bytes and the text of a later key: a value that spells
  /// out the next entry must not collide with the genuine two-entry
  /// context it imitates (collision regression for the length-prefixed
  /// preimage).
  #[test]
  fn crafted_value_bytes_cannot_impersonate_the_next_entry() {
    let original = opening_context_digest(
      &node(1),
      &node(2),
      &protocol("test-echo"),
      &metadata(&[("alpha", b"x"), ("beta", b"y")]),
    );
    let crafted = opening_context_digest(
      &node(1),
      &node(2),
      &protocol("test-echo"),
      &metadata(&[("alpha", b"x\x02radiata.woooo.tech/labels/beta\x01y")]),
    );
    assert_ne!(
      original, crafted,
      "a value spelling out the next entry must not collide with it"
    );
  }

  // ---- Rejection records stay bounded terminal facts ----

  /// A rejection never grows the table past the node's configured route
  /// capacity: the oldest terminal record is evicted to make room.
  #[tokio::test]
  async fn rejections_stay_within_the_route_capacity() {
    let routes: RouteTable = Arc::new(std::sync::Mutex::new(BTreeMap::new()));
    for seed in 1..=4 {
      record_unsupported_open(&routes, 3, &trace(seed));
    }

    let table = routes.lock().unwrap();
    assert_eq!(table.len(), 3);
    assert!(
      !table.contains_key(&trace(1)),
      "the oldest rejection is evicted once the table is full"
    );
    assert_eq!(
      table[&trace(4)].state,
      crate::RouteState::Failed(crate::ErrorKind::Unsupported)
    );
  }
}

#[cfg(test)]
mod read_loop_liveness_tests {
  use std::{
    collections::BTreeMap,
    sync::{
      Arc, Mutex,
      atomic::{AtomicU64, Ordering},
    },
    time::{Duration, UNIX_EPOCH},
  };

  use futures_util::future::BoxFuture;

  use super::{node, test_context};
  use crate::{
    routing::forward::SessionIdentity,
    session::{
      inbound::{FrameSource, SessionGrant, read_loop},
      pending::PendingAdmissions,
      stream::{SessionPacketContext, test_queue},
    },
    storage::contract::helpers::ManualClock,
    transport::Received,
  };

  /// The authenticated grant of one test session, derived exactly as the
  /// session loop derives it: the established session summary plus the
  /// incarnation the session table registered.
  fn grant() -> SessionGrant {
    SessionGrant::for_session(
      &crate::session::driver::EstablishedSession::test_session(node(2)),
      SessionIdentity::new(
        node(2),
        crate::SessionId::parse("session-000000000000000000002").unwrap(),
      ),
    )
  }

  /// A frame source that answers every wake with a keepalive pong (the
  /// wire shape of a responsive but application-silent peer), advancing
  /// the injected clock before each wake, and then ends the session
  /// orderly.
  struct PongSource {
    remaining: u32,
    clock: Arc<ManualClock>,
    second: u64,
  }

  impl FrameSource for PongSource {
    fn receive_event(&mut self) -> BoxFuture<'_, crate::Result<Option<Received>>> {
      let pong = self.remaining > 0;
      if pong {
        self.remaining -= 1;
        self.second += 1;
        self
          .clock
          .set(UNIX_EPOCH + Duration::from_secs(self.second));
      }
      Box::pin(async move {
        if pong {
          Ok(Some(Received::Pong))
        } else {
          Ok(None)
        }
      })
    }
  }

  fn context(clock: Arc<dyn crate::time::WallClock>) -> SessionPacketContext {
    let mut registry = crate::ExtensionRegistry::new();
    registry.register_default().unwrap();
    test_context(registry, clock, Arc::new(Mutex::new(BTreeMap::new())))
  }

  #[tokio::test]
  async fn cancelling_run_session_drops_a_blocked_writer_with_live_senders() {
    use futures_util::FutureExt as _;
    use tokio::io::AsyncReadExt as _;

    use crate::{
      protocol::wire::PacketKind,
      session::{
        driver::EstablishedSession,
        stream::{DialClass, DialDirection, SessionFrame, run_session, test_connection},
      },
    };

    let context = Arc::new(context(Arc::new(crate::time::HostWallClock)));
    let (connection, mut peer) = test_connection().await;
    let (_shutdown, shutdown) = tokio::sync::watch::channel(());
    let mut session = Box::pin(run_session(
      connection,
      EstablishedSession::test_session(node(2)),
      context.clone(),
      context.sessions.clone(),
      shutdown,
      DialDirection::Incoming,
      crate::Endpoint::parse("wss://127.0.0.1:9").unwrap(),
      None,
      DialClass::Caller,
    ));
    assert!(futures_util::poll!(&mut session).is_pending());
    let frames = context.sessions.lock().unwrap()[&node(2)].frames.clone();
    assert!(frames.try_send(SessionFrame::new(PacketKind::Chunk, vec![7; 4096])));
    assert!(futures_util::poll!(&mut session).is_pending());
    assert_eq!(frames.queued_messages(), 0);
    drop(session);
    assert!(!frames.try_send(SessionFrame::new(PacketKind::Chunk, vec![7])));
    let mut received = Vec::new();
    peer
      .read_to_end(&mut received)
      .now_or_never()
      .unwrap()
      .unwrap();
    assert!(received.len() < 4096);
  }

  /// A frame-silent peer that answers keepalive pings must stay alive:
  /// every pong wake stamps the session's activity mark from the
  /// injected clock, so the liveness observer (pinned separately) never
  /// sees the idle deadline lapse. A pong swallowed inside the transport
  /// receive would leave the activity mark unadvanced.
  #[tokio::test]
  async fn pong_wakes_reflect_activity_for_frame_silent_peers() {
    let clock = Arc::new(ManualClock::new(UNIX_EPOCH + Duration::from_secs(1_000)));
    // A stale activity mark: the peer has been silent since second 1.
    let last_activity = Arc::new(AtomicU64::new(1));
    let mut source = PongSource {
      remaining: 3,
      clock: Arc::clone(&clock),
      second: 1_000,
    };
    let grant = grant();
    let context = context(Arc::clone(&clock) as Arc<dyn crate::time::WallClock>);
    let (frames, _receiver) = test_queue(8, 1 << 20);
    let pending_acks = PendingAdmissions::new(crate::session::stream::MAX_PENDING_ADMISSIONS);

    read_loop(
      &mut source,
      &grant,
      &context,
      &frames,
      &pending_acks,
      &last_activity,
    )
    .await;

    // Each pong wake stamped the activity mark from the injected clock,
    // which the source advanced before every wake.
    assert_eq!(
      last_activity.load(Ordering::SeqCst),
      1_003,
      "the pong wakes must stamp the session activity mark from the injected clock"
    );
  }
}

#[cfg(test)]
mod ack_attribution_tests {
  use std::{
    sync::{Arc, Mutex},
    time::Duration,
  };

  use futures_util::future::BoxFuture;

  use super::{node, test_context, trace};
  use crate::{
    packet::wire::{AckFrame, AckStatus, OpenFrame},
    protocol::wire::{BASE_SCHEMA_ID, PacketKind},
    routing::{
      RouteContext,
      forward::{ForwardingHop, HopPhase, PendingAck, RetryState, SessionIdentity, register},
    },
    session::{
      inbound::{FrameSource, SessionGrant, read_loop},
      pending::PendingAdmissions,
      stream::{SessionPacketContext, test_queue},
    },
    transport::{Received, connection::Message},
  };

  /// A frame source yielding one acknowledgement message for `trace`,
  /// then ending the session orderly.
  struct AckSource {
    body: Vec<u8>,
  }

  impl FrameSource for AckSource {
    fn receive_event(&mut self) -> BoxFuture<'_, crate::Result<Option<Received>>> {
      let body = std::mem::take(&mut self.body);
      Box::pin(async move {
        if body.is_empty() {
          Ok(None)
        } else {
          Ok(Some(Received::Message(Message {
            schema_id: BASE_SCHEMA_ID,
            kind_id: PacketKind::Ack.kind_id(),
            flags: 0,
            body,
          })))
        }
      })
    }
  }

  fn context() -> SessionPacketContext {
    let mut registry = crate::ExtensionRegistry::new();
    registry.register_default().unwrap();
    test_context(
      registry,
      Arc::new(crate::time::HostWallClock),
      Arc::new(Mutex::new(std::collections::BTreeMap::new())),
    )
  }

  /// The authenticated grant of one test session, derived exactly as the
  /// session loop derives it: the established session summary plus the
  /// incarnation the session table registered.
  fn grant() -> SessionGrant {
    SessionGrant::for_session(
      &crate::session::driver::EstablishedSession::test_session(node(2)),
      SessionIdentity::new(
        node(2),
        crate::SessionId::parse("session-000000000000000000002").unwrap(),
      ),
    )
  }

  /// The session identity of another incarnation of the same peer: a hop
  /// bound to it is not the receiving session's own downstream.
  fn other_session(peer: u8, incarnation: u32) -> SessionIdentity {
    SessionIdentity::new(
      node(peer),
      crate::SessionId::parse(&format!("session-{incarnation:021}")).unwrap(),
    )
  }

  fn hop_on(
    upstream: crate::session::stream::BoundedSender,
    downstream: crate::session::stream::BoundedSender, downstream_acks: PendingAdmissions,
    downstream_session: SessionIdentity,
  ) -> ForwardingHop {
    let trace_id = trace(9);
    ForwardingHop {
      upstream,
      downstream,
      downstream_acks,
      upstream_session: other_session(3, 1),
      downstream_session,
      relay_lock: Arc::new(tokio::sync::Mutex::new(())),
      deadline: None,
      phase: HopPhase::Discovering(Box::new(RetryState {
        started: tokio::time::Instant::now(),
        open: OpenFrame {
          replyable: false,
          trace_id: trace_id.clone(),
          source: node(3),
          destination: node(9),
          protocol: crate::ProtocolTag::parse("radiata.woooo.tech/protocols/test-echo").unwrap(),
          metadata: crate::StreamMetadata::new(),
          route: None,
        },
        context: RouteContext::new(trace_id, node(3), node(9), Vec::new(), 8),
        candidates: Vec::new(),
      })),
    }
  }

  /// The same hop once the destination admitted the stream: a pure relay
  /// bound to `downstream_session`, whose one-shot admission waiter the
  /// admission acknowledgement already consumed from the pending map.
  fn admitted_hop_on(
    upstream: crate::session::stream::BoundedSender,
    downstream: crate::session::stream::BoundedSender, downstream_acks: PendingAdmissions,
    downstream_session: SessionIdentity,
  ) -> ForwardingHop {
    let mut hop = hop_on(upstream, downstream, downstream_acks, downstream_session);
    hop.phase = HopPhase::Admitted;
    hop
  }

  #[tokio::test]
  async fn cancelled_backpressured_relay_reports_the_received_chunk_before_waiting() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use tracing_subscriber::prelude::*;

    use crate::{
      packet::wire::ChunkFrame,
      routing::forward::relay_chunk,
      session::stream::{BoundedSender, SessionFrame},
    };

    struct Probe(Arc<tokio::sync::Mutex<()>>, Arc<AtomicUsize>);
    impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for Probe {
      fn on_event(&self, event: &tracing::Event<'_>, _: tracing_subscriber::layer::Context<'_, S>) {
        if event.metadata().target() == crate::packet::observe::TARGET
          && event.metadata().fields().field("data_hex").is_some()
        {
          assert!(self.0.try_lock().is_ok(), "subscriber under relay lock");
          self.1.fetch_add(1, Ordering::SeqCst);
        }
      }
    }

    let table = crate::routing::forward::new_table();
    let (upstream, _up) = BoundedSender::channel(1, 4096, Some((node(1), node(3))));
    let (downstream, _down) = BoundedSender::channel(1, 4096, Some((node(1), node(2))));
    assert!(downstream.try_send(SessionFrame::new(PacketKind::Chunk, vec![0])));
    let hop = admitted_hop_on(
      upstream,
      downstream,
      PendingAdmissions::new(1),
      other_session(2, 1),
    );
    let source = hop.upstream_session.clone();
    let count = Arc::new(AtomicUsize::new(0));
    let subscriber =
      tracing_subscriber::registry().with(Probe(hop.relay_lock.clone(), count.clone()));
    let _guard = tracing::subscriber::set_default(subscriber);
    register(&table, trace(9), hop).unwrap();
    let frame = ChunkFrame {
      trace_id: trace(9),
      sequence: 0,
      bytes: vec![0xFF].into(),
    };
    let mut relay = Box::pin(relay_chunk(&table, &source, &frame));
    assert!(futures_util::poll!(&mut relay).is_pending());
    assert_eq!(count.load(Ordering::SeqCst), 1);
    drop(relay);
    assert_eq!(count.load(Ordering::SeqCst), 1);
  }

  /// Reads one acknowledgement frame from a fresh session frame source and
  /// returns the peer-facing queue of the read loop: the sender stays with
  /// the caller so "no frame was queued" is distinguishable from "the loop
  /// dropped the queue". The source ends the session orderly after the
  /// acknowledgement, so the loop always terminates within the timeout.
  async fn deliver_ack(
    grant: &SessionGrant, context: &SessionPacketContext, pending_acks: &PendingAdmissions,
    body: Vec<u8>,
  ) -> (
    crate::session::stream::BoundedSender,
    crate::session::stream::BoundedReceiver,
  ) {
    let mut source = AckSource { body };
    let (frames, frames_rx) = test_queue(8, 1 << 20);
    let last_activity = Arc::new(std::sync::atomic::AtomicU64::new(1));
    tokio::time::timeout(
      Duration::from_secs(10),
      read_loop(
        &mut source,
        grant,
        context,
        &frames,
        pending_acks,
        &last_activity,
      ),
    )
    .await
    .expect("the acknowledgement source ends the read loop orderly");
    (frames, frames_rx)
  }

  /// A late failure acknowledgement from a superseded branch must not
  /// steer the live hop: this node's discovering retry for the trace
  /// switched to a new downstream (the first branch's deadline expired),
  /// and the stale branch's session now delivers its late failure. The
  /// live hop keeps its retry armed, the live attempt's pending entry
  /// survives, nothing fails upstream, and no acknowledgement resolves on
  /// the stale session's map.
  #[tokio::test]
  async fn late_ack_from_a_superseded_branch_leaves_the_live_hop_untouched() {
    let trace_id = trace(9);
    let grant = grant();
    let context = context();

    // The hop's current downstream attempt: a live relay entry on its
    // pending map, discovering retry armed with no candidates left to
    // try (any bogus failure handling would exhaust it and fail the
    // route upstream immediately).
    let (upstream_tx, mut upstream_rx) = test_queue(16, usize::MAX);
    let live_acks: PendingAdmissions =
      PendingAdmissions::new(crate::session::stream::MAX_PENDING_ADMISSIONS);
    live_acks
      .try_reserve_admission(
        &trace_id,
        PendingAck::Relay {
          upstream: upstream_tx.clone(),
        },
      )
      .unwrap();
    let (downstream_tx, _downstream_rx) = test_queue(16, usize::MAX);
    register(
      &context.routing.forwarding,
      trace_id.clone(),
      hop_on(
        upstream_tx,
        downstream_tx,
        live_acks.clone(),
        // A different session than the one delivering the late ack: the
        // hop already re-dispatched to another branch.
        other_session(7, 5),
      ),
    )
    .unwrap();

    // The superseded branch's session map: its entry was already
    // consumed when the hop re-dispatched.
    let stale_acks: PendingAdmissions =
      PendingAdmissions::new(crate::session::stream::MAX_PENDING_ADMISSIONS);
    let body = crate::packet::wire::encode_ack(&AckFrame {
      trace_id: trace_id.clone(),
      status: AckStatus::Failed,
      admitted_at_millis: 0,
    })
    .unwrap();
    let (_session_frames, mut frames_rx) = deliver_ack(&grant, &context, &stale_acks, body).await;

    // The live hop is untouched: still registered, still discovering.
    assert!(crate::routing::forward::contains(
      &context.routing.forwarding,
      &trace_id
    ));
    assert!(crate::routing::forward::owns_discovering(
      &context.routing.forwarding,
      &trace_id
    ));
    // The live attempt's pending entry survived.
    assert!(live_acks.contains(&trace_id));
    // Nothing failed upstream and no frame left the stale session.
    use futures_util::FutureExt;
    assert!(upstream_rx.recv().now_or_never().is_none());
    assert!(frames_rx.recv().now_or_never().is_none());
  }

  #[tokio::test]
  async fn a_parked_open_cannot_relay_an_ack_before_its_hop_is_published() {
    use futures_util::FutureExt as _;

    let grant = grant();
    let context = context();
    let pending = PendingAdmissions::new(1);
    let (upstream, mut replies) = test_queue(8, usize::MAX);
    let id = trace(9);
    let reservation = pending.reserve_relay(&id).unwrap();
    let body = crate::packet::wire::encode_ack(&AckFrame {
      trace_id: id.clone(),
      status: AckStatus::Admitted,
      admitted_at_millis: 42,
    })
    .unwrap();
    deliver_ack(&grant, &context, &pending, body.clone()).await;
    assert!(replies.recv().now_or_never().is_none());
    let (downstream, mut writer) = test_queue(8, usize::MAX);
    let frame = downstream
      .prepare_send(crate::session::stream::SessionFrame::new(
        crate::protocol::wire::PacketKind::Open,
        Vec::new(),
      ))
      .await
      .unwrap();
    assert!(reservation.publish(upstream.clone(), frame));
    assert!(writer.recv().now_or_never().flatten().is_some());
    let hop = hop_on(
      upstream,
      downstream,
      pending.clone(),
      grant.identity().clone(),
    );
    register(&context.routing.forwarding, id.clone(), hop).unwrap();
    deliver_ack(&grant, &context, &pending, body.clone()).await;
    assert_eq!(replies.recv().now_or_never().flatten().unwrap().body, body);
    assert!(pending.is_empty());
    assert!(!crate::routing::forward::owns_discovering(
      &context.routing.forwarding,
      &id
    ));
  }

  #[tokio::test]
  async fn retired_discovery_holds_only_its_wire_ack_slot_until_the_ack_arrives() {
    use crate::routing::forward::close_for_session;

    let grant = grant();
    let context = context();
    let pending = PendingAdmissions::new(2);
    let (upstream, _acks) = test_queue(8, usize::MAX);
    let reserve = |id| {
      pending.try_reserve_admission(
        &trace(id),
        PendingAck::Relay {
          upstream: upstream.clone(),
        },
      )
    };
    reserve(9).unwrap();
    let hop = hop_on(
      upstream.clone(),
      test_queue(8, usize::MAX).0,
      pending.clone(),
      grant.identity().clone(),
    );
    let feeder = hop.upstream_session.clone();
    register(&context.routing.forwarding, trace(9), hop).unwrap();
    close_for_session(&context.routing.forwarding, &feeder).await;
    assert!(
      pending.is_empty(),
      "retired traces do not hold the session open"
    );
    assert_eq!(reserve(9), Err(crate::ErrorKind::Conflict));
    reserve(10).unwrap();
    reserve(11).unwrap();
    assert_eq!(reserve(12), Err(crate::ErrorKind::Overloaded));
    assert!(pending.resolve_failed_relay(&trace(10)));

    let body = crate::packet::wire::encode_ack(&AckFrame {
      trace_id: trace(9),
      status: AckStatus::Admitted,
      admitted_at_millis: 0,
    })
    .unwrap();
    deliver_ack(&grant, &context, &pending, body).await;
    reserve(9).unwrap();
    assert!(pending.holds_relay(&trace(9)));
  }

  #[tokio::test]
  async fn admitted_relay_leaves_a_local_reply_ack_to_its_waiter() {
    let grant = grant();
    let context = context();
    let pending = PendingAdmissions::new(1);
    let hop = admitted_hop_on(
      test_queue(8, usize::MAX).0,
      test_queue(8, usize::MAX).0,
      pending.clone(),
      grant.identity().clone(),
    );
    register(&context.routing.forwarding, trace(9), hop).unwrap();
    let (notify, mut outcome) = tokio::sync::oneshot::channel();
    pending
      .try_reserve_admission(
        &trace(9),
        PendingAck::Wait {
          notify,
          queued_at: 1,
        },
      )
      .unwrap();
    let body = crate::packet::wire::encode_ack(&AckFrame {
      trace_id: trace(9),
      status: AckStatus::Admitted,
      admitted_at_millis: 42,
    })
    .unwrap();
    deliver_ack(&grant, &context, &pending, body).await;
    assert_eq!(
      outcome.try_recv().unwrap(),
      Ok(crate::time::from_millis(42))
    );
    assert!(pending.is_empty());
  }

  /// A mid-stream failure arriving after the destination admitted the
  /// stream belongs to the hop that owns it, even though its one-shot
  /// admission waiter was consumed by the admission acknowledgement: the
  /// admitted phase carries the ownership, so the report still travels
  /// upstream and no superseded branch drops it as a latecomer.
  #[tokio::test]
  async fn post_admission_failure_from_the_bound_session_relays_upstream() {
    let trace_id = trace(9);
    let grant = grant();
    let context = context();

    // The admission acknowledgement already resolved the one-shot waiter:
    // the session's pending map is empty and the hop alone represents the
    // stream from here on.
    let (upstream_tx, mut upstream_rx) = test_queue(16, usize::MAX);
    let session_acks: PendingAdmissions =
      PendingAdmissions::new(crate::session::stream::MAX_PENDING_ADMISSIONS);
    let (downstream_tx, _downstream_rx) = test_queue(16, usize::MAX);
    register(
      &context.routing.forwarding,
      trace_id.clone(),
      admitted_hop_on(
        upstream_tx,
        downstream_tx,
        session_acks.clone(),
        grant.identity().clone(),
      ),
    )
    .unwrap();

    let body = crate::packet::wire::encode_ack(&AckFrame {
      trace_id: trace_id.clone(),
      status: AckStatus::Failed,
      admitted_at_millis: 0,
    })
    .unwrap();
    let (_session_frames, mut frames_rx) = deliver_ack(&grant, &context, &session_acks, body).await;

    // The bound session's failure reached the previous hop with its typed
    // status preserved.
    use futures_util::FutureExt;
    let relayed = upstream_rx
      .recv()
      .now_or_never()
      .flatten()
      .expect("the admitted hop relays the failure upstream");
    assert_eq!(relayed.kind, PacketKind::Ack);
    let relayed = crate::packet::wire::decode_ack(&relayed.body, context.parser_limits()).unwrap();
    assert_eq!(relayed.trace_id, trace_id);
    assert_eq!(relayed.status, AckStatus::Failed);
    // There will be no End from the cancelled origin. Capacity must
    // be available immediately for another stream.
    assert!(!crate::routing::forward::contains(
      &context.routing.forwarding,
      &trace_id
    ));
    assert!(frames_rx.recv().now_or_never().is_none());
  }

  /// The admitted hop's ownership is the exact downstream incarnation:
  /// a post-admission failure from a replacement session of the same peer
  /// is another generation's traffic and is dropped, never steered
  /// through the live stream.
  #[tokio::test]
  async fn post_admission_failure_from_another_incarnation_is_dropped() {
    let trace_id = trace(9);
    let grant = grant();
    let context = context();

    let (upstream_tx, mut upstream_rx) = test_queue(16, usize::MAX);
    // The hop's bound attempt is another incarnation of the delivering
    // peer, so its pending map is not the one this session acknowledges on.
    let bound_acks: PendingAdmissions =
      PendingAdmissions::new(crate::session::stream::MAX_PENDING_ADMISSIONS);
    let (downstream_tx, _downstream_rx) = test_queue(16, usize::MAX);
    register(
      &context.routing.forwarding,
      trace_id.clone(),
      admitted_hop_on(
        upstream_tx,
        downstream_tx,
        bound_acks.clone(),
        other_session(2, 7),
      ),
    )
    .unwrap();

    let session_acks: PendingAdmissions =
      PendingAdmissions::new(crate::session::stream::MAX_PENDING_ADMISSIONS);
    let body = crate::packet::wire::encode_ack(&AckFrame {
      trace_id: trace_id.clone(),
      status: AckStatus::Failed,
      admitted_at_millis: 0,
    })
    .unwrap();
    let (_session_frames, mut frames_rx) = deliver_ack(&grant, &context, &session_acks, body).await;

    use futures_util::FutureExt;
    assert!(upstream_rx.recv().now_or_never().is_none());
    assert!(frames_rx.recv().now_or_never().is_none());
    // The hop still owns its own stream: nothing about it changed.
    assert!(crate::routing::forward::contains(
      &context.routing.forwarding,
      &trace_id
    ));
    assert!(!crate::routing::forward::owns_discovering(
      &context.routing.forwarding,
      &trace_id
    ));
  }

  /// A repeated admission from the bound session carries nothing new: the
  /// admission was relayed upstream when it resolved the one-shot waiter,
  /// so the admitted hop does not echo it a second time.
  #[tokio::test]
  async fn a_repeated_admission_is_not_relayed_again() {
    let trace_id = trace(9);
    let grant = grant();
    let context = context();

    let (upstream_tx, mut upstream_rx) = test_queue(16, usize::MAX);
    let session_acks: PendingAdmissions =
      PendingAdmissions::new(crate::session::stream::MAX_PENDING_ADMISSIONS);
    let (downstream_tx, _downstream_rx) = test_queue(16, usize::MAX);
    register(
      &context.routing.forwarding,
      trace_id.clone(),
      admitted_hop_on(
        upstream_tx,
        downstream_tx,
        session_acks.clone(),
        grant.identity().clone(),
      ),
    )
    .unwrap();

    let body = crate::packet::wire::encode_ack(&AckFrame {
      trace_id: trace_id.clone(),
      status: AckStatus::Admitted,
      admitted_at_millis: 1,
    })
    .unwrap();
    let (_session_frames, mut frames_rx) = deliver_ack(&grant, &context, &session_acks, body).await;

    use futures_util::FutureExt;
    assert!(upstream_rx.recv().now_or_never().is_none());
    assert!(frames_rx.recv().now_or_never().is_none());
  }

  #[tokio::test]
  async fn a_delivered_reply_still_owns_late_failures_from_its_live_session() {
    use crate::{ErrorKind, RouteState, packet::RouteRecord, routing::insert_route};

    let context = context();
    let routes = &context.routing.routes;
    let pending = PendingAdmissions::new(1);
    let id = trace(42);
    let mut first = RouteRecord::new(id.clone(), node(2));
    first.admitted_by = pending.source();
    first.forward(128);
    first.update(RouteState::Delivered);
    insert_route(routes, 1, first).unwrap();

    // The destination can still reject data after our End was queued.
    let second = insert_route(routes, 1, RouteRecord::new(id.clone(), node(2)));
    let (notify, mut outcome) = tokio::sync::oneshot::channel();
    if second.is_ok() {
      pending
        .try_reserve_admission(
          &id,
          PendingAck::Wait {
            notify,
            queued_at: 1,
          },
        )
        .unwrap();
    }
    let body = crate::packet::wire::encode_ack(&AckFrame {
      trace_id: id.clone(),
      status: AckStatus::Failed,
      admitted_at_millis: 0,
    })
    .unwrap();
    deliver_ack(&grant(), &context, &pending, body).await;
    assert!(
      outcome.try_recv().is_err(),
      "the first reply's failure reached a new waiter"
    );
    assert_eq!(second.unwrap_err().kind(), ErrorKind::Conflict);
    let table = routes.lock().unwrap();
    assert_eq!(
      table[&id].state,
      RouteState::Failed(ErrorKind::StreamInterrupted)
    );
    assert_eq!(table[&id].bytes_forwarded, 128);
  }

  #[tokio::test]
  async fn late_failure_from_the_admitting_session_overrides_streaming_and_delivered() {
    use crate::{ErrorKind, RouteState, packet::RouteRecord};

    for state in [RouteState::Streaming, RouteState::Delivered] {
      let context = context();
      let routes = &context.routing.routes;
      let pending = PendingAdmissions::new(crate::session::stream::MAX_PENDING_ADMISSIONS);
      let trace_id = trace(41);
      let mut record = RouteRecord::new(trace_id.clone(), node(9));
      record.update(state);
      record.admitted_by = pending.source();
      crate::routing::insert_route(routes, 8, record).unwrap();

      let body = crate::packet::wire::encode_ack(&AckFrame {
        trace_id: trace_id.clone(),
        status: AckStatus::Failed,
        admitted_at_millis: 0,
      })
      .unwrap();
      deliver_ack(&grant(), &context, &pending, body).await;

      assert_eq!(
        routes.lock().unwrap()[&trace_id].state,
        RouteState::Failed(ErrorKind::StreamInterrupted)
      );
    }
  }
}

#[cfg(test)]
mod slow_consumer_tests {
  use std::{
    sync::{Arc, Mutex},
    time::Duration,
  };

  use futures_util::{StreamExt as _, future::BoxFuture};
  use minicbor::bytes::ByteVec;

  use super::{node, test_context, trace};
  use crate::{
    ExtensionRegistry, FeatureTag, IncomingStream, ProtocolTag, TraceId,
    extension_registry::{PacketConsumer, ProtocolDefinition},
    packet::wire::{AckStatus, ChunkFrame, OpenFrame},
    protocol::{
      CONTROL_CBOR_LIMITS,
      wire::{BASE_SCHEMA_ID, PacketKind},
    },
    routing::forward::SessionIdentity,
    session::{
      inbound::{
        FrameSource, INCOMING_STREAM_CHUNKS, INCOMING_STREAM_TERMINAL_SLOTS, LocalLeg,
        SessionGrant, read_loop,
      },
      pending::PendingAdmissions,
      stream::{SessionPacketContext, test_queue},
    },
    transport::{Received, connection::Message},
  };

  const FEATURE: &str = "radiata.woooo.tech/features/data-messages";
  const PROTOCOL: &str = "example.org/protocols/test-echo";

  /// The authenticated grant of a session that selected the test
  /// protocol's owning feature: admission requires the negotiated
  /// selection, so the test grant carries it exactly like a real
  /// handshake would.
  fn grant() -> SessionGrant {
    SessionGrant::new(
      SessionIdentity::new(
        node(2),
        crate::SessionId::parse("session-000000000000000000002").unwrap(),
      ),
      vec![FeatureTag::parse(FEATURE).unwrap()],
    )
  }

  /// A consumer that holds the admitted stream without draining it until
  /// the level-triggered gate opens, then records the body's terminal:
  /// `None` for a completed body, `Some(kind)` for exactly one typed
  /// interruption.
  #[derive(Debug)]
  struct GatedConsumer {
    gate: tokio::sync::watch::Receiver<bool>,
    terminal: Arc<Mutex<Option<Option<crate::ErrorKind>>>>,
  }

  impl PacketConsumer for GatedConsumer {
    fn accept<'a>(&'a self, mut packet: IncomingStream) -> BoxFuture<'a, crate::Result<()>> {
      let mut gate = self.gate.clone();
      let terminal = Arc::clone(&self.terminal);
      Box::pin(async move {
        while !*gate.borrow_and_update() {
          let _ = gate.changed().await;
        }
        let mut body = packet.body();
        let outcome = loop {
          match body.next().await {
            Some(Ok(_)) => continue,
            Some(Err(error)) => break Some(error.kind()),
            None => break None,
          }
        };
        terminal.lock().unwrap().replace(outcome);
        Ok(())
      })
    }
  }

  /// Yields the queued wire messages in order, then ends the session
  /// orderly.
  struct FramesSource {
    messages: std::collections::VecDeque<Message>,
  }

  impl FrameSource for FramesSource {
    fn receive_event(&mut self) -> BoxFuture<'_, crate::Result<Option<Received>>> {
      let message = self.messages.pop_front();
      Box::pin(async move { Ok(message.map(Received::Message)) })
    }
  }

  fn open_frame(seed: u32) -> Message {
    Message {
      schema_id: BASE_SCHEMA_ID,
      kind_id: PacketKind::Open.kind_id(),
      flags: 0,
      body: crate::packet::wire::encode_open(&OpenFrame {
        replyable: false,
        trace_id: trace(seed),
        source: node(2),
        destination: node(1),
        protocol: ProtocolTag::parse(PROTOCOL).unwrap(),
        metadata: crate::StreamMetadata::new(),
        route: None,
      })
      .unwrap(),
    }
  }

  fn chunk_frame(seed: u32, sequence: u64) -> Message {
    chunk_frame_with(seed, sequence, &[7; 8])
  }

  fn chunk_frame_with(seed: u32, sequence: u64, bytes: &[u8]) -> Message {
    Message {
      schema_id: BASE_SCHEMA_ID,
      kind_id: PacketKind::Chunk.kind_id(),
      flags: 0,
      body: crate::packet::wire::encode_chunk(&ChunkFrame {
        trace_id: trace(seed),
        sequence,
        bytes: ByteVec::from(bytes.to_vec()),
      })
      .unwrap(),
    }
  }

  fn end_frame(seed: u32) -> Message {
    Message {
      schema_id: BASE_SCHEMA_ID,
      kind_id: PacketKind::End.kind_id(),
      flags: 0,
      body: crate::packet::wire::encode_end(&crate::packet::wire::EndFrame {
        trace_id: trace(seed),
        reason: crate::packet::wire::EndReason::Completed,
      })
      .unwrap(),
    }
  }

  /// Every body the draining consumer finished: its trace and the
  /// concatenated payload.
  type RecordedBodies = Arc<Mutex<Vec<(TraceId, Vec<u8>)>>>;

  /// Every terminal the draining consumer observed: its trace and `None`
  /// for a completed body or the typed interruption kind.
  type RecordedTerminals = Arc<Mutex<Vec<(TraceId, Option<crate::ErrorKind>)>>>;

  /// A consumer that drains immediately (the healthy side of a burst)
  /// and records each body and its terminal. The trace it is told to stall
  /// is held forever without a single read: a consumer whose task
  /// and admission slot are alive but that never frees its window.
  #[derive(Debug)]
  struct DrainingConsumer {
    stalled: Option<TraceId>,
    bodies: RecordedBodies,
    terminals: RecordedTerminals,
  }

  impl DrainingConsumer {
    fn new(stalled: Option<TraceId>) -> Self {
      Self {
        stalled,
        bodies: Arc::default(),
        terminals: Arc::default(),
      }
    }

    /// Waits (bounded) for the recorded body of `trace` and returns its
    /// bytes together with its terminal: `None` for a completed body,
    /// `Some(kind)` for exactly one typed interruption.
    async fn body_of(&self, trace: &TraceId) -> (Vec<u8>, Option<crate::ErrorKind>) {
      let deadline = std::time::Instant::now() + Duration::from_secs(10);
      loop {
        let terminal = self
          .terminals
          .lock()
          .unwrap()
          .iter()
          .find(|(recorded, _)| recorded == trace)
          .map(|(_, terminal)| *terminal);
        if let Some(terminal) = terminal {
          let body = self
            .bodies
            .lock()
            .unwrap()
            .iter()
            .find(|(recorded, _)| recorded == trace)
            .map(|(_, body)| body.clone())
            .unwrap_or_default();
          return (body, terminal);
        }
        assert!(
          std::time::Instant::now() < deadline,
          "the draining consumer must finish its body"
        );
        tokio::time::sleep(Duration::from_millis(1)).await;
      }
    }
  }

  impl PacketConsumer for DrainingConsumer {
    fn accept<'a>(&'a self, mut packet: IncomingStream) -> BoxFuture<'a, crate::Result<()>> {
      let stalled = self.stalled.clone();
      let bodies = Arc::clone(&self.bodies);
      let terminals = Arc::clone(&self.terminals);
      Box::pin(async move {
        let trace = packet.trace_id().clone();
        if stalled.as_ref() == Some(&trace) {
          // Never read a byte: the window fills and only the reader's
          // bounded drain grace stands between it and the overload policy.
          std::future::pending::<()>().await;
        }
        let mut bytes = Vec::new();
        let mut body = packet.body();
        let terminal = loop {
          match body.next().await {
            Some(Ok(chunk)) => bytes.extend_from_slice(&chunk),
            Some(Err(error)) => break Some(error.kind()),
            None => break None,
          }
        };
        bodies.lock().unwrap().push((trace.clone(), bytes));
        terminals.lock().unwrap().push((trace, terminal));
        Ok(())
      })
    }
  }

  /// Builds the registry + read loop plumbing around one consumer.
  fn session_for(consumer: Arc<dyn PacketConsumer>) -> SessionPacketContext {
    let mut registry = ExtensionRegistry::new();
    registry.register_default().unwrap();
    registry
      .register_protocol(
        ProtocolDefinition::new(
          ProtocolTag::parse(PROTOCOL).unwrap(),
          FeatureTag::parse(FEATURE).unwrap(),
        ),
        consumer,
      )
      .unwrap();
    context(registry)
  }

  fn context(registry: ExtensionRegistry) -> SessionPacketContext {
    test_context(
      registry,
      Arc::new(crate::time::HostWallClock),
      Arc::new(Mutex::new(std::collections::BTreeMap::new())),
    )
  }

  #[tokio::test]
  async fn rejected_early_reply_does_not_interrupt_or_revise_the_outbound_route() {
    use crate::{
      RouteState,
      packet::RouteRecord,
      routing::{insert_route, table::update_route},
      session::inbound::handle_open,
    };

    let context = context(ExtensionRegistry::new());
    let routes = &context.routing.routes;
    let mut record = RouteRecord::new(trace(1), node(2));
    let mut stopped = record.start_streaming();
    record.forward(42);
    insert_route(routes, 1, record).unwrap();
    let grant = grant();
    let mut incoming = std::collections::HashMap::new();
    let (frames, mut replies) = test_queue(1, 4096);
    let open = open_frame(1);
    for state in [RouteState::Streaming, RouteState::Delivered] {
      let before = routes.lock().unwrap()[&trace(1)].view();
      assert_eq!(before.state(), &state);
      assert!(handle_open(&open, &grant, &context, &frames, &mut incoming).await);
      let reply = replies.recv().await.unwrap();
      let ack = crate::packet::wire::decode_ack(&reply.body, CONTROL_CBOR_LIMITS).unwrap();
      assert_eq!(ack.status, AckStatus::Unsupported);
      assert_eq!(routes.lock().unwrap()[&trace(1)].view(), before);
      if state == RouteState::Streaming {
        assert!(futures_util::poll!(&mut stopped).is_pending());
        update_route(routes, &trace(1), |record| {
          record.update(RouteState::Delivered)
        })
        .unwrap();
      }
    }
  }

  #[tokio::test(start_paused = true)]
  async fn admission_ack_waits_for_a_full_writer_without_losing_the_live_stream() {
    use crate::session::inbound::handle_open;

    let mut context = session_for(Arc::new(DrainingConsumer::new(None)));
    context.policy.queue_messages = 1;
    let grant = grant();
    let mut incoming = std::collections::HashMap::new();
    let (frames, mut replies) = test_queue(1, 4096);
    let first = open_frame(1);
    let second = open_frame(2);
    assert!(handle_open(&first, &grant, &context, &frames, &mut incoming).await);
    {
      let mut pending = std::pin::pin!(handle_open(
        &second,
        &grant,
        &context,
        &frames,
        &mut incoming
      ));
      assert!(futures_util::poll!(&mut pending).is_pending());
      let ack = replies.recv().await.unwrap();
      assert_eq!(
        crate::packet::wire::decode_ack(&ack.body, CONTROL_CBOR_LIMITS)
          .unwrap()
          .status,
        AckStatus::Admitted
      );
      assert!(pending.await);
    }
    let ack = replies.recv().await.unwrap();
    let refused = crate::packet::wire::decode_ack(&ack.body, CONTROL_CBOR_LIMITS).unwrap();
    assert_eq!(refused.trace_id, trace(2));
    assert_eq!(refused.status, AckStatus::Overloaded);
    assert_eq!(incoming.len(), 1);
    assert!(incoming.contains_key(&trace(1)));

    // A permanently stalled writer still terminates the session.
    assert!(handle_open(&first, &grant, &context, &frames, &mut incoming).await);
    let deadline = context.routing.relay_hop_deadline();
    let started = tokio::time::Instant::now();
    let stalled = handle_open(&second, &grant, &context, &frames, &mut incoming);
    // Allow one timer tick of rounding on the paused clock.
    assert!(
      !tokio::time::timeout(deadline + Duration::from_millis(1), stalled)
        .await
        .unwrap()
    );
    assert!(started.elapsed() >= deadline);
  }

  #[tokio::test]
  async fn retired_grant_refuses_buffered_opens_before_admission() {
    use crate::session::inbound::handle_open;

    let context = session_for(Arc::new(DrainingConsumer::new(None)));
    let replaced = grant();
    replaced
      .alive
      .store(false, std::sync::atomic::Ordering::SeqCst);
    let signalled = grant();
    signalled.retire.send(()).unwrap();
    let mut incoming = std::collections::HashMap::new();
    let (frames, _replies) = test_queue(1, 4096);
    let open = open_frame(1);
    for retired in [replaced, signalled] {
      assert!(!handle_open(&open, &retired, &context, &frames, &mut incoming).await);
    }
    assert!(incoming.is_empty());
    assert_eq!(context.live_consumers.in_use(), 0);
    assert_eq!(frames.queued_messages(), 0);
    assert!(handle_open(&open, &grant(), &context, &frames, &mut incoming).await);
    assert_eq!(context.live_consumers.in_use(), 1);
  }

  #[tokio::test(start_paused = true)]
  async fn lost_ack_interrupts_the_admitted_consumer_without_reopening_or_closing_the_session() {
    use futures_util::FutureExt as _;

    use crate::{
      packet::{OutboundRequest, StreamTarget},
      routing::{PlannedRoute, TopologyGraph, outbound::run_outbound},
      session::{
        DeliveryLeg,
        inbound::{handle_end, handle_open},
        stream::{test_admission_deadline, test_entry},
      },
    };
    let consumer = Arc::new(DrainingConsumer::new(None));
    let context = session_for(consumer.clone());
    let grant = grant();
    let mut incoming = std::collections::HashMap::new();
    let (frames, mut replies) = test_queue(2, usize::MAX);
    let (entry, mut wire) = test_entry(&crate::api::SystemEntropy);
    let (other, mut alternate) = test_entry(&crate::api::SystemEntropy);
    let plan = PlannedRoute {
      path: Vec::new(),
      graph: Arc::new(TopologyGraph::new()),
      fallback: Some(Arc::new(Mutex::new(std::collections::BTreeMap::from([(
        node(3),
        other.clone(),
      )])))),
    };
    let (ack_notify, result) = tokio::sync::oneshot::channel();
    let request = OutboundRequest {
      replyable: true,
      trace_id: trace(1),
      target: StreamTarget::Exact(node(1)),
      routing_policy: crate::RoutingPolicy::DIRECT,
      load_balancer: None,
      max_hops: 2,
      protocol: ProtocolTag::parse(PROTOCOL).unwrap(),
      metadata: crate::StreamMetadata::new(),
      ack_notify,
      body: Box::pin(futures_util::stream::poll_fn(|_| {
        panic!("polled before ACK")
      })),
    };
    let mut pump = Box::pin(run_outbound(
      DeliveryLeg::Session(entry.clone()),
      node(2),
      request,
      None,
      Some(plan),
    ));
    assert!(futures_util::poll!(&mut pump).is_pending());
    let frame = wire.recv().await.unwrap();
    assert_eq!(
      frame.kind,
      PacketKind::Open,
      "no return feature on this link"
    );
    let open = Message {
      schema_id: BASE_SCHEMA_ID,
      kind_id: frame.kind.kind_id(),
      flags: 0,
      body: frame.body,
    };
    assert!(handle_open(&open, &grant, &context, &frames, &mut incoming).await);
    let lost = replies.recv().await.unwrap();
    let ack = crate::packet::wire::decode_ack(&lost.body, CONTROL_CBOR_LIMITS).unwrap();
    assert_eq!(ack.status, AckStatus::Admitted);
    assert_eq!(context.live_consumers.in_use(), 1);
    tokio::time::advance(test_admission_deadline()).await;
    pump.await;
    assert_eq!(
      result.await.unwrap().err(),
      Some(crate::ErrorKind::StreamInterrupted)
    );
    let end = wire.recv().now_or_never().flatten().unwrap();
    assert_eq!(end.kind, PacketKind::End);
    assert!(
      handle_end(
        &end.body,
        grant.identity(),
        &context,
        &mut incoming,
        &mut Default::default()
      )
      .await
    );
    assert!(incoming.is_empty());
    assert_eq!(
      consumer.body_of(&trace(1)).await,
      (vec![], Some(crate::ErrorKind::StreamInterrupted))
    );
    assert_eq!(context.live_consumers.in_use(), 0);
    assert!(entry.pending_acks.is_empty());
    assert!(entry.alive());
    assert!(alternate.recv().now_or_never().is_none());
    assert!(wire.recv().now_or_never().is_none());
  }

  #[tokio::test]
  async fn a_return_right_is_never_inferred_or_restored_across_a_legacy_hop() {
    use crate::session::{inbound::handle_open, stream::test_entry};

    let feature = FeatureTag::parse(crate::protocol::feature::RETURN_STREAM).unwrap();
    let (mut entry, _rx) = test_entry(&crate::api::SystemEntropy);
    let mut message = open_frame(1);
    let mut request = crate::packet::wire::decode_open(&message.body, CONTROL_CBOR_LIMITS).unwrap();
    request.replyable = true;
    let legacy = entry.open_frame(&request).unwrap();
    assert_eq!(legacy.kind, PacketKind::Open);
    assert_eq!(legacy.body, message.body);
    Arc::make_mut(&mut entry.meta)
      .features
      .push(feature.clone());
    let marked = entry.open_frame(&request).unwrap();
    assert_eq!(marked.kind, PacketKind::RequestOpen);
    assert_eq!(marked.body, legacy.body);
    let downgraded = crate::packet::wire::decode_open(&legacy.body, CONTROL_CBOR_LIMITS).unwrap();
    assert_eq!(
      entry.open_frame(&downgraded).unwrap().kind,
      PacketKind::Open
    );

    let context = session_for(Arc::new(DrainingConsumer::new(None)));
    let mut grant = grant();
    let (frames, mut replies) = test_queue(2, 4096);
    let mut incoming = std::collections::HashMap::new();
    message.kind_id = marked.kind.kind_id();
    assert!(!handle_open(&message, &grant, &context, &frames, &mut incoming).await);
    assert!(incoming.is_empty());
    grant.selected_features.push(feature);
    assert!(handle_open(&message, &grant, &context, &frames, &mut incoming).await);
    // Changing only the return right is not an identical retransmission.
    message.kind_id = PacketKind::Open.kind_id();
    assert!(handle_open(&message, &grant, &context, &frames, &mut incoming).await);
    for expected in [AckStatus::Admitted, AckStatus::Unsupported] {
      let ack = replies.recv().await.unwrap();
      assert_eq!(
        crate::packet::wire::decode_ack(&ack.body, CONTROL_CBOR_LIMITS)
          .unwrap()
          .status,
        expected
      );
    }
  }

  #[tokio::test]
  async fn duplicate_open_acks_share_the_original_admission_clock_sample() {
    use std::sync::atomic::{AtomicI64, Ordering};

    use crate::session::inbound::handle_open;

    #[derive(Debug)]
    struct TickingClock(AtomicI64);

    impl crate::time::WallClock for TickingClock {
      fn now(&self) -> std::time::SystemTime {
        crate::time::from_millis(self.0.fetch_add(1, Ordering::Relaxed))
      }
    }

    let clock = Arc::new(TickingClock(AtomicI64::new(42)));
    let mut context = session_for(Arc::new(DrainingConsumer::new(None)));
    context.clock = clock.clone();
    let grant = grant();
    let open = open_frame(1);
    let mut incoming = std::collections::HashMap::new();
    let (frames, mut acks) = test_queue(2, usize::MAX);
    for _ in 0..2 {
      assert!(handle_open(&open, &grant, &context, &frames, &mut incoming).await);
      assert_eq!(frames.queued_messages(), 1);
      let frame = acks.recv().await.unwrap();
      let ack = crate::packet::wire::decode_ack(&frame.body, CONTROL_CBOR_LIMITS).unwrap();
      assert_eq!(ack.status, AckStatus::Admitted);
      assert_eq!(ack.admitted_at_millis, 42);
    }
    assert_eq!(clock.0.load(Ordering::Relaxed), 43);
    assert_eq!(context.live_consumers.in_use(), 1);
  }

  #[tokio::test]
  async fn a_blocked_relay_does_not_hold_the_next_trace_on_the_same_reader() {
    for reset in [false, true] {
      relay_pair(reset, true, false).await;
      relay_pair(reset, false, false).await;
    }
  }

  #[tokio::test]
  async fn a_later_operation_drives_ready_relays_without_overbooking_the_window() {
    let mut relays = crate::session::inbound::PendingRelays::default();
    let (release, gate) = tokio::sync::oneshot::channel();
    let (finished, mut done) = tokio::sync::oneshot::channel();
    relays
      .dispatch(7, 10, async move {
        gate.await.unwrap();
        finished.send(()).unwrap();
        None::<()>
      })
      .await;
    assert_eq!(relays.bytes, 7);
    // A second frame would take the window to 11. It must be handled
    // inline, with the original relay still able to progress.
    let mut second = Box::pin(relays.dispatch(4, 10, std::future::pending::<Option<()>>()));
    assert!(futures_util::poll!(&mut second).is_pending());
    release.send(()).unwrap();
    assert!(futures_util::poll!(&mut second).is_pending());
    done.try_recv().unwrap();
    drop(second);
    assert_eq!(relays.bytes, 0);
    assert!(relays.waiting.is_empty());
  }

  #[tokio::test]
  async fn one_frame_larger_than_the_read_ahead_window_is_not_parked() {
    relay_pair(false, true, true).await;
  }

  async fn relay_pair(reset: bool, complete: bool, tiny: bool) {
    use crate::{
      packet::wire::EndReason,
      routing::forward::{self, ForwardingHop, HopPhase},
    };
    struct Feeder(FramesSource, bool);
    impl FrameSource for Feeder {
      fn receive_event(&mut self) -> BoxFuture<'_, crate::Result<Option<Received>>> {
        if self.1 && self.0.messages.is_empty() {
          return Box::pin(async {
            Err(crate::Error::provider(
              crate::ProviderErrorKind::Io,
              crate::ProviderErrorContext::TransportReceive,
            ))
          });
        }
        self.0.receive_event()
      }
    }
    let mut context = session_for(Arc::new(DrainingConsumer::new(None)));
    if tiny {
      context.policy.queue_bytes = 1;
    }
    let grant = grant();
    let (frames, _acks) = test_queue(8, usize::MAX);
    let register = |seed, capacity| {
      let (downstream, rx) = test_queue(capacity, usize::MAX);
      forward::register(
        &context.routing.forwarding,
        trace(seed),
        ForwardingHop {
          upstream: frames.clone(),
          downstream,
          downstream_acks: PendingAdmissions::new(8),
          upstream_session: grant.identity().clone(),
          downstream_session: SessionIdentity::new(
            node(seed as u8),
            crate::SessionId::parse(&format!("session-{seed:021}")).unwrap(),
          ),
          relay_lock: Arc::default(),
          phase: HopPhase::Admitted,
          deadline: None,
        },
      )
      .unwrap();
      rx
    };
    let mut slow = register(3, 1);
    let mut fast = register(4, 2);
    let mut messages = std::collections::VecDeque::from([chunk_frame(3, 0), chunk_frame(3, 1)]);
    if complete {
      messages.push_back(end_frame(3));
    }
    messages.extend([chunk_frame(4, 0), end_frame(4)]);
    let mut source = Feeder(FramesSource { messages }, reset);
    let pending = PendingAdmissions::new(8);
    let activity = std::sync::atomic::AtomicU64::default();
    let mut reader = Box::pin(async {
      let relays = read_loop(&mut source, &grant, &context, &frames, &pending, &activity).await;
      assert!(relays.bytes <= context.policy.queue_bytes);
      tokio::join!(
        relays.drain(),
        forward::close_for_session(&context.routing.forwarding, grant.identity())
      );
    });
    assert!(futures_util::poll!(&mut reader).is_pending());
    assert_eq!(
      forward::contains(&context.routing.forwarding, &trace(4)),
      tiny
    );
    for sequence in 0..2 {
      let frame = slow.recv().await.unwrap();
      assert_eq!(frame.body, chunk_frame(3, sequence).body);
      if sequence == 0 {
        assert!(futures_util::poll!(&mut reader).is_pending());
      }
    }
    reader.await;
    assert_eq!(fast.recv().await.unwrap().kind, PacketKind::Chunk);
    assert_eq!(fast.recv().await.unwrap().kind, PacketKind::End);
    let last = slow.recv().await.unwrap();
    let end = crate::packet::wire::decode_end(&last.body, CONTROL_CBOR_LIMITS).unwrap();
    assert_eq!(end.trace_id, trace(3));
    assert_eq!(
      end.reason,
      if complete {
        EndReason::Completed
      } else {
        EndReason::Interrupted
      }
    );
    assert!(slow.recv().await.is_none());
    assert!(!forward::contains(&context.routing.forwarding, &trace(3)));
  }

  #[tokio::test]
  async fn local_body_and_end_stay_on_their_session_when_a_relay_shares_the_trace() {
    use futures_util::FutureExt as _;

    use crate::routing::forward::{self, ForwardingHop, HopPhase};

    let consumer = Arc::new(DrainingConsumer::new(None));
    let context = session_for(consumer.clone());
    let grant = grant();
    let (downstream, mut drain) = test_queue(8, usize::MAX);
    let hop = ForwardingHop {
      upstream: test_queue(8, usize::MAX).0,
      downstream,
      downstream_acks: PendingAdmissions::new(8),
      upstream_session: SessionIdentity::new(
        grant.peer().clone(),
        crate::SessionId::parse("session-000000000000000000001").unwrap(),
      ),
      downstream_session: SessionIdentity::new(
        node(3),
        crate::SessionId::parse("session-000000000000000000003").unwrap(),
      ),
      relay_lock: Arc::default(),
      phase: HopPhase::Admitted,
      deadline: None,
    };
    forward::register(&context.routing.forwarding, trace(9), hop).unwrap();

    let mut source = FramesSource {
      messages: [open_frame(9), chunk_frame(9, 0), end_frame(9)].into(),
    };
    let (frames, _acks) = test_queue(8, usize::MAX);
    read_loop(
      &mut source,
      &grant,
      &context,
      &frames,
      &PendingAdmissions::new(8),
      &Arc::default(),
    )
    .await;
    assert_eq!(consumer.body_of(&trace(9)).await, (vec![7; 8], None));
    assert!(forward::contains(&context.routing.forwarding, &trace(9)));
    assert!(drain.recv().now_or_never().is_none());
  }

  #[tokio::test]
  async fn cancelling_a_full_consumer_window_traces_the_pending_chunk_once() {
    use tracing_subscriber::prelude::*;

    use crate::session::stream::BoundedSender;

    struct Probe(Arc<Mutex<Vec<String>>>);
    impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for Probe {
      fn on_event(&self, event: &tracing::Event<'_>, _: tracing_subscriber::layer::Context<'_, S>) {
        if event.metadata().target() == crate::packet::observe::TARGET {
          event.record(
            &mut |field: &tracing::field::Field, value: &dyn std::fmt::Debug| {
              if field.name() == "data_hex" {
                self.0.lock().unwrap().push(format!("{value:?}"));
              }
            },
          );
        }
      }
    }

    let chunks = Arc::new(Mutex::new(Vec::new()));
    let subscriber = tracing_subscriber::registry().with(Probe(chunks.clone()));
    let _guard = tracing::subscriber::set_default(subscriber);
    let context = Arc::new(session_for(Arc::new(DrainingConsumer::new(Some(trace(1))))));
    let mut messages = std::collections::VecDeque::from([open_frame(1)]);
    for sequence in 0..INCOMING_STREAM_CHUNKS as u64 {
      messages.push_back(chunk_frame(1, sequence));
    }
    messages.push_back(chunk_frame_with(
      1,
      INCOMING_STREAM_CHUNKS as u64,
      &[0, 255],
    ));
    let mut source = FramesSource { messages };
    let (frames, _acks) = BoundedSender::channel(1, 4096, Some((node(1), node(2))));
    let grant = grant();
    let pending = PendingAdmissions::new(1);
    let activity = Arc::default();
    let mut reader = Box::pin(read_loop(
      &mut source,
      &grant,
      &context,
      &frames,
      &pending,
      &activity,
    ));
    assert!(futures_util::poll!(&mut reader).is_pending());
    drop(reader);
    assert_eq!(chunks.lock().unwrap().len(), INCOMING_STREAM_CHUNKS + 1);
    assert_eq!(chunks.lock().unwrap().last().unwrap(), "00ff");

    let mut leg = LocalLeg::new(&context, trace(1));
    let open = crate::packet::wire::decode_open(&open_frame(1).body, CONTROL_CBOR_LIMITS).unwrap();
    leg.deliver_open(open).await.unwrap();
    let window = (INCOMING_STREAM_CHUNKS + INCOMING_STREAM_TERMINAL_SLOTS) as u64;
    let chunk = |sequence| ChunkFrame {
      trace_id: trace(1),
      sequence,
      bytes: vec![255, 0].into(),
    };
    for sequence in 0..window {
      leg.deliver_chunk(chunk(sequence)).await.unwrap();
    }
    let mut send = Box::pin(leg.deliver_chunk(chunk(window)));
    assert!(futures_util::poll!(&mut send).is_pending());
    drop(send);
    assert_eq!(chunks.lock().unwrap().len(), INCOMING_STREAM_CHUNKS + 2);
    assert_eq!(chunks.lock().unwrap().last().unwrap(), "ff00");
  }

  #[tokio::test]
  async fn a_closed_local_receiver_does_not_mask_a_body_error_waiting_to_send_end() {
    use crate::{
      Error, ErrorKind, RouteState,
      packet::{OutboundRequest, RouteRecord, StreamTarget},
      routing::{
        RouteTable, insert_route,
        outbound::{PumpTracking, run_outbound},
      },
      session::DeliveryLeg,
    };
    let context = Arc::new(session_for(Arc::new(DrainingConsumer::new(None))));
    let local = context.local().clone();
    let routes = RouteTable::default();
    insert_route(&routes, 1, RouteRecord::new(trace(1), local.clone())).unwrap();
    let (ack_notify, mut ack) = tokio::sync::oneshot::channel();
    let window = INCOMING_STREAM_CHUNKS + INCOMING_STREAM_TERMINAL_SLOTS;
    let body = (0..window)
      .map(|_| Ok(Arc::<[u8]>::from([1])))
      .chain([Err(Error::caller("producer"))]);
    let request = OutboundRequest {
      replyable: false,
      trace_id: trace(1),
      target: StreamTarget::Exact(local.clone()),
      routing_policy: crate::RoutingPolicy::DIRECT,
      load_balancer: None,
      max_hops: 1,
      protocol: ProtocolTag::parse(PROTOCOL).unwrap(),
      metadata: crate::StreamMetadata::new(),
      ack_notify,
      body: Box::pin(futures_util::stream::iter(body)),
    };
    let tracking = PumpTracking {
      routes: routes.clone(),
      events: Arc::default(),
    };
    let leg = DeliveryLeg::Local(LocalLeg::new(&context, trace(1)));
    let mut pump = Box::pin(run_outbound(leg, local, request, Some(tracking), None));
    // No yield: the consumer has not run. Only End can be blocked, having
    // already taken the admission out of the table after the source failed.
    assert!(futures_util::poll!(&mut pump).is_pending());
    assert!(ack.try_recv().unwrap().is_ok());
    assert!(context.local_delivery.incoming.lock().unwrap().is_empty());
    let mut consumers = std::mem::take(&mut *context.consumers.lock().unwrap());
    consumers.shutdown().await;
    pump.await;
    assert_eq!(
      routes.lock().unwrap()[&trace(1)].state,
      RouteState::Failed(ErrorKind::CallerError)
    );
  }

  #[tokio::test]
  async fn dropping_a_completed_local_leg_preserves_the_next_stream_on_the_same_trace() {
    use crate::packet::wire::EndReason;

    let context = Arc::new(session_for(Arc::new(DrainingConsumer::new(None))));
    let open =
      || crate::packet::wire::decode_open(&open_frame(1).body, CONTROL_CBOR_LIMITS).unwrap();
    let mut first = LocalLeg::new(&context, trace(1));
    first.deliver_open(open()).await.unwrap();
    assert!(first.deliver_end(EndReason::Completed).await);

    // The pump publishes Delivered before dropping its leg. A new pump
    // can already have opened the same trace in that interval.
    let mut next = LocalLeg::new(&context, trace(1));
    next.deliver_open(open()).await.unwrap();
    drop(first);
    next
      .deliver_chunk(ChunkFrame {
        trace_id: trace(1),
        sequence: 0,
        bytes: vec![7].into(),
      })
      .await
      .unwrap();
    assert!(next.deliver_end(EndReason::Completed).await);
  }

  #[tokio::test]
  async fn only_the_admitting_local_leg_releases_an_unfinished_stream_on_drop() {
    let consumer = Arc::new(DrainingConsumer::new(None));
    let context = Arc::new(session_for(consumer.clone()));
    let mut owner = LocalLeg::new(&context, trace(1));
    let open = crate::packet::wire::decode_open(&open_frame(1).body, CONTROL_CBOR_LIMITS).unwrap();
    owner.deliver_open(open).await.unwrap();
    drop(LocalLeg::new(&context, trace(1)));
    let incoming = &context.local_delivery.incoming;
    assert!(incoming.lock().unwrap().contains_key(&trace(1)));
    drop(owner);
    assert!(incoming.lock().unwrap().is_empty());
    assert_eq!(
      consumer.body_of(&trace(1)).await.1,
      Some(crate::ErrorKind::StreamInterrupted)
    );
  }

  /// Regression: the local leg's terminal must reach a consumer whose
  /// body channel is completely full. The pump is the channel's only
  /// sender and its chunk sends respect the channel's full capacity
  /// (`INCOMING_STREAM_CHUNKS` plus the terminal slot), so every slot can
  /// hold a chunk when the end arrives: a `try_send` terminal would race
  /// the consumer's drain and drop the completion, surfacing a delivered
  /// body as a typed interruption on a ten-chunk body. The terminal
  /// therefore awaits the window like a chunk.
  #[tokio::test]
  async fn the_local_terminal_reaches_a_consumer_with_a_full_window() {
    let consumer = Arc::new(DrainingConsumer::new(None));
    let context = Arc::new(session_for(Arc::clone(&consumer) as Arc<dyn PacketConsumer>));
    let seed = 21_u32;
    let mut leg = LocalLeg::new(&context, trace(seed));

    // Admit the stream through the local leg, then fill the body channel
    // to its full capacity before the consumer task ever runs: on a
    // single-threaded test runtime the chunk sends into a non-full channel
    // complete without yielding, so the terminal faces a genuinely full
    // window.
    leg
      .deliver_open(OpenFrame {
        replyable: false,
        trace_id: trace(seed),
        source: node(2),
        destination: node(1),
        protocol: ProtocolTag::parse(PROTOCOL).unwrap(),
        metadata: crate::StreamMetadata::new(),
        route: None,
      })
      .await
      .unwrap();
    let chunk_bytes = 64_u32;
    let chunks = (INCOMING_STREAM_CHUNKS + INCOMING_STREAM_TERMINAL_SLOTS) as u64;
    for sequence in 0..chunks {
      leg
        .deliver_chunk(ChunkFrame {
          trace_id: trace(seed),
          sequence,
          bytes: ByteVec::from(vec![7_u8; chunk_bytes as usize]),
        })
        .await
        .unwrap();
    }

    // The terminal waits for the consumer to free a slot and reaches it:
    // the consumer observes the full body and a clean end, never a
    // truncation.
    assert!(
      leg
        .deliver_end(crate::packet::wire::EndReason::Completed)
        .await
    );
    let (body, terminal) = consumer.body_of(&trace(seed)).await;
    assert_eq!(terminal, None, "the completed end must reach the consumer");
    assert_eq!(body.len(), chunks as usize * chunk_bytes as usize);
  }

  /// Regression: a consumer that never drains its bounded
  /// window must not stall the session's shared read loop. The window
  /// (`INCOMING_STREAM_CHUNKS`) fills, the overflowing chunk spends the
  /// stream's single drain grace, the grace expires, and the explicit
  /// overload policy terminates the stream (the origin learns it through
  /// a typed failed acknowledgement, the consumer later observes exactly
  /// one typed interruption) and the reader keeps processing frames after
  /// the overload until the orderly end. A reader parked
  /// on the full channel would leave the session mute.
  #[tokio::test]
  async fn an_undrained_window_terminates_the_stream_without_stalling_the_reader() {
    let (gate_tx, gate_rx) = tokio::sync::watch::channel(false);
    let consumer = Arc::new(GatedConsumer {
      gate: gate_rx,
      terminal: Arc::new(Mutex::new(None)),
    });
    let mut registry = ExtensionRegistry::new();
    registry.register_default().unwrap();
    registry
      .register_protocol(
        ProtocolDefinition::new(
          ProtocolTag::parse(PROTOCOL).unwrap(),
          FeatureTag::parse(FEATURE).unwrap(),
        ),
        Arc::clone(&consumer) as Arc<dyn PacketConsumer>,
      )
      .unwrap();
    let context = context(registry);
    let grant = grant();
    let (frames, mut frames_rx) = test_queue(16, 1 << 20);
    let pending_acks = PendingAdmissions::new(crate::session::stream::MAX_PENDING_ADMISSIONS);
    let last_activity = Arc::new(std::sync::atomic::AtomicU64::new(1));

    // The window fills, then the next chunk overflows it and spends the
    // stream's one drain grace, which expires against this gated consumer.
    let mut messages = Vec::new();
    messages.push(open_frame(9));
    for sequence in 0..(INCOMING_STREAM_CHUNKS as u64 + 1) {
      messages.push(chunk_frame(9, sequence));
    }
    // Frames after the overload still get processed: the terminal end for
    // the terminated trace (now unknown, dropped with a warning) and the
    // orderly session end both prove the loop kept running.
    messages.push(Message {
      schema_id: BASE_SCHEMA_ID,
      kind_id: PacketKind::End.kind_id(),
      flags: 0,
      body: crate::packet::wire::encode_end(&crate::packet::wire::EndFrame {
        trace_id: trace(9),
        reason: crate::packet::wire::EndReason::Completed,
      })
      .unwrap(),
    });
    let mut source = FramesSource {
      messages: messages.into(),
    };

    tokio::time::timeout(
      Duration::from_secs(10),
      read_loop(
        &mut source,
        &grant,
        &context,
        &frames,
        &pending_acks,
        &last_activity,
      ),
    )
    .await
    .expect("the read loop must not stall on an undrained consumer window");

    // The origin saw the admission, then the typed failure from the
    // overload policy.
    let ack = frames_rx.recv().await.unwrap();
    assert_eq!(ack.kind, PacketKind::Ack);
    let ack = crate::packet::wire::decode_ack(&ack.body, CONTROL_CBOR_LIMITS).unwrap();
    assert_eq!(ack.trace_id, trace(9));
    assert_eq!(ack.status, AckStatus::Admitted);
    let ack = frames_rx.recv().await.unwrap();
    assert_eq!(ack.kind, PacketKind::Ack);
    let ack = crate::packet::wire::decode_ack(&ack.body, CONTROL_CBOR_LIMITS).unwrap();
    assert_eq!(ack.trace_id, trace(9));
    assert_eq!(ack.status, AckStatus::Failed);

    // Opening the gate surfaces exactly one typed interruption: the
    // buffered chunks drain, then the dropped sender ends the prefix as
    // interrupted, with no silent truncation.
    gate_tx.send(true).unwrap();
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    loop {
      if let Some(terminal) = consumer.terminal.lock().unwrap().take() {
        assert_eq!(terminal, Some(crate::ErrorKind::StreamInterrupted));
        break;
      }
      assert!(
        std::time::Instant::now() < deadline,
        "the gated consumer must finish after its gate opens"
      );
      tokio::time::sleep(Duration::from_millis(1)).await;
    }
  }

  /// The same bounded window with a stream that completes within it still
  /// delivers a clean terminal: exactly one completed end, no failure.
  #[tokio::test]
  async fn a_stream_within_the_window_receives_the_completed_terminal() {
    let (gate_tx, gate_rx) = tokio::sync::watch::channel(false);
    let consumer = Arc::new(GatedConsumer {
      gate: gate_rx,
      terminal: Arc::new(Mutex::new(None)),
    });
    let mut registry = ExtensionRegistry::new();
    registry.register_default().unwrap();
    registry
      .register_protocol(
        ProtocolDefinition::new(
          ProtocolTag::parse(PROTOCOL).unwrap(),
          FeatureTag::parse(FEATURE).unwrap(),
        ),
        Arc::clone(&consumer) as Arc<dyn PacketConsumer>,
      )
      .unwrap();
    let context = context(registry);
    let grant = grant();
    let (frames, mut frames_rx) = test_queue(16, 1 << 20);
    let pending_acks = PendingAdmissions::new(crate::session::stream::MAX_PENDING_ADMISSIONS);
    let last_activity = Arc::new(std::sync::atomic::AtomicU64::new(1));

    // A body that fits the window: the wire end queues as the terminal
    // even while the consumer stays gated shut.
    let mut messages = Vec::new();
    messages.push(open_frame(10));
    for sequence in 0..(INCOMING_STREAM_CHUNKS as u64) {
      messages.push(chunk_frame(10, sequence));
    }
    messages.push(Message {
      schema_id: BASE_SCHEMA_ID,
      kind_id: PacketKind::End.kind_id(),
      flags: 0,
      body: crate::packet::wire::encode_end(&crate::packet::wire::EndFrame {
        trace_id: trace(10),
        reason: crate::packet::wire::EndReason::Completed,
      })
      .unwrap(),
    });
    let mut source = FramesSource {
      messages: messages.into(),
    };

    tokio::time::timeout(
      Duration::from_secs(10),
      read_loop(
        &mut source,
        &grant,
        &context,
        &frames,
        &pending_acks,
        &last_activity,
      ),
    )
    .await
    .expect("the read loop ends orderly");

    let ack = frames_rx.recv().await.unwrap();
    let ack = crate::packet::wire::decode_ack(&ack.body, CONTROL_CBOR_LIMITS).unwrap();
    assert_eq!(ack.status, AckStatus::Admitted);

    gate_tx.send(true).unwrap();
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    loop {
      if let Some(terminal) = consumer.terminal.lock().unwrap().take() {
        assert_eq!(terminal, None, "a completed end is a clean terminal");
        break;
      }
      assert!(
        std::time::Instant::now() < deadline,
        "the gated consumer must finish after its gate opens"
      );
      tokio::time::sleep(Duration::from_millis(1)).await;
    }
  }

  /// The other half of the policy: a consumer that stays stalled past its
  /// grace is still terminated. The shared reader spends one bounded
  /// patience per stalled stream, surfaces the typed failed acknowledgement
  /// and the consumer's single typed interruption, and keeps serving the
  /// session: a second stream opened after the overload completes
  /// byte-exact.
  #[tokio::test]
  async fn a_stalled_consumer_overloads_after_its_grace_without_holding_the_session() {
    let stalled = trace(20);
    let consumer = Arc::new(DrainingConsumer::new(Some(stalled.clone())));
    let context = session_for(Arc::clone(&consumer) as Arc<dyn PacketConsumer>);
    let grant = grant();
    let (frames, mut frames_rx) = test_queue(16, 1 << 20);
    let pending_acks = PendingAdmissions::new(crate::session::stream::MAX_PENDING_ADMISSIONS);
    let last_activity = Arc::new(std::sync::atomic::AtomicU64::new(1));

    // The stalled stream fills its window and spends its grace on the next
    // slice; the live stream is opened after that overload and must be
    // served to completion by the same read loop.
    let mut live_expected = Vec::new();
    let mut messages = Vec::new();
    messages.push(open_frame(20));
    for sequence in 0..(INCOMING_STREAM_CHUNKS as u64 + 1) {
      messages.push(chunk_frame(20, sequence));
    }
    messages.push(open_frame(21));
    for sequence in 0..(INCOMING_STREAM_CHUNKS as u64) {
      let bytes = [sequence as u8; 8];
      live_expected.extend_from_slice(&bytes);
      messages.push(chunk_frame_with(21, sequence, &bytes));
    }
    messages.push(end_frame(21));
    let mut source = FramesSource {
      messages: messages.into(),
    };

    tokio::time::timeout(
      Duration::from_secs(10),
      read_loop(
        &mut source,
        &grant,
        &context,
        &frames,
        &pending_acks,
        &last_activity,
      ),
    )
    .await
    .expect("the read loop must not stall on a consumer that never drains");

    // The stalled stream: admission, then the typed failure from the
    // overload policy once its grace expired. The live stream is still
    // admitted afterwards.
    let mut statuses = Vec::new();
    for _ in 0..3 {
      let ack = frames_rx.recv().await.unwrap();
      assert_eq!(ack.kind, PacketKind::Ack);
      let ack = crate::packet::wire::decode_ack(&ack.body, CONTROL_CBOR_LIMITS).unwrap();
      statuses.push((ack.trace_id, ack.status));
    }
    assert_eq!(
      statuses,
      vec![
        (stalled.clone(), AckStatus::Admitted),
        (stalled, AckStatus::Failed),
        (trace(21), AckStatus::Admitted),
      ],
      "the stalled stream is overloaded and the live stream is still admitted"
    );

    let (body, terminal) = consumer.body_of(&trace(21)).await;
    assert_eq!(terminal, None, "the live stream completes cleanly");
    assert_eq!(body, live_expected, "the live body arrives byte-exact");
    assert!(
      consumer
        .bodies
        .lock()
        .unwrap()
        .iter()
        .all(|(recorded, _)| recorded != &trace(20)),
      "the stalled consumer never completed a body"
    );
  }

  /// The drain grace is per stall: a consumer that
  /// pauses briefly before every read, so that every chunk past the
  /// window finds it full and spends a grace, still receives the whole
  /// body byte-exact. A per-stream grace would terminate the stream at the
  /// second full window; here each queued chunk re-arms the grace for the
  /// next stall.
  #[tokio::test]
  async fn repeated_short_stalls_each_get_their_own_grace() {
    const PAUSE: Duration = Duration::from_millis(20);
    const CHUNKS: u64 = 6 * INCOMING_STREAM_CHUNKS as u64;

    let consumer = Arc::new(PausingConsumer {
      pause: PAUSE,
      bodies: Arc::default(),
      terminals: Arc::default(),
    });
    let context = session_for(Arc::clone(&consumer) as Arc<dyn PacketConsumer>);
    let grant = grant();
    let (frames, mut frames_rx) = test_queue(16, 1 << 20);
    let pending_acks = PendingAdmissions::new(crate::session::stream::MAX_PENDING_ADMISSIONS);
    let last_activity = Arc::new(std::sync::atomic::AtomicU64::new(1));

    let mut expected = Vec::new();
    let mut messages = Vec::new();
    messages.push(open_frame(30));
    for sequence in 0..CHUNKS {
      let bytes = sequence.to_be_bytes();
      expected.extend_from_slice(&bytes);
      messages.push(chunk_frame_with(30, sequence, &bytes));
    }
    messages.push(end_frame(30));
    let mut source = FramesSource {
      messages: messages.into(),
    };

    tokio::time::timeout(
      Duration::from_secs(10),
      read_loop(
        &mut source,
        &grant,
        &context,
        &frames,
        &pending_acks,
        &last_activity,
      ),
    )
    .await
    .expect("the read loop must not stall on a consumer that keeps draining");

    // Admission is the only acknowledgement: no stall ever reached the
    // overload policy.
    let ack = frames_rx.recv().await.unwrap();
    let ack = crate::packet::wire::decode_ack(&ack.body, CONTROL_CBOR_LIMITS).unwrap();
    assert_eq!(ack.status, AckStatus::Admitted);
    assert!(
      tokio::time::timeout(Duration::from_millis(100), frames_rx.recv())
        .await
        .is_err(),
      "no stall may surface a failed acknowledgement"
    );

    let (body, terminal) = consumer.body_of(&trace(30)).await;
    assert_eq!(terminal, None, "the body must complete, not interrupt");
    assert_eq!(body, expected, "the body must arrive byte-exact");
  }

  /// A consumer that pauses before every read by `pause`, so the reader
  /// meets a full window on every chunk past the first window and spends
  /// a grace each time. Records each body and its terminal like
  /// `DrainingConsumer`.
  #[derive(Debug)]
  struct PausingConsumer {
    pause: Duration,
    bodies: RecordedBodies,
    terminals: RecordedTerminals,
  }

  impl PausingConsumer {
    /// Waits (bounded) for the recorded body of `trace`, as
    /// `DrainingConsumer::body_of` does.
    async fn body_of(&self, trace: &TraceId) -> (Vec<u8>, Option<crate::ErrorKind>) {
      let deadline = std::time::Instant::now() + Duration::from_secs(10);
      loop {
        let terminal = self
          .terminals
          .lock()
          .unwrap()
          .iter()
          .find(|(recorded, _)| recorded == trace)
          .map(|(_, terminal)| *terminal);
        if let Some(terminal) = terminal {
          let body = self
            .bodies
            .lock()
            .unwrap()
            .iter()
            .find(|(recorded, _)| recorded == trace)
            .map(|(_, body)| body.clone())
            .unwrap_or_default();
          return (body, terminal);
        }
        assert!(
          std::time::Instant::now() < deadline,
          "the pausing consumer must finish its body"
        );
        tokio::time::sleep(Duration::from_millis(1)).await;
      }
    }
  }

  impl PacketConsumer for PausingConsumer {
    fn accept<'a>(&'a self, mut packet: IncomingStream) -> BoxFuture<'a, crate::Result<()>> {
      let pause = self.pause;
      let bodies = Arc::clone(&self.bodies);
      let terminals = Arc::clone(&self.terminals);
      Box::pin(async move {
        let trace = packet.trace_id().clone();
        let mut bytes = Vec::new();
        let mut body = packet.body();
        let terminal = loop {
          tokio::time::sleep(pause).await;
          match body.next().await {
            Some(Ok(chunk)) => bytes.extend_from_slice(&chunk),
            Some(Err(error)) => break Some(error.kind()),
            None => break None,
          }
        };
        bodies.lock().unwrap().push((trace.clone(), bytes));
        terminals.lock().unwrap().push((trace, terminal));
        Ok(())
      })
    }
  }
}

#[cfg(test)]
mod consumer_lifecycle_tests {
  use std::{
    sync::{Arc, Mutex},
    time::Duration,
  };

  use futures_util::{StreamExt as _, future::BoxFuture};

  use super::{node, test_context, trace};
  use crate::{
    ExtensionRegistry, FeatureTag, IncomingStream, ProtocolTag, TraceId,
    extension_registry::{PacketConsumer, ProtocolDefinition},
    packet::wire::{AckStatus, OpenFrame},
    protocol::{
      CONTROL_CBOR_LIMITS,
      wire::{BASE_SCHEMA_ID, PacketKind},
    },
    routing::forward::SessionIdentity,
    session::{
      inbound::{FrameSource, SessionGrant, read_loop},
      pending::PendingAdmissions,
      stream::{SessionPacketContext, test_queue},
    },
    transport::{Received, connection::Message},
  };

  const FEATURE: &str = "radiata.woooo.tech/features/data-messages";
  const PROTOCOL: &str = "example.org/protocols/test-echo";

  /// The authenticated grant of one test session: a distinct incarnation
  /// per `peer`, carrying the feature set a real handshake would negotiate
  /// for the test protocol.
  fn grant(peer: u8, incarnation: u32) -> SessionGrant {
    SessionGrant::new(
      SessionIdentity::new(
        node(peer),
        crate::SessionId::parse(&format!("session-{incarnation:021}")).unwrap(),
      ),
      vec![FeatureTag::parse(FEATURE).unwrap()],
    )
  }

  /// A consumer that waits for its level-triggered gate before finishing
  /// (the post-wire-EOF work the lifecycle budget must carry) and records
  /// every trace it accepted.
  #[derive(Debug)]
  struct GatedConsumer {
    gate: tokio::sync::watch::Receiver<bool>,
    accepted: Arc<Mutex<Vec<TraceId>>>,
  }

  impl PacketConsumer for GatedConsumer {
    fn accept<'a>(&'a self, mut packet: IncomingStream) -> BoxFuture<'a, crate::Result<()>> {
      let mut gate = self.gate.clone();
      let trace_id = packet.trace_id().clone();
      let accepted = Arc::clone(&self.accepted);
      Box::pin(async move {
        while !*gate.borrow_and_update() {
          let _ = gate.changed().await;
        }
        // Drain whatever terminal the body carries; the lifecycle budget
        // observes the accept future.
        let mut body = packet.body();
        while body.next().await.is_some() {}
        accepted.lock().unwrap().push(trace_id);
        Ok(())
      })
    }
  }

  /// Yields the queued wire messages in order, then ends the session
  /// orderly.
  struct FramesSource {
    messages: std::collections::VecDeque<Message>,
  }

  impl FrameSource for FramesSource {
    fn receive_event(&mut self) -> BoxFuture<'_, crate::Result<Option<Received>>> {
      let message = self.messages.pop_front();
      Box::pin(async move { Ok(message.map(Received::Message)) })
    }
  }

  fn open_message(seed: u32, peer: u8) -> Message {
    Message {
      schema_id: BASE_SCHEMA_ID,
      kind_id: PacketKind::Open.kind_id(),
      flags: 0,
      body: crate::packet::wire::encode_open(&OpenFrame {
        replyable: false,
        trace_id: trace(seed),
        source: node(peer),
        destination: node(1),
        protocol: ProtocolTag::parse(PROTOCOL).unwrap(),
        metadata: crate::StreamMetadata::new(),
        route: None,
      })
      .unwrap(),
    }
  }

  fn end_message(seed: u32) -> Message {
    Message {
      schema_id: BASE_SCHEMA_ID,
      kind_id: PacketKind::End.kind_id(),
      flags: 0,
      body: crate::packet::wire::encode_end(&crate::packet::wire::EndFrame {
        trace_id: trace(seed),
        reason: crate::packet::wire::EndReason::Completed,
      })
      .unwrap(),
    }
  }

  /// The node context of a session-serving runtime: the node-wide consumer
  /// budget shrunk to `budget` so the lifecycle is observable without the
  /// production-scale population.
  fn context(consumer: Arc<GatedConsumer>, budget: usize) -> Arc<SessionPacketContext> {
    let mut registry = ExtensionRegistry::new();
    registry.register_default().unwrap();
    registry
      .register_protocol(
        ProtocolDefinition::new(
          ProtocolTag::parse(PROTOCOL).unwrap(),
          FeatureTag::parse(FEATURE).unwrap(),
        ),
        consumer as Arc<dyn PacketConsumer>,
      )
      .unwrap();
    Arc::new(
      test_context(
        registry,
        Arc::new(crate::time::HostWallClock),
        Arc::new(Mutex::new(std::collections::BTreeMap::new())),
      )
      .with_live_consumer_budget(budget),
    )
  }

  /// Waits until every gated consumer of `count` finished, bounded by a
  /// wall-clock deadline.
  async fn consumers_finish(consumer: &GatedConsumer, count: usize) {
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    loop {
      if consumer.accepted.lock().unwrap().len() >= count {
        return;
      }
      assert!(
        std::time::Instant::now() < deadline,
        "the gated consumers must finish after their gate opens"
      );
      tokio::time::sleep(Duration::from_millis(1)).await;
    }
  }

  /// Regression: the wire stream's end frees the per-session
  /// table slot, but the consumer's lifecycle slot is held until the accept
  /// future finishes: the post-EOF work is legitimate and is never
  /// cancelled at the wire end. Repeated complete streams accumulate their
  /// reservations, and the budget releases each one exactly when its
  /// consumer terminates.
  #[tokio::test]
  async fn complete_wire_streams_keep_their_consumer_slots_after_eof() {
    let (gate_tx, gate_rx) = tokio::sync::watch::channel(false);
    let consumer = Arc::new(GatedConsumer {
      gate: gate_rx,
      accepted: Arc::new(Mutex::new(Vec::new())),
    });
    let context = context(Arc::clone(&consumer), 8);
    let grant = grant(2, 1);
    let (frames, _frames_rx) = test_queue(16, 1 << 20);
    let pending_acks = PendingAdmissions::new(crate::session::stream::MAX_PENDING_ADMISSIONS);
    let last_activity = Arc::new(std::sync::atomic::AtomicU64::new(1));

    // Four complete wire streams: every End frees the table entry, so the
    // per-session bound would admit a fifth, while the node budget must
    // still see the four live consumers.
    let mut messages = Vec::new();
    for seed in 1_u32..=4 {
      messages.push(open_message(seed, 2));
      messages.push(end_message(seed));
    }
    let mut source = FramesSource {
      messages: messages.into(),
    };

    tokio::time::timeout(
      Duration::from_secs(10),
      read_loop(
        &mut source,
        &grant,
        &context,
        &frames,
        &pending_acks,
        &last_activity,
      ),
    )
    .await
    .expect("the gated consumers never block the read loop");

    assert_eq!(
      context.live_consumers.in_use(),
      4,
      "every post-EOF consumer still holds its lifecycle slot"
    );

    gate_tx.send(true).unwrap();
    consumers_finish(&consumer, 4).await;
    assert_eq!(
      context.live_consumers.in_use(),
      0,
      "a finished consumer releases its lifecycle slot"
    );
  }

  /// Regression: past the node-wide budget, a new open is
  /// refused with the typed `Overloaded` backpressure, never admitted
  /// beyond the running-consumer bound, and no consumer runs for the
  /// refused stream. The slots return once the stalled consumers finish.
  #[tokio::test]
  async fn an_exhausted_consumer_budget_refuses_new_opens_with_typed_overload() {
    let (gate_tx, gate_rx) = tokio::sync::watch::channel(false);
    let consumer = Arc::new(GatedConsumer {
      gate: gate_rx,
      accepted: Arc::new(Mutex::new(Vec::new())),
    });
    let context = context(Arc::clone(&consumer), 2);
    let grant = grant(2, 1);
    let (frames, mut frames_rx) = test_queue(16, 1 << 20);
    let pending_acks = PendingAdmissions::new(crate::session::stream::MAX_PENDING_ADMISSIONS);
    let last_activity = Arc::new(std::sync::atomic::AtomicU64::new(1));

    // Two complete wire streams whose consumers stay parked past EOF; the
    // third open finds the node budget exhausted even though the per-session
    // table is empty again.
    let mut messages = Vec::new();
    for seed in 1_u32..=2 {
      messages.push(open_message(seed, 2));
      messages.push(end_message(seed));
    }
    messages.push(open_message(3, 2));
    messages.push(end_message(3));
    let mut source = FramesSource {
      messages: messages.into(),
    };

    tokio::time::timeout(
      Duration::from_secs(10),
      read_loop(
        &mut source,
        &grant,
        &context,
        &frames,
        &pending_acks,
        &last_activity,
      ),
    )
    .await
    .expect("the gated consumers never block the read loop");

    // Every outcome is on the wire: dropping the session queue's last
    // sender ends the ack stream so the statuses collect exhaustively
    // with no wait on a channel that never closes.
    drop(frames);
    let mut statuses = Vec::new();
    while let Some(frame) = frames_rx.recv().await {
      let ack = crate::packet::wire::decode_ack(&frame.body, CONTROL_CBOR_LIMITS).unwrap();
      statuses.push((ack.trace_id, ack.status));
    }
    assert_eq!(
      statuses,
      vec![
        (trace(1), AckStatus::Admitted),
        (trace(2), AckStatus::Admitted),
        (trace(3), AckStatus::Overloaded),
      ],
      "the exhausted budget is typed backpressure, not silent growth"
    );
    assert_eq!(context.live_consumers.in_use(), 2);

    gate_tx.send(true).unwrap();
    consumers_finish(&consumer, 2).await;
    assert_eq!(context.live_consumers.in_use(), 0);
  }

  /// Both cancellation and orderly teardown leave admitted consumers
  /// alive and counted against the same node-wide budget.
  #[tokio::test]
  async fn retired_sessions_keep_their_reservations_through_the_node_drain() {
    let (gate_tx, gate_rx) = tokio::sync::watch::channel(false);
    let consumer = Arc::new(GatedConsumer {
      gate: gate_rx,
      accepted: Arc::new(Mutex::new(Vec::new())),
    });
    let context = context(Arc::clone(&consumer), 8);
    let pending_acks = PendingAdmissions::new(crate::session::stream::MAX_PENDING_ADMISSIONS);
    let last_activity = Arc::new(std::sync::atomic::AtomicU64::new(1));

    // Cancel a real read loop after EOF, while its consumer is gated.
    struct ParkAfterBody(FramesSource);
    impl FrameSource for ParkAfterBody {
      fn receive_event(&mut self) -> BoxFuture<'_, crate::Result<Option<Received>>> {
        if self.0.messages.is_empty() {
          Box::pin(std::future::pending())
        } else {
          self.0.receive_event()
        }
      }
    }
    let (frames_a, _frames_a_rx) = test_queue(16, 1 << 20);
    let mut source = ParkAfterBody(FramesSource {
      messages: vec![open_message(1, 2), end_message(1)].into(),
    });
    let grant_a = grant(2, 1);
    tokio::select! {
      biased;
      _ = read_loop(&mut source, &grant_a, &context, &frames_a, &pending_acks, &last_activity) => panic!("read loop ended"),
      () = std::future::ready(()) => {}
    }
    assert!(source.0.messages.is_empty());
    assert_eq!(
      context.live_consumers.in_use(),
      1,
      "the retired session's consumer still holds its slot through the drain"
    );

    // Session B (a different peer incarnation) counts against the same
    // node-wide budget while A's consumer is still running.
    let (frames_b, _frames_b_rx) = test_queue(16, 1 << 20);
    let mut source = FramesSource {
      messages: vec![open_message(2, 3), end_message(2)].into(),
    };
    let grant_b = grant(3, 7);
    read_loop(
      &mut source,
      &grant_b,
      &context,
      &frames_b,
      &pending_acks,
      &last_activity,
    )
    .await;
    assert_eq!(
      context.live_consumers.in_use(),
      2,
      "the node budget accumulates across retired sessions"
    );
    // Both consumers are directly joinable even though neither session remains.
    let mut consumers = std::mem::take(&mut *context.consumers.lock().unwrap());
    gate_tx.send(true).unwrap();
    while let Some(result) = consumers.join_next().await {
      result.unwrap();
    }
    assert_eq!(consumer.accepted.lock().unwrap().len(), 2);
    assert_eq!(
      context.live_consumers.in_use(),
      0,
      "every reservation returns when the drained consumers finish"
    );
  }
}
