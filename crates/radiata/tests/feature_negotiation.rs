//! Differing feature surfaces across one negotiation.
//!
//! An external consumer drives two nodes through the public facade: one
//! offers the full feature surface with the extension feature, the other
//! the narrower surface without it. Both initiator roles must negotiate
//! the identical signed intersection, packets and core metadata must stay
//! interoperable across the pair, incompatible required features must be
//! refused without a weaker retry, and the pair-scoped selection must
//! disappear with the session.

use std::{sync::Arc, time::Duration};

use radiata::{
  Endpoint, ErrorKind, FeatureDefinition, FeatureTag, NodeBuilder, NodeConfig, NodeHandle,
  PageSpec, ProtocolDefinition, ProtocolTag, ResourceLabels, ResourceName, ResourceUri,
  ResourceWrite, Result, StreamMetadata, StreamPolicy, StreamTarget, extension::KeyProvider,
};

mod common;

use common::{MemoryStorageFactory, ScriptedKeys};

const SYNC_SCHEDULE: &str = "{*}-{*}-{*}T{*}:{*}:{*}Z";
const EXTENSION_FEATURE: &str = "testing.example/features/extension";
const UNOFFERED_FEATURE: &str = "testing.example/features/unoffered";
const ECHO_PROTOCOL: &str = "example.org/protocols/mixed-echo";
const ECHO_OWNING_FEATURE: &str = "radiata.woooo.tech/features/data-messages";

struct Node {
  handle: NodeHandle,
  endpoint: Option<Endpoint>,
  id: Option<radiata::NodeId>,
  collector: Arc<Collector>,
}

/// Counts fully drained echo packets and records their ordered bodies.
#[derive(Debug, Default)]
struct Collector {
  packets: std::sync::Mutex<Vec<(String, Vec<u8>)>>,
}

impl radiata::PacketConsumer for Collector {
  fn accept<'a>(
    &'a self, mut packet: radiata::IncomingStream,
  ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<()>> + Send + 'a>> {
    Box::pin(async move {
      let mut body = Vec::new();
      let mut chunks = packet.body();
      while let Some(chunk) = std::future::poll_fn(|cx| chunks.as_mut().poll_next(cx))
        .await
        .transpose()?
      {
        body.extend_from_slice(&chunk);
      }
      self
        .packets
        .lock()
        .unwrap()
        .push((packet.trace_id().to_string(), body));
      Ok(())
    })
  }
}

/// A small opaque body for the echo packet.
fn echo_body(
  chunks: &[&'static [u8]],
) -> impl futures_core::Stream<Item = Result<Arc<[u8]>>> + Send + 'static {
  let items: Vec<Result<Arc<[u8]>>> = chunks
    .iter()
    .map(|chunk| Ok(Arc::from(*chunk) as Arc<[u8]>))
    .collect();
  futures_util::stream::iter(items)
}

/// Full-surface nodes register the extension feature; narrow-surface
/// nodes offer the narrower surface without it. Both register the echo
/// protocol so the pair can exchange packets.
async fn start_node(seed: u64, full_surface: bool) -> Node {
  let keys: Arc<dyn KeyProvider> = Arc::new(ScriptedKeys::full_at(2_400_000 + seed * 1_000));
  let factory: Arc<dyn radiata::extension::StorageFactory> =
    Arc::new(MemoryStorageFactory::new(common::required_capabilities()));
  let collector = Arc::new(Collector::default());
  let mut extensions = radiata::ExtensionRegistry::new();
  if full_surface {
    extensions
      .register_feature(FeatureDefinition::new(
        FeatureTag::parse(EXTENSION_FEATURE).unwrap(),
        radiata::Digest::from_bytes([0xC1; 32]),
      ))
      .unwrap();
  }
  extensions
    .register_protocol(
      ProtocolDefinition::new(
        ProtocolTag::parse(ECHO_PROTOCOL).unwrap(),
        FeatureTag::parse(ECHO_OWNING_FEATURE).unwrap(),
      ),
      Arc::clone(&collector) as Arc<dyn radiata::PacketConsumer>,
    )
    .unwrap();
  let config = NodeConfig::new()
    .with_anti_entropy_schedule(SYNC_SCHEDULE)
    .unwrap();
  let handle = NodeBuilder::new(factory)
    .keys(keys)
    .config(config)
    .extensions(extensions)
    .start()
    .await
    .unwrap();
  Node {
    handle,
    endpoint: None,
    id: None,
    collector,
  }
}

/// A node that additionally requires `feature`: its own offer carries the
/// requirement, so a peer without the feature must refuse the session.
async fn start_node_requiring(seed: u64, feature: &str) -> Node {
  let keys: Arc<dyn KeyProvider> = Arc::new(ScriptedKeys::full_at(2_400_000 + seed * 1_000));
  let factory: Arc<dyn radiata::extension::StorageFactory> =
    Arc::new(MemoryStorageFactory::new(common::required_capabilities()));
  let mut extensions = radiata::ExtensionRegistry::new();
  let feature = FeatureTag::parse(feature).unwrap();
  extensions
    .register_feature(FeatureDefinition::new(
      feature.clone(),
      radiata::Digest::from_bytes([0xC2; 32]),
    ))
    .unwrap();
  let config = NodeConfig::new().require_feature(feature).unwrap();
  let handle = NodeBuilder::new(factory)
    .keys(keys)
    .config(config)
    .extensions(extensions)
    .start()
    .await
    .unwrap();
  Node {
    handle,
    endpoint: None,
    id: None,
    collector: Arc::new(Collector::default()),
  }
}

impl Node {
  async fn listen(&mut self) {
    let listener = self
      .handle
      .listeners()
      .create(Endpoint::parse("wss://127.0.0.1:0").unwrap())
      .await
      .unwrap()
      .wait()
      .await
      .unwrap();
    self.endpoint = Some(listener.endpoint().clone());
  }

  fn endpoint(&self) -> &Endpoint {
    self.endpoint.as_ref().unwrap()
  }

  fn id(&self) -> &radiata::NodeId {
    self.id.as_ref().unwrap()
  }
}

/// Establishes the differing-surface pair: `issuer` runs the listener and
/// the credential issuer; `member` joins as the initiator. Returns the
/// member's node id.
async fn join_differing_pair(issuer: &mut Node, member: &mut Node) -> radiata::NodeId {
  issuer.id = Some(issuer.handle.local_node().await.unwrap().node_id().clone());
  issuer.listen().await;
  let issued = issuer
    .handle
    .credentials()
    .rotate()
    .await
    .unwrap()
    .wait()
    .await
    .unwrap();
  let secret = issued.credential().expose_secret().to_owned();
  let deadline = std::time::Instant::now() + Duration::from_secs(60);
  let mut attempts = 0_u32;
  loop {
    attempts += 1;
    let joined = match member
      .handle
      .join(
        issuer.endpoint().clone(),
        radiata::MergeCredential::parse(&secret).unwrap(),
      )
      .await
    {
      Ok(task) => task.wait().await,
      Err(error) => Err(error),
    };
    match joined {
      Ok(view) => {
        member.id = Some(view.node().clone());
        break;
      }
      Err(_) if std::time::Instant::now() < deadline => {
        tokio::time::sleep(Duration::from_millis(
          200u64.saturating_mul(1 << attempts.min(3)),
        ))
        .await;
      }
      Err(error) => panic!("pair join failed persistently: {error:?}"),
    }
  }
  member.listen().await;
  member.id().clone()
}

/// Joins a third, silent member and keeps one live session to BOTH
/// sides of the differing-surface pair (see the retirement phase in
/// `narrow_initiator_interops_with_full_responder` for why the torn
/// pair must never fully isolate). Returns the bystander node with its
/// id resolved.
async fn join_bystander(issuer: &Node, member: &Node) -> Node {
  let mut bystander = start_node(3, false).await;
  bystander.listen().await;
  let issued = issuer
    .handle
    .credentials()
    .issue()
    .await
    .unwrap()
    .wait()
    .await
    .unwrap();
  bystander
    .handle
    .join(
      issuer.endpoint().clone(),
      radiata::MergeCredential::parse(issued.credential().expose_secret()).unwrap(),
    )
    .await
    .unwrap()
    .wait()
    .await
    .unwrap();
  bystander.id = Some(
    bystander
      .handle
      .local_node()
      .await
      .unwrap()
      .node_id()
      .clone(),
  );

  // The credential-free reconnect is key-trust only: both sides must
  // have converged each other's trusted binding through the anti-entropy
  // ticks before the member admits the bystander, so retry until then.
  let deadline = std::time::Instant::now() + PROBE_TIMEOUT;
  loop {
    let connected = match bystander
      .handle
      .connect(member.endpoint().clone(), member.id().clone())
      .await
    {
      Ok(task) => task.wait().await,
      Err(error) => Err(error),
    };
    match connected {
      Ok(_) => break,
      Err(_) if std::time::Instant::now() < deadline => {
        tokio::time::sleep(POLL).await;
      }
      Err(error) => panic!("the bystander reconnect was never admitted: {error:?}"),
    }
  }
  bystander
}

/// Bounded retry pacing shared by every probe below.
const POLL: Duration = Duration::from_millis(100);
const PROBE_TIMEOUT: Duration = Duration::from_secs(30);

/// Both sides must expose the identical pair-scoped selection: same
/// features, same definition digests, same canonical order.
async fn assert_identical_pair_scoped_selection(issuer: &Node, member: &Node) {
  let deadline = std::time::Instant::now() + PROBE_TIMEOUT;
  let issuer_features = loop {
    if let Ok(page) = issuer
      .handle
      .sessions()
      .list(PageSpec::first(8).unwrap())
      .await
      && let Some(session) = page
        .items()
        .iter()
        .find(|s| Some(s.peer()) == member.id.as_ref())
      && !session.selected_features().is_empty()
    {
      break session.selected_features().to_vec();
    }
    assert!(
      std::time::Instant::now() < deadline,
      "never observed the issuer session view with the mixed pair"
    );
    tokio::time::sleep(POLL).await;
  };
  let member_page = member
    .handle
    .sessions()
    .list(PageSpec::first(8).unwrap())
    .await
    .unwrap();
  let member_session = member_page
    .items()
    .iter()
    .find(|s| s.peer() == issuer.id.as_ref().unwrap())
    .expect("the member session view with the mixed pair");
  assert_eq!(
    member_session.selected_features(),
    issuer_features,
    "both binaries must expose the identical pair-scoped selection"
  );
  assert_eq!(
    issuer_features
      .iter()
      .map(|view| view.feature().as_str())
      .collect::<Vec<_>>(),
    [
      "radiata.woooo.tech/features/auth-signature-session",
      "radiata.woooo.tech/features/data-messages",
      "radiata.woooo.tech/features/direct-request",
      "radiata.woooo.tech/features/link-state",
      "radiata.woooo.tech/features/return-stream",
      "radiata.woooo.tech/features/routed-delivery",
      "radiata.woooo.tech/features/session-core",
    ],
    "only the shared built-ins, in canonical order"
  );
}

/// Trust and member metadata converge across the mixed pair.
async fn assert_metadata_interop(issuer: &Node, member: &Node) {
  for node in [issuer, member] {
    tokio::time::timeout(PROBE_TIMEOUT, async {
      loop {
        if let Ok(page) = node.handle.trust().list(PageSpec::first(8).unwrap()).await
          && page.items().len() >= 2
        {
          break;
        }
        tokio::time::sleep(POLL).await;
      }
    })
    .await
    .expect("never converged trust on both sides of the mixed pair");
  }
  // The member's member view resolves the issuer's descriptor.
  let deadline = std::time::Instant::now() + PROBE_TIMEOUT;
  loop {
    match member.handle.members().get(issuer.id().clone()).await {
      Ok(Some(view)) => {
        assert_eq!(view.node_id(), issuer.id());
        break;
      }
      _ => {
        assert!(
          std::time::Instant::now() < deadline,
          "the issuer descriptor never converged to the member"
        );
        tokio::time::sleep(POLL).await;
      }
    }
  }
}

/// Ordered packet delivery in both directions across the mixed pair.
async fn assert_packet_interop(issuer: &Node, member: &Node) {
  let protocol = ProtocolTag::parse(ECHO_PROTOCOL).unwrap();
  let policy = StreamPolicy::new(radiata::RoutingPolicy::DIRECT, 8).unwrap();

  // Prior initiator direction: member sends, issuer consumes.
  let packet = member
    .handle
    .open_stream(
      StreamTarget::Exact(issuer.id().clone()),
      protocol.clone(),
      policy.clone(),
      StreamMetadata::new(),
    )
    .unwrap();
  let ack = packet.send_sync(echo_body(&[b"or", b"der"])).await.unwrap();
  assert_eq!(ack.destination(), issuer.id());
  let deadline = std::time::Instant::now() + PROBE_TIMEOUT;
  loop {
    if issuer
      .collector
      .packets
      .lock()
      .unwrap()
      .iter()
      .any(|(_, body)| body == b"order")
    {
      break;
    }
    assert!(
      std::time::Instant::now() < deadline,
      "ordered body never reached the issuer across the mixed pair"
    );
    tokio::time::sleep(POLL).await;
  }

  // Current responder direction: issuer sends, member consumes.
  let packet = issuer
    .handle
    .open_stream(
      StreamTarget::Exact(member.id().clone()),
      protocol,
      policy,
      StreamMetadata::new(),
    )
    .unwrap();
  packet.send_sync(echo_body(&[b"pa", b"ck"])).await.unwrap();
  let deadline = std::time::Instant::now() + PROBE_TIMEOUT;
  loop {
    if member
      .collector
      .packets
      .lock()
      .unwrap()
      .iter()
      .any(|(_, body)| body == b"pack")
    {
      break;
    }
    assert!(
      std::time::Instant::now() < deadline,
      "ordered body never reached the member across the mixed pair"
    );
    tokio::time::sleep(POLL).await;
  }
}

/// A narrower-surface initiator and the full-surface responder negotiate
/// the identical intersection, exchange packets and metadata, and the
/// session-scoped selection is replaced and retired with the session.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn narrow_initiator_interops_with_full_responder() {
  let mut issuer = start_node(1, true).await;
  let mut member = start_node(2, false).await;
  let member_id = join_differing_pair(&mut issuer, &mut member).await;

  assert_identical_pair_scoped_selection(&issuer, &member).await;
  assert_metadata_interop(&issuer, &member).await;

  // Core-metadata interop: a resource written through the narrow-surface
  // node's facade converges to the full-surface node by ordinary repair.
  let name = ResourceName::parse("radiata.woooo.tech/resources/mixed-e2e").unwrap();
  member
    .handle
    .resources()
    .put(ResourceWrite::new(
      name.clone(),
      ResourceLabels::new(
        radiata::LabelValue::parse("document").unwrap(),
        ResourceUri::parse("file:///tmp/mixed-e2e").unwrap(),
      ),
    ))
    .await
    .unwrap();
  let deadline = std::time::Instant::now() + PROBE_TIMEOUT;
  loop {
    match issuer.handle.resources().get(name.clone()).await {
      Ok(Some(_)) => break,
      _ => {
        assert!(
          std::time::Instant::now() < deadline,
          "resource metadata never converged across the pair"
        );
        tokio::time::sleep(POLL).await;
      }
    }
  }

  assert_packet_interop(&issuer, &member).await;

  // A third, silent member holding one live session to BOTH sides keeps
  // the retirement phase below deterministic: tearing the pair's only
  // session fully isolates both nodes, and the recovery plane's
  // any-one-route contract re-dials an isolated node's whole member
  // table within one recovery tick: the healed session would reappear
  // before the retirement poll observes the teardown and race every
  // assertion after it. With one authenticated path alive on each side,
  // neither node is ever fully isolated, recovery quiesces, and the
  // torn pair stays torn.
  let bystander = join_bystander(&issuer, &member).await;

  // Replacement: the credential-free member reconnect re-establishes the
  // session with the identical selection.
  let first_selection = {
    let page = issuer
      .handle
      .sessions()
      .list(PageSpec::first(8).unwrap())
      .await
      .unwrap();
    page
      .items()
      .iter()
      .find(|s| s.peer() == &member_id)
      .unwrap()
      .selected_features()
      .to_vec()
  };
  member
    .handle
    .connect(issuer.endpoint().clone(), issuer.id().clone())
    .await
    .unwrap()
    .wait()
    .await
    .unwrap();
  let deadline = std::time::Instant::now() + PROBE_TIMEOUT;
  loop {
    let replaced = match issuer
      .handle
      .sessions()
      .list(PageSpec::first(8).unwrap())
      .await
    {
      Ok(page) => match page.items().iter().find(|s| s.peer() == &member_id) {
        Some(session) => {
          session.selected_features() == first_selection.as_slice() && session.generation() >= 1
        }
        None => false,
      },
      Err(_) => false,
    };
    if replaced {
      break;
    }
    assert!(
      std::time::Instant::now() < deadline,
      "the replaced session never reappeared with the identical mixed selection"
    );
    tokio::time::sleep(POLL).await;
  }

  // Retirement: the pair-scoped selection disappears with the session and
  // never authorizes dispatch without a session (no node-wide claim).
  let collected_before_retirement = member.collector.packets.lock().unwrap().len();
  member
    .handle
    .disconnect(issuer.id().clone())
    .await
    .unwrap()
    .wait()
    .await
    .unwrap();
  let deadline = std::time::Instant::now() + PROBE_TIMEOUT;
  loop {
    let retired = match issuer
      .handle
      .sessions()
      .list(PageSpec::first(8).unwrap())
      .await
    {
      Ok(page) => page.items().iter().all(|s| s.peer() != &member_id),
      Err(_) => false,
    };
    if retired {
      break;
    }
    assert!(
      std::time::Instant::now() < deadline,
      "the retired session never disappeared from the issuer"
    );
    tokio::time::sleep(POLL).await;
  }
  // Retirement: the pair-scoped selection disappears with the session
  // and never authorizes dispatch by itself (no node-wide claim). The
  // built-in default route policy still reaches the member through the
  // issuer's live bystander session: explicit relay, never a
  // resurrection of the retired pair session, which stays gone from the
  // session page while the packet arrives.
  let protocol = ProtocolTag::parse(ECHO_PROTOCOL).unwrap();
  let policy = StreamPolicy::new(radiata::RoutingPolicy::DIRECT, 8).unwrap();
  let packet = issuer
    .handle
    .open_stream(
      StreamTarget::Exact(member_id.clone()),
      protocol,
      policy,
      StreamMetadata::new(),
    )
    .unwrap();
  let ack = packet.send_sync(echo_body(&[])).await.unwrap();
  assert_eq!(ack.destination(), &member_id);
  let deadline = std::time::Instant::now() + PROBE_TIMEOUT;
  loop {
    let delivered = member.collector.packets.lock().unwrap().len() > collected_before_retirement;
    if delivered {
      break;
    }
    assert!(
      std::time::Instant::now() < deadline,
      "the relayed dispatch never reached the member"
    );
    tokio::time::sleep(POLL).await;
  }
  // The relayed arrival never rebuilt the retired pair session.
  let page = issuer
    .handle
    .sessions()
    .list(PageSpec::first(8).unwrap())
    .await
    .unwrap();
  assert!(
    page.items().iter().all(|s| s.peer() != &member_id),
    "a relayed dispatch must never resurrect the retired pair session"
  );

  member.handle.shutdown().await.unwrap();
  bystander.handle.shutdown().await.unwrap();
  issuer.handle.shutdown().await.unwrap();
}

/// A full-surface initiator and a narrower-surface responder reach the
/// identical intersection in the opposite role with packet and trust
/// interoperability.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn full_initiator_interops_with_narrow_responder() {
  let mut issuer = start_node(3, false).await;
  let mut member = start_node(4, true).await;
  let member_id = join_differing_pair(&mut issuer, &mut member).await;

  assert_identical_pair_scoped_selection(&issuer, &member).await;
  assert_metadata_interop(&issuer, &member).await;
  assert_packet_interop(&issuer, &member).await;

  // The issuer (narrow surface) still resolves the member's paged view.
  // The member's post-listen descriptor (now carrying its endpoint)
  // converges to the issuer through the anti-entropy ticks, so the
  // observation is poll-bounded like every other probe: a loaded runner
  // can lag the push by a few ticks.
  let deadline = std::time::Instant::now() + PROBE_TIMEOUT;
  loop {
    let page = issuer
      .handle
      .members()
      .list(PageSpec::first(8).unwrap())
      .await
      .unwrap();
    if page.items().iter().any(|m| m.node_id() == &member_id) {
      break;
    }
    assert!(
      std::time::Instant::now() < deadline,
      "the narrow responder pages the full member"
    );
    tokio::time::sleep(POLL).await;
  }

  member.handle.shutdown().await.unwrap();
  issuer.handle.shutdown().await.unwrap();
}

async fn assert_join_refused(mut issuer: Node, joiner: Node) {
  issuer.listen().await;
  let issued = issuer
    .handle
    .credentials()
    .rotate()
    .await
    .unwrap()
    .wait()
    .await
    .unwrap();
  let error = tokio::time::timeout(PROBE_TIMEOUT, async {
    joiner
      .handle
      .join(
        issuer.endpoint().clone(),
        radiata::MergeCredential::parse(issued.credential().expose_secret()).unwrap(),
      )
      .await
      .unwrap()
      .wait()
      .await
  })
  .await
  .expect("incompatible join did not terminate")
  .unwrap_err();
  assert_eq!(error.kind(), ErrorKind::AuthenticationFailed);
  for (role, node) in [("issuer", &issuer), ("joiner", &joiner)] {
    let page = node
      .handle
      .sessions()
      .list(PageSpec::first(8).unwrap())
      .await
      .unwrap();
    assert!(page.items().is_empty(), "{role} retained a refused session");
  }
  joiner.handle.shutdown().await.unwrap();
  issuer.handle.shutdown().await.unwrap();
}

/// Neither side may retry a weaker offer or retain a session when the
/// other side lacks a required feature.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn incompatible_required_features_are_refused_in_both_roles() {
  let issuer = start_node(5, false).await;
  let joiner = start_node_requiring(6, EXTENSION_FEATURE).await;
  assert_join_refused(issuer, joiner).await;

  let issuer = start_node_requiring(7, UNOFFERED_FEATURE).await;
  let joiner = start_node(8, false).await;
  assert_join_refused(issuer, joiner).await;
}
