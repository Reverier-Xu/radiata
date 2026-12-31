//! radiata-cluster-node: a customer-style service over the radiata
//! library. Each instance exposes an HTTP resource getter/setter, joins
//! a sparse cluster through a bootstrap peer, and reports observation
//! counters, without touching any radiata internals. Joining is
//! operator-driven (POST /join): issuing a credential never rotates
//! the generation, so concurrent self-joins share it.

mod http;
mod http_client;

use std::{net::SocketAddr, path::PathBuf, sync::Arc, time::Duration};

use radiata::{NodeBuilder, ProtocolDefinition, ProtocolTag};
use serde_json::json;

/// The first-match load balancer: selects the first matching candidate
/// the bounded candidate page presents. Core independently validates the
/// returned ID against the authoritative descriptor store, so a stale
/// page can never route outside the trusted member set.
#[derive(Debug)]
struct FirstMatch;

impl radiata::LoadBalancingPolicy for FirstMatch {
  fn select<'a>(
    &'a self, selector: &'a radiata::Selector, candidates: &'a dyn radiata::CandidateNodeReader,
  ) -> radiata::BoxFuture<'a, radiata::Result<radiata::NodeId>> {
    Box::pin(async move {
      let page = candidates.next_matching_nodes(selector, None, 8).await?;
      page
        .items()
        .first()
        .map(|view| view.node_id().clone())
        .ok_or_else(|| radiata::Error::caller("no member matches the selector"))
    })
  }
}

/// Counts one stream at clean EOF, never on admission or an interrupted body.
/// The probe discards the bytes and sends no application receipt.
#[derive(Debug, Default)]
struct ProbeConsumer {
  streams_consumed: std::sync::atomic::AtomicUsize,
}

impl ProbeConsumer {
  fn register(extensions: &mut radiata::ExtensionRegistry) -> radiata::Result<Arc<Self>> {
    let probe = Arc::new(Self::default());
    extensions.register_protocol(
      ProtocolDefinition::new(
        ProtocolTag::parse(http::PROBE_PROTOCOL)?,
        radiata::FeatureTag::SESSION_CORE,
      ),
      probe.clone(),
    )?;
    Ok(probe)
  }
}

impl radiata::PacketConsumer for ProbeConsumer {
  fn accept<'a>(
    &'a self, mut packet: radiata::IncomingStream,
  ) -> radiata::BoxFuture<'a, radiata::Result<()>> {
    use futures_util::StreamExt as _;
    Box::pin(async move {
      let mut body = packet.body();
      while let Some(chunk) = body.next().await {
        let _ = chunk?;
      }
      self
        .streams_consumed
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
      Ok(())
    })
  }
}

struct Config {
  listen: String,
  http_listen: String,
  data: PathBuf,
}

fn env_or(key: &str, default: &str) -> String {
  std::env::var(key).unwrap_or_else(|_| default.to_owned())
}

fn load_config() -> Config {
  Config {
    // wss:// for firewalls, tcp:// for closed intranets
    listen: env_or("LISTEN", "tls://127.0.0.1:9443"),
    http_listen: env_or("HTTP_LISTEN", "0.0.0.0:8080"),
    data: PathBuf::from(env_or("DATA", "/data")),
  }
}

#[tokio::main]
async fn main() {
  tracing_subscriber::fmt()
    .with_env_filter(
      tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
    )
    .init();
  let config = load_config();

  let storage = radiata::adapters::redb_store(config.data.join("store.redb"));

  // The probe consumer must be registered before the node starts:
  // ExtensionRegistry is frozen at build time by design.
  let mut extensions = radiata::ExtensionRegistry::new();
  let probe = ProbeConsumer::register(&mut extensions).expect("register probe protocol");
  extensions
    .register_load_balancer(
      radiata::QualifiedTag::parse(http::FIRST_MATCH_BALANCER).unwrap(),
      Arc::new(FirstMatch),
    )
    .expect("register load balancer");
  // The built-in next-hop policy is installed by the builder's default
  // pass with the node's learned topology; the config's route policy tag
  // selects it for label-selected sends.

  let mut policy = radiata::NodeConfig::new();
  if let Ok(schedule) = std::env::var("DEGREE_SCHEDULE") {
    policy = policy
      .with_degree_schedule(&schedule)
      .expect("DEGREE_SCHEDULE");
  }
  let node = NodeBuilder::new(storage)
    .config(
      policy
        .with_session_liveness(
          Duration::from_secs(30),
          "{*}-{*}-{*}T{*}:{*}:{0,5,10,15,20,25,30,35,40,45,50,55}Z",
          Duration::from_secs(15),
        )
        .expect("liveness policy")
        .with_route_policy(radiata::QualifiedTag::parse(radiata::DefaultNextHop::TAG).unwrap()),
    )
    .extensions(extensions)
    .start()
    .await
    .expect("radiata node start");
  node
    .listeners()
    .create(radiata::Endpoint::parse(&config.listen).expect("LISTEN endpoint"))
    .await
    .expect("listen")
    .wait()
    .await
    .expect("listen");
  let node_id = node
    .local_node()
    .await
    .expect("local node")
    .node_id()
    .clone();
  tracing::info!(node = %node_id.as_str(), "radiata node up");

  let state = Arc::new(http::AppState {
    node,
    node_id,
    probe,
    started: std::time::Instant::now(),
  });

  let app = http::router(Arc::clone(&state));
  let addr: SocketAddr = config.http_listen.parse().expect("HTTP_LISTEN");
  let listener = tokio::net::TcpListener::bind(addr)
    .await
    .expect("http bind");
  tracing::info!(%addr, "http api up");
  axum::serve(listener, app)
    .with_graceful_shutdown(async {
      let _ = tokio::signal::ctrl_c().await;
      let _ = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .expect("sigterm handler")
        .recv()
        .await;
      tracing::info!("shutting down");
    })
    .await
    .expect("http serve");
  state.node.shutdown().await.ok();
  let _ = json!({}); // serde_json stays referenced from this crate root too
}
