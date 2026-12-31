//! Capture structured events, independently of the host's log formatter.

use std::{
  collections::BTreeMap,
  sync::{Arc, Mutex, OnceLock},
  time::Duration,
};

use futures_util::{StreamExt, stream};
use radiata::{
  FeatureTag, IncomingStream, NodeBuilder, NodeConfig, NodeHandle, PacketConsumer,
  ProtocolDefinition, ProtocolTag, QualifiedTag, RoutingPolicy, StreamMetadata, StreamPolicy,
  StreamTarget,
};
use tokio::sync::{mpsc, oneshot};
use tracing::{
  Event, Subscriber,
  field::{Field, Visit},
};
use tracing_subscriber::{EnvFilter, Layer, layer::Context, prelude::*, reload};

mod common;

use common::links::Links;

#[derive(Default)]
struct Fields(BTreeMap<String, String>);

impl Visit for Fields {
  fn record_str(&mut self, field: &Field, value: &str) {
    self.0.insert(field.name().into(), value.into());
  }
  fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
    self.record_str(field, &format!("{value:?}"));
  }
}

#[derive(Clone, Default)]
struct Capture(
  Arc<Mutex<Vec<Fields>>>,
  Arc<OnceLock<(NodeHandle, radiata::RouteHandle)>>,
);

impl<S: Subscriber> Layer<S> for Capture {
  fn on_event(&self, event: &Event<'_>, _: Context<'_, S>) {
    if event.metadata().target() == "radiata::route" {
      let mut fields = Fields::default();
      event.record(&mut fields);
      // Snapshot the public byte count *inside* the callback: a late
      // failure can freeze that value while a slow subscriber is running.
      if let Some((source, route)) = self.1.get()
        && fields
          .0
          .get("trace_id")
          .is_some_and(|id| id == route.trace_id().as_str())
        && fields.0.get("entry").is_some_and(|entry| entry == "Chunk")
        && fields.0["role"] == "source"
      {
        let bytes = source.routes().get(route).unwrap().bytes_forwarded();
        fields
          .0
          .insert("count_at_callback".into(), bytes.to_string());
      }
      fields
        .0
        .insert("level".into(), event.metadata().level().to_string());
      self.0.lock().unwrap().push(fields);
    }
  }
}

#[derive(Debug)]
struct Sink(mpsc::UnboundedSender<(String, Vec<u8>, bool)>);

impl PacketConsumer for Sink {
  fn accept<'a>(
    &'a self, mut packet: IncomingStream,
  ) -> radiata::BoxFuture<'a, radiata::Result<()>> {
    Box::pin(async move {
      let trace = packet.trace_id().to_string();
      let mut bytes = Vec::new();
      let mut body = packet.body();
      while let Some(chunk) = body.next().await {
        match chunk {
          Ok(chunk) => bytes.extend_from_slice(&chunk),
          Err(error) => {
            assert_eq!(error.kind(), radiata::ErrorKind::StreamInterrupted);
            self.0.send((trace, bytes, false)).unwrap();
            return Ok(());
          }
        }
      }
      self.0.send((trace, bytes, true)).unwrap();
      Ok(())
    })
  }
}

fn protocol() -> ProtocolTag {
  ProtocolTag::parse("example.org/protocols/inspect").unwrap()
}

fn rejected_protocol() -> ProtocolTag {
  ProtocolTag::parse("example.org/protocols/source-only").unwrap()
}

async fn node(seed: u64, sink: Arc<Sink>, source: bool) -> NodeHandle {
  let mut registry = radiata::ExtensionRegistry::new();
  if source {
    registry
      .register_protocol(
        ProtocolDefinition::new(
          rejected_protocol(),
          FeatureTag::parse("radiata.woooo.tech/features/session-core").unwrap(),
        ),
        sink.clone(),
      )
      .unwrap();
  }
  registry
    .register_protocol(
      ProtocolDefinition::new(
        protocol(),
        FeatureTag::parse("radiata.woooo.tech/features/session-core").unwrap(),
      ),
      sink,
    )
    .unwrap();
  NodeBuilder::new(Arc::new(common::MemoryStorageFactory::new(
    common::required_capabilities(),
  )))
  .keys(Arc::new(common::ScriptedKeys::full_at(seed)))
  .config(NodeConfig::new().with_connection_degree(1))
  .extensions(registry)
  .start()
  .await
  .unwrap()
}

fn decode(hex: &str) -> Vec<u8> {
  assert_eq!(hex.len() % 2, 0);
  (0..hex.len())
    .step_by(2)
    .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
    .collect()
}

#[tokio::test]
async fn route_events_follow_each_real_slice_without_exposing_data_below_trace() {
  let capture = Capture::default();
  let (filter, level) = reload::Layer::new(EnvFilter::new("radiata::route=info"));
  let subscriber = tracing_subscriber::registry()
    .with(filter)
    .with(capture.clone());
  let _guard = tracing::subscriber::set_default(subscriber);
  let (tx, mut received) = mpsc::unbounded_channel();
  let sink = Arc::new(Sink(tx));
  let relay = node(3_810_000, sink.clone(), false).await;
  let source = node(3_820_000, sink.clone(), true).await;
  let destination = node(3_830_000, sink, false).await;
  let listener = relay
    .listeners()
    .create(radiata::Endpoint::parse("wss://127.0.0.1:0").unwrap())
    .await
    .unwrap()
    .wait()
    .await
    .unwrap();
  let source_links = Links::default();
  let destination_links = Links::default();
  for (member, links) in [(&source, &source_links), (&destination, &destination_links)] {
    common::merge_with_retry(member, &relay, links.via(listener.endpoint()).await).await;
  }
  let a = source.local_node().await.unwrap().node_id().clone();
  let b = relay.local_node().await.unwrap().node_id().clone();
  let c = destination.local_node().await.unwrap().node_id().clone();
  let mut bytes = b"password=synthetic\0\xff".to_vec();
  bytes.extend((0..=255).cycle().take(65_536));
  let metadata = StreamMetadata::new()
    .insert(
      QualifiedTag::parse("example.org/headers/token").unwrap(),
      Arc::from(&b"fake\0\xff"[..]),
    )
    .unwrap();
  let refused = source
    .open_stream(
      StreamTarget::Exact(b.clone()),
      rejected_protocol(),
      StreamPolicy::new(RoutingPolicy::DIRECT, 8).unwrap(),
      metadata.clone(),
    )
    .unwrap();
  let refused_trace = refused.trace_id().to_string();
  let error = refused.send_sync(stream::empty()).await.unwrap_err();
  assert_eq!(error.kind(), radiata::ErrorKind::Unsupported);
  assert!(
    capture
      .0
      .lock()
      .unwrap()
      .iter()
      .any(|row| row.0.get("trace_id") == Some(&refused_trace)
        && row.0["stage"] == "terminal"
        && row.0["node"] == a.as_str()
        && row.0["result"] == "failed"
        && row.0["error"] == "Unsupported"
        && row.0["bytes"] == "0")
  );
  for (verbosity, local, interrupt) in [
    ("info", false, false),
    ("debug", false, false),
    ("trace", false, false),
    ("trace", true, false),
    ("trace", false, true),
  ] {
    level
      .reload(EnvFilter::new(format!("radiata::route={verbosity}")))
      .unwrap();
    let target = if local {
      StreamTarget::Exact(a.clone())
    } else {
      // Only the merge anchor listens; there is no direct source-to-sink leg.
      StreamTarget::Exact(c.clone())
    };
    let packet = source
      .open_stream(
        target,
        protocol(),
        StreamPolicy::new(RoutingPolicy::DIRECT, 8).unwrap(),
        metadata.clone(),
      )
      .unwrap();
    let trace = packet.trace_id().to_string();
    let (finish, gate) = oneshot::channel();
    let body =
      stream::iter([Ok(Arc::<[u8]>::from(bytes.clone()))]).chain(stream::once(async move {
        gate.await.unwrap();
        if interrupt {
          Err(radiata::Error::caller("synthetic interruption"))
        } else {
          Ok(Arc::from([]))
        }
      }));
    if verbosity == "debug" {
      let handle = packet.send_async(body).unwrap();
      assert_eq!(handle.trace_id().as_str(), trace);
    } else {
      packet.send_sync(body).await.unwrap();
    }
    let matches = |row: &&Fields| row.0.get("trace_id") == Some(&trace);
    if verbosity == "trace" {
      tokio::time::timeout(Duration::from_secs(5), async {
        while !capture
          .0
          .lock()
          .unwrap()
          .iter()
          .filter(matches)
          .any(|row| row.0.contains_key("data_hex"))
        {
          tokio::task::yield_now().await;
        }
      })
      .await
      .expect("a slice must be visible before EOF");
    }
    finish.send(()).unwrap();
    let result = tokio::time::timeout(Duration::from_secs(10), received.recv())
      .await
      .unwrap()
      .unwrap();
    assert_eq!(result, (trace.clone(), bytes.clone(), !interrupt));
    let events = capture.0.lock().unwrap();
    let rows: Vec<_> = events.iter().filter(matches).map(|row| &row.0).collect();
    let terminal = rows
      .iter()
      .find(|row| row["stage"] == "terminal" && row["node"] == a.as_str())
      .expect("source terminal");
    assert_eq!(terminal["bytes"], bytes.len().to_string());
    assert_eq!(
      terminal["result"],
      if interrupt { "failed" } else { "queued" }
    );
    if interrupt {
      assert!(terminal.contains_key("error"));
    }
    assert!(rows.iter().any(|row| row["stage"] == "admission"));
    if !local {
      assert!(rows.iter().any(|row| row["stage"] == "selected"
        && row["node"] == b.as_str()
        && row["next_hop"] == c.as_str()));
      assert!(rows.iter().any(|row| row["stage"] == "terminal"
        && row["node"] == c.as_str()
        && row["bytes"] == terminal["bytes"]));
    }
    if verbosity != "trace" {
      assert!(rows.iter().all(|row| !row.contains_key("data_hex")
        && !row.contains_key("metadata")
        && !row.contains_key("entry")));
      continue;
    }
    let legs = if local {
      vec![(&a, "local")]
    } else {
      vec![(&a, "out"), (&b, "in"), (&b, "out"), (&c, "in")]
    };
    for (node, direction) in legs {
      let entries: Vec<_> = rows
        .iter()
        .filter(|row| {
          row["level"] == "TRACE" && row["node"] == node.as_str() && row["direction"] == direction
        })
        .collect();
      let chunks: Vec<_> = entries
        .iter()
        .filter(|row| row["entry"] == "Chunk")
        .collect();
      assert_eq!(chunks.len(), 3);
      let mut restored = Vec::new();
      for (i, chunk) in chunks.iter().enumerate() {
        assert_eq!(chunk["sequence"], i.to_string());
        assert_eq!(chunk["attempt"], chunks[0]["attempt"]);
        assert_eq!(
          chunk["stage"],
          match (node == &b, direction) {
            (true, "in") => "received",
            (true, "out") => "forwarded",
            _ => "queued",
          }
        );
        let slice = decode(&chunk["data_hex"]);
        assert_eq!(chunk["length"], slice.len().to_string());
        restored.extend(slice);
      }
      assert_eq!(restored, bytes);
      let open = entries.iter().find(|row| row["entry"] == "Open").unwrap();
      assert_eq!(open["metadata"], "example.org/headers/token=66616b6500ff");
      assert_eq!(open["source"], a.as_str());
      assert_eq!(
        open["destination"],
        if local { a.as_str() } else { c.as_str() }
      );
      assert_eq!(open["protocol"], protocol().as_str());
      assert_eq!(open["routed"], (!local).to_string());
      if !local {
        let holder = if node == &a || (node == &b && direction == "in") {
          &a
        } else {
          &b
        };
        assert_eq!(open["current"], holder.as_str());
        assert!(open.contains_key("remaining_hops"));
      }
      let end = entries.iter().find(|row| row["entry"] == "End").unwrap();
      assert_eq!(
        end["reason"],
        if interrupt {
          "Interrupted"
        } else {
          "Completed"
        }
      );
    }
    let acks: Vec<_> = rows
      .iter()
      .filter(|row| row.get("entry").is_some_and(|e| e == "Ack"))
      .collect();
    assert_eq!(acks.len(), if local { 1 } else { 4 });
    assert!(acks.iter().all(|row| row["status"] == "Admitted"
      && row["admitted_at_millis"] == acks[0]["admitted_at_millis"]));
  }
  // Cut the destination's link while the producer is still open, so the
  // destination loses the session without receiving a stream End.
  let prefix = b"confirmed prefix\0\xff";
  let route = source
    .open_stream(
      StreamTarget::Exact(c.clone()),
      protocol(),
      StreamPolicy::new(RoutingPolicy::DIRECT, 8).unwrap(),
      metadata,
    )
    .unwrap()
    .send_async(stream::iter([Ok(Arc::<[u8]>::from(&prefix[..]))]).chain(stream::pending()))
    .unwrap();
  let trace = route.trace_id().to_string();
  assert!(capture.1.set((source.clone(), route)).is_ok());
  let at_destination = |row: &&Fields| {
    row.0.get("trace_id") == Some(&trace)
      && row.0.get("node").is_some_and(|node| node == c.as_str())
  };
  tokio::time::timeout(Duration::from_secs(10), async {
    while !capture
      .0
      .lock()
      .unwrap()
      .iter()
      .filter(at_destination)
      .any(|row| {
        row.0.get("entry").is_some_and(|kind| kind == "Chunk") && row.0["stage"] == "queued"
      })
    {
      tokio::task::yield_now().await;
    }
  })
  .await
  .expect("destination queued the prefix before the cut");
  assert!(destination_links.cut(listener.endpoint()).await > 0);
  let result = tokio::time::timeout(Duration::from_secs(10), received.recv())
    .await
    .unwrap()
    .unwrap();
  assert_eq!(result, (trace.clone(), prefix.to_vec(), false));
  {
    let events = capture.0.lock().unwrap();
    assert!(
      events
        .iter()
        .any(|row| row.0.get("count_at_callback") == Some(&prefix.len().to_string()))
    );
    let rows = events.iter().filter(at_destination).map(|row| &row.0);
    assert!(
      !rows
        .clone()
        .any(|row| row.get("entry").is_some_and(|kind| kind == "End"))
    );
    let mut terminals = rows.filter(|row| row["stage"] == "terminal");
    let failure = terminals
      .next()
      .expect("session retirement must report the interrupted stream");
    assert_eq!(failure["phase"], "session");
    assert_eq!(failure["peer"], b.as_str());
    assert_eq!(failure["result"], "failed");
    assert_eq!(failure["error"], "StreamInterrupted");
    assert_eq!(failure["bytes"], prefix.len().to_string());
    assert!(terminals.next().is_none());
  }
  for node in [source, destination, relay] {
    node.shutdown().await.unwrap();
  }
}
