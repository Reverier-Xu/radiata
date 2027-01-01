//! Caller-registered transport over a builtin scheme name: integration
//! lane.
//!
//! Proves there is no transport privilege: one in-memory hub medium
//! implements [`radiata::TransportProvider`] and registers under the
//! builtin `wss` scheme name through [`radiata::ExtensionRegistry::
//! register_transport`] on every node. The registration lands before the
//! registry's default path runs, so it occupies the name and the builtin
//! WSS transport never installs; the `wss://` selector is then served end
//! to end by the caller's implementation (an in-memory bus no built-in
//! transport could ever reach), and two real nodes complete a full secure
//! merge addressed by the builtin URL form. The control case proves the
//! opposite direction: with no competing registration, the same flow over
//! `tls://` is carried by the built-in transport.

use std::sync::Arc;

use radiata::{Endpoint, MergeCredential, NodeBuilder, NodeHandle};

mod common;
#[path = "common/transport_hub.rs"]
mod transport_hub;

use common::{MemoryStorageFactory, ScriptedKeys};
use transport_hub::Hub;

/// Runs the receiver-rotates, joiner-merges flow against `endpoint` and
/// returns the two node identifiers: the joiner's own and the merged
/// receiver's.
async fn merge_over(
  receiver: &NodeHandle, joiner: &NodeHandle, endpoint: Endpoint,
) -> (radiata::NodeId, radiata::NodeId) {
  let listener = receiver
    .listeners()
    .create(endpoint.clone())
    .await
    .unwrap()
    .wait()
    .await
    .unwrap();
  // The only dial target the caller needs is the listener's result.
  let dial = listener.endpoint().clone();
  assert_eq!(dial.selector(), endpoint.selector());

  let issued = receiver
    .credentials()
    .rotate()
    .await
    .unwrap()
    .wait()
    .await
    .unwrap();
  let secret = issued.credential().expose_secret().to_owned();

  let merge = joiner
    .merge(dial, MergeCredential::parse(&secret).unwrap())
    .await
    .unwrap()
    .wait()
    .await
    .unwrap();
  (
    joiner.local_node().await.unwrap().node_id().clone(),
    merge.peer().clone(),
  )
}

/// A caller registration under a builtin scheme name serves the
/// builtin selector end to end: both nodes claim `wss` before start, the
/// default path skips the builtin transport, and a full secure merge
/// over the builtin `wss://` address form completes through the caller's
/// implementation. The hub has no sockets, so the built-in WSS transport
/// could not have carried any part of the session: the dial and the
/// listen both resolved to the caller's transport, with no specialization
/// in either direction.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn caller_registration_serves_the_builtin_scheme_over_the_caller_medium() {
  // The builtin URL form routes by canonical endpoint text, including host and
  // port.
  let resolved = Endpoint::parse("wss://resolved-node:9443").unwrap();
  let hub = Hub::new("wss", Some(resolved.clone()), |endpoint| {
    Ok(endpoint.as_str())
  });
  let receiver = hub.start_node(30_000).await;
  let joiner = hub.start_node(40_000).await;

  let endpoint = Endpoint::parse("wss://override-hub:443").unwrap();
  let (joiner_id, receiver_id) = merge_over(&receiver, &joiner, endpoint).await;

  // The published member descriptor and the listener result must both
  // name the actual address, not a splice of the alias and bound port.
  let descriptor = receiver
    .members()
    .get(receiver_id.clone())
    .await
    .unwrap()
    .unwrap();
  assert_eq!(descriptor.endpoints(), std::slice::from_ref(&resolved));
  // The joiner adopted the receiver's identity view over the override.
  let receiver_local = receiver.local_node().await.unwrap();
  assert_eq!(receiver_local.node_id(), &receiver_id);
  assert_ne!(joiner_id, receiver_id);

  receiver.shutdown().await.unwrap();
  joiner.shutdown().await.unwrap();
}

/// The control direction: with no competing registration, the same flow
/// over the built-in `tls://` form is carried by the built-in TLS
/// transport.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn builtins_serve_their_selectors_when_not_overridden() {
  common::init_tracing();
  let receiver = NodeBuilder::new(Arc::new(MemoryStorageFactory::new(
    common::required_capabilities(),
  )))
  .keys(Arc::new(ScriptedKeys::full_at(50_000)))
  .start()
  .await
  .unwrap();
  let joiner = NodeBuilder::new(Arc::new(MemoryStorageFactory::new(
    common::required_capabilities(),
  )))
  .keys(Arc::new(ScriptedKeys::full_at(60_000)))
  .start()
  .await
  .unwrap();

  let endpoint = Endpoint::parse("tls://127.0.0.1:0").unwrap();
  let (joiner_id, receiver_id) = merge_over(&receiver, &joiner, endpoint).await;

  let receiver_local = receiver.local_node().await.unwrap();
  assert_eq!(receiver_local.node_id(), &receiver_id);
  assert_ne!(joiner_id, receiver_id);

  receiver.shutdown().await.unwrap();
  joiner.shutdown().await.unwrap();
}
