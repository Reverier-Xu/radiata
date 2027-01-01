//! Transport-provider integration lane.
//!
//! Exercises the public transport extension surface exactly as a caller
//! would: one in-memory hub medium implements [`radiata::TransportProvider`]
//! (a `tokio::io::DuplexStream` satisfying [`radiata::TransportStream`]
//! plus a listener implementing [`radiata::ProviderListener`]), registers under
//! a caller-owned scheme name, and two real nodes complete a full secure
//! merge across it, addressed by the canonical custom form
//! `<name>://<opaque>`. No built-in transport participates.

use radiata::{Endpoint, MergeCredential};

mod common;
#[path = "common/transport_hub.rs"]
mod transport_hub;

use transport_hub::Hub;

const HUB_SCHEME: &str = "hub";

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn transport_provider_carries_a_full_secure_merge() {
  let hub = Hub::new(HUB_SCHEME, None, |endpoint| {
    endpoint
      .opaque()
      .ok_or_else(|| radiata::Error::caller("hub endpoint without opaque address"))
  });
  let receiver = hub.start_node(10_000).await;
  let joiner = hub.start_node(20_000).await;

  let endpoint = Endpoint::parse(&format!("{HUB_SCHEME}://receiver")).unwrap();
  let listener = receiver
    .listeners()
    .create(endpoint.clone())
    .await
    .unwrap()
    .wait()
    .await
    .unwrap();
  assert_eq!(listener.endpoint(), &endpoint);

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
    .merge(endpoint, MergeCredential::parse(&secret).unwrap())
    .await
    .unwrap()
    .wait()
    .await
    .unwrap();

  // Both sides observe the adopted binding through their local views.
  let joiner_local = joiner.local_node().await.unwrap();
  assert_eq!(joiner_local.node_id(), merge.node());
  let receiver_local = receiver.local_node().await.unwrap();
  assert_eq!(receiver_local.node_id(), merge.peer());

  receiver.shutdown().await.unwrap();
  joiner.shutdown().await.unwrap();
}
