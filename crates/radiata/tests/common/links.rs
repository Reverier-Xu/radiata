//! A loopback cable per directed dial target. It forwards bytes, not
//! Radiata frames: the real TCP, TLS or WSS handshake and both session
//! drivers still run. Cutting a cable drops both sockets for every live
//! stream on it. It does not prevent new dials or change membership.

use std::{collections::BTreeMap, net::SocketAddr};

use futures_util::{StreamExt as _, stream::FuturesUnordered};
use radiata::{Endpoint, NodeHandle, NodeId, PageSpec, SessionView};
use tokio::{
  io::copy_bidirectional,
  net::{TcpListener, TcpStream},
  sync::{Mutex, mpsc, oneshot},
};

/// These fixtures have at most 64 participants. Never mistake a partial
/// page for a missing peer.
pub async fn session_to(node: &NodeHandle, peer: &NodeId) -> Option<SessionView> {
  let sessions = node
    .sessions()
    .list(PageSpec::first(128).unwrap())
    .await
    .unwrap();
  assert!(sessions.next().is_none());
  sessions
    .items()
    .iter()
    .find(|view| view.peer() == peer)
    .cloned()
}

/// A successful local handshake does not wait for remote session publication.
/// Observe the actual peer before starting a measurement, without retrying
/// either connection establishment or any operation in the measured window.
pub async fn published_session(
  node: &NodeHandle, peer: &NodeId, previous: Option<&radiata::SessionId>,
) -> SessionView {
  use std::time::Duration;
  tokio::time::timeout(Duration::from_secs(10), async {
    loop {
      if let Some(view) = session_to(node, peer).await
        && Some(view.id()) != previous
      {
        return view;
      }
      tokio::time::sleep(Duration::from_millis(20)).await;
    }
  })
  .await
  .unwrap_or_else(|_| panic!("no new session to {peer} after {previous:?}"))
}

/// Withdraw the sole dial target before cutting the live link.
pub async fn stop_listening(node: &NodeHandle) {
  let listeners = node.listeners();
  let page = PageSpec::first(2).unwrap();
  let bound = listeners.list(page.clone()).await.unwrap();
  assert_eq!(bound.items().len(), 1);
  listeners
    .delete(bound.items()[0].id().clone())
    .await
    .unwrap()
    .wait()
    .await
    .unwrap();
  assert!(listeners.list(page).await.unwrap().items().is_empty());
}

#[derive(Debug, Default)]
pub struct Links(Mutex<BTreeMap<Endpoint, Cable>>);

#[derive(Debug)]
struct Cable {
  address: Endpoint,
  cut: mpsc::Sender<oneshot::Sender<usize>>,
}

impl Links {
  /// Use the returned address for a join or connect from this node.
  pub async fn via(&self, target: &Endpoint) -> Endpoint {
    let mut links = self.0.lock().await;
    if let Some(link) = links.get(target) {
      return link.address.clone();
    }
    let (scheme, address) = target.as_str().split_once("://").unwrap();
    let destination: SocketAddr = address.parse().unwrap();
    assert!(destination.ip().is_loopback());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address =
      Endpoint::parse(&format!("{scheme}://{}", listener.local_addr().unwrap())).unwrap();
    let (cut, mut cuts) = mpsc::channel::<oneshot::Sender<usize>>(1);
    tokio::spawn(async move {
      let mut streams = FuturesUnordered::new();
      loop {
        tokio::select! {
          biased;
          Some(_) = streams.next(), if !streams.is_empty() => {}
          request = cuts.recv() => {
            let Some(done) = request else { break };
            let count = streams.len();
            streams.clear();
            let _ = done.send(count);
          }
          accepted = listener.accept() => {
            let (mut incoming, _) = accepted.unwrap();
            if let Ok(mut outgoing) = TcpStream::connect(destination).await {
              incoming.set_nodelay(true).unwrap();
              outgoing.set_nodelay(true).unwrap();
              streams.push(async move { copy_bidirectional(&mut incoming, &mut outgoing).await });
            }
          }
        }
      }
    });
    links.insert(
      target.clone(),
      Cable {
        address: address.clone(),
        cut,
      },
    );
    address
  }

  /// Return the actual number of forwarded streams dropped. The test
  /// must independently observe the intended session or topology change.
  pub async fn cut(&self, target: &Endpoint) -> usize {
    let Some(cut) = self.0.lock().await.get(target).map(|link| link.cut.clone()) else {
      return 0;
    };
    let (done, result) = oneshot::channel();
    cut.send(done).await.unwrap();
    result.await.unwrap()
  }
}
