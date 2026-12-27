//! Handshake interleave shared by local and sync-delivered revocation tests.

use std::{
  sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
  },
  time::Duration,
};

use radiata::{
  BoxFuture, Endpoint, ErrorKind, EventReceive, EventSubscription, KeyCapabilities, KeyCreateState,
  KeyDeleteState, KeyHandle, KeyOperationId, NodeBuilder, NodeConfig, NodeHandle, NodeId, PageSpec,
  PublicKey, Result, SessionChanged, Signature, TrustStatus, extension::KeyProvider,
};
use tokio::task::JoinHandle;

use crate::common::{self, MemoryStorageFactory, ScriptedKeys};

const SYNC_SCHEDULE: &str = "{*}-{*}-{*}T{*}:{*}:{*}Z";

/// Park the responder's identity-proof signature after the binding checks
/// admit the handshake. Later signatures, including the issuer's revocation
/// tombstone, must pass straight through.
#[derive(Debug)]
pub struct GatedKeys {
  inner: ScriptedKeys,
  armed: AtomicBool,
  parked: AtomicBool,
  open_tx: tokio::sync::watch::Sender<bool>,
}

impl GatedKeys {
  pub fn new(inner: ScriptedKeys) -> Arc<Self> {
    let (open_tx, _) = tokio::sync::watch::channel(false);
    Arc::new(Self {
      inner,
      armed: AtomicBool::new(false),
      parked: AtomicBool::new(false),
      open_tx,
    })
  }

  pub async fn park_dial(
    &self, member: &NodeHandle, endpoint: Endpoint, peer: NodeId,
  ) -> JoinHandle<Result<NodeId>> {
    let handle = member.clone();
    self.armed.store(true, Ordering::SeqCst);
    let dial =
      tokio::spawn(async move { handle.connect(endpoint, peer).await.unwrap().wait().await });
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while !self.is_parked() {
      assert!(
        std::time::Instant::now() < deadline,
        "the in-flight handshake never reached its identity-proof signature"
      );
      tokio::time::sleep(Duration::from_millis(10)).await;
    }
    dial
  }

  pub fn is_parked(&self) -> bool {
    self.parked.load(Ordering::SeqCst)
  }

  pub async fn release_dial(&self, dial: JoinHandle<Result<NodeId>>, peer: NodeId) {
    self.open_tx.send_replace(true);
    let authenticated = tokio::time::timeout(Duration::from_secs(10), dial)
      .await
      .expect("the released handshake must complete")
      .expect("the dial task must not panic")
      .expect("the member's own half publishes");
    assert_eq!(authenticated, peer);
  }

  async fn gate(&self) {
    if !self.armed.swap(false, Ordering::SeqCst) {
      return;
    }
    let mut open = self.open_tx.subscribe();
    self.parked.store(true, Ordering::SeqCst);
    open.wait_for(|open| *open).await.unwrap();
    self.parked.store(false, Ordering::SeqCst);
  }
}

impl KeyProvider for GatedKeys {
  fn capabilities(&self) -> KeyCapabilities {
    self.inner.capabilities()
  }

  fn create<'a>(
    &'a self, operation: &'a KeyOperationId, algorithm: radiata::SignatureAlgorithmId,
  ) -> BoxFuture<'a, Result<KeyCreateState>> {
    self.inner.create(operation, algorithm)
  }

  fn reconcile_create<'a>(
    &'a self, operation: &'a KeyOperationId,
  ) -> BoxFuture<'a, Result<KeyCreateState>> {
    self.inner.reconcile_create(operation)
  }

  fn public_key<'a>(&'a self, handle: &'a KeyHandle) -> BoxFuture<'a, Result<PublicKey>> {
    self.inner.public_key(handle)
  }

  fn sign<'a>(
    &'a self, handle: &'a KeyHandle, message: &'a [u8],
  ) -> BoxFuture<'a, Result<Signature>> {
    Box::pin(async move {
      self.gate().await;
      self.inner.sign(handle, message).await
    })
  }

  fn delete<'a>(
    &'a self, operation: &'a KeyOperationId, handle: &'a KeyHandle,
  ) -> BoxFuture<'a, Result<KeyDeleteState>> {
    self.inner.delete(operation, handle)
  }

  fn reconcile_delete<'a>(
    &'a self, operation: &'a KeyOperationId, handle: &'a KeyHandle,
  ) -> BoxFuture<'a, Result<KeyDeleteState>> {
    self.inner.reconcile_delete(operation, handle)
  }
}

pub async fn start_node(keys: Arc<dyn KeyProvider>) -> NodeHandle {
  let storage = Arc::new(MemoryStorageFactory::new(common::required_capabilities()));
  let config = NodeConfig::new()
    .with_anti_entropy_schedule(SYNC_SCHEDULE)
    .unwrap();
  NodeBuilder::new(storage)
    .keys(keys)
    .config(config)
    .start()
    .await
    .unwrap()
}

pub async fn listen(node: &NodeHandle) -> Endpoint {
  let listener = node
    .listeners()
    .create(Endpoint::parse("wss://127.0.0.1:0").unwrap())
    .await
    .unwrap()
    .wait()
    .await
    .unwrap();
  listener.endpoint().clone()
}

pub async fn local_id(node: &NodeHandle) -> NodeId {
  node.local_node().await.unwrap().node_id().clone()
}

/// The exact member binding the issuer will revoke.
pub async fn trusted_key(issuer: &NodeHandle, member: &NodeId) -> PublicKey {
  let deadline = std::time::Instant::now() + Duration::from_secs(30);
  loop {
    let page = issuer
      .trust()
      .list(PageSpec::first(64).unwrap())
      .await
      .unwrap();
    if let Some(view) = page.items().iter().find(|view| view.node_id() == member) {
      return view.public_key().clone();
    }
    assert!(
      std::time::Instant::now() < deadline,
      "member {member} must be trusted"
    );
    issuer.sync().await.unwrap();
    tokio::time::sleep(Duration::from_millis(5)).await;
  }
}

pub async fn trust_status(observer: &NodeHandle, subject: &NodeId) -> Option<TrustStatus> {
  observer
    .trust()
    .list(PageSpec::first(64).unwrap())
    .await
    .unwrap()
    .items()
    .iter()
    .find(|view| view.node_id() == subject)
    .map(|view| view.status())
}

pub async fn assert_publication_refused(
  observer: &NodeHandle, events: &mut EventSubscription<SessionChanged>, endpoint: Endpoint,
  member: NodeId,
) {
  // A fresh publication would announce a session change during this window.
  tokio::time::sleep(Duration::from_secs(2)).await;
  assert!(
    matches!(
      events.try_recv().unwrap(),
      EventReceive::Empty | EventReceive::Closed
    ),
    "no session may be published for the revoked identity"
  );

  // A fresh dial must fail specifically because of the durable revocation.
  let error = observer
    .connect(endpoint, member.clone())
    .await
    .unwrap()
    .wait()
    .await
    .unwrap_err();
  assert_eq!(error.kind(), ErrorKind::Revoked);
  assert_eq!(
    trust_status(observer, &member).await,
    Some(TrustStatus::Revoked)
  );
}
