//! Exercise the combined public-key and signature limits in a single atomic
//! join.

use std::sync::Arc;

use radiata::{
  BoxFuture, CreatedKey, CryptoRegistry, Endpoint, ExtensionRegistry, KeyCapabilities,
  KeyCreateState, KeyDeleteState, KeyHandle, KeyOperationId, NodeBuilder, NodeConfig, NodeHandle,
  PageSpec, PublicKey, Result, Signature, SignatureAlgorithmId,
  extension::{Entropy, KeyProvider, SignatureScheme},
};
use zeroize::Zeroizing;

mod common;

const WIDTH: usize = 16 * 1024;

/// Keep the scripted ML-DSA signatures verifiable under a wider test encoding.
#[derive(Debug)]
struct WideKeys {
  keys: common::ScriptedKeys,
  scheme: Arc<dyn SignatureScheme>,
  id: SignatureAlgorithmId,
}

fn padded(bytes: &[u8]) -> Vec<u8> {
  let mut out = vec![0; WIDTH];
  out[..bytes.len()].copy_from_slice(bytes);
  out
}

fn unpadded(bytes: &[u8], len: usize) -> &[u8] {
  assert_eq!(bytes.len(), WIDTH);
  let (value, padding) = bytes.split_at(len);
  assert!(padding.iter().all(|byte| *byte == 0));
  value
}

impl SignatureScheme for WideKeys {
  fn id(&self) -> &SignatureAlgorithmId {
    &self.id
  }

  fn public_key_len(&self) -> usize {
    WIDTH
  }

  fn signature_len(&self) -> usize {
    WIDTH
  }

  fn generate_secret(&self, entropy: &dyn Entropy) -> Result<Zeroizing<Vec<u8>>> {
    self.scheme.generate_secret(entropy)
  }

  fn public_key(&self, secret: &[u8]) -> Result<PublicKey> {
    self.encode_key(&self.scheme.public_key(secret)?)
  }

  fn sign(&self, secret: &[u8], message: &[u8]) -> Result<Signature> {
    self.encode_signature(&self.scheme.sign(secret, message)?)
  }

  fn verify(&self, key: &PublicKey, message: &[u8], signature: &Signature) -> Result<()> {
    let key = unpadded(key.as_bytes(), self.scheme.public_key_len());
    let signature = unpadded(signature.as_bytes(), self.scheme.signature_len());
    self.scheme.verify(
      &PublicKey::from_bytes(self.scheme.id().clone(), key)?,
      message,
      &Signature::from_bytes(self.scheme.id().clone(), signature)?,
    )
  }
}

impl WideKeys {
  fn extensions(self: &Arc<Self>) -> ExtensionRegistry {
    let mut extensions = ExtensionRegistry::new();
    extensions.register_signature_scheme(self.clone()).unwrap();
    extensions
  }

  fn encode_key(&self, key: &PublicKey) -> Result<PublicKey> {
    PublicKey::from_bytes(self.id.clone(), padded(key.as_bytes()))
  }

  fn encode_signature(&self, signature: &Signature) -> Result<Signature> {
    Signature::from_bytes(self.id.clone(), padded(signature.as_bytes()))
  }

  fn encode_created(&self, state: KeyCreateState) -> Result<KeyCreateState> {
    match state {
      KeyCreateState::Present(key) => Ok(KeyCreateState::Present(CreatedKey::new(
        key.handle().clone(),
        self.encode_key(key.public_key())?,
      ))),
      other => Ok(other),
    }
  }
}

impl KeyProvider for WideKeys {
  fn capabilities(&self) -> KeyCapabilities {
    KeyCapabilities::new()
      .signature_algorithm(self.id.clone())
      .reconciliation(true)
      .deletion(true)
  }

  fn create<'a>(
    &'a self, op: &'a KeyOperationId, algorithm: SignatureAlgorithmId,
  ) -> BoxFuture<'a, Result<KeyCreateState>> {
    assert_eq!(algorithm, self.id);
    Box::pin(
      async move { self.encode_created(self.keys.create(op, self.scheme.id().clone()).await?) },
    )
  }

  fn reconcile_create<'a>(
    &'a self, op: &'a KeyOperationId,
  ) -> BoxFuture<'a, Result<KeyCreateState>> {
    Box::pin(async move { self.encode_created(self.keys.reconcile_create(op).await?) })
  }

  fn public_key<'a>(&'a self, handle: &'a KeyHandle) -> BoxFuture<'a, Result<PublicKey>> {
    Box::pin(async move { self.encode_key(&self.keys.public_key(handle).await?) })
  }

  fn sign<'a>(
    &'a self, handle: &'a KeyHandle, message: &'a [u8],
  ) -> BoxFuture<'a, Result<Signature>> {
    Box::pin(async move { self.encode_signature(&self.keys.sign(handle, message).await?) })
  }

  fn delete<'a>(
    &'a self, op: &'a KeyOperationId, handle: &'a KeyHandle,
  ) -> BoxFuture<'a, Result<KeyDeleteState>> {
    self.keys.delete(op, handle)
  }

  fn reconcile_delete<'a>(
    &'a self, op: &'a KeyOperationId, handle: &'a KeyHandle,
  ) -> BoxFuture<'a, Result<KeyDeleteState>> {
    self.keys.reconcile_delete(op, handle)
  }
}

fn keys(seed: u64) -> Arc<WideKeys> {
  Arc::new(WideKeys {
    keys: common::ScriptedKeys::full_at(seed),
    scheme: CryptoRegistry::builtin()
      .signature_scheme(&common::ml_dsa_65())
      .unwrap(),
    id: SignatureAlgorithmId::parse("testing.example/crypto/wide").unwrap(),
  })
}

async fn start(storage: Arc<common::MemoryStorageFactory>, keys: Arc<WideKeys>) -> NodeHandle {
  NodeBuilder::new(storage)
    .config(NodeConfig::new().with_signature_algorithm(keys.id.clone()))
    .extensions(keys.extensions())
    .keys(keys)
    .start()
    .await
    .unwrap()
}

#[tokio::test]
async fn reopening_checks_the_stored_algorithm_before_accessing_the_key() {
  let storage = Arc::new(common::MemoryStorageFactory::new(
    common::required_capabilities(),
  ));
  let keys = keys(300);
  let original = start(storage.clone(), keys.clone()).await;
  let local = original.local_node().await.unwrap();
  original.shutdown().await.unwrap();
  drop(original);

  // The configured creation default is not the persisted algorithm.
  keys.keys.take_calls();
  let reopened = NodeBuilder::new(storage.clone())
    .keys(keys.clone())
    .start()
    .await;
  assert!(matches!(reopened, Err(error) if error.kind() == radiata::ErrorKind::Unsupported));

  assert!(keys.keys.take_calls().is_empty());
  let default_only = Arc::new(common::ScriptedKeys::full());
  let unsupported = NodeBuilder::new(storage.clone())
    .extensions(keys.extensions())
    .keys(default_only.clone())
    .start()
    .await;
  assert!(
    matches!(unsupported, Err(error) if error.kind() == radiata::ErrorKind::UnsupportedCapability)
  );
  assert!(default_only.take_calls().is_empty());

  // Advertising only the persisted algorithm is enough to reopen.
  let restored = NodeBuilder::new(storage)
    .extensions(keys.extensions())
    .keys(keys)
    .start()
    .await
    .unwrap();
  assert_eq!(restored.local_node().await.unwrap(), local);
  restored.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn atomic_join_with_maximum_keys_and_signatures_survives_reopen() {
  let storage = || {
    Arc::new(common::MemoryStorageFactory::new(
      common::required_capabilities(),
    ))
  };
  let issuer = start(storage(), keys(100)).await;
  let joiner_storage = storage();
  let joiner_keys = keys(200);
  let joiner = start(joiner_storage.clone(), joiner_keys.clone()).await;
  let peer = issuer.local_node().await.unwrap();
  let local = joiner.local_node().await.unwrap();
  assert_eq!(peer.public_key().as_bytes().len(), WIDTH);
  assert_eq!(local.public_key().as_bytes().len(), WIDTH);

  let issued = issuer
    .credentials()
    .rotate()
    .await
    .unwrap()
    .wait()
    .await
    .unwrap();
  let listener = issuer
    .listeners()
    .create(Endpoint::parse("wss://127.0.0.1:0").unwrap())
    .await
    .unwrap()
    .wait()
    .await
    .unwrap();
  let merged = joiner
    .merge(listener.endpoint().clone(), issued.into_credential())
    .await
    .unwrap()
    .wait()
    .await
    .unwrap();
  assert_eq!(merged.node(), local.node_id());
  assert_eq!(merged.peer(), peer.node_id());
  joiner.shutdown().await.unwrap();

  let reopened = start(joiner_storage, joiner_keys).await;
  assert_eq!(reopened.local_node().await.unwrap(), local);
  let trust = reopened
    .trust()
    .list(PageSpec::first(2).unwrap())
    .await
    .unwrap();
  assert!(trust.items().iter().any(
    |binding| binding.node_id() == peer.node_id() && binding.public_key() == peer.public_key()
  ));
  let connected = reopened
    .connect(listener.endpoint().clone(), peer.node_id().clone())
    .await
    .unwrap()
    .wait()
    .await
    .unwrap();
  assert_eq!(&connected, peer.node_id());
  reopened.shutdown().await.unwrap();
  issuer.shutdown().await.unwrap();
}
