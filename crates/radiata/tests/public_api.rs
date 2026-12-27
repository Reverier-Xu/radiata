//! Workflows exercised as an external consumer of `radiata`.

use std::{collections::VecDeque, sync::Arc};

use futures_util::TryStreamExt;
use radiata::{
  BoxFuture, Error, ErrorKind, ExtensionRegistry, KemAlgorithmId, KemPublicKey, KemSecretKey,
  LabelValue, NodeBuilder, PageSpec, ProviderErrorContext, ProviderErrorKind, QualifiedTag,
  ResourceLabels, ResourceName, ResourceUri, ResourceVersion, ResourceWrite, Result, StoreEntry,
  StoreKey, StoreNamespace, StoreValue,
  adapters::memory_store,
  extension::{KemKeyPair, StoreScan},
  store_scan_stream,
};

#[tokio::test]
async fn preinstalled_defaults_allow_start_and_reusable_resource_access() -> Result<()> {
  let mut extensions = ExtensionRegistry::new();
  extensions.register_default()?;
  extensions.register_default()?;
  let node = NodeBuilder::new(memory_store())
    .extensions(extensions)
    .start()
    .await?;

  let resources = node.resources();
  let name = ResourceName::parse("example.org/resources/document")?;
  let labels = ResourceLabels::new(
    LabelValue::parse("document")?,
    ResourceUri::parse("file:///doc")?,
  );
  let write = ResourceWrite::new(name.clone(), labels);
  let committed = resources.put(write).await?.wait().await?;
  let (item, page) = tokio::join!(
    resources.get(name.clone()),
    resources.list(PageSpec::first(1)?)
  );
  assert_eq!(item?.as_ref(), Some(committed.accepted()));
  assert_eq!(page?.items(), std::slice::from_ref(committed.accepted()));

  // Rebuild the observed version before using it for a conditional delete.
  let version = committed.accepted().version();
  let expected = ResourceVersion::from_parts(
    version.timestamp(),
    version.writer().clone(),
    version.is_removal(),
    version.digest().clone(),
  );
  resources
    .delete(name.clone(), expected)
    .await?
    .wait()
    .await?;
  assert!(resources.get(name).await?.is_none());
  node.shutdown().await?;
  Ok(())
}

#[test]
fn external_kem_can_assemble_its_own_key_pair() -> Result<()> {
  let algorithm = KemAlgorithmId::parse("example.org/crypto/kem")?;
  let secret = KemSecretKey::from_bytes(algorithm.clone(), [1, 2])?;
  let public = KemPublicKey::from_bytes(algorithm, [3, 4])?;
  let pair = KemKeyPair::new(secret.clone(), public.clone())?;
  assert_eq!(pair.secret(), &secret);
  assert_eq!(pair.public(), &public);
  Ok(())
}

#[test]
fn kem_key_pair_rejects_mismatched_algorithms() -> Result<()> {
  let first = KemAlgorithmId::parse("example.org/crypto/first")?;
  let second = KemAlgorithmId::parse("example.org/crypto/second")?;
  let secret = KemSecretKey::from_bytes(first, [1, 2])?;
  let public = KemPublicKey::from_bytes(second, [3, 4])?;
  let error = KemKeyPair::new(secret, public).unwrap_err();
  assert_eq!(error.kind(), ErrorKind::InvalidInput);
  Ok(())
}

#[tokio::test]
async fn store_scan_stream_is_externally_drivable() -> Result<()> {
  #[derive(Debug)]
  struct Scan<'a>(&'a mut VecDeque<Result<StoreEntry>>);

  impl StoreScan for Scan<'_> {
    fn next<'a>(&'a mut self) -> BoxFuture<'a, Result<Option<StoreEntry>>> {
      Box::pin(async move { self.0.pop_front().transpose() })
    }
  }

  let namespace = StoreNamespace::new(QualifiedTag::parse("example.org/metadata/scan")?);
  let entry = |index: u8| {
    StoreEntry::new(
      namespace.clone(),
      StoreKey::new(Arc::from([index])),
      StoreValue::new(Arc::from([index])),
    )
  };
  let expected = [entry(1), entry(2), entry(3)];
  let mut rows = VecDeque::from(expected.clone().map(Ok));
  let mut stream = store_scan_stream(Box::new(Scan(&mut rows)));
  for item in expected {
    assert_eq!(stream.try_next().await?, Some(item));
  }
  assert!(stream.try_next().await?.is_none());

  for (error, kind) in [
    (Error::caller("scan interrupted"), ErrorKind::CallerError),
    (
      Error::provider(
        ProviderErrorKind::Internal,
        ProviderErrorContext::StorageScan,
      ),
      ErrorKind::Internal,
    ),
  ] {
    let mut rows = VecDeque::from([Ok(entry(9)), Err(error)]);
    let mut stream = store_scan_stream(Box::new(Scan(&mut rows)));
    assert_eq!(stream.try_next().await?, Some(entry(9)));
    assert_eq!(stream.try_next().await.unwrap_err().kind(), kind);
    assert!(stream.try_next().await?.is_none());
  }
  Ok(())
}
