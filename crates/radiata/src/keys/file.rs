//! The durable file-backed ML-DSA-65 key store behind
//! [`crate::adapters::file_key_store`].
//!
//! All access is serialized by an advisory lock on a permanent file in
//! the custody directory. All processes sharing the path must follow the
//! same `.custody.lock` protocol on a filesystem supporting file locks;
//! never remove or replace that file while a store is in use.
//!
//! One directory holds two artifact kinds per operation id: the key
//! file `<handle-hex>.key` (the raw 32-byte ML-DSA-65 seed) and the intent
//! marker `<handle-hex>.intent` (a content-fixed journal entry naming
//! the in-flight operation). The crash discipline, in one sentence: a
//! create is restartable exactly while durable evidence proves no
//! secret ever reached custody (no key file, or an empty one); a key
//! file holding a full seed always wins, and every reader proves the
//! durability of the bytes it observed by fsyncing them before
//! reporting; a partially written key file fails closed as
//! [`KeyCreateState::Unknown`] and is never overwritten.
//!
//! Ordering guarantees per operation:
//!
//! - create: the `mint` intent marker (fsync + directory barrier) before the
//!   key file; the key file is created exclusive with its final permissions and
//!   fsynced; the marker is removed only after the key file's own barrier. The
//!   lock covers inspection, recovery, exclusive create and cleanup, so an
//!   empty file can never be mistaken for a live writer's seed.
//! - delete: the `delete` intent marker before removal, key file removal,
//!   marker removal, each step separated by fsync + directory barrier, so
//!   `reconcile_delete` classifies from evidence alone.
//!
//! The seed material is zeroized after every load.

use std::{
  fmt,
  fs::{self, File, TryLockError},
  io,
  io::Read as _,
  path::{Path, PathBuf},
  time::Duration,
};

use tokio::time::sleep;
use zeroize::Zeroizing;

use super::{
  SECRET_LEN, created_key, custody_corrupt, fresh_secret, handle_for, io_error,
  operation_from_handle, public_key, sign, signature_scheme, validate_delete_pair,
};
use crate::{
  BoxFuture, KeyCapabilities, KeyCreateState, KeyDeleteState, KeyHandle, KeyOperationId,
  ProviderErrorContext, PublicKey, Result, Signature, SignatureAlgorithmId, hex,
  provider::KeyProvider,
};

/// Suffix of the durable key artifact: the raw 32-byte ML-DSA-65 seed.
const KEY_SUFFIX: &str = ".key";
/// Suffix of the intent marker, the content-fixed journal entry whose
/// presence names one in-flight or interrupted operation.
const INTENT_SUFFIX: &str = ".intent";
/// The create marker, written durably before any key material exists.
const INTENT_MINT: &str = "radiata/key-intent/v1 mint\n";
/// The delete marker, written durably before the key file is removed.
const INTENT_DELETE: &str = "radiata/key-intent/v1 delete\n";

/// The durable key store rooted at one caller-chosen directory. The
/// directory is created lazily on the first mutating operation; each
/// key and intent is named by the hex encoding of its handle bytes.
#[derive(Debug)]
pub(crate) struct FileKeyStore {
  root: PathBuf,
}

impl FileKeyStore {
  pub(crate) fn new(root: PathBuf) -> Self {
    Self { root }
  }

  fn key_path(&self, handle: &KeyHandle) -> PathBuf {
    self.artifact_path(handle, KEY_SUFFIX)
  }

  fn intent_path(&self, handle: &KeyHandle) -> PathBuf {
    self.artifact_path(handle, INTENT_SUFFIX)
  }

  /// Artifact names are the lowercase-hex encoding of the handle bytes:
  /// one canonical name per handle, independent of any filesystem
  /// encoding rules.
  fn artifact_path(&self, handle: &KeyHandle, suffix: &str) -> PathBuf {
    let name = hex::encode(handle.expose_provider_handle());
    self.root.join(name + suffix)
  }

  /// Never unlink this file: waiters must always contend on the same inode,
  /// even while the key and intent are removed and recreated. Only the OS
  /// grants ownership. A cancelled waiter leaves no blocking work behind.
  async fn lock(&self, context: ProviderErrorContext) -> Result<File> {
    let lock = File::options()
      .read(true)
      .write(true)
      .create(true)
      .truncate(false)
      .open(self.root.join(".custody.lock"))
      .map_err(|error| io_error(&error, context))?;
    loop {
      match lock.try_lock() {
        Ok(()) => return Ok(lock),
        Err(TryLockError::WouldBlock) => sleep(Duration::from_millis(2)).await,
        Err(TryLockError::Error(error)) => return Err(io_error(&error, context)),
      }
    }
  }

  async fn writer_lock(&self, context: ProviderErrorContext) -> Result<File> {
    fs::create_dir_all(&self.root).map_err(|error| io_error(&error, context))?;
    self.lock(context).await
  }

  /// A missing directory proves absence without creating it on a read.
  /// Failure to open the lock itself is never evidence about a seed.
  async fn reader_lock(&self, context: ProviderErrorContext) -> Result<Option<File>> {
    if !self
      .root
      .try_exists()
      .map_err(|error| io_error(&error, context))?
    {
      return Ok(None);
    }
    self.lock(context).await.map(Some)
  }

  /// The directory-entry barrier: after a create or removal the
  /// directory itself is fsynced so the entry change is as durable as
  /// the file contents. Unix can open a directory through std and fsync
  /// it; on platforms where std cannot, the barrier degrades to a
  /// no-op and the resulting window is documented on
  /// [`crate::adapters::file_key_store`].
  fn barrier(&self, context: ProviderErrorContext) -> Result<()> {
    #[cfg(unix)]
    {
      let dir = File::open(&self.root).map_err(|error| io_error(&error, context))?;
      dir.sync_all().map_err(|error| io_error(&error, context))
    }
    #[cfg(not(unix))]
    {
      let _ = context;
      Ok(())
    }
  }

  /// Durability proof for observed key bytes: whatever wrote them may
  /// have died before its own fsync, so the reader fsyncs the file (and
  /// then the directory entry) before reporting the key as present.
  /// The handle is opened read+write because Windows FlushFileBuffers
  /// refuses a read-only handle with Access Denied; the bytes are never
  /// modified, and the call proves durability only.
  fn seal(&self, key_path: &Path, context: ProviderErrorContext) -> Result<()> {
    let file = fs::OpenOptions::new()
      .read(true)
      .write(true)
      .open(key_path)
      .map_err(|error| io_error(&error, context))?;
    file.sync_all().map_err(|error| io_error(&error, context))?;
    self.barrier(context)
  }

  /// Reads one key artifact. `Missing` and `Empty` prove nothing was
  /// ever stored under the handle; any other non-full length is a torn
  /// artifact (fail closed). A pre-existing file whose permissions are
  /// wider than 0600 is tightened before its bytes are read (unix): a
  /// mode defect must surface as custody hygiene, not as silent
  /// exposure.
  fn load_artifact(&self, path: &Path, context: ProviderErrorContext) -> Result<LoadedArtifact> {
    let metadata = match fs::metadata(path) {
      Ok(metadata) => metadata,
      Err(error) if error.kind() == io::ErrorKind::NotFound => {
        return Ok(LoadedArtifact::Missing);
      }
      Err(error) => return Err(io_error(&error, context)),
    };
    let length = usize::try_from(metadata.len()).unwrap_or(usize::MAX);
    if length == 0 {
      return Ok(LoadedArtifact::Empty);
    }
    if length != SECRET_LEN {
      return Ok(LoadedArtifact::Torn);
    }
    #[cfg(unix)]
    {
      use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
      if metadata.mode() & 0o777 != 0o600 {
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))
          .map_err(|error| io_error(&error, context))?;
      }
    }
    let mut file = File::open(path).map_err(|error| io_error(&error, context))?;
    let mut secret = Zeroizing::new([0_u8; SECRET_LEN]);
    file
      .read_exact(secret.as_mut())
      .map_err(|error| io_error(&error, context))?;
    Ok(LoadedArtifact::Complete(secret))
  }

  fn artifact_exists(&self, path: &Path, context: ProviderErrorContext) -> Result<bool> {
    match fs::metadata(path) {
      Ok(_) => Ok(true),
      Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
      Err(error) => Err(io_error(&error, context)),
    }
  }

  /// Reads the intent marker: `None` when absent, and
  /// [`IntentMarker::Mint`] for any content it cannot parse: an
  /// intent this store cannot classify must behave like the most
  /// conservative reading, an in-flight create.
  fn read_intent(
    &self, path: &Path, context: ProviderErrorContext,
  ) -> Result<Option<IntentMarker>> {
    let bytes = match fs::read(path) {
      Ok(bytes) => bytes,
      Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
      Err(error) => return Err(io_error(&error, context)),
    };
    Ok(Some(IntentMarker::from_bytes(&bytes)))
  }

  /// Writes one intent marker durably: fsync of the marker, then the
  /// directory barrier, before the operation may advance.
  fn write_intent(&self, path: &Path, marker: &str, context: ProviderErrorContext) -> Result<()> {
    use std::io::Write as _;
    let mut file = fs::OpenOptions::new()
      .write(true)
      .create(true)
      .truncate(true)
      .open(path)
      .map_err(|error| io_error(&error, context))?;
    file
      .write_all(marker.as_bytes())
      .and_then(|()| file.sync_all())
      .map_err(|error| io_error(&error, context))?;
    self.barrier(context)
  }

  /// Removes an optional artifact, returning whether it existed.
  fn discard_artifact(&self, path: &Path, context: ProviderErrorContext) -> Result<bool> {
    match fs::remove_file(path) {
      Ok(()) => Ok(true),
      Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
      Err(error) => Err(io_error(&error, context)),
    }
  }

  /// Resolves one observed complete seed into the reported state: seals
  /// its durability, performs the marker hygiene a finished create owes
  /// (a surviving `mint` marker named this create; a `delete` marker
  /// belongs to an interrupted delete and is never touched), and builds the
  /// created key.
  fn seal_and_create(
    &self, handle: &KeyHandle, key_path: &Path, secret: &[u8; SECRET_LEN],
    algorithm: &SignatureAlgorithmId, context: ProviderErrorContext,
  ) -> Result<KeyCreateState> {
    self.seal(key_path, context)?;
    let intent_path = self.intent_path(handle);
    if self
      .read_intent(&intent_path, context)?
      .is_some_and(|marker| matches!(marker, IntentMarker::Mint))
      && self.discard_artifact(&intent_path, context)?
    {
      self.barrier(context)?;
    }
    Ok(KeyCreateState::Present(created_key(
      handle, algorithm, secret,
    )?))
  }

  /// Loads the signing seed behind one handle. Strict validation first:
  /// only handles this provider issues (the UTF-8 bytes of a
  /// well-formed operation id) are ever looked up; anything else cannot
  /// be in this custody and fails as an input error. A missing or torn
  /// artifact fails closed; no key state is ever fabricated.
  async fn load_secret(
    &self, handle: &KeyHandle, context: ProviderErrorContext,
  ) -> Result<Zeroizing<[u8; SECRET_LEN]>> {
    operation_from_handle(handle)?;
    let _lock = self
      .reader_lock(context)
      .await?
      .ok_or_else(|| custody_corrupt(context))?;
    match self.load_artifact(&self.key_path(handle), context)? {
      LoadedArtifact::Complete(secret) => Ok(secret),
      LoadedArtifact::Missing | LoadedArtifact::Empty | LoadedArtifact::Torn => {
        Err(custody_corrupt(context))
      }
    }
  }
}

/// The outcome of reading one key artifact. The payload is never
/// rendered: debug output names the variant only.
enum LoadedArtifact {
  /// No artifact under the handle: provably nothing stored.
  Missing,
  /// A zero-length artifact: a creator died between creating the file
  /// and filling it, so provably no secret ever landed.
  Empty,
  /// The artifact holds exactly one parseable seed.
  Complete(Zeroizing<[u8; SECRET_LEN]>),
  /// A partially written artifact: never provable, never overwritten.
  Torn,
}

impl fmt::Debug for LoadedArtifact {
  fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
    let name = match self {
      Self::Missing => "Missing",
      Self::Empty => "Empty",
      Self::Complete(_) => "Complete(..)",
      Self::Torn => "Torn",
    };
    formatter.write_str(name)
  }
}

/// The operation named by one intent marker. Any content that is not an
/// exact known marker parses as [`IntentMarker::Mint`]: an intent this
/// store cannot classify must behave like the most conservative
/// reading, an in-flight create.
enum IntentMarker {
  Mint,
  Delete,
}

impl IntentMarker {
  fn from_bytes(bytes: &[u8]) -> Self {
    if bytes == INTENT_DELETE.as_bytes() {
      Self::Delete
    } else {
      Self::Mint
    }
  }
}

/// Opens one key artifact exclusively, with its final 0600 permissions
/// from the first byte on unix. Platforms without the unix open mode
/// rely on their volume defaults; the key store never chmods after the
/// fact, so this adapter introduces no permission window of its own.
fn open_exclusive(path: &Path) -> io::Result<File> {
  #[cfg(unix)]
  {
    use std::os::unix::fs::OpenOptionsExt as _;
    fs::OpenOptions::new()
      .write(true)
      .create_new(true)
      .mode(0o600)
      .open(path)
  }
  #[cfg(not(unix))]
  fs::OpenOptions::new()
    .write(true)
    .create_new(true)
    .open(path)
}

impl KeyProvider for FileKeyStore {
  fn capabilities(&self) -> KeyCapabilities {
    KeyCapabilities::new()
      .signature_algorithm(SignatureAlgorithmId::ml_dsa_65())
      .reconciliation(true)
      .deletion(true)
  }

  fn create<'a>(
    &'a self, operation: &'a KeyOperationId, algorithm: SignatureAlgorithmId,
  ) -> BoxFuture<'a, Result<KeyCreateState>> {
    Box::pin(async move {
      signature_scheme(&algorithm)?;
      let context = ProviderErrorContext::KeyCreate;
      let handle = handle_for(operation)?;
      let _lock = self.writer_lock(context).await?;
      let key_path = self.key_path(&handle);
      match self.load_artifact(&key_path, context)? {
        LoadedArtifact::Complete(secret) => {
          self.seal_and_create(&handle, &key_path, &secret, &algorithm, context)
        }
        LoadedArtifact::Torn => Ok(KeyCreateState::Unknown),
        state @ (LoadedArtifact::Missing | LoadedArtifact::Empty) => {
          use std::io::Write as _;
          if matches!(state, LoadedArtifact::Empty) {
            self.discard_artifact(&key_path, context)?;
            self.barrier(context)?;
          }
          let intent_path = self.intent_path(&handle);
          self.discard_artifact(&intent_path, context)?;
          self.write_intent(&intent_path, INTENT_MINT, context)?;
          let secret = fresh_secret()?;
          // Preserve the evidence on every failure: a full seed wins even
          // after a failed fsync, and a partial seed must fail closed.
          open_exclusive(&key_path)
            .and_then(|mut file| {
              file.write_all(&secret[..])?;
              file.sync_all()
            })
            .map_err(|error| io_error(&error, context))?;
          self.barrier(context)?;
          self.discard_artifact(&intent_path, context)?;
          self.barrier(context)?;
          Ok(KeyCreateState::Present(created_key(
            &handle,
            &algorithm,
            &secret[..],
          )?))
        }
      }
    })
  }

  /// Reports what is on disk without creating: `Present`
  /// from a full seed (whose durability this read then proves by
  /// sealing), [`KeyCreateState::Unknown`] from a torn artifact, and
  /// `Absent` when no key file (or only an empty one) exists. A
  /// leftover intent marker never changes the answer: no full key file
  /// proves no secret ever landed, and a surviving create marker is
  /// consumed as journal hygiene.
  fn reconcile_create<'a>(
    &'a self, operation: &'a KeyOperationId,
  ) -> BoxFuture<'a, Result<KeyCreateState>> {
    Box::pin(async move {
      let handle = handle_for(operation)?;
      let Some(_lock) = self.reader_lock(ProviderErrorContext::KeyReconcile).await? else {
        return Ok(KeyCreateState::Absent);
      };
      let key_path = self.key_path(&handle);
      match self.load_artifact(&key_path, ProviderErrorContext::KeyReconcile)? {
        LoadedArtifact::Complete(secret) => self.seal_and_create(
          &handle,
          &key_path,
          &secret,
          &SignatureAlgorithmId::ml_dsa_65(),
          ProviderErrorContext::KeyReconcile,
        ),
        LoadedArtifact::Missing | LoadedArtifact::Empty => Ok(KeyCreateState::Absent),
        LoadedArtifact::Torn => Ok(KeyCreateState::Unknown),
      }
    })
  }

  fn public_key<'a>(&'a self, handle: &'a KeyHandle) -> BoxFuture<'a, Result<PublicKey>> {
    Box::pin(async move {
      let secret = self
        .load_secret(handle, ProviderErrorContext::KeyPublicKey)
        .await?;
      public_key(&SignatureAlgorithmId::ml_dsa_65(), &secret[..])
    })
  }

  fn sign<'a>(
    &'a self, handle: &'a KeyHandle, message: &'a [u8],
  ) -> BoxFuture<'a, Result<Signature>> {
    Box::pin(async move {
      let secret = self
        .load_secret(handle, ProviderErrorContext::KeySign)
        .await?;
      sign(&SignatureAlgorithmId::ml_dsa_65(), &secret[..], message)
    })
  }

  /// The `delete` marker first, then key removal, then marker removal:
  /// each step durable, so every interruption resolves by evidence: a
  /// surviving marker with no key file means the removal landed and
  /// only the cleanup was lost.
  fn delete<'a>(
    &'a self, operation: &'a KeyOperationId, handle: &'a KeyHandle,
  ) -> BoxFuture<'a, Result<KeyDeleteState>> {
    Box::pin(async move {
      validate_delete_pair(operation, handle)?;
      let context = ProviderErrorContext::KeyDelete;
      let _lock = self.writer_lock(context).await?;
      let key_path = self.key_path(handle);
      let intent_path = self.intent_path(handle);
      let outcome = if self.artifact_exists(&key_path, context)? {
        self.write_intent(&intent_path, INTENT_DELETE, context)?;
        fs::remove_file(&key_path).map_err(|error| io_error(&error, context))?;
        KeyDeleteState::Present
      } else {
        KeyDeleteState::Absent
      };
      // Also seal a removal interrupted before its directory barrier.
      self.barrier(context)?;
      if self.discard_artifact(&intent_path, context)? {
        self.barrier(context)?;
      }
      Ok(outcome)
    })
  }

  /// The three-state truth from durable evidence: the key file's
  /// presence (full or torn: the artifact is the custody record)
  /// proves the removal did not land; its absence proves it did.
  fn reconcile_delete<'a>(
    &'a self, operation: &'a KeyOperationId, handle: &'a KeyHandle,
  ) -> BoxFuture<'a, Result<KeyDeleteState>> {
    Box::pin(async move {
      validate_delete_pair(operation, handle)?;
      let context = ProviderErrorContext::KeyReconcile;
      let Some(_lock) = self.reader_lock(context).await? else {
        return Ok(KeyDeleteState::Absent);
      };
      if self.artifact_exists(&self.key_path(handle), context)? {
        Ok(KeyDeleteState::Present)
      } else {
        self.barrier(context)?;
        Ok(KeyDeleteState::Absent)
      }
    })
  }
}

#[cfg(test)]
mod tests {
  use std::fs;

  use super::{FileKeyStore, INTENT_DELETE, INTENT_MINT, LoadedArtifact, SECRET_LEN};
  use crate::{
    ErrorKind, KeyCreateState, KeyDeleteState, KeyHandle, KeyOperationId, ProviderErrorContext,
    PublicKey, SignatureAlgorithmId, provider::KeyProvider as _,
  };

  fn ml_dsa_65() -> SignatureAlgorithmId {
    SignatureAlgorithmId::ml_dsa_65()
  }

  trait TestCreate {
    fn create_key<'a>(
      &'a self, operation: &'a KeyOperationId,
    ) -> crate::BoxFuture<'a, crate::Result<KeyCreateState>>;
  }

  impl TestCreate for FileKeyStore {
    fn create_key<'a>(
      &'a self, operation: &'a KeyOperationId,
    ) -> crate::BoxFuture<'a, crate::Result<KeyCreateState>> {
      self.create(operation, ml_dsa_65())
    }
  }

  fn operation(value: u128) -> KeyOperationId {
    KeyOperationId::parse(&format!("keyop-{value:021}")).unwrap()
  }

  fn store(dir: &std::path::Path) -> FileKeyStore {
    FileKeyStore::new(dir.to_path_buf())
  }

  fn handle_of(operation: &KeyOperationId) -> KeyHandle {
    super::handle_for(operation).unwrap()
  }

  fn public_key_of(secret: &[u8; SECRET_LEN]) -> PublicKey {
    super::public_key(&ml_dsa_65(), secret).unwrap()
  }

  fn assert_present(state: KeyCreateState) -> crate::CreatedKey {
    match state {
      KeyCreateState::Present(created) => created,
      other => panic!("expected Present, got {other:?}"),
    }
  }

  /// A crash between the `mint` marker and the key file: the marker is
  /// durable evidence that no secret ever landed, so reconcile reports
  /// Absent and the next create restarts cleanly under its own marker.
  #[tokio::test]
  async fn torn_create_before_the_key_file_restarts() {
    let dir = tempfile::tempdir().unwrap();
    let store = store(dir.path());
    let operation = operation(1);
    let handle = handle_of(&operation);
    let intent_path = store.intent_path(&handle);

    fs::create_dir_all(dir.path()).unwrap();
    store
      .write_intent(&intent_path, INTENT_MINT, ProviderErrorContext::KeyCreate)
      .unwrap();

    let reconciled = store.reconcile_create(&operation).await.unwrap();
    assert!(matches!(reconciled, KeyCreateState::Absent));

    let created = assert_present(store.create_key(&operation).await.unwrap());
    assert!(!intent_path.exists(), "restart must consume the marker");
    assert_eq!(
      created.public_key(),
      &public_key_of(&load_secret(&store, &handle))
    );
  }

  /// A crash between the key file landing and its marker cleanup: the
  /// full seed wins (first secret durable wins), the survivor's create
  /// replay returns exactly that key, and the stale marker is cleaned.
  #[tokio::test]
  async fn torn_create_after_the_key_lands_keeps_the_first_secret() {
    let dir = tempfile::tempdir().unwrap();
    let store = store(dir.path());
    let operation = operation(2);
    let handle = handle_of(&operation);
    let key_path = store.key_path(&handle);
    let intent_path = store.intent_path(&handle);

    fs::create_dir_all(dir.path()).unwrap();
    let first = [7_u8; SECRET_LEN];
    store
      .write_intent(&intent_path, INTENT_MINT, ProviderErrorContext::KeyCreate)
      .unwrap();
    fs::write(&key_path, first).unwrap();
    // No marker cleanup: simulate the crash here.

    let reconciled = store.reconcile_create(&operation).await.unwrap();
    assert_eq!(
      assert_present(reconciled).public_key(),
      &public_key_of(&first)
    );

    let replayed = assert_present(store.create_key(&operation).await.unwrap());
    assert_eq!(replayed.public_key(), &public_key_of(&first));
    assert!(!intent_path.exists(), "replay finishes the epilogue");
  }

  #[cfg(unix)]
  #[tokio::test]
  async fn missing_lock_target_does_not_prove_a_key_absent() {
    let dir = tempfile::tempdir().unwrap();
    let store = store(dir.path());
    let op = operation(9);
    let handle = handle_of(&op);
    fs::write(store.key_path(&handle), [7; SECRET_LEN]).unwrap();
    std::os::unix::fs::symlink("missing/lock", dir.path().join(".custody.lock")).unwrap();
    assert_eq!(
      store.reconcile_create(&op).await.unwrap_err().kind(),
      ErrorKind::Io
    );
    assert_eq!(
      store
        .reconcile_delete(&op, &handle)
        .await
        .unwrap_err()
        .kind(),
      ErrorKind::Io
    );
  }

  #[tokio::test(start_paused = true)]
  async fn live_writer_owns_empty_artifact_until_release() {
    use std::io::Write as _;
    let dir = tempfile::tempdir().unwrap();
    let writer = store(dir.path());
    let other = store(dir.path());
    let op = operation(8);
    let handle = handle_of(&op);
    let lock = writer
      .writer_lock(ProviderErrorContext::KeyCreate)
      .await
      .unwrap();
    let mut file = super::open_exclusive(&writer.key_path(&handle)).unwrap();
    let mut create = other.create_key(&op);
    let mut reconcile = other.reconcile_create(&op);
    let mut delete = other.delete(&op, &handle);
    for _ in 0..2 {
      assert!(futures_util::poll!(&mut create).is_pending());
      assert!(futures_util::poll!(&mut reconcile).is_pending());
      assert!(futures_util::poll!(&mut delete).is_pending());
      tokio::time::advance(std::time::Duration::from_secs(60)).await;
    }
    drop(delete);
    let secret = [9; SECRET_LEN];
    file.write_all(&secret).unwrap();
    drop(file);
    drop(lock);
    let created = assert_present(create.await.unwrap());
    assert_eq!(created.public_key(), &public_key_of(&secret));
    assert_eq!(reconcile.await.unwrap(), KeyCreateState::Present(created));
  }

  /// A zero-length key artifact proves no secret landed; reconcile
  /// reports Absent and the create takes the dead operation over.
  #[tokio::test]
  async fn empty_key_artifact_is_restartable_not_fatal() {
    let dir = tempfile::tempdir().unwrap();
    let store = store(dir.path());
    let operation = operation(3);
    let handle = handle_of(&operation);
    let key_path = store.key_path(&handle);

    fs::create_dir_all(dir.path()).unwrap();
    fs::File::create(&key_path).unwrap();

    let reconciled = store.reconcile_create(&operation).await.unwrap();
    assert!(matches!(reconciled, KeyCreateState::Absent));

    let created = assert_present(store.create_key(&operation).await.unwrap());
    let restored = match store
      .load_artifact(&key_path, ProviderErrorContext::KeyCreate)
      .unwrap()
    {
      LoadedArtifact::Complete(secret) => secret,
      other => panic!("expected a complete artifact, got {other:?}"),
    };
    assert_eq!(created.public_key(), &public_key_of(&restored));
  }

  /// A partially written key artifact proves nothing: create and
  /// reconcile fail closed as Unknown, signing refuses, and only a
  /// delete restores custody.
  #[tokio::test]
  async fn torn_key_artifact_fails_closed_until_deleted() {
    let dir = tempfile::tempdir().unwrap();
    let store = store(dir.path());
    let operation = operation(4);
    let handle = handle_of(&operation);
    let key_path = store.key_path(&handle);

    fs::create_dir_all(dir.path()).unwrap();
    fs::write(&key_path, b"0123456789").unwrap();

    let created = store.create_key(&operation).await.unwrap();
    assert!(matches!(created, KeyCreateState::Unknown));
    let reconciled = store.reconcile_create(&operation).await.unwrap();
    assert!(matches!(reconciled, KeyCreateState::Unknown));
    assert_eq!(
      store.sign(&handle, b"message").await.unwrap_err().kind(),
      ErrorKind::StorageCorrupt
    );

    let deleted = store.delete(&operation, &handle).await.unwrap();
    assert!(matches!(deleted, KeyDeleteState::Present));
    assert!(matches!(
      store.reconcile_delete(&operation, &handle).await.unwrap(),
      KeyDeleteState::Absent
    ));
    assert!(matches!(
      store.create_key(&operation).await.unwrap(),
      KeyCreateState::Present(_)
    ));
  }

  /// A crash after the delete marker but before the removal: the key
  /// file's presence proves the removal did not land, the resumed
  /// delete completes it, and the three-state answers follow the
  /// evidence at every step.
  #[tokio::test]
  async fn torn_delete_resumes_from_the_marker() {
    let dir = tempfile::tempdir().unwrap();
    let store = store(dir.path());
    let operation = operation(5);
    let handle = handle_of(&operation);
    let intent_path = store.intent_path(&handle);

    assert!(matches!(
      store.create_key(&operation).await.unwrap(),
      KeyCreateState::Present(_)
    ));
    store
      .write_intent(&intent_path, INTENT_DELETE, ProviderErrorContext::KeyDelete)
      .unwrap();

    let reconciled = store.reconcile_delete(&operation, &handle).await.unwrap();
    assert!(matches!(reconciled, KeyDeleteState::Present));

    let deleted = store.delete(&operation, &handle).await.unwrap();
    assert!(matches!(deleted, KeyDeleteState::Present));
    assert!(!intent_path.exists(), "completion removes the marker");
    assert!(matches!(
      store.reconcile_delete(&operation, &handle).await.unwrap(),
      KeyDeleteState::Absent
    ));
    assert!(matches!(
      store.delete(&operation, &handle).await.unwrap(),
      KeyDeleteState::Absent
    ));
  }

  /// A crash after the removal but before the marker cleanup: absence
  /// of the key file proves the removal landed.
  #[tokio::test]
  async fn delete_marker_after_the_removal_reports_absent() {
    let dir = tempfile::tempdir().unwrap();
    let store = store(dir.path());
    let operation = operation(6);
    let handle = handle_of(&operation);
    let key_path = store.key_path(&handle);
    let intent_path = store.intent_path(&handle);

    assert!(matches!(
      store.create_key(&operation).await.unwrap(),
      KeyCreateState::Present(_)
    ));
    store
      .write_intent(&intent_path, INTENT_DELETE, ProviderErrorContext::KeyDelete)
      .unwrap();
    fs::remove_file(&key_path).unwrap();

    let reconciled = store.reconcile_delete(&operation, &handle).await.unwrap();
    assert!(matches!(reconciled, KeyDeleteState::Absent));
  }

  /// A pre-existing world-readable key artifact is tightened to 0600
  /// before its bytes are read (unix): mode defects surface as custody
  /// hygiene, never as exposure.
  #[cfg(unix)]
  #[tokio::test]
  async fn wide_permissions_are_tightened_on_load() {
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

    let dir = tempfile::tempdir().unwrap();
    let store = store(dir.path());
    let operation = operation(7);
    let handle = handle_of(&operation);
    let key_path = store.key_path(&handle);

    assert!(matches!(
      store.create_key(&operation).await.unwrap(),
      KeyCreateState::Present(_)
    ));
    fs::set_permissions(&key_path, fs::Permissions::from_mode(0o644)).unwrap();

    store.public_key(&handle).await.unwrap();
    let mode = fs::metadata(&key_path).unwrap().mode() & 0o777;
    assert_eq!(mode, 0o600);
  }

  fn load_secret(store: &FileKeyStore, handle: &KeyHandle) -> [u8; SECRET_LEN] {
    match store
      .load_artifact(&store.key_path(handle), ProviderErrorContext::KeyCreate)
      .unwrap()
    {
      LoadedArtifact::Complete(secret) => *secret,
      other => panic!("expected a complete artifact, got {other:?}"),
    }
  }
}
