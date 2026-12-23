//! The built-in key-custody adapters behind [`crate::adapters`], plus
//! the default store-backed custody the runtime assembles itself when no
//! provider is injected.
//!
//! All adapters share one operation-id discipline: one
//! [`KeyOperationId`] maps to exactly one [`KeyHandle`] (the operation
//! id's own UTF-8 bytes), so every durable or in-memory artifact is
//! self-describing after a restart and a retried operation resolves to
//! the same key forever.
//!
//! The built-in adapters implement the default ML-DSA-65 signing scheme.
//! Custom algorithms are plugged through [`crate::extension::KeyProvider`]
//! (and their matching [`crate::extension::SignatureScheme`]).

pub(crate) mod ephemeral;
pub(crate) mod file;
pub(crate) mod metadata;

use std::{io, str, sync::Arc};

use zeroize::Zeroizing;

use crate::{
  CreatedKey, Error, KeyHandle, KeyOperationId, ProviderErrorContext, ProviderErrorKind, PublicKey,
  Result, Signature, SignatureAlgorithmId,
  api::{Entropy, SystemEntropy},
  crypto::CryptoRegistry,
  storage,
};

/// The ML-DSA-65 seed length every built-in adapter stores and loads.
pub(crate) const SECRET_LEN: usize = 32;

/// Resolves the built-in software scheme for one signature algorithm.
pub(crate) fn signature_scheme(
  algorithm: &SignatureAlgorithmId,
) -> Result<Arc<dyn crate::extension::SignatureScheme>> {
  CryptoRegistry::builtin()
    .signature_scheme(algorithm)
    .map_err(|_| {
      Error::provider(
        ProviderErrorKind::UnsupportedCapability,
        ProviderErrorContext::KeyCreate,
      )
    })
}

/// Builds the create outcome for one minted or proven signing key: the
/// handle it is filed under and its verifying public key. Every built-in
/// adapter shares this one construction so the handle/public-key pairing
/// cannot drift per adapter.
pub(crate) fn created_key(
  handle: &KeyHandle, algorithm: &SignatureAlgorithmId, secret: &[u8],
) -> Result<CreatedKey> {
  let public_key = signature_scheme(algorithm)?.public_key(secret)?;
  Ok(CreatedKey::new(handle.clone(), public_key))
}

/// Computes the public key for one stored secret under one algorithm.
pub(crate) fn public_key(algorithm: &SignatureAlgorithmId, secret: &[u8]) -> Result<PublicKey> {
  signature_scheme(algorithm)?.public_key(secret)
}

/// Signs one message with one stored secret under one algorithm.
pub(crate) fn sign(
  algorithm: &SignatureAlgorithmId, secret: &[u8], message: &[u8],
) -> Result<Signature> {
  signature_scheme(algorithm)?.sign(secret, message)
}

/// Draws one fresh seed from the host entropy source, zeroized on drop.
/// Both the built-in adapters and the default store-backed custody share
/// this one draw so the entropy source and its failure mapping cannot
/// drift per adapter.
pub(crate) fn fresh_secret() -> Result<Zeroizing<[u8; SECRET_LEN]>> {
  let mut secret = Zeroizing::new([0_u8; SECRET_LEN]);
  SystemEntropy.fill(&mut secret[..])?;
  Ok(secret)
}

/// The handle the built-in adapters issue for one operation id: the
/// operation id's own UTF-8 bytes. The 1:1 mapping is what lets every
/// artifact be named by and validated against its operation id.
pub(crate) fn handle_for(operation: &KeyOperationId) -> Result<KeyHandle> {
  let handle = KeyHandle::from_provider_bytes(Arc::from(operation.as_str().as_bytes().to_vec()))?;
  Ok(handle)
}

/// Validates a caller-supplied handle as one of this module's own
/// handles (a well-formed operation id) and returns the operation it
/// names. A handle issued by another provider is a caller error, never
/// a lookup or a deletion.
pub(crate) fn operation_from_handle(handle: &KeyHandle) -> Result<KeyOperationId> {
  let text = str::from_utf8(handle.expose_provider_handle())
    .map_err(|_| Error::invalid_input("key handle"))?;
  KeyOperationId::parse(text)
}

/// Asserts the delete/reconcile-delete pairing: the runtime hands back
/// the operation and handle it recorded together, so a mismatch is an
/// input error.
pub(crate) fn validate_delete_pair(operation: &KeyOperationId, handle: &KeyHandle) -> Result<()> {
  if operation_from_handle(handle)?.as_str() != operation.as_str() {
    return Err(Error::invalid_input("key handle"));
  }
  Ok(())
}

/// Maps one filesystem error onto the typed provider error for
/// `context`: permission problems keep their kind, everything else is
/// the retriable io kind (the runtime fails the operation closed).
pub(crate) fn io_error(error: &io::Error, context: ProviderErrorContext) -> Error {
  let kind = match error.kind() {
    io::ErrorKind::PermissionDenied => ProviderErrorKind::PermissionDenied,
    _ => ProviderErrorKind::Io,
  };
  Error::provider(kind, context)
}

/// The fail-closed custody error: durable evidence exists but cannot
/// prove the key it once held (a missing or unparseable key artifact),
/// so no key state may be fabricated from it.
pub(crate) fn custody_corrupt(context: ProviderErrorContext) -> Error {
  storage::storage_corrupt(context)
}
