//! Public-key algorithm abstractions.
//!
//! The crate's wire, records, and custody layers name algorithms by a
//! domain-qualified [`SignatureAlgorithmId`] or [`KemAlgorithmId`] and
//! dispatch operations through an explicit [`CryptoRegistry`]. The default
//! registry installs ML-DSA-65 (FIPS 204) and ML-KEM-768 (FIPS 203); callers
//! may register additional implementations under their own domain.

use std::{
  collections::BTreeMap,
  fmt,
  sync::{Arc, RwLock},
};

use aws_lc_rs::{
  kem::{DecapsulationKey, EncapsulationKey, ML_KEM_768},
  signature::{KeyPair as _, ML_DSA_65, ML_DSA_65_SIGNING, PqdsaKeyPair, UnparsedPublicKey},
};
use zeroize::Zeroizing;

use crate::{
  PublicKey, Result, Signature,
  api::{Entropy, insert_once},
  error::{Error, ProviderErrorContext, ProviderErrorKind},
};

/// The builtin ML-DSA-65 signature algorithm identifier.
pub const ML_DSA_65_ALGORITHM: &str = "radiata.woooo.tech/crypto/ml-dsa-65";
/// The builtin ML-KEM-768 key-encapsulation algorithm identifier.
pub const ML_KEM_768_ALGORITHM: &str = "radiata.woooo.tech/crypto/ml-kem-768";

const SIGNATURE_ALGORITHM_MAX_LEN: usize = 128;
const RESERVED_DOMAIN_PREFIX: &str = "radiata.woooo.tech/";
const ML_DSA_65_PUBLIC_KEY_LEN: usize = 1_952;
const ML_DSA_65_SIGNATURE_LEN: usize = 3_309;
const ML_DSA_65_SEED_LEN: usize = 32;
const ML_KEM_768_ENCAPSULATION_KEY_LEN: usize = 1_184;
const ML_KEM_768_CIPHERTEXT_LEN: usize = 1_088;
const ML_KEM_768_SHARED_SECRET_LEN: usize = 32;
const ML_KEM_768_DECAPSULATION_KEY_LEN: usize = 2_400;

fn validate_algorithm_id(value: &str) -> Result<()> {
  if value.is_empty() || value.len() > SIGNATURE_ALGORITHM_MAX_LEN {
    return Err(Error::invalid_input("algorithm id"));
  }
  let mut segments = value.split('/');
  let Some(domain) = segments.next() else {
    return Err(Error::invalid_input("algorithm id"));
  };
  if !domain.contains('.')
    || !domain
      .bytes()
      .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'.' | b'-'))
    || value.split('/').count() < 3
  {
    return Err(Error::invalid_input("algorithm id"));
  }
  for segment in segments {
    if segment.is_empty()
      || !segment.bytes().all(|byte| {
        byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'.' | b'-' | b'_')
      })
    {
      return Err(Error::invalid_input("algorithm id"));
    }
  }
  Ok(())
}

macro_rules! algorithm_id {
  ($name:ident, $label:literal) => {
    #[derive(Clone, Eq, Hash, Ord, PartialEq, PartialOrd)]
    pub struct $name(Arc<str>);

    impl $name {
      pub fn parse(value: &str) -> Result<Self> {
        validate_algorithm_id(value)?;
        Ok(Self(Arc::from(value)))
      }

      pub fn as_str(&self) -> &str {
        &self.0
      }
    }

    impl fmt::Debug for $name {
      fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, concat!($label, "({})"), self.as_str())
      }
    }

    impl fmt::Display for $name {
      fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
      }
    }
  };
}

algorithm_id!(SignatureAlgorithmId, "SignatureAlgorithmId");
algorithm_id!(KemAlgorithmId, "KemAlgorithmId");

impl SignatureAlgorithmId {
  /// The built-in ML-DSA-65 signature algorithm identifier.
  pub fn ml_dsa_65() -> Self {
    Self(Arc::from(ML_DSA_65_ALGORITHM))
  }
}

impl KemAlgorithmId {
  /// The built-in ML-KEM-768 encapsulation algorithm identifier.
  pub fn ml_kem_768() -> Self {
    Self(Arc::from(ML_KEM_768_ALGORITHM))
  }
}

/// One signature algorithm implementation.
///
/// The secret material is represented as opaque bytes owned by the caller;
/// built-in custody stores the compact seed. Custom implementations define
/// their own encoding and are responsible for its zeroization.
pub trait SignatureScheme: fmt::Debug + Send + Sync + 'static {
  fn id(&self) -> &SignatureAlgorithmId;
  fn public_key_len(&self) -> usize;
  fn signature_len(&self) -> usize;
  fn generate_secret(&self, entropy: &dyn Entropy) -> Result<Zeroizing<Vec<u8>>>;
  fn public_key(&self, secret: &[u8]) -> Result<PublicKey>;
  fn sign(&self, secret: &[u8], message: &[u8]) -> Result<Signature>;
  fn verify(&self, public_key: &PublicKey, message: &[u8], signature: &Signature) -> Result<()>;
}

/// One key-encapsulation algorithm implementation.
///
/// The built-in ML-KEM-768 implementation uses the aws-lc-rs provider's own
/// randomness for key generation and encapsulation; custom implementations
/// own their randomness policy. Registering a scheme makes it available
/// in the node's [`CryptoRegistry`]; it does not configure the TLS
/// provider or its cipher suites.
pub trait KemScheme: fmt::Debug + Send + Sync + 'static {
  fn id(&self) -> &KemAlgorithmId;
  fn encapsulation_key_len(&self) -> usize;
  fn ciphertext_len(&self) -> usize;
  fn shared_secret_len(&self) -> usize;
  fn generate_keypair(&self) -> Result<KemKeyPair>;
  fn encapsulate(&self, key: &KemPublicKey) -> Result<(KemCiphertext, SharedSecret)>;
  fn decapsulate(&self, key: &KemSecretKey, ciphertext: &KemCiphertext) -> Result<SharedSecret>;
}

#[derive(Clone, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct KemPublicKey {
  algorithm: KemAlgorithmId,
  bytes: Arc<[u8]>,
}

impl KemPublicKey {
  pub fn from_bytes(algorithm: KemAlgorithmId, bytes: impl Into<Vec<u8>>) -> Result<Self> {
    let bytes: Vec<u8> = bytes.into();
    if bytes.is_empty() || bytes.len() > crate::protocol::MAX_BODY_BYTES {
      return Err(Error::invalid_input("kem public key"));
    }
    Ok(Self {
      algorithm,
      bytes: Arc::from(bytes),
    })
  }

  pub fn algorithm(&self) -> &KemAlgorithmId {
    &self.algorithm
  }

  pub fn as_bytes(&self) -> &[u8] {
    &self.bytes
  }
}

impl fmt::Debug for KemPublicKey {
  fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
    formatter.write_str("KemPublicKey(..)")
  }
}

#[derive(Clone, Eq, PartialEq)]
pub struct KemSecretKey {
  algorithm: KemAlgorithmId,
  bytes: Zeroizing<Vec<u8>>,
}

impl KemSecretKey {
  pub fn from_bytes(algorithm: KemAlgorithmId, bytes: impl Into<Vec<u8>>) -> Result<Self> {
    let bytes: Vec<u8> = bytes.into();
    if bytes.is_empty() || bytes.len() > crate::protocol::MAX_BODY_BYTES {
      return Err(Error::invalid_input("kem secret key"));
    }
    Ok(Self {
      algorithm,
      bytes: Zeroizing::new(bytes),
    })
  }

  pub fn algorithm(&self) -> &KemAlgorithmId {
    &self.algorithm
  }

  pub fn as_bytes(&self) -> &[u8] {
    &self.bytes
  }
}

impl fmt::Debug for KemSecretKey {
  fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
    formatter.write_str("KemSecretKey(..)")
  }
}

#[derive(Clone, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct KemCiphertext {
  algorithm: KemAlgorithmId,
  bytes: Arc<[u8]>,
}

impl KemCiphertext {
  pub fn from_bytes(algorithm: KemAlgorithmId, bytes: impl Into<Vec<u8>>) -> Result<Self> {
    let bytes: Vec<u8> = bytes.into();
    if bytes.is_empty() || bytes.len() > crate::protocol::MAX_BODY_BYTES {
      return Err(Error::invalid_input("kem ciphertext"));
    }
    Ok(Self {
      algorithm,
      bytes: Arc::from(bytes),
    })
  }

  pub fn algorithm(&self) -> &KemAlgorithmId {
    &self.algorithm
  }

  pub fn as_bytes(&self) -> &[u8] {
    &self.bytes
  }
}

impl fmt::Debug for KemCiphertext {
  fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
    formatter.write_str("KemCiphertext(..)")
  }
}

pub struct SharedSecret(Zeroizing<Vec<u8>>);

impl SharedSecret {
  pub fn from_bytes(bytes: Vec<u8>) -> Result<Self> {
    if bytes.is_empty() || bytes.len() > crate::protocol::MAX_BODY_BYTES {
      return Err(Error::invalid_input("shared secret"));
    }
    Ok(Self(Zeroizing::new(bytes)))
  }

  pub fn as_bytes(&self) -> &[u8] {
    &self.0
  }
}

impl fmt::Debug for SharedSecret {
  fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
    formatter.write_str("SharedSecret(..)")
  }
}

#[derive(Clone, Debug)]
pub struct KemKeyPair {
  secret: KemSecretKey,
  public: KemPublicKey,
}

impl KemKeyPair {
  /// Assembles keys generated by a [`KemScheme`]. Their algorithm IDs must
  /// match; the scheme is responsible for the keys' correspondence.
  pub fn new(secret: KemSecretKey, public: KemPublicKey) -> Result<Self> {
    if secret.algorithm() != public.algorithm() {
      return Err(Error::invalid_input("kem key pair algorithm"));
    }
    Ok(Self { secret, public })
  }

  pub fn secret(&self) -> &KemSecretKey {
    &self.secret
  }

  pub fn public(&self) -> &KemPublicKey {
    &self.public
  }
}

#[derive(Debug)]
struct MlDsa65Scheme;

impl SignatureScheme for MlDsa65Scheme {
  fn id(&self) -> &SignatureAlgorithmId {
    static ID: std::sync::LazyLock<SignatureAlgorithmId> =
      std::sync::LazyLock::new(SignatureAlgorithmId::ml_dsa_65);
    &ID
  }

  fn public_key_len(&self) -> usize {
    ML_DSA_65_PUBLIC_KEY_LEN
  }

  fn signature_len(&self) -> usize {
    ML_DSA_65_SIGNATURE_LEN
  }

  fn generate_secret(&self, entropy: &dyn Entropy) -> Result<Zeroizing<Vec<u8>>> {
    let mut seed = Zeroizing::new(vec![0_u8; ML_DSA_65_SEED_LEN]);
    entropy.fill(&mut seed)?;
    Ok(seed)
  }

  fn public_key(&self, secret: &[u8]) -> Result<PublicKey> {
    if secret.len() != ML_DSA_65_SEED_LEN {
      return Err(scheme_error(ProviderErrorContext::KeyPublicKey));
    }
    let key_pair = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, secret)
      .map_err(|_| scheme_error(ProviderErrorContext::KeyPublicKey))?;
    PublicKey::from_bytes(self.id().clone(), key_pair.public_key().as_ref().to_vec())
  }

  fn sign(&self, secret: &[u8], message: &[u8]) -> Result<Signature> {
    if secret.len() != ML_DSA_65_SEED_LEN {
      return Err(scheme_error(ProviderErrorContext::KeySign));
    }
    let key_pair = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, secret)
      .map_err(|_| scheme_error(ProviderErrorContext::KeySign))?;
    let mut signature = vec![0_u8; ML_DSA_65_SIGNATURE_LEN];
    let length = key_pair
      .sign(message, &mut signature)
      .map_err(|_| scheme_error(ProviderErrorContext::KeySign))?;
    if length != ML_DSA_65_SIGNATURE_LEN {
      return Err(scheme_error(ProviderErrorContext::KeySign));
    }
    Signature::from_bytes(self.id().clone(), signature)
  }

  fn verify(&self, public_key: &PublicKey, message: &[u8], signature: &Signature) -> Result<()> {
    if public_key.algorithm() != self.id()
      || signature.algorithm() != self.id()
      || public_key.as_bytes().len() != ML_DSA_65_PUBLIC_KEY_LEN
      || signature.as_bytes().len() != ML_DSA_65_SIGNATURE_LEN
    {
      return Err(scheme_error(ProviderErrorContext::KeySign));
    }
    UnparsedPublicKey::new(&ML_DSA_65, public_key.as_bytes())
      .verify(message, signature.as_bytes())
      .map_err(|_| scheme_error(ProviderErrorContext::KeySign))
  }
}

#[derive(Debug)]
struct MlKem768Scheme;

impl KemScheme for MlKem768Scheme {
  fn id(&self) -> &KemAlgorithmId {
    static ID: std::sync::LazyLock<KemAlgorithmId> =
      std::sync::LazyLock::new(KemAlgorithmId::ml_kem_768);
    &ID
  }

  fn encapsulation_key_len(&self) -> usize {
    ML_KEM_768_ENCAPSULATION_KEY_LEN
  }

  fn ciphertext_len(&self) -> usize {
    ML_KEM_768_CIPHERTEXT_LEN
  }

  fn shared_secret_len(&self) -> usize {
    ML_KEM_768_SHARED_SECRET_LEN
  }

  fn generate_keypair(&self) -> Result<KemKeyPair> {
    let decapsulation = DecapsulationKey::generate(&ML_KEM_768)
      .map_err(|_| scheme_error(ProviderErrorContext::KeyCreate))?;
    let secret_bytes = decapsulation
      .key_bytes()
      .map_err(|_| scheme_error(ProviderErrorContext::KeyCreate))?;
    let public_bytes = decapsulation
      .encapsulation_key()
      .and_then(|key| key.key_bytes())
      .map_err(|_| scheme_error(ProviderErrorContext::KeyCreate))?;
    let secret = KemSecretKey::from_bytes(self.id().clone(), secret_bytes.as_ref().to_vec())?;
    let public = KemPublicKey::from_bytes(self.id().clone(), public_bytes.as_ref().to_vec())?;
    KemKeyPair::new(secret, public)
  }

  fn encapsulate(&self, key: &KemPublicKey) -> Result<(KemCiphertext, SharedSecret)> {
    if key.algorithm() != self.id() || key.as_bytes().len() != ML_KEM_768_ENCAPSULATION_KEY_LEN {
      return Err(scheme_error(ProviderErrorContext::KeyCreate));
    }
    let encapsulation = EncapsulationKey::new(&ML_KEM_768, key.as_bytes())
      .map_err(|_| scheme_error(ProviderErrorContext::KeyCreate))?;
    let (ciphertext, shared) = encapsulation
      .encapsulate()
      .map_err(|_| scheme_error(ProviderErrorContext::KeyCreate))?;
    let ciphertext = KemCiphertext::from_bytes(self.id().clone(), ciphertext.as_ref().to_vec())?;
    let shared = SharedSecret::from_bytes(shared.as_ref().to_vec())?;
    Ok((ciphertext, shared))
  }

  fn decapsulate(&self, key: &KemSecretKey, ciphertext: &KemCiphertext) -> Result<SharedSecret> {
    if key.algorithm() != self.id()
      || ciphertext.algorithm() != self.id()
      || key.as_bytes().len() != ML_KEM_768_DECAPSULATION_KEY_LEN
      || ciphertext.as_bytes().len() != ML_KEM_768_CIPHERTEXT_LEN
    {
      return Err(scheme_error(ProviderErrorContext::KeySign));
    }
    let decapsulation = DecapsulationKey::new(&ML_KEM_768, key.as_bytes())
      .map_err(|_| scheme_error(ProviderErrorContext::KeySign))?;
    let shared = decapsulation
      .decapsulate({ ciphertext }.as_bytes().into())
      .map_err(|_| scheme_error(ProviderErrorContext::KeySign))?;
    SharedSecret::from_bytes(shared.as_ref().to_vec())
  }
}

fn scheme_error(context: ProviderErrorContext) -> Error {
  Error::provider(ProviderErrorKind::Internal, context)
}

/// The node-local map from algorithm identifiers to implementations.
///
/// Cloning the registry shares one underlying table, so every subsystem
/// sees the same registrations. As with [`crate::ExtensionRegistry`], the
/// registry is born empty and [`Self::register_default`] installs the
/// builtin implementations explicitly.
#[derive(Clone)]
pub struct CryptoRegistry {
  signatures: Arc<RwLock<BTreeMap<SignatureAlgorithmId, Arc<dyn SignatureScheme>>>>,
  kems: Arc<RwLock<BTreeMap<KemAlgorithmId, Arc<dyn KemScheme>>>>,
}

impl fmt::Debug for CryptoRegistry {
  fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
    formatter
      .debug_struct("CryptoRegistry")
      .finish_non_exhaustive()
  }
}

impl Default for CryptoRegistry {
  fn default() -> Self {
    Self::new()
  }
}

impl CryptoRegistry {
  /// An empty registry: every builtin and caller scheme is registered
  /// explicitly.
  pub fn new() -> Self {
    Self {
      signatures: Arc::new(RwLock::new(BTreeMap::new())),
      kems: Arc::new(RwLock::new(BTreeMap::new())),
    }
  }

  /// A registry with the builtin ML-DSA-65 and ML-KEM-768 schemes
  /// installed. Tests and library-internal defaults use this direct
  /// constructor; a node installs the builtin schemes through
  /// [`Self::register_default`] during the extension registry's default pass.
  pub fn builtin() -> Self {
    let mut signatures = BTreeMap::new();
    let mut kems = BTreeMap::new();
    Self::install_builtins(&mut signatures, &mut kems);
    Self {
      signatures: Arc::new(RwLock::new(signatures)),
      kems: Arc::new(RwLock::new(kems)),
    }
  }

  pub(crate) fn snapshot(&self) -> Result<Self> {
    // Hold both guards in register_default's lock order so the two maps
    // describe a single point in time. Only the implementations are shared.
    let signatures = self
      .signatures
      .read()
      .map_err(|_| Error::poisoned("crypto registry"))?;
    let kems = self
      .kems
      .read()
      .map_err(|_| Error::poisoned("crypto registry"))?;
    Ok(Self {
      signatures: Arc::new(RwLock::new(signatures.clone())),
      kems: Arc::new(RwLock::new(kems.clone())),
    })
  }

  /// Installs missing builtin schemes without replacing existing registrations.
  pub fn register_default(&self) -> Result<()> {
    let mut signatures = self
      .signatures
      .write()
      .map_err(|_| Error::poisoned("crypto registry"))?;
    let mut kems = self
      .kems
      .write()
      .map_err(|_| Error::poisoned("crypto registry"))?;
    Self::install_builtins(&mut signatures, &mut kems);
    Ok(())
  }

  fn install_builtins(
    signatures: &mut BTreeMap<SignatureAlgorithmId, Arc<dyn SignatureScheme>>,
    kems: &mut BTreeMap<KemAlgorithmId, Arc<dyn KemScheme>>,
  ) {
    signatures
      .entry(MlDsa65Scheme.id().clone())
      .or_insert_with(|| Arc::new(MlDsa65Scheme));
    kems
      .entry(MlKem768Scheme.id().clone())
      .or_insert_with(|| Arc::new(MlKem768Scheme));
  }

  /// Registers one caller-provided signature scheme. The builtin domain
  /// `radiata.woooo.tech/` is reserved for the crate's built-in schemes.
  pub fn register_signature_scheme(&self, scheme: Arc<dyn SignatureScheme>) -> Result<()> {
    let id = scheme.id().clone();
    if id.as_str().starts_with(RESERVED_DOMAIN_PREFIX) {
      return Err(Error::invalid_input("signature algorithm registration"));
    }
    let mut signatures = self
      .signatures
      .write()
      .map_err(|_| Error::poisoned("crypto registry"))?;
    // Keep the caller's Arc alive until the write guard drops: on conflict
    // insert_once drops its argument, which must not run caller Drop under
    // lock.
    insert_once(
      &mut signatures,
      id,
      Arc::clone(&scheme),
      "signature algorithm registration",
    )
  }

  /// Registers one caller-provided KEM scheme. The builtin domain is
  /// reserved for the crate's built-in schemes. This registration does
  /// not change the TLS provider or its cipher suites.
  pub fn register_kem_scheme(&self, scheme: Arc<dyn KemScheme>) -> Result<()> {
    let id = scheme.id().clone();
    if id.as_str().starts_with(RESERVED_DOMAIN_PREFIX) {
      return Err(Error::invalid_input("kem algorithm registration"));
    }
    let mut kems = self
      .kems
      .write()
      .map_err(|_| Error::poisoned("crypto registry"))?;
    // As with signatures, drop a rejected scheme only after unlocking.
    insert_once(
      &mut kems,
      id,
      Arc::clone(&scheme),
      "kem algorithm registration",
    )
  }

  /// Looks up one signature scheme by its identifier.
  pub fn signature_scheme(&self, id: &SignatureAlgorithmId) -> Result<Arc<dyn SignatureScheme>> {
    self
      .signatures
      .read()
      .map_err(|_| Error::poisoned("crypto registry"))?
      .get(id)
      .cloned()
      .ok_or_else(|| Error::unsupported("signature algorithm"))
  }

  /// Looks up one KEM scheme by its identifier.
  pub fn kem_scheme(&self, id: &KemAlgorithmId) -> Result<Arc<dyn KemScheme>> {
    self
      .kems
      .read()
      .map_err(|_| Error::poisoned("crypto registry"))?
      .get(id)
      .cloned()
      .ok_or_else(|| Error::unsupported("kem algorithm"))
  }

  /// The registered signature algorithm identifiers in canonical order.
  pub fn signature_algorithms(&self) -> Result<Vec<SignatureAlgorithmId>> {
    let signatures = self
      .signatures
      .read()
      .map_err(|_| Error::poisoned("crypto registry"))?;
    Ok(signatures.keys().cloned().collect())
  }

  /// The registered KEM algorithm identifiers in canonical order.
  pub fn kem_algorithms(&self) -> Result<Vec<KemAlgorithmId>> {
    let kems = self
      .kems
      .read()
      .map_err(|_| Error::poisoned("crypto registry"))?;
    Ok(kems.keys().cloned().collect())
  }
}

#[cfg(test)]
pub(crate) use tests::test_schemes;

#[cfg(test)]
mod tests {
  use std::sync::Arc;

  use super::{CryptoRegistry, KemAlgorithmId, MlKem768Scheme, SignatureAlgorithmId};
  use crate::{ErrorKind, PublicKey, Signature, api::Entropy};

  #[derive(Debug)]
  struct FixedEntropy(u8);

  impl Entropy for FixedEntropy {
    fn fill(&self, output: &mut [u8]) -> crate::Result<()> {
      output.fill(self.0);
      Ok(())
    }
  }

  #[test]
  fn register_default_preserves_installed_schemes_across_clones() {
    let registry = CryptoRegistry::builtin();
    let signature = registry
      .signature_scheme(&SignatureAlgorithmId::ml_dsa_65())
      .unwrap();
    let kem = registry.kem_scheme(&KemAlgorithmId::ml_kem_768()).unwrap();
    registry.clone().register_default().unwrap();
    assert!(Arc::ptr_eq(
      &signature,
      &registry.signature_scheme(signature.id()).unwrap()
    ));
    assert!(Arc::ptr_eq(&kem, &registry.kem_scheme(kem.id()).unwrap()));
  }

  #[test]
  fn ml_dsa_65_signs_and_verifies_with_deterministic_seed() {
    let registry = CryptoRegistry::builtin();
    let scheme = registry
      .signature_scheme(&SignatureAlgorithmId::ml_dsa_65())
      .unwrap();
    let secret_a = scheme.generate_secret(&FixedEntropy(7)).unwrap();
    let secret_b = scheme.generate_secret(&FixedEntropy(7)).unwrap();
    assert_eq!(secret_a.as_slice(), secret_b.as_slice());
    let public = scheme.public_key(&secret_a).unwrap();
    let signature = scheme.sign(&secret_a, b"message").unwrap();
    assert_eq!(public.as_bytes().len(), scheme.public_key_len());
    assert_eq!(signature.as_bytes().len(), scheme.signature_len());
    scheme.verify(&public, b"message", &signature).unwrap();

    let error = scheme.verify(&public, b"other", &signature).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Internal);
  }

  #[test]
  fn ml_kem_768_encapsulates_and_decapsulates() {
    let registry = CryptoRegistry::builtin();
    let scheme = registry.kem_scheme(&KemAlgorithmId::ml_kem_768()).unwrap();
    let key_pair = scheme.generate_keypair().unwrap();
    let (ciphertext, sender_secret) = scheme.encapsulate(key_pair.public()).unwrap();
    assert_eq!(
      key_pair.public().as_bytes().len(),
      scheme.encapsulation_key_len()
    );
    assert_eq!(ciphertext.as_bytes().len(), scheme.ciphertext_len());
    let receiver_secret = scheme.decapsulate(key_pair.secret(), &ciphertext).unwrap();
    assert_eq!(sender_secret.as_bytes(), receiver_secret.as_bytes());
    assert_eq!(sender_secret.as_bytes().len(), scheme.shared_secret_len());
  }

  #[test]
  fn caller_scheme_registration_rejects_reserved_domain_and_duplicates() {
    let registry = CryptoRegistry::new();
    registry.register_default().unwrap();

    let reserved = Arc::new(TestScheme::new(SignatureAlgorithmId::ml_dsa_65()));
    let error = registry.register_signature_scheme(reserved).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::InvalidInput);
    let error = registry
      .register_kem_scheme(Arc::new(MlKem768Scheme))
      .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::InvalidInput);

    let custom_id = SignatureAlgorithmId::parse("testing.example/crypto/test").unwrap();
    let custom: Arc<dyn super::SignatureScheme> = Arc::new(TestScheme::new(custom_id.clone()));
    registry.register_signature_scheme(custom.clone()).unwrap();
    registry.register_default().unwrap();
    let duplicate = registry
      .register_signature_scheme(Arc::new(TestScheme::new(custom_id.clone())))
      .unwrap_err();
    assert_eq!(duplicate.kind(), ErrorKind::Conflict);
    assert!(Arc::ptr_eq(
      &custom,
      &registry.signature_scheme(&custom_id).unwrap()
    ));
  }

  #[test]
  fn algorithm_id_rejects_malformed_values() {
    for value in [
      "",
      "rsa",
      "radiata.woooo.tech/crypto",
      "Upper.example/crypto/x",
      "a/b/c d",
    ] {
      assert!(SignatureAlgorithmId::parse(value).is_err(), "{value}");
    }
    assert!(SignatureAlgorithmId::parse("radiata.woooo.tech/crypto/ml-dsa-65").is_ok());
  }

  pub(crate) fn test_schemes() -> (Arc<dyn super::SignatureScheme>, Arc<dyn super::KemScheme>) {
    let signature = SignatureAlgorithmId::parse("testing.example/crypto/signature").unwrap();
    let kem = KemAlgorithmId::parse("testing.example/crypto/kem").unwrap();
    (Arc::new(TestScheme::new(signature)), Arc::new(TestKem(kem)))
  }

  #[derive(Debug)]
  struct TestKem(KemAlgorithmId);

  impl super::KemScheme for TestKem {
    fn id(&self) -> &KemAlgorithmId {
      &self.0
    }

    fn encapsulation_key_len(&self) -> usize {
      1
    }

    fn ciphertext_len(&self) -> usize {
      1
    }

    fn shared_secret_len(&self) -> usize {
      1
    }

    fn generate_keypair(&self) -> crate::Result<super::KemKeyPair> {
      Err(crate::Error::unsupported("test KEM"))
    }

    fn encapsulate(
      &self, _key: &super::KemPublicKey,
    ) -> crate::Result<(super::KemCiphertext, super::SharedSecret)> {
      Err(crate::Error::unsupported("test KEM"))
    }

    fn decapsulate(
      &self, _key: &super::KemSecretKey, _ciphertext: &super::KemCiphertext,
    ) -> crate::Result<super::SharedSecret> {
      Err(crate::Error::unsupported("test KEM"))
    }
  }

  #[derive(Debug)]
  struct TestScheme {
    id: SignatureAlgorithmId,
  }

  impl TestScheme {
    fn new(id: SignatureAlgorithmId) -> Self {
      Self { id }
    }
  }

  impl super::SignatureScheme for TestScheme {
    fn id(&self) -> &SignatureAlgorithmId {
      &self.id
    }

    fn public_key_len(&self) -> usize {
      1
    }

    fn signature_len(&self) -> usize {
      1
    }

    fn generate_secret(
      &self, _entropy: &dyn Entropy,
    ) -> crate::Result<zeroize::Zeroizing<Vec<u8>>> {
      Ok(zeroize::Zeroizing::new(vec![1]))
    }

    fn public_key(&self, _secret: &[u8]) -> crate::Result<PublicKey> {
      PublicKey::from_bytes(self.id.clone(), vec![1])
    }

    fn sign(&self, _secret: &[u8], _message: &[u8]) -> crate::Result<Signature> {
      Signature::from_bytes(self.id.clone(), vec![1])
    }

    fn verify(
      &self, _public_key: &PublicKey, _message: &[u8], _signature: &Signature,
    ) -> crate::Result<()> {
      Ok(())
    }
  }
}
