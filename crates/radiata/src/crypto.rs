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
  api::Entropy,
  error::{Error, ProviderErrorContext, ProviderErrorKind},
};

/// The official ML-DSA-65 signature algorithm identifier.
pub const ML_DSA_65_ALGORITHM: &str = "radiata.woooo.tech/crypto/ml-dsa-65";
/// The official ML-KEM-768 key-encapsulation algorithm identifier.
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
/// own their randomness policy.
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
    Ok(KemKeyPair { secret, public })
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
/// official implementations explicitly.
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
  /// An empty registry: every official and caller scheme is registered
  /// explicitly.
  pub fn new() -> Self {
    Self {
      signatures: Arc::new(RwLock::new(BTreeMap::new())),
      kems: Arc::new(RwLock::new(BTreeMap::new())),
    }
  }

  /// A registry with the official ML-DSA-65 and ML-KEM-768 schemes
  /// installed. Tests and library-internal defaults use this direct
  /// constructor; a node installs the official schemes through
  /// [`Self::register_default`] during the extension registry's default pass.
  pub fn builtin() -> Self {
    let registry = Self::new();
    let signature = Arc::new(MlDsa65Scheme) as Arc<dyn SignatureScheme>;
    let kem = Arc::new(MlKem768Scheme) as Arc<dyn KemScheme>;
    if let Ok(mut signatures) = registry.signatures.write() {
      signatures.insert(signature.id().clone(), signature);
    }
    if let Ok(mut kems) = registry.kems.write() {
      kems.insert(kem.id().clone(), kem);
    }
    registry
  }

  /// Installs the official signature and KEM schemes.
  pub fn register_default(&self) -> Result<()> {
    let signature: Arc<dyn SignatureScheme> = Arc::new(MlDsa65Scheme);
    let kem: Arc<dyn KemScheme> = Arc::new(MlKem768Scheme);
    self.insert_official_signature(signature)?;
    self.insert_official_kem(kem)?;
    Ok(())
  }

  /// Registers one caller-provided signature scheme. The official domain
  /// `radiata.woooo.tech/` is reserved for the crate's built-in schemes.
  pub fn register_signature_scheme(&self, scheme: Arc<dyn SignatureScheme>) -> Result<()> {
    if scheme.id().as_str().starts_with(RESERVED_DOMAIN_PREFIX) {
      return Err(Error::invalid_input("signature algorithm registration"));
    }
    let id = scheme.id().clone();
    let mut signatures = self
      .signatures
      .write()
      .map_err(|_| Error::poisoned("crypto registry"))?;
    if signatures.contains_key(&id) {
      return Err(Error::conflict("signature algorithm registration"));
    }
    signatures.insert(id, scheme);
    Ok(())
  }

  /// Registers one caller-provided KEM scheme. The official domain is
  /// reserved for the crate's built-in schemes.
  pub fn register_kem_scheme(&self, scheme: Arc<dyn KemScheme>) -> Result<()> {
    if scheme.id().as_str().starts_with(RESERVED_DOMAIN_PREFIX) {
      return Err(Error::invalid_input("kem algorithm registration"));
    }
    let id = scheme.id().clone();
    let mut kems = self
      .kems
      .write()
      .map_err(|_| Error::poisoned("crypto registry"))?;
    if kems.contains_key(&id) {
      return Err(Error::conflict("kem algorithm registration"));
    }
    kems.insert(id, scheme);
    Ok(())
  }

  fn insert_official_signature(&self, scheme: Arc<dyn SignatureScheme>) -> Result<()> {
    let id = scheme.id().clone();
    let mut signatures = self
      .signatures
      .write()
      .map_err(|_| Error::poisoned("crypto registry"))?;
    if signatures.contains_key(&id) {
      return Err(Error::conflict("signature algorithm registration"));
    }
    signatures.insert(id, scheme);
    Ok(())
  }

  fn insert_official_kem(&self, scheme: Arc<dyn KemScheme>) -> Result<()> {
    let id = scheme.id().clone();
    let mut kems = self
      .kems
      .write()
      .map_err(|_| Error::poisoned("crypto registry"))?;
    if kems.contains_key(&id) {
      return Err(Error::conflict("kem algorithm registration"));
    }
    kems.insert(id, scheme);
    Ok(())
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
mod tests {
  use std::sync::Arc;

  use super::{
    CryptoRegistry, KemAlgorithmId, ML_DSA_65_ALGORITHM, ML_KEM_768_ALGORITHM, SignatureAlgorithmId,
  };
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
  fn builtin_registry_installs_ml_dsa_65_and_ml_kem_768() {
    let registry = CryptoRegistry::builtin();
    let signature = registry
      .signature_scheme(&SignatureAlgorithmId::ml_dsa_65())
      .unwrap();
    assert_eq!(signature.id().as_str(), ML_DSA_65_ALGORITHM);
    assert_eq!(signature.public_key_len(), 1_952);
    assert_eq!(signature.signature_len(), 3_309);

    let kem = registry.kem_scheme(&KemAlgorithmId::ml_kem_768()).unwrap();
    assert_eq!(kem.id().as_str(), ML_KEM_768_ALGORITHM);
    assert_eq!(kem.encapsulation_key_len(), 1_184);
    assert_eq!(kem.ciphertext_len(), 1_088);
    assert_eq!(kem.shared_secret_len(), 32);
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

    let custom_id = SignatureAlgorithmId::parse("testing.example/crypto/test").unwrap();
    let custom = Arc::new(TestScheme::new(custom_id.clone()));
    registry.register_signature_scheme(custom.clone()).unwrap();
    let duplicate = registry.register_signature_scheme(custom).unwrap_err();
    assert_eq!(duplicate.kind(), ErrorKind::Conflict);
    assert!(registry.signature_scheme(&custom_id).is_ok());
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
