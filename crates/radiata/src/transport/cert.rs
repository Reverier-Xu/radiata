//! Ephemeral self-signed listener certificates.
//!
//! Every listener generates a fresh ephemeral certificate key pair from the
//! injected entropy boundary. The certificate is memory-only, never
//! persisted, never derived from the durable identity key, and never a node
//! identity or trust record; it may change on every restart and on every
//! `Listen`.
//!
//! Algorithm choice: ML-DSA-65. rcgen's `aws_lc_rs` crypto backend supports
//! ML-DSA-65 signing and PKCS#8 import. The 32-byte seed comes entirely
//! from the injected [`Entropy`]; rcgen's own randomness is never used for
//! the certificate key.

use std::fmt;

use aws_lc_rs::signature::{ML_DSA_65_SIGNING, PqdsaKeyPair};
use rcgen::{CertificateParams, DnType, KeyPair, PKCS_ML_DSA_65};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use zeroize::Zeroizing;

use crate::{Error, Result, api::Entropy};

const SEED_LEN: usize = 32;

/// One memory-only ephemeral listener certificate and its private key.
pub(crate) struct EphemeralCertificate {
  cert: CertificateDer<'static>,
  key: PrivateKeyDer<'static>,
}

impl EphemeralCertificate {
  /// Generates a fresh self-signed ML-DSA-65 certificate from injected
  /// entropy. rcgen fixes the validity window to 1975-01-01 through
  /// 4096-01-01 and derives the serial number from the public key; the
  /// key pair is deterministic in the injected seed (FIPS 204 ML-DSA
  /// signing itself is hedged, so the certificate signature bytes vary).
  pub(crate) fn generate(entropy: &dyn Entropy) -> Result<Self> {
    let mut seed = Zeroizing::new([0_u8; SEED_LEN]);
    entropy.fill(&mut seed[..])?;

    let pqdsa = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, &seed[..])
      .map_err(|_| Error::internal("ephemeral certificate key"))?;
    let document = pqdsa
      .to_pkcs8v1()
      .map_err(|_| Error::internal("ephemeral certificate key"))?;
    let pkcs8 = PrivatePkcs8KeyDer::from(document.as_ref().to_vec());
    let key_pair = KeyPair::from_pkcs8_der_and_sign_algo(&pkcs8, &PKCS_ML_DSA_65)
      .map_err(|_| Error::internal("ephemeral certificate key"))?;

    let mut params = CertificateParams::default();
    params
      .distinguished_name
      .push(DnType::CommonName, "radiata ephemeral listener");
    let cert = params
      .self_signed(&key_pair)
      .map_err(|_| Error::internal("ephemeral certificate"))?;

    Ok(Self {
      cert: cert.der().clone(),
      key: PrivateKeyDer::Pkcs8(pkcs8),
    })
  }

  /// The single-certificate chain presented to TLS peers.
  pub(crate) fn chain(&self) -> Vec<CertificateDer<'static>> {
    vec![self.cert.clone()]
  }

  /// A clone of the certificate private key handle.
  pub(crate) fn private_key(&self) -> PrivateKeyDer<'static> {
    self.key.clone_key()
  }

  /// The leaf certificate bytes (test accessor: production code only
  /// hands the chain and key to rustls).
  #[cfg(test)]
  pub(crate) fn end_entity(&self) -> &CertificateDer<'static> {
    &self.cert
  }
}

impl fmt::Debug for EphemeralCertificate {
  fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
    formatter.write_str("EphemeralCertificate(..)")
  }
}

#[cfg(test)]
mod tests {
  use aws_lc_rs::signature::{ML_DSA_65_SIGNING, PqdsaKeyPair};
  use rcgen::{KeyPair, PKCS_ML_DSA_65, PublicKeyData};
  use rustls::{pki_types::PrivatePkcs8KeyDer, server::ParsedCertificate};

  use super::{EphemeralCertificate, SEED_LEN};
  use crate::transport::testing::SeedEntropy;

  fn count_occurrences(haystack: &[u8], needle: &[u8]) -> usize {
    haystack
      .windows(needle.len())
      .filter(|window| *window == needle)
      .count()
  }

  #[test]
  fn tls_transport_ephemeral_certificate_parses_and_is_self_signed() {
    let certificate = EphemeralCertificate::generate(&SeedEntropy(42)).unwrap();
    let der = certificate.end_entity().as_ref();

    // The leaf parses as a well-formed X.509 certificate.
    let parsed = ParsedCertificate::try_from(certificate.end_entity()).unwrap();

    // The certificate key matches the generated key pair.
    let pqdsa = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, &[42; SEED_LEN]).unwrap();
    let document = pqdsa.to_pkcs8v1().unwrap();
    let key_pair = KeyPair::from_pkcs8_der_and_sign_algo(
      &PrivatePkcs8KeyDer::from(document.as_ref().to_vec()),
      &PKCS_ML_DSA_65,
    )
    .unwrap();
    assert_eq!(
      parsed.subject_public_key_info().as_ref(),
      key_pair.subject_public_key_info().as_slice()
    );

    // The rcgen x509-parser feature is intentionally disabled, so assert
    // the structural properties that hold for a self-signed DER document
    // without pinning the string encoding: the common-name OID appears at
    // least once (issuer and subject), and the bytes form a DER sequence.
    let cn_oid = [0x06, 0x03, 0x55, 0x04, 0x03];
    assert!(count_occurrences(der, &cn_oid) >= 2);
    assert_eq!(der[0], 0x30);
    let regenerated = EphemeralCertificate::generate(&SeedEntropy(42)).unwrap();
    let parsed_again = ParsedCertificate::try_from(regenerated.end_entity()).unwrap();
    assert_eq!(
      parsed.subject_public_key_info().as_ref(),
      parsed_again.subject_public_key_info().as_ref()
    );
  }

  #[test]
  fn tls_transport_ephemeral_certificate_uses_injected_entropy() {
    let first = EphemeralCertificate::generate(&SeedEntropy(1)).unwrap();
    let same = EphemeralCertificate::generate(&SeedEntropy(1)).unwrap();
    let other = EphemeralCertificate::generate(&SeedEntropy(2)).unwrap();

    // Same injected seed: identical public key (deterministic key pair,
    // fresh per call). Different seed: different key and therefore
    // different certificate.
    let first_key = ParsedCertificate::try_from(first.end_entity()).unwrap();
    let same_key = ParsedCertificate::try_from(same.end_entity()).unwrap();
    let other_key = ParsedCertificate::try_from(other.end_entity()).unwrap();
    assert_eq!(
      first_key.subject_public_key_info().as_ref(),
      same_key.subject_public_key_info().as_ref()
    );
    assert_ne!(
      first_key.subject_public_key_info().as_ref(),
      other_key.subject_public_key_info().as_ref()
    );
  }
}
