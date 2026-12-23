//! The shared signature-message discipline: every signed protocol or
//! record body is authenticated over the concatenation of `domain` and
//! `SHA-256(canonical body)`.
//!
//! One home for the body digest, the message construction, and strict
//! algorithm-dispatched verification, so the domain-boundary framing cannot
//! drift between the handshake, the credential proof, and the identity
//! records. The concrete domain labels stay with their owning modules.

use sha2::{Digest as ShaDigest, Sha256};

use crate::{CryptoRegistry, Digest, Error, PublicKey, Result, Signature};

pub(crate) fn body_digest(canonical_body: &[u8]) -> Digest {
  Digest::from_bytes(Sha256::digest(canonical_body).into())
}

pub(crate) fn signature_message(domain: &str, canonical_body: &[u8]) -> Vec<u8> {
  let digest = body_digest(canonical_body);
  let mut message = Vec::with_capacity(domain.len() + digest.as_bytes().len());
  message.extend_from_slice(domain.as_bytes());
  message.extend_from_slice(digest.as_bytes());
  message
}

pub(crate) fn verify_strict(
  domain: &str, canonical_body: &[u8], public_key: &PublicKey, signature: &Signature,
  context: &'static str, crypto: &CryptoRegistry,
) -> Result<()> {
  // The signature message concatenates the domain and the digest, for
  // callers that hold a digest already proven to bind the body.
  if public_key.algorithm() != signature.algorithm() {
    return Err(Error::authentication_failed(context));
  }
  let scheme = crypto
    .signature_scheme(public_key.algorithm())
    .map_err(|_| Error::authentication_failed(context))?;
  if public_key.as_bytes().len() != scheme.public_key_len()
    || signature.as_bytes().len() != scheme.signature_len()
  {
    return Err(Error::authentication_failed(context));
  }
  scheme
    .verify(
      public_key,
      &signature_message(domain, canonical_body),
      signature,
    )
    .map_err(|_| Error::authentication_failed(context))
}

#[cfg(test)]
mod tests {
  use super::{body_digest, signature_message, verify_strict};
  use crate::{
    CryptoRegistry, ErrorKind, PublicKey, Result, Signature, SignatureAlgorithmId, api::Entropy,
  };

  const BODY: &[u8] = b"\x85\x01\x02\x03\x04\x05";
  const MERGE_DOMAIN: &str = "radiata.woooo.tech/crypto/v1/merge-grant";
  const OTHER_DOMAIN: &str = "radiata.woooo.tech/crypto/v1/leave-record";

  #[derive(Debug)]
  struct FixedEntropy(u8);

  impl Entropy for FixedEntropy {
    fn fill(&self, output: &mut [u8]) -> Result<()> {
      output.fill(self.0);
      Ok(())
    }
  }

  fn crypto() -> CryptoRegistry {
    CryptoRegistry::builtin()
  }

  fn signed(body: &[u8], domain: &str, seed: u8) -> (PublicKey, Signature) {
    let crypto = crypto();
    let scheme = crypto
      .signature_scheme(&SignatureAlgorithmId::ml_dsa_65())
      .unwrap();
    let secret = scheme.generate_secret(&FixedEntropy(seed)).unwrap();
    let public_key = scheme.public_key(&secret).unwrap();
    let signature = scheme
      .sign(&secret, &signature_message(domain, body))
      .unwrap();
    (public_key, signature)
  }

  #[test]
  fn signature_message_is_domain_then_body_digest() {
    let message = signature_message(MERGE_DOMAIN, BODY);

    assert_eq!(&message[..MERGE_DOMAIN.len()], MERGE_DOMAIN.as_bytes());
    assert_eq!(&message[MERGE_DOMAIN.len()..], body_digest(BODY).as_bytes());
    assert_eq!(message.len(), MERGE_DOMAIN.len() + 32);
  }

  #[test]
  fn strict_verification_accepts_valid_signature() {
    let (public_key, signature) = signed(BODY, MERGE_DOMAIN, 7);

    verify_strict(
      MERGE_DOMAIN,
      BODY,
      &public_key,
      &signature,
      "merge grant signature",
      &crypto(),
    )
    .unwrap();
  }

  #[test]
  fn strict_verification_rejects_wrong_domain_body_and_key() {
    let (public_key, signature) = signed(BODY, MERGE_DOMAIN, 7);
    let (other_public_key, _) = signed(BODY, MERGE_DOMAIN, 9);

    let wrong_domain = verify_strict(
      OTHER_DOMAIN,
      BODY,
      &public_key,
      &signature,
      "merge grant signature",
      &crypto(),
    );
    let wrong_body = verify_strict(
      MERGE_DOMAIN,
      b"\x85\x01\x02\x03\x04\x06",
      &public_key,
      &signature,
      "merge grant signature",
      &crypto(),
    );
    let wrong_key = verify_strict(
      MERGE_DOMAIN,
      BODY,
      &other_public_key,
      &signature,
      "merge grant signature",
      &crypto(),
    );

    for result in [wrong_domain, wrong_body, wrong_key] {
      let error = result.unwrap_err();
      assert_eq!(error.kind(), ErrorKind::AuthenticationFailed);
    }
  }

  #[test]
  fn strict_verification_rejects_mutated_signature() {
    let (public_key, signature) = signed(BODY, MERGE_DOMAIN, 7);
    let mut malleated = signature.as_bytes().to_vec();
    for byte in &mut malleated[32..] {
      *byte = 0xFF;
    }

    let error = verify_strict(
      MERGE_DOMAIN,
      BODY,
      &public_key,
      &Signature::from_bytes(signature.algorithm().clone(), malleated).unwrap(),
      "merge grant signature",
      &crypto(),
    )
    .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::AuthenticationFailed);
  }

  #[test]
  fn strict_verification_rejects_malformed_public_key() {
    let (_, signature) = signed(BODY, MERGE_DOMAIN, 7);
    let public_key =
      PublicKey::from_bytes(SignatureAlgorithmId::ml_dsa_65(), vec![0xFF; 32]).unwrap();

    let error = verify_strict(
      MERGE_DOMAIN,
      BODY,
      &public_key,
      &signature,
      "merge grant signature",
      &crypto(),
    )
    .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::AuthenticationFailed);
    assert_eq!(error.context(), "merge grant signature");
  }
}
