use std::{fmt, sync::Arc};

use crate::{Error, Result, crypto::SignatureAlgorithmId};

const MAX_KEY_OR_SIGNATURE_BYTES: usize = 16_384;

macro_rules! byte_value {
  ($name:ident, $length:literal) => {
    #[derive(Clone, Eq, Hash, Ord, PartialEq, PartialOrd)]
    pub struct $name([u8; $length]);

    impl $name {
      pub const fn from_bytes(value: [u8; $length]) -> Self {
        Self(value)
      }

      pub const fn as_bytes(&self) -> &[u8; $length] {
        &self.0
      }
    }

    impl fmt::Debug for $name {
      fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(concat!(stringify!($name), "(..)"))
      }
    }
  };
}

byte_value!(Digest, 32);

/// Encodes a public key or signature with its algorithm identifier as one
/// wire byte string: `algorithm-id || 0 || value`.
pub(crate) fn encode_tagged_bytes(algorithm: &SignatureAlgorithmId, bytes: &[u8]) -> Vec<u8> {
  let mut encoded = Vec::with_capacity(algorithm.as_str().len() + 1 + bytes.len());
  encoded.extend_from_slice(algorithm.as_str().as_bytes());
  encoded.push(0);
  encoded.extend_from_slice(bytes);
  encoded
}

fn split_tagged_bytes(bytes: &[u8]) -> Option<(&str, &[u8])> {
  let separator = bytes.iter().position(|byte| *byte == 0)?;
  let algorithm = std::str::from_utf8(&bytes[..separator]).ok()?;
  Some((algorithm, &bytes[separator + 1..]))
}

pub(crate) fn decode_public_key(bytes: &[u8]) -> Result<PublicKey> {
  let (algorithm, value) =
    split_tagged_bytes(bytes).ok_or_else(|| Error::invalid_input("public key"))?;
  PublicKey::from_bytes(SignatureAlgorithmId::parse(algorithm)?, value.to_vec())
}

pub(crate) fn decode_signature(bytes: &[u8]) -> Result<Signature> {
  let (algorithm, value) =
    split_tagged_bytes(bytes).ok_or_else(|| Error::invalid_input("signature"))?;
  Signature::from_bytes(SignatureAlgorithmId::parse(algorithm)?, value.to_vec())
}

/// One algorithm-tagged public key value.
#[derive(Clone, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct PublicKey {
  algorithm: SignatureAlgorithmId,
  bytes: Arc<[u8]>,
}

impl PublicKey {
  pub fn from_bytes(algorithm: SignatureAlgorithmId, value: impl Into<Vec<u8>>) -> Result<Self> {
    let bytes: Vec<u8> = value.into();
    if bytes.is_empty() || bytes.len() > MAX_KEY_OR_SIGNATURE_BYTES {
      return Err(Error::invalid_input("public key"));
    }
    Ok(Self {
      algorithm,
      bytes: Arc::from(bytes),
    })
  }

  pub fn algorithm(&self) -> &SignatureAlgorithmId {
    &self.algorithm
  }

  pub fn as_bytes(&self) -> &[u8] {
    &self.bytes
  }
}

impl fmt::Debug for PublicKey {
  fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
    formatter.write_str("PublicKey(..)")
  }
}

/// One algorithm-tagged signature value.
#[derive(Clone, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Signature {
  algorithm: SignatureAlgorithmId,
  bytes: Arc<[u8]>,
}

impl Signature {
  pub fn from_bytes(algorithm: SignatureAlgorithmId, value: impl Into<Vec<u8>>) -> Result<Self> {
    let bytes: Vec<u8> = value.into();
    if bytes.is_empty() || bytes.len() > MAX_KEY_OR_SIGNATURE_BYTES {
      return Err(Error::invalid_input("signature"));
    }
    Ok(Self {
      algorithm,
      bytes: Arc::from(bytes),
    })
  }

  pub fn algorithm(&self) -> &SignatureAlgorithmId {
    &self.algorithm
  }

  pub fn as_bytes(&self) -> &[u8] {
    &self.bytes
  }
}

impl fmt::Debug for Signature {
  fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
    formatter.write_str("Signature(..)")
  }
}
