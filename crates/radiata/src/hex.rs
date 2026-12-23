//! Crate-private canonical lowercase hexadecimal codec.
//!
//! Every wire transcript, persisted document, purpose string, and digest
//! rendering in the crate uses the same lowercase hex form. Keeping the
//! codec in one module prevents the divergence (uppercase vs lowercase,
//! lookup-table vs nibble-loop) that would silently corrupt persisted
//! records, JSON documents, and durable purpose strings.

use crate::{Error, Result};

/// Encodes bytes as lowercase hexadecimal, two digits per byte.
pub(crate) fn encode(bytes: &[u8]) -> String {
  const HEX: &str = "0123456789abcdef";
  let hex = HEX.as_bytes();
  let mut output = String::with_capacity(bytes.len() * 2);
  for byte in bytes {
    output.push(char::from(hex[usize::from(byte >> 4)]));
    output.push(char::from(hex[usize::from(byte & 0x0F)]));
  }
  output
}

/// The shared fixed-width byte-slice conversion: every wire decoder that
/// pulls an exact-length id/key/digest field converts through this one
/// helper so the length-mismatch error path cannot drift between sites.
pub(crate) fn fixed_bytes<const LENGTH: usize>(
  bytes: &[u8], context: &'static str,
) -> Result<[u8; LENGTH]> {
  <[u8; LENGTH]>::try_from(bytes).map_err(|_| Error::invalid_input(context))
}
