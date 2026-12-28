//! Predecessor links for the soak attempt ledger.

use sha2::{Digest, Sha256};

/// SHA-256 of one raw NDJSON record, excluding only its LF or CRLF terminator.
#[must_use]
pub fn line_digest(line: &str) -> String {
  let record = line
    .strip_suffix("\r\n")
    .or_else(|| line.strip_suffix('\n'))
    .unwrap_or(line);
  crate::encode_hex(&Sha256::digest(record.as_bytes()))
}

#[cfg(test)]
mod tests {
  use super::line_digest;

  #[test]
  fn line_digest_links_raw_ledger_lines_without_line_breaks() {
    let line = "{\"schema\":\"x\",\"result\":\"pass\"}";
    assert_eq!(line_digest(line), line_digest(&format!("{line}\n")));
    assert_eq!(line_digest(line), line_digest(&format!("{line}\r\n")));
    assert_ne!(line_digest(line), line_digest(&format!("{line} \n")));
    assert_ne!(line_digest(line), line_digest("{\"schema\":\"x\"}"));
    assert_eq!(
      line_digest(""),
      "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
  }
}
