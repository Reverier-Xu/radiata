//! The release-evidence ledger validator.
//!
//! One sealed, typed validator for the canonical evidence ledgers: the
//! test-attestation records produced by every test, fuzz, and soak
//! attempt, and the soak attempt lines. Validation is strict and fails
//! closed: missing fields, reduced budgets, interrupted runs, mismatched
//! commit or lock digests, and masked attempt lineages are all
//! rejections, never warnings. The validator accepts only complete
//! current-semantic evidence; any unknown schema tag or superseded field
//! set fails.

use std::collections::BTreeMap;

use sha2::{Digest as ShaDigest, Sha256};

/// The canonical test-attestation schema tag.
pub const ATTESTATION_SCHEMA: &str = "radiata.woooo.tech/schemas/test-attestation";
/// The canonical soak attempt schema tag.
pub const SOAK_ATTEMPT_SCHEMA: &str = "radiata.woooo.tech/schemas/v1/soak-attempt";

/// The closed retry classification set. A lineage continues only through
/// an independently classified infrastructure failure; every other value
/// (and every unknown value) fails the validator.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RetryClass {
  /// The attempt ran to its configured budget without interruption.
  Complete,
  /// The provider infrastructure failed independently of the product.
  Infrastructure,
}

impl RetryClass {
  fn parse(value: &str) -> Option<Self> {
    match value {
      "complete" => Some(Self::Complete),
      "infrastructure" => Some(Self::Infrastructure),
      _ => None,
    }
  }

  fn as_str(self) -> &'static str {
    match self {
      Self::Complete => "complete",
      Self::Infrastructure => "infrastructure",
    }
  }
}

/// The closed result set of one attested attempt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AttemptResult {
  Pass,
  Fail,
}

impl AttemptResult {
  fn parse(value: &str) -> Option<Self> {
    match value {
      "pass" => Some(Self::Pass),
      "fail" => Some(Self::Fail),
      _ => None,
    }
  }
}

/// One parsed and validated test-attestation record.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Attestation {
  /// The exact tested commit revision.
  pub commit: String,
  /// The exact Cargo.lock digest bound to the attempt.
  pub lock_digest: String,
  /// The provider run identifier.
  pub provider_run_id: String,
  /// The attempt number inside the run.
  pub attempt: String,
  /// The job or shard identifier.
  pub job: String,
  /// The attested target name.
  pub target: String,
  /// The configured budget in seconds.
  pub budget_seconds: u64,
  /// The actually attested duration in seconds.
  pub duration_seconds: u64,
  /// Whether the run was uninterrupted.
  pub uninterrupted: bool,
  /// The closed retry classification.
  pub retry: RetryClass,
  /// The digest of the predecessor attempt line, empty for a first
  /// attempt.
  pub predecessor: String,
  /// The attempt result.
  pub result: AttemptResult,
}

/// One validation rejection. Every variant is a hard failure.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ValidationError {
  /// The schema tag is not a known current-semantic schema.
  UnknownSchema(String),
  /// A required field is missing or empty.
  MissingField(&'static str),
  /// A field failed its closed value set or digest shape.
  InvalidField(&'static str),
  /// The attested duration is under the configured budget.
  UnderBudget,
  /// The run was interrupted; it can never attest a budget.
  Interrupted,
  /// The commit or lock digest does not match the candidate.
  CommitMismatch,
  /// The lineage masks retained failed evidence or breaks its chain.
  MaskedLineage(&'static str),
}

impl core::fmt::Display for ValidationError {
  fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
    match self {
      Self::UnknownSchema(schema) => write!(formatter, "unknown schema {schema}"),
      Self::MissingField(field) => write!(formatter, "missing field {field}"),
      Self::InvalidField(field) => write!(formatter, "invalid field {field}"),
      Self::UnderBudget => write!(formatter, "attested duration under budget"),
      Self::Interrupted => write!(formatter, "interrupted run cannot attest"),
      Self::CommitMismatch => write!(formatter, "commit or lock digest mismatch"),
      Self::MaskedLineage(why) => write!(formatter, "masked attempt lineage: {why}"),
    }
  }
}

impl std::error::Error for ValidationError {}

const JSON_WHITESPACE: [char; 4] = [' ', '\t', '\r', '\n'];

/// Only seconds and uninterrupted may be bare JSON scalars. Also accept
/// their quoted forms for ledgers that encode all values as strings.
fn flat_object(line: &str) -> Result<BTreeMap<&str, &str>, ValidationError> {
  let trimmed = line.trim_matches(JSON_WHITESPACE);
  let Some(inner) = trimmed
    .strip_prefix('{')
    .and_then(|rest| rest.strip_suffix('}'))
  else {
    return Err(ValidationError::InvalidField("object shape"));
  };
  let mut fields = BTreeMap::new();
  let mut rest = inner.trim_matches(JSON_WHITESPACE);
  loop {
    let key = scan_string(&mut rest).ok_or(ValidationError::InvalidField("object key"))?;
    let scalar = match key {
      "budget_seconds" | "duration_seconds" | "uninterrupted" => true,
      "schema" | "commit" | "lock_digest" | "provider_run_id" | "attempt" | "job" | "target"
      | "retry" | "predecessor" | "result" => false,
      _ => return Err(ValidationError::InvalidField("unknown key")),
    };
    rest = rest
      .trim_start_matches(JSON_WHITESPACE)
      .strip_prefix(':')
      .ok_or(ValidationError::InvalidField("object colon"))?
      .trim_start_matches(JSON_WHITESPACE);
    let value = if scalar && !rest.starts_with('"') {
      let end = rest.find(',').unwrap_or(rest.len());
      let raw = rest[..end].trim_end_matches(JSON_WHITESPACE);
      rest = &rest[end..];
      raw
    } else {
      scan_string(&mut rest).ok_or(ValidationError::InvalidField("object value"))?
    };
    if fields.insert(key, value).is_some() {
      return Err(ValidationError::InvalidField("duplicate key"));
    }
    rest = rest.trim_start_matches(JSON_WHITESPACE);
    if rest.is_empty() {
      return Ok(fields);
    }
    rest = rest
      .strip_prefix(',')
      .ok_or(ValidationError::InvalidField("object comma"))?
      .trim_start_matches(JSON_WHITESPACE);
  }
}

/// Scans one quoted string from the front of `rest`, advancing past the
/// closing quote. Escapes are not recognized: producers emit canonical
/// text without them.
fn scan_string<'a>(rest: &mut &'a str) -> Option<&'a str> {
  let (value, tail) = rest.strip_prefix('"')?.split_once('"')?;
  if value.bytes().any(|byte| byte == b'\\' || byte < 0x20) {
    return None;
  }
  *rest = tail;
  Some(value)
}

fn require<'a>(
  fields: &BTreeMap<&str, &'a str>, name: &'static str,
) -> Result<&'a str, ValidationError> {
  fields
    .get(name)
    .copied()
    .filter(|value| !value.is_empty())
    .ok_or(ValidationError::MissingField(name))
}

fn require_u64(fields: &BTreeMap<&str, &str>, name: &'static str) -> Result<u64, ValidationError> {
  let value = require(fields, name)?;
  if value.starts_with('+') || (value.starts_with('0') && value.len() > 1) {
    return Err(ValidationError::InvalidField(name));
  }
  value
    .parse()
    .map_err(|_| ValidationError::InvalidField(name))
}

fn require_bool(
  fields: &BTreeMap<&str, &str>, name: &'static str,
) -> Result<bool, ValidationError> {
  match require(fields, name)? {
    "true" => Ok(true),
    "false" => Ok(false),
    _ => Err(ValidationError::InvalidField(name)),
  }
}

/// Parses one canonical test-attestation line.
///
/// # Errors
/// Fails closed on unknown schema tags, missing fields, and malformed
/// values.
pub fn parse_attestation(line: &str) -> Result<Attestation, ValidationError> {
  let fields = flat_object(line)?;
  let schema = fields.get("schema").copied().unwrap_or_default();
  if schema != ATTESTATION_SCHEMA {
    return Err(ValidationError::UnknownSchema(schema.into()));
  }
  let uninterrupted = require_bool(&fields, "uninterrupted")?;
  let result = AttemptResult::parse(require(&fields, "result")?)
    .ok_or(ValidationError::InvalidField("result"))?;
  let retry =
    RetryClass::parse(require(&fields, "retry")?).ok_or(ValidationError::InvalidField("retry"))?;
  Ok(Attestation {
    commit: require(&fields, "commit")?.into(),
    lock_digest: require(&fields, "lock_digest")?.into(),
    provider_run_id: require(&fields, "provider_run_id")?.into(),
    attempt: require(&fields, "attempt")?.into(),
    job: require(&fields, "job")?.into(),
    target: require(&fields, "target")?.into(),
    budget_seconds: require_u64(&fields, "budget_seconds")?,
    duration_seconds: require_u64(&fields, "duration_seconds")?,
    uninterrupted,
    retry,
    predecessor: fields
      .get("predecessor")
      .ok_or(ValidationError::MissingField("predecessor"))?
      .to_string(),
    result,
  })
}

/// Validates one attestation against the candidate identity and the
/// target's required budget.
///
/// # Errors
/// Fails closed on budget, interruption, and identity mismatches.
pub fn validate_attestation(
  attestation: &Attestation, expected_commit: &str, expected_lock: &str, required_budget: u64,
) -> Result<(), ValidationError> {
  if attestation.commit != expected_commit || attestation.lock_digest != expected_lock {
    return Err(ValidationError::CommitMismatch);
  }
  if !attestation.uninterrupted {
    return Err(ValidationError::Interrupted);
  }
  if attestation.duration_seconds < attestation.budget_seconds
    || attestation.budget_seconds < required_budget
  {
    return Err(ValidationError::UnderBudget);
  }
  Ok(())
}

/// Validates one complete attempt lineage in ledger order.
///
/// Rules: every non-first attempt must name its predecessor's
/// digest; only an `Infrastructure` classification may follow a failed
/// attempt; a failed product attempt can never be superseded: the
/// lineage fails if any failure is followed by a successful attempt
/// without an infrastructure classification, and the failed attempts stay
/// in the ledger regardless.
///
/// # Errors
/// Fails closed on any masked or broken lineage.
pub fn validate_lineage(attestations: &[Attestation]) -> Result<(), ValidationError> {
  let mut predecessor = String::new();
  let mut failed_pending = false;
  for (index, attestation) in attestations.iter().enumerate() {
    let digest = attempt_digest(attestation);
    if index == 0 {
      if !attestation.predecessor.is_empty() {
        return Err(ValidationError::MaskedLineage(
          "first attempt names a predecessor",
        ));
      }
    } else {
      if attestation.predecessor != predecessor {
        return Err(ValidationError::MaskedLineage(
          "predecessor digest mismatch",
        ));
      }
      if failed_pending && attestation.retry != RetryClass::Infrastructure {
        return Err(ValidationError::MaskedLineage(
          "success supersedes retained failure without infrastructure classification",
        ));
      }
    }
    if attestation.retry == RetryClass::Complete && attestation.result == AttemptResult::Fail {
      failed_pending = true;
    } else if attestation.retry == RetryClass::Infrastructure {
      failed_pending = false;
    }
    predecessor = digest;
  }
  Ok(())
}

/// The canonical digest of one raw ledger line (the soak attempt chain
/// link). Trailing line breaks are not part of the digest, so producers
/// chain append-mode NDJSON records without retaining newline bytes.
///
/// # Panics
/// Never: the SHA-256 digest of a fixed input cannot fail.
#[must_use]
pub fn line_digest(line: &str) -> String {
  let mut hasher = Sha256::new();
  hasher.update(line.trim_end().as_bytes());
  crate::encode_hex(&hasher.finalize())
}

/// The canonical digest of one attempt record (the lineage chain link).
/// Each variable-width field is length-prefixed so its contents cannot
/// shift the boundary between adjacent fields.
///
/// # Panics
/// Never: the SHA-256 digest of a fixed input cannot fail.
#[must_use]
pub fn attempt_digest(attestation: &Attestation) -> String {
  let mut hasher = Sha256::new();
  for field in [
    attestation.commit.as_str(),
    &attestation.lock_digest,
    &attestation.provider_run_id,
    &attestation.attempt,
    &attestation.job,
    &attestation.target,
    attestation.retry.as_str(),
    &attestation.predecessor,
    match attestation.result {
      AttemptResult::Pass => "pass",
      AttemptResult::Fail => "fail",
    },
  ] {
    hasher.update((field.len() as u64).to_le_bytes());
    hasher.update(field.as_bytes());
  }
  hasher.update(attestation.budget_seconds.to_le_bytes());
  hasher.update(attestation.duration_seconds.to_le_bytes());
  hasher.update([u8::from(attestation.uninterrupted)]);
  crate::encode_hex(&hasher.finalize())
}

#[cfg(test)]
mod tests {
  use super::*;

  const COMMIT: &str = "3f2a1b";
  const LOCK: &str = "9c8d7e";

  fn attestation_line(overrides: &[(&str, String)]) -> String {
    let mut fields: Vec<(String, String)> = vec![
      ("schema".into(), ATTESTATION_SCHEMA.into()),
      ("commit".into(), COMMIT.into()),
      ("lock_digest".into(), LOCK.into()),
      ("provider_run_id".into(), "run-1".into()),
      ("attempt".into(), "1".into()),
      ("job".into(), "fuzz-wire_decode".into()),
      ("target".into(), "wire_decode".into()),
      ("budget_seconds".into(), "300".into()),
      ("duration_seconds".into(), "300".into()),
      ("uninterrupted".into(), "true".into()),
      ("retry".into(), "complete".into()),
      ("predecessor".into(), String::new()),
      ("result".into(), "pass".into()),
    ];
    for (key, value) in overrides {
      if let Some(slot) = fields.iter_mut().find(|(name, _)| name == key) {
        slot.1 = value.clone();
      } else {
        fields.push(((*key).to_owned(), value.clone()));
      }
    }
    let rendered = fields
      .iter()
      .map(|(key, value)| format!("\"{key}\":\"{value}\""))
      .collect::<Vec<_>>()
      .join(",");
    format!("{{{rendered}}}")
  }

  fn passing_attestation() -> Attestation {
    parse_attestation(&attestation_line(&[])).unwrap()
  }

  // The soak lineage chain links raw attempt lines by exact-content
  // digest; trailing line breaks never enter the digest.
  #[test]
  fn line_digest_links_raw_ledger_lines_without_line_breaks() {
    let line = "{\"schema\":\"x\",\"result\":\"pass\"}";
    assert_eq!(line_digest(line), line_digest(&format!("{line}\n")));
    assert_ne!(line_digest(line), line_digest("{\"schema\":\"x\"}"));
    assert_eq!(
      line_digest(""),
      "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
  }

  #[test]
  fn attempt_digest_binds_each_attestation_field() {
    let digest = attempt_digest(&passing_attestation());
    for (name, replacement) in [
      ("commit", "123abc"),
      ("lock_digest", "456def"),
      ("provider_run_id", "run-2"),
      ("attempt", "2"),
      ("job", "stable"),
      ("target", "quality-stable"),
      ("budget_seconds", "299"),
      ("duration_seconds", "301"),
      ("uninterrupted", "false"),
      ("retry", "infrastructure"),
      ("predecessor", digest.as_str()),
      ("result", "fail"),
    ] {
      let changed = parse_attestation(&attestation_line(&[(name, replacement.into())])).unwrap();
      assert_ne!(attempt_digest(&changed), digest, "unbound field: {name}");
    }
  }

  #[test]
  fn parse_attestation_accepts_ci_scalars() {
    let line = attestation_line(&[])
      .replace("\"300\"", "300")
      .replace("\"true\"", "true");
    assert_eq!(parse_attestation(&line).unwrap(), passing_attestation());
  }

  #[test]
  fn parse_attestation_rejects_noncanonical_objects() {
    let line = attestation_line(&[]);
    for invalid in [
      line.replace("\"predecessor\":\"\",", ""),
      line.replace('}', r#","extra":"value"}"#),
      line.replace('}', r#","result":"pass"}"#),
      line.replacen(',', " ", 1),
      line.replace('}', ",}"),
      line.replace("\"run-1\"", "null"),
      line.replace("run-1", "run\\1"),
      line.replace("run-1", "run\n1"),
      line.replace("\"300\"", "+300"),
      line.replace("\"300\"", "0300"),
      line.replace("\"true\"", "1"),
    ] {
      assert!(parse_attestation(&invalid).is_err(), "accepted {invalid}");
    }
  }

  // The complete current-semantic record passes preflight.
  #[test]
  fn complete_attestation_passes_preflight() {
    let attestation = passing_attestation();
    assert_eq!(attestation.commit, COMMIT);
    validate_attestation(&attestation, COMMIT, LOCK, 300).unwrap();
    validate_lineage(&[attestation]).unwrap();
  }

  // Interrupted runs, missing attestations, short
  // durations, and identity mismatches all fail closed.
  #[test]
  fn incomplete_or_under_budget_evidence_is_rejected() {
    let interrupted =
      parse_attestation(&attestation_line(&[("uninterrupted", "false".into())])).unwrap();
    assert_eq!(
      validate_attestation(&interrupted, COMMIT, LOCK, 300),
      Err(ValidationError::Interrupted)
    );

    let short =
      parse_attestation(&attestation_line(&[("duration_seconds", "299".into())])).unwrap();
    assert_eq!(
      validate_attestation(&short, COMMIT, LOCK, 300),
      Err(ValidationError::UnderBudget)
    );

    let reduced_budget =
      parse_attestation(&attestation_line(&[("budget_seconds", "60".into())])).unwrap();
    assert_eq!(
      validate_attestation(&reduced_budget, COMMIT, LOCK, 300),
      Err(ValidationError::UnderBudget)
    );

    let wrong_commit = passing_attestation();
    assert_eq!(
      validate_attestation(&wrong_commit, "other-commit", LOCK, 300),
      Err(ValidationError::CommitMismatch)
    );
    let wrong_lock = passing_attestation();
    assert_eq!(
      validate_attestation(&wrong_lock, COMMIT, "other-lock", 300),
      Err(ValidationError::CommitMismatch)
    );

    // A missing field is a rejection, not a default.
    let missing = attestation_line(&[("commit", String::new())]);
    assert!(matches!(
      parse_attestation(&missing),
      Err(ValidationError::MissingField("commit"))
    ));

    // An unknown schema tag is a rejection.
    let stale = attestation_line(&[(
      "schema",
      "radiata.woooo.tech/schemas/test-attestation-v0".into(),
    )]);
    assert!(matches!(
      parse_attestation(&stale),
      Err(ValidationError::UnknownSchema(_))
    ));

    // A missing attestation cannot pass: there is nothing to validate.
    assert!(parse_attestation("").is_err());
    assert!(parse_attestation("not-json").is_err());
  }

  // A product failure, a missing predecessor, an invalid
  // retry classification, a replacement run, and a later successful rerun
  // can never supersede retained failed evidence.
  #[test]
  fn masked_attempt_lineages_are_rejected() {
    // A later successful attempt cannot mask a retained product failure.
    let failed = parse_attestation(&attestation_line(&[("result", "fail".into())])).unwrap();
    let mut rerun = passing_attestation();
    rerun.attempt = "2".into();
    rerun.predecessor = attempt_digest(&failed);
    assert_eq!(
      validate_lineage(&[failed, rerun]),
      Err(ValidationError::MaskedLineage(
        "success supersedes retained failure without infrastructure classification"
      ))
    );

    // A missing predecessor breaks the chain.
    let mut orphan = passing_attestation();
    orphan.attempt = "2".into();
    assert_eq!(
      validate_lineage(&[passing_attestation(), orphan]),
      Err(ValidationError::MaskedLineage(
        "predecessor digest mismatch"
      ))
    );

    // An invalid retry classification fails closed.
    let invalid = attestation_line(&[("retry", "retried-because-green-please".into())]);
    assert!(matches!(
      parse_attestation(&invalid),
      Err(ValidationError::InvalidField("retry"))
    ));

    // A replacement run that reuses attempt 1 with a different predecessor
    // is a broken chain.
    let mut replacement = passing_attestation();
    replacement.predecessor = "fabricated".into();
    assert_eq!(
      validate_lineage(&[passing_attestation(), replacement]),
      Err(ValidationError::MaskedLineage(
        "predecessor digest mismatch"
      ))
    );

    // An independently classified infrastructure failure may start a new
    // lineage segment: the failed attempt stays retained and the retry
    // passes only through the infrastructure classification.
    let failed = parse_attestation(&attestation_line(&[("result", "fail".into())])).unwrap();
    let mut retried = passing_attestation();
    retried.attempt = "2".into();
    retried.retry = RetryClass::Infrastructure;
    retried.predecessor = attempt_digest(&failed);
    validate_lineage(&[failed, retried]).unwrap();
  }
}
