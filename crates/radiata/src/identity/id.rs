use std::{
  fmt,
  hash::{Hash, Hasher},
  marker::PhantomData,
  str,
  str::FromStr,
};

use crate::{Error, Result, api::Entropy};

/// The length of every identifier's random suffix.
const RANDOM_SUFFIX_LEN: usize = 21;
/// The suffix alphabet: lowercase letters and digits only, so
/// identifiers survive case-folding, URL, and human-transcription
/// paths unchanged.
const SUFFIX_ALPHABET: &str = "0123456789abcdefghijklmnopqrstuvwxyz";
/// The one separator between a family prefix and its suffix.
const SEPARATOR: char = '-';
/// The rejection-sampling draw width: 14 bytes (112 bits) cover the
/// suffix space (36^21 ~ 4.4e32 < 2^112 ~ 5.2e33) with an ~8% acceptance
/// rate, while a full u128 draw would reject all but ~10^-6 candidates.
const SUFFIX_DRAW_BYTES: usize = 14;
const SUFFIX_SPACE: u128 = suffix_space();

const fn suffix_space() -> u128 {
  let mut space = 1_u128;
  let mut exponent = 0;
  while exponent < RANDOM_SUFFIX_LEN {
    space *= 36;
    exponent += 1;
  }
  space
}

fn encode_suffix(mut value: u128) -> Result<String> {
  let alphabet = SUFFIX_ALPHABET.as_bytes();
  let mut suffix = [0_u8; RANDOM_SUFFIX_LEN];
  let mut index = RANDOM_SUFFIX_LEN;
  while index > 0 {
    index -= 1;
    let digit = usize::try_from(value % 36).map_err(|_| Error::internal("id suffix digit"))?;
    suffix[index] = alphabet[digit];
    value /= 36;
  }
  str::from_utf8(&suffix)
    .map(str::to_owned)
    .map_err(|_| Error::internal("id suffix"))
}

/// Composes one deterministic identifier: `{prefix}-{suffix}` with the
/// suffix encoded from `value`. The single naming generator for the
/// derived identifier families (migration and receipt transactions);
/// random identifiers compose through [`random_prefixed_id`], and both
/// share this exact shape.
fn prefixed_id(prefix: &str, value: u128) -> Result<String> {
  Ok(format!("{prefix}{SEPARATOR}{}", encode_suffix(value)?))
}

/// Draws one canonical identifier suffix and composes
/// `{prefix}-{suffix}`: 112-bit rejection sampling below the exact
/// suffix space, so every generated identifier validates and every
/// valid suffix is equally likely.
fn random_prefixed_id(prefix: &str, entropy: &dyn Entropy) -> Result<String> {
  loop {
    let mut draw = [0_u8; SUFFIX_DRAW_BYTES];
    entropy.fill(&mut draw)?;
    let mut candidate = [0_u8; 16];
    candidate[16 - SUFFIX_DRAW_BYTES..].copy_from_slice(&draw);
    let value = u128::from_be_bytes(candidate);
    if value < SUFFIX_SPACE {
      return prefixed_id(prefix, value);
    }
  }
}

mod sealed {
  pub trait Sealed {}
}

/// The generation and validation policy of one identifier family.
///
/// The generator owns the prefix, error context, suffix format, and
/// deterministic mapping; identifier families only declare one
/// `IdGenerator` constant inside their [`IdFamily`] implementation.
#[doc(hidden)]
pub struct IdGenerator {
  name: &'static str,
  prefix: &'static str,
  context: &'static str,
}

impl IdGenerator {
  pub(crate) const fn new(name: &'static str, prefix: &'static str, context: &'static str) -> Self {
    Self {
      name,
      prefix,
      context,
    }
  }

  fn generate(&self, entropy: &dyn Entropy) -> Result<String> {
    random_prefixed_id(self.prefix, entropy)
  }

  fn encode_value(&self, value: u128) -> Result<String> {
    // The suffix space is `36^21 < 2^128`: an arbitrary 128-bit input is
    // reduced explicitly rather than silently truncated by the encoder.
    prefixed_id(self.prefix, value % SUFFIX_SPACE)
  }

  fn validate(&self, value: &str) -> Result<()> {
    validate_id(value, self.prefix, self.context)
  }
}

/// A family of canonical prefixed identifier values.
///
/// The trait is sealed: only the crate's own identifier families define
/// a prefix and a generator. Each family declares exactly one
/// [`IdGenerator`] constant; parsing, validation, display, ordering, and
/// generation are implemented once on [`Id`].
pub trait IdFamily: sealed::Sealed + 'static {
  const GENERATOR: IdGenerator;
}

/// One validated identifier of family `F`.
///
/// The value is always the canonical `{prefix}-{suffix}` text of its
/// family: the only constructors validate (or generate) against
/// [`IdFamily::GENERATOR`], so inner code can rely on the family
/// invariant without re-checking. Distinct families are distinct types
/// and cannot be substituted for one another.
pub struct Id<F: IdFamily> {
  value: String,
  _family: PhantomData<fn() -> F>,
}

impl<F: IdFamily> Id<F> {
  /// Parses and validates one canonical identifier of this family.
  pub fn parse(value: &str) -> Result<Self> {
    F::GENERATOR.validate(value)?;
    Ok(Self {
      value: value.to_owned(),
      _family: PhantomData,
    })
  }

  /// The canonical text form of this identifier.
  pub fn as_str(&self) -> &str {
    &self.value
  }

  /// Draws one fresh random identifier of this family.
  pub(crate) fn generate(entropy: &dyn Entropy) -> Result<Self> {
    Ok(Self {
      value: F::GENERATOR.generate(entropy)?,
      _family: PhantomData,
    })
  }

  /// Builds one deterministic identifier of this family from `value`,
  /// explicitly reduced into the suffix space.
  pub(crate) fn from_value(value: u128) -> Result<Self> {
    Ok(Self {
      value: F::GENERATOR.encode_value(value)?,
      _family: PhantomData,
    })
  }
}

impl<F: IdFamily> Clone for Id<F> {
  fn clone(&self) -> Self {
    Self {
      value: self.value.clone(),
      _family: PhantomData,
    }
  }
}

impl<F: IdFamily> PartialEq for Id<F> {
  fn eq(&self, other: &Self) -> bool {
    self.value == other.value
  }
}

impl<F: IdFamily> Eq for Id<F> {}

impl<F: IdFamily> PartialOrd for Id<F> {
  fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
    Some(self.cmp(other))
  }
}

impl<F: IdFamily> Ord for Id<F> {
  fn cmp(&self, other: &Self) -> std::cmp::Ordering {
    self.value.cmp(&other.value)
  }
}

impl<F: IdFamily> Hash for Id<F> {
  fn hash<H: Hasher>(&self, state: &mut H) {
    self.value.hash(state);
  }
}

impl<F: IdFamily> fmt::Display for Id<F> {
  fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
    formatter.write_str(&self.value)
  }
}

impl<F: IdFamily> fmt::Debug for Id<F> {
  fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
    formatter
      .debug_tuple(F::GENERATOR.name)
      .field(&self.value)
      .finish()
  }
}

impl<F: IdFamily> FromStr for Id<F> {
  type Err = Error;

  fn from_str(value: &str) -> Result<Self> {
    Self::parse(value)
  }
}

pub struct NodeFamily;
impl sealed::Sealed for NodeFamily {}
impl IdFamily for NodeFamily {
  const GENERATOR: IdGenerator = IdGenerator::new("NodeId", "node", "node id");
}
pub type NodeId = Id<NodeFamily>;

pub struct TraceFamily;
impl sealed::Sealed for TraceFamily {}
impl IdFamily for TraceFamily {
  const GENERATOR: IdGenerator = IdGenerator::new("TraceId", "trace", "trace id");
}
pub type TraceId = Id<TraceFamily>;

pub struct TransactionFamily;
impl sealed::Sealed for TransactionFamily {}
impl IdFamily for TransactionFamily {
  const GENERATOR: IdGenerator = IdGenerator::new("TransactionId", "txn", "transaction id");
}
pub type TransactionId = Id<TransactionFamily>;

pub struct ListenerFamily;
impl sealed::Sealed for ListenerFamily {}
impl IdFamily for ListenerFamily {
  const GENERATOR: IdGenerator = IdGenerator::new("ListenerId", "listener", "listener id");
}
pub type ListenerId = Id<ListenerFamily>;

pub struct SessionFamily;
impl sealed::Sealed for SessionFamily {}
impl IdFamily for SessionFamily {
  const GENERATOR: IdGenerator = IdGenerator::new("SessionId", "session", "session id");
}
pub type SessionId = Id<SessionFamily>;

pub struct TaskFamily;
impl sealed::Sealed for TaskFamily {}
impl IdFamily for TaskFamily {
  const GENERATOR: IdGenerator = IdGenerator::new("TaskId", "task", "task id");
}
pub type TaskId = Id<TaskFamily>;

pub struct KeyOperationFamily;
impl sealed::Sealed for KeyOperationFamily {}
impl IdFamily for KeyOperationFamily {
  const GENERATOR: IdGenerator = IdGenerator::new("KeyOperationId", "keyop", "key operation id");
}
pub type KeyOperationId = Id<KeyOperationFamily>;

pub struct GenerationFamily;
impl sealed::Sealed for GenerationFamily {}
impl IdFamily for GenerationFamily {
  const GENERATOR: IdGenerator =
    IdGenerator::new("GenerationId", "gen", "credential generation id");
}
pub(crate) type GenerationId = Id<GenerationFamily>;

pub struct MergeFamily;
impl sealed::Sealed for MergeFamily {}
impl IdFamily for MergeFamily {
  const GENERATOR: IdGenerator = IdGenerator::new("MergeId", "merge", "merge id");
}
pub(crate) type MergeId = Id<MergeFamily>;

/// Validates one canonical prefixed identifier: exact `prefix`, one
/// `-` separator, and [`RANDOM_SUFFIX_LEN`] lowercase alphanumeric
/// characters. Shared by every identifier family so the naming rules
/// cannot diverge between callers.
fn validate_id(value: &str, prefix: &str, context: &'static str) -> Result<()> {
  let bytes = value.as_bytes();
  let separator = prefix.len();
  let expected_len = separator + 1 + RANDOM_SUFFIX_LEN;
  if bytes.len() != expected_len
    || !bytes.starts_with(prefix.as_bytes())
    || bytes[separator] != SEPARATOR as u8
    || !bytes[separator + 1..].iter().copied().all(is_suffix_char)
  {
    return Err(Error::invalid_input(context));
  }

  Ok(())
}

const fn is_suffix_char(byte: u8) -> bool {
  byte.is_ascii_digit() || byte.is_ascii_lowercase()
}

#[cfg(test)]
mod tests {
  use super::{RANDOM_SUFFIX_LEN, SUFFIX_SPACE, TaskId, TransactionId};
  use crate::{ErrorKind, identity::testing::SequenceEntropy};

  #[test]
  fn ids_round_trip_their_canonical_shape() {
    let id = TaskId::from_value(7).expect("deterministic id");
    assert!(id.as_str().starts_with("task-"));
    assert_eq!(id.as_str().len(), "task-".len() + RANDOM_SUFFIX_LEN);
    assert_eq!(TaskId::parse(id.as_str()).ok(), Some(id.clone()));
    assert_eq!(id.to_string(), id.as_str());
  }

  #[test]
  fn validation_rejects_other_families_and_malformed_suffixes() {
    let error = TaskId::parse("txn-000000000000000000001").unwrap_err();
    assert_eq!(error.kind(), ErrorKind::InvalidInput);
    assert_eq!(error.context(), "task id");
    for value in [
      "task-00000000000000000000",
      "task-000000000000000000001x",
      "task_000000000000000000001",
      "task-00000000000000000000A",
    ] {
      assert!(TaskId::parse(value).is_err(), "{value}");
    }
  }

  #[test]
  fn deterministic_values_reduce_explicitly_into_the_suffix_space() {
    let zero = TransactionId::from_value(0).expect("zero");
    let wrapped = TransactionId::from_value(SUFFIX_SPACE).expect("wrapped");
    assert_eq!(zero, wrapped);
    let five = TransactionId::from_value(5).expect("five");
    let wrapped_five = TransactionId::from_value(SUFFIX_SPACE + 5).expect("wrapped five");
    assert_eq!(five, wrapped_five);
  }

  #[test]
  fn random_generation_produces_parseable_ids() {
    let entropy = SequenceEntropy::default();
    let task = TaskId::generate(&entropy).expect("task id");
    let transaction = TransactionId::generate(&entropy).expect("transaction id");
    assert_eq!(TaskId::parse(task.as_str()).unwrap(), task);
    assert_eq!(
      TransactionId::parse(transaction.as_str()).unwrap(),
      transaction
    );
    assert_eq!(entropy.fills(), 2);
  }
}
