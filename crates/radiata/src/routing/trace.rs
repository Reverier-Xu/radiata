//! Route and stream correlation identifiers.

use crate::identity::id::{Id, IdFamily, IdGenerator, Sealed};

pub struct TraceFamily;
impl Sealed for TraceFamily {}
impl IdFamily for TraceFamily {
  const GENERATOR: IdGenerator = IdGenerator::new("TraceId", "trace", "trace id");
}
pub type TraceId = Id<TraceFamily>;
