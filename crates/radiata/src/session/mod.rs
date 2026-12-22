//! Authenticated session driver and keep-alive.
//!
//! Crate-private: the supervisor owns listener/session tasks and drives the
//! handshake state machine over the framed transport through this module.
//! Nothing here crosses the crate boundary.

mod driver;
mod inbound;
mod liveness;
pub(crate) mod pending;
mod queue;
pub(crate) mod stream;

use crate::identity::id::{Id, IdFamily, IdGenerator, Sealed};

pub struct SessionFamily;
impl Sealed for SessionFamily {}
impl IdFamily for SessionFamily {
  const GENERATOR: IdGenerator = IdGenerator::new("SessionId", "session", "session id");
}
pub type SessionId = Id<SessionFamily>;

pub(crate) use driver::{EstablishedSession, SessionDriver};
pub(crate) use inbound::{DeliveryLeg, LocalLeg};

// The connection frame rules live in the protocol domain; re-exported for
// the session test harness.
#[cfg(test)]
pub(crate) use crate::protocol::wire::connection_frame_rules;

#[cfg(test)]
mod tests;
