//! The reconciliation plane.
//!
//! The plane performs receiver-evidenced range reconciliation: lanes
//! exchange `(count, xor)` range fingerprints over their item-digest
//! space, and row bytes cross a session only for ranges whose
//! fingerprints prove the receiving side lacks them.
//!
//! - [`fingerprint`] - the digest-ordered aggregate index, the derived local
//!   view a lane negotiates over;
//! - [`digest`] - the frozen row-digest function every fingerprint aggregates
//!   (a wire-contract constant);
//! - [`wire`] - the reconcile v1 message contract: canonical CBOR encodings for
//!   ROOT/HINT/OFFER/NEED/ROWS/DONE, fail-closed decode, bounded shapes;
//! - [`engine`] - the per-session, per-lane negotiation state machine: pure
//!   deterministic drives from inputs (messages, local changes, root exchanges)
//!   to the exact outbound message set.

// The plane module wires the primitive, the wire contract, and the
// engine to the session and the tick.
pub(crate) mod digest;
pub(crate) mod engine;
// The fingerprint index is the plane's primitive. The engine drives the
// aggregate and range paths, while the count and membership probes
// (`len`, `is_empty`, `contains`, `Fingerprint::is_empty`) carry no caller
// in the plane, hence the `dead_code` allowance.
#[allow(dead_code)]
pub(crate) mod fingerprint;
// The lane seam: one policy per reconciled key space, implemented next
// to the module that owns the rows.
pub(crate) mod lane;
pub(crate) mod plane;
pub(crate) mod wire;

// The engine-level budget matrix: payload redundancy, hint traffic, and
// loss convergence over the same engine the plane drives.
#[cfg(test)]
mod budget;
