//! The canonical `admission` state-machine fuzz target.
//!
//! Derived operation sequences drive the admission commit/reconcile state
//! machine: propose, replay, share a generation across subjects, and
//! reject a conflicting key. Each subject keeps its own grant.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: &[u8]| {
  // Each two-byte operation may copy the growing reference store several
  // times. Bound live sequences only; ordered corpus replay uses every byte.
  const MAX_OPERATIONS: usize = 32;
  radiata::fuzz_adapters::admission(&input[..input.len().min(2 * MAX_OPERATIONS)]);
});
