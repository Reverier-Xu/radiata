//! Public ABI surface guards.
//!
//! One test renders the crate's public API with `cargo-public-api` and
//! asserts the semantic anchors: the superseded exports that must never
//! return and the implementation types that must never leak into the
//! public surface. The rendering itself is not frozen: signature-level
//! compatibility across releases belongs to a semver check against the
//! published tag, not to a checked-in snapshot.
//!
//! The check is `#[ignore]`d because it needs `cargo-public-api` and a
//! nightly rustdoc, which the ordinary test matrix does not carry. The
//! dedicated `abi` CI job installs both and runs:
//!
//! ```text
//! cargo test --locked --all-features --test public_abi \
//!   public_api_surface_anchors_hold -- --ignored --exact
//! ```

use std::process::Command;

/// Exported names the public ABI must never carry.
const SUPERSEDED_EXPORTS: &[&str] = &[
  "radiata::NeighborPolicy",
  "radiata::NeighborPlan",
  "radiata::PopulationReader",
  "radiata::HlcTimestamp",
  "radiata::WallClock",
  "radiata::PacketTarget",
  "radiata::PacketPolicy",
  "radiata::PacketMetadata",
  "radiata::PacketBody",
  "radiata::OutboundPacket",
  "radiata::IncomingPacket",
  "radiata::NodeHandle::create_packet",
  "radiata::ClusterId",
  "radiata::ClusterView",
  "radiata::CreateCluster",
  "radiata::JoinCluster",
  "radiata::JoinCredential",
  "radiata::AdmissionView",
];

/// Implementation types that must never leak into the public ABI.
const FORBIDDEN_IMPLEMENTATION_TYPES: &[&str] = &[
  "tokio::sync::mpsc",
  "tokio::sync::broadcast",
  "tokio::sync::oneshot",
  "tokio::sync::watch",
  "tokio::task::JoinHandle",
  "tokio_rustls::",
  "rustls::",
  "minicbor::",
  "redb::",
  "serde_json::",
  "tokio_stream",
];

#[test]
#[ignore = "requires cargo-public-api and a nightly rustdoc; run via the abi CI job"]
fn public_api_surface_anchors_hold() {
  let current = cargo(&["public-api", "--all-features", "-sss"]);

  for token in SUPERSEDED_EXPORTS {
    assert!(
      !current.contains(token),
      "superseded export returned: {token}"
    );
  }
  for token in FORBIDDEN_IMPLEMENTATION_TYPES {
    assert!(
      !current.contains(token),
      "excluded implementation type in the public ABI: {token}"
    );
  }
}

/// Runs `cargo <args>` in the crate root and returns stdout, failing the
/// test with captured stderr when the command fails.
fn cargo(args: &[&str]) -> String {
  let output = Command::new("cargo")
    .args(args)
    .current_dir(env!("CARGO_MANIFEST_DIR"))
    .output()
    .unwrap_or_else(|error| panic!("spawn cargo {}: {error}", args.join(" ")));
  assert!(
    output.status.success(),
    "cargo {} failed:\n{}",
    args.join(" "),
    String::from_utf8_lossy(&output.stderr)
  );
  String::from_utf8(output.stdout).expect("cargo public-api emitted non-UTF-8 output")
}
