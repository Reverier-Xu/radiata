# radiata

A Rust library crate providing authenticated peer-to-peer connectivity, opaque packet streams, and
convergent core metadata for group applications: identity bindings, credential-authorized cluster
composition, membership and resource convergence, and a routed data plane. The transport is the
endpoint's scheme: direct TLS 1.3, WebSocket over TLS 1.3, plaintext TCP, or a caller-registered
medium.

radiata is a deterministic relay-node runtime, not an application. It owns the wire: transport
security, session admission, anti-entropy, storage durability, and route authorization. Your
application owns the semantics that ride on top — the crate never interprets payload bytes.

> **Status:** pre-release (`0.0.x`), unpublished on crates.io; the authoritative API reference is
> the crate's rustdoc (`cargo doc`).

## Features

- **Authenticated membership** — merge into a cluster through any single live member with join
  credentials; identity bindings converge to every peer and anchor all further authentication.
- **Any-one-route connectivity** — a node is connected when at least one authenticated path
  exists. While fully isolated, the recovery plane dials the member table with bounded fan-out and
  backoff; while connected, the connection-degree maintenance plane dials uniformly random
  unconnected members until the node holds its target peer degree — the exact isolated-vertex
  formula `k(n)` derived from the cluster size, or an operator override — so a mesh survives any
  single member's loss without a hub.
- **Convergent metadata** — signed resources (last-writer-wins versioned registers with CAS
  conditional writes) and owner-marked member descriptors, both delivered by bounded-page
  anti-entropy with admission-ack delivery truth and per-key watermarks.
- **Routed data plane** — opaque packet streams to an exact node or a label-selector-matched set:
  direct delivery when connected, relay through a replaceable next-hop policy otherwise; constant
  memory, bounded queues, no persistence, no replay.
- **Crash-safe storage** — journaled conditional transactions over a pluggable provider SPI with a
  production [redb](https://github.com/cberner/redb) adapter, a test-only JSON adapter, and a
  backend-neutral contract suite both adapters must satisfy byte-for-byte.
- **Post-quantum public-key cryptography** — ML-DSA-65 signatures for identity records and
  session authentication (FIPS 204), ML-KEM-768 key encapsulation (FIPS 203), TLS 1.3 with
  the hybrid `X25519MLKEM768` key exchange, and caller-registerable signature/KEM schemes.
- **Extension points** — `KeyProvider` (your keystore), `SignatureScheme` / `KemScheme`
  (your algorithms), `StorageFactory` (your backend), `PacketConsumer` (your wire protocol),
  `RouteNextHop` / `LoadBalancingPolicy` (your routing).

## Installation

radiata is not yet published to crates.io; depend on the repository directly:

```toml
[dependencies]
radiata = { git = "https://github.com/Reverier-Xu/radiata" }
tokio = { version = "1.54", features = ["rt-multi-thread", "macros"] }
```

The default feature set enables the production `redb` storage adapter. `audit` (structured
semantic-path events used by the scenario fuzz harness) is opt-in. Rust 1.100 or newer is required.

## Quick start

A node needs two things: a storage factory and a configuration. Identity keys are custody-managed
by default — the node stores its identity seed inside the metadata storage itself, in a reserved
namespace that is never synced and never exposed to features, so keys and metadata share one
backup and one restart story. When the key must live elsewhere (a separate volume, an HSM, a
cloud KMS), implement `radiata::extension::KeyProvider` and pass it to
[`NodeBuilder::keys`](#documentation) (see the [`radiata::guide` chapter](#documentation)).

```rust
use radiata::{adapters::redb_store, Endpoint, NodeBuilder, NodeConfig, Result};

#[tokio::main]
async fn main() -> Result<()> {
    let storage = redb_store("node-data/store.redb".into());

    // Bootstrap a new cluster by listening; join an existing one by
    // additionally running `node.join` through any live member.
    let node = NodeBuilder::new(storage)
        .config(NodeConfig::new())
        .start()
        .await?;
    node
        // The direct TLS 1.3 transport is the default choice. Use the
        // `wss://` scheme instead when the node sits behind a proxy or
        // firewall that only passes web traffic (the WebSocket upgrade
        // masquerades as HTTPS), and `tcp://` only for closed intranet
        // segments with devices that cannot run TLS 1.3.
        .listeners()
        .create(Endpoint::parse("tls://node1.example.net:9443")?)
        .await?
        // Admission is fast; `wait` drives the bind to its terminal
        // phase and resolves with the listener view.
        .wait()
        .await?;
    Ok(())
}
```

The deployment-facing surface is deliberately small: **join** (one credential-authorized merge),
**send** (packets over the routed data plane), and **leave** (terminal departure with identity
replacement). Routing, recovery, and convergence are the library's responsibility; your code
registers extensions before the node starts and drives the resource accessors and
operation verbs through the `NodeHandle` afterward. Every mutating verb admits fast and returns a
`Task<T>`: `task.wait().await` resolves with the verb's historical result, and `node.tasks()` (plus
the `TaskChanged` event) observes the node's admitted operations (see the `radiata::guide` chapter
[operations are tasks](#documentation)).

### Custom transports

Beyond the three built-ins, a caller can register its own medium — an ESP-NOW radio, an 802.11
link, a serial bus — by implementing `TransportProvider` (one ordered, reliable byte stream per
session) and registering an addressing scheme for it:

```rust,ignore
let mut extensions = ExtensionRegistry::new();
extensions.register_transport(TransportName::parse("espnow")?, Arc::new(EspnowTransport::new()))?;
let node = NodeBuilder::new(storage).extensions(extensions).start().await?;
// Peers address the medium through the canonical form `<name>://<opaque>`:
node
    .listeners()
    .create(Endpoint::parse("espnow://aa:bb:cc:dd:ee:ff")?)
    .await?
    .wait()
    .await?;
```

A caller operating many transports registers many scheme names; each name is unique per node and
binds node-locally (endpoints exchanged across nodes assume both sides bound the name identically;
a mismatch fails the session handshake's identity proofs, never silently). Core owns every wire
semantic above your bytes — framing, bounds, keepalive, and the join hint — so an implementation
cannot corrupt message boundaries; the medium contributes no confidentiality by itself.

## Security and trust model

radiata defends the **wire**, not the members. Every session authenticates through its handshake
transcript, merge credentials, and ML-DSA-65 signature verification against retained identity
bindings; TLS-class endpoints (`tls://`, `wss://`) carry TLS 1.3 with ephemeral ML-DSA-65
certificates, the hybrid `X25519MLKEM768` key exchange, and exporter binding, and a
plaintext-class endpoint leaves channel confidentiality to the operator and the medium. What the
crate deliberately does not defend against is a member that is hostile despite being properly
admitted. The peer-trust model asks the deployment for three guarantees:

1. **Only trusted nodes are merged.** A malicious full member is indistinguishable from a
   man-in-the-middle on the path; Sybil growth, collusion, and hostile metadata are the
   deployment's responsibility.
2. **Cleanup checkpoints are issued only against a fully converged cluster.** Every node must be
   online and reachable, and node wall clocks must agree within one second: the checkpoint is a
   wall-clock watermark, and the tombstone stamps it collects are written by each subject's own
   clock. radiata uses UNIX timestamps exclusively — there is no timezone or local-time semantics
   anywhere in the crate — so clock agreement, not timezone configuration, is the deployment's
   obligation. Deviating degrades to metadata hygiene for key-dead subjects, never to security
   failures.
3. **Cleaned subjects stay decommissioned until their evidence is collected.** A `cleanup_node`
   tombstone is terminal for as long as it lives: the subject cannot authenticate and is excluded
   from recovery. A checkpoint GC that collects the tombstone retires the pinned binding in the
   same transaction, after which the same `NodeId` may re-merge under a new key; a mistakenly
   cleaned node that must return before collection re-merges as a new `NodeId`.

## Documentation

- **Integration guide** — `radiata::guide` in the rustdoc: resource-version round trips across
  process boundaries, the any-one-route contract, operations-as-tasks (`wait`/`tasks()`/
  `TaskChanged`), and step-by-step wiring for the three extension points, each with compiling
  examples.
- **API reference** — `cargo doc --open`. The code and its comments are the single source of
  truth; module-level rustdoc carries the architecture and design constraints.

## Examples

Two end-to-end examples live under [`examples/`](examples/), written from an external consumer's
perspective and exercised by container-level suites (podman; not part of the CI gates):

- **[chat](examples/chat/)** — a decentralized chat room: roster, groups, announcements, and DMs
  over one cluster, including offline queueing and a model-driven scenario fuzz harness.
- **[cluster](examples/cluster/)** — a governance-flavored grid: credential joins, two independent
  clusters healing into a federation, leave/revoke/cleanup, and crash scenarios.

```bash
cd examples/chat
./up.sh && python3 test_chat.py && ./down.sh
```

## Development

The workspace gates every change on zero warnings:

```bash
tombi format --check
cargo +nightly fmt --all -- --check   # rustfmt.toml uses unstable options
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
cargo test --workspace --all-features --locked
```

Source-level invariants run as ordinary unit tests next to the code they pin (the built-in tag
inventory's owner-source scan, the pending-store namespace and singleton-key exactness). The
public API surface anchors are `tests/public_abi.rs`, an `#[ignore]`d test the dedicated CI
`abi` job runs against the `cargo-public-api` rendering: superseded exports must never return
and no implementation type may leak into the public surface. Only tool-dependent and long-running
lanes stay as scripts: `scripts/verify-soak.sh`,
`scripts/verify-evidence-validator.sh`, `scripts/verify-decoder-fuzz.sh`,
`scripts/verify-state-fuzz.sh`, `scripts/verify-simulation-artifacts.sh`, and
the `scripts/verify-release.sh` launcher. Convergence-timing SLO evidence is
operator-run on top of those gates — a green CI run is functional evidence,
not deadline evidence; the note in `scripts/verify-release.sh` records the
strict-profile command (`RADIATA_SLO_PROFILE_STRICT=1`) and the 16-node OCI
profile the bound was quantified on. The `unsafe` keyword is forbidden
crate-wide, and production code denies `unwrap()`/`expect()` and ad-hoc
console output through the `tracing` facade.

## License

Licensed under [GPL-2.0-only](https://www.gnu.org/licenses/old-licenses/gpl-2.0.html).
