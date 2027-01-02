# radiata

**English** · [简体中文](README.zh-CN.md) · [繁體中文](README.zh-TW.md) · [日本語](README.ja.md)

radiata is a Rust library for building peer-to-peer applications. Nodes authenticate each other, keep membership and shared resources in sync, and send byte streams directly or through other members.

Your application decides what the bytes mean. For example, a chat app can share its roster as a resource and send each message as a stream. An admission acknowledgement doesn't prove the recipient saved the message, so the app handles receipts and retries.

## Quick start

You'll need Rust 1.100 or newer. radiata isn't published on crates.io yet, so add it from Git:

```sh
cargo new radiata-demo
cd radiata-demo
cargo add radiata --git https://github.com/Reverier-Xu/radiata
cargo add tokio --features macros,rt-multi-thread
```

Replace `src/main.rs` with the following. It starts two nodes on your machine. The first listens on a free loopback port and issues a credential. The second uses it to merge their clusters over TLS.

```rust
use radiata::{Endpoint, NodeBuilder, Result, adapters::redb_store};

#[tokio::main]
async fn main() -> Result<()> {
    let alice = NodeBuilder::new(redb_store("alice.redb".into())).start().await?;
    let bob = NodeBuilder::new(redb_store("bob.redb".into())).start().await?;

    let listen = alice.listeners().create(Endpoint::parse("tls://127.0.0.1:0")?).await?;
    let endpoint = listen.wait().await?.endpoint().clone();
    let invite = alice.credentials().issue().await?.wait().await?;

    let merge = bob.merge(endpoint, invite.into_credential()).await?;
    let merged = merge.wait().await?;
    assert_eq!(merged.peer(), alice.local_node().await?.node_id());

    bob.shutdown().await?;
    alice.shutdown().await?;
    Ok(())
}
```

Run `cargo run`. The program checks the peer's identity and exits silently on success. Each node keeps its identity and metadata in its own `.redb` file. Protect these files and share merge credentials only with trusted peers. Use redb in production; `memory_store()` is for debugging and tests only.

## Metadata writes

A storage provider must check the revision and conditions and apply the whole batch atomically. `CommitUnknown` means the write may have succeeded. The node does not guess the outcome or replay the batch. It stops metadata writes until you shut down and reopen the store. Check the stored state before retrying.

## Merging clusters and observing members

Alice and Bob can each already belong to a cluster with other members. One authorized `merge` connects the clusters. `wait()` identifies the two peers, not an atomic update across the network. Membership, trusted key bindings and resources converge asynchronously.

**Cleanup checkpoints on merge:** The merged cluster adopts the greatest existing checkpoint timestamp from either side for both histories. If only one cluster has a checkpoint, it applies to both. If neither does, merging creates none. The watermark spreads through asynchronous metadata sync. Before merging, ensure each cluster has converged on all departures at or below that watermark and retire stale replicas. Otherwise an offline peer can miss a collected leave record and bring a removed member back into the directory.

`node.members().get` and `list` show current members known locally. `Reachable` and `Unreachable` describe whether this node currently observes a path, not whether the peer belongs to the cluster. Once a leave is applied, `get` returns `None` and `list` omits the peer. Absence alone does not prove departure. Check `has_leave()` on the key binding in `node.trust().list` for retained evidence.

All members have equal authority. Your application must ensure they remain trustworthy. `node.leave(ack)` irreversibly replaces the local identity, deletes its old core metadata, and shuts down the node. `node.remove(subject)` signs the same leave for a peer without erasing its data. Once a [cleanup checkpoint](examples/cluster/#membership-changes) has led to collection of the leave and binding, rotate the receiver's credential and use `merge` for fresh authorization.

- [Chat example](examples/chat/) — groups, direct messages, offline queues, and read receipts.
- [Cluster example](examples/cluster/) — merging clusters, leaving, and recovering from node failures.
- For the API reference and `radiata::guide`, run `cargo doc -p radiata --no-deps --open` in a clone of this repository.

## Credits

Created by [Reverier-Xu](https://github.com/Reverier-Xu). Thanks to the maintainers of [Tokio](https://tokio.rs/), [rustls](https://github.com/rustls/rustls), [redb](https://github.com/cberner/redb), [sched](https://crates.io/crates/sched), and the other [dependencies](crates/radiata/Cargo.toml) that make radiata possible.

Licensed under [GPL-2.0-only](LICENSE).
