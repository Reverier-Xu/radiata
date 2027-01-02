# radiata

[English](README.md) · **简体中文** · [繁體中文](README.zh-TW.md) · [日本語](README.ja.md)

radiata 是一个用于构建点对点应用的 Rust 库。节点之间可以相互认证、同步成员信息和共享资源，还能直接传输字节流，或由其他成员中转。

数据的含义由应用决定。例如，聊天应用可以把通讯录作为共享资源同步，把每条消息作为字节流发送。接收端同意接收数据，并不代表消息已经保存，因此回执和重试由应用处理。

## 快速上手

需要 Rust 1.100 或更高版本。radiata 尚未发布到 crates.io，请直接从 Git 添加依赖：

```sh
cargo new radiata-demo
cd radiata-demo
cargo add radiata --git https://github.com/Reverier-Xu/radiata
cargo add tokio --features macros,rt-multi-thread
```

将 `src/main.rs` 替换为以下代码。示例在本机启动两个节点：第一个节点在回环地址上监听一个空闲端口并签发合并凭据，第二个节点使用该凭据通过 TLS 合并双方的集群。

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

运行 `cargo run`。程序会核对对端身份，成功后正常退出，不输出消息。每个节点都将身份和元数据保存在各自的 `.redb` 文件中。请妥善保管这些文件，只向可信节点提供合并凭据。生产环境请使用 redb，`memory_store()` 仅用于调试和测试。

## 元数据写入

存储提供方必须在同一个原子操作中核对版本和所有条件，并应用整批更改。`CommitUnknown` 表示写入可能已经成功。节点不会猜测结果或重放该批次，而是停止写入元数据，直到关闭节点并重新打开存储。重试前请先核对存储中的实际状态。

## 合并集群与观察成员

Alice 和 Bob 所在的集群都可以已有其他成员。只需一次获授权的 `merge` 就能连通两个集群。`wait()` 返回参与合并的两个节点的身份，不代表全网已原子地完成更新。成员信息、可信密钥绑定和资源随后异步收敛。

**合并时的清理检查点**：合并后的集群默认采用双方已有检查点中时间戳最大的一个，作用于双方的历史。只有一方有检查点时沿用该检查点；双方都没有时，合并不会创建检查点。水位通过元数据同步异步收敛。合并前，请确认两个集群各自已同步该水位及之前的所有退出决定，并停用过期副本。否则，离线成员可能错过已回收的退出记录，带回已移除的成员。

`node.members().get` 和 `list` 只显示本机已知的当前成员。`Reachable` 和 `Unreachable` 表示本机当前是否观察到可达路径，不决定成员资格。本机应用退出记录后，`get` 返回 `None`，`list` 不再列出该成员。不能仅凭缺席推断退出；要确认本机是否仍保留退出证据，请检查 `node.trust().list` 中相应密钥绑定的 `has_leave()`。

所有成员权限相同，宿主应用须保证它们持续可信。`node.leave(ack)` 会不可逆地替换本机身份、删除旧身份的核心元数据并停机。`node.remove(subject)` 为其他成员签发同样的退出记录，不会擦除对方的数据。[清理检查点](examples/cluster/#membership-changes)触发自动回收后，退出记录和密钥绑定会被遗忘，此时可轮换接收方凭据，再通过 `merge` 重新授权。

- [聊天示例](examples/chat/)：群组、私信、离线队列和已读回执。
- [集群示例](examples/cluster/)：集群合并、节点退出和故障恢复。
- 在本仓库的本地副本中运行 `cargo doc -p radiata --no-deps --open`，查看 API 参考和 `radiata::guide` 集成指南。

## 致谢

由 [Reverier-Xu](https://github.com/Reverier-Xu) 创建。感谢 [Tokio](https://tokio.rs/)、[rustls](https://github.com/rustls/rustls)、[redb](https://github.com/cberner/redb)、[sched](https://crates.io/crates/sched) 以及[其他依赖项目](crates/radiata/Cargo.toml)的维护者。

本项目采用 [GPL-2.0-only](LICENSE) 许可证。
