# radiata

[English](README.md) · [简体中文](README.zh-CN.md) · **繁體中文** · [日本語](README.ja.md)

radiata 是一套用來開發點對點應用程式的 Rust 函式庫。節點之間可以互相驗證身分、同步成員資訊和共享資源，也能直接傳輸位元組串流，或透過其他成員轉送。

資料的意義由應用程式決定。舉例來說，聊天程式可以把通訊錄當作共享資源來同步，並透過串流傳送每一則訊息。接收端同意接收資料，不代表訊息已經儲存，因此回條和重試機制由應用程式處理。

## 快速入門

需要 Rust 1.100 或更新版本。radiata 尚未發佈至 crates.io，請直接從 Git 加入相依套件：

```sh
cargo new radiata-demo
cd radiata-demo
cargo add radiata --git https://github.com/Reverier-Xu/radiata
cargo add tokio --features macros,rt-multi-thread
```

將 `src/main.rs` 的內容替換為以下程式碼。範例會在本機啟動兩個節點：第一個節點在回送位址上監聽一個可用的連接埠，並核發合併憑證；第二個節點使用這份憑證，透過 TLS 合併雙方的叢集。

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

執行 `cargo run`。程式會核對對方的身分，成功後正常結束，不會輸出訊息。每個節點都將身分和中繼資料儲存在各自的 `.redb` 檔案中。請妥善保管這些檔案，並只將合併憑證交給可信任的節點。正式環境請使用 redb，`memory_store()` 僅供除錯和測試。

## 中繼資料寫入

儲存提供者必須在同一個原子操作中核對版本和所有條件，並套用整批變更。`CommitUnknown` 表示寫入可能已經成功。節點不會猜測結果或重播該批次，而會停止寫入中繼資料，直到關閉節點並重新開啟儲存區。重試前請先核對儲存區中的實際狀態。

## 合併叢集與觀察成員

Alice 和 Bob 所在的叢集都可以已有其他成員。只需一次經授權的 `merge` 就能連通兩個叢集。`wait()` 傳回參與合併的兩個節點的身分，不代表整個網路已完成原子更新。成員資訊、可信任的金鑰繫結與資源隨後以非同步方式收斂。

**合併時的清理檢查點**：合併後的叢集預設採用雙方現有檢查點中時間戳記最大的一個，套用至雙方的歷史紀錄。只有一方有檢查點時沿用該檢查點；雙方都沒有時，合併不會建立檢查點。水位隨中繼資料同步而逐步收斂。合併前，請確認兩個叢集各自已同步該水位及之前的所有離開決定，並停用過期副本。否則離線成員可能錯過已回收的離開紀錄，讓已移除的成員重新出現。

`node.members().get` 和 `list` 只顯示本機已知的現有成員。`Reachable` 和 `Unreachable` 表示本機目前是否觀察到可達路徑，不決定成員資格。本機套用離開紀錄後，`get` 會傳回 `None`，`list` 不再列出該成員。不能只因查無成員就推斷對方已離開；要確認本機是否仍保留離開紀錄，請檢查 `node.trust().list` 中對應金鑰繫結的 `has_leave()`。

所有成員權限相同，主應用程式必須確保它們持續可信。`node.leave(ack)` 會不可逆地替換本機身分、刪除舊身分的核心中繼資料並關閉節點。`node.remove(subject)` 為其他成員簽發相同的離開紀錄，不會清除對方的資料。[清理檢查點](examples/cluster/#membership-changes)觸發自動回收後，離開紀錄和金鑰繫結會被移除，此時可輪替接收端的憑證，再透過 `merge` 重新授權。

- [聊天範例](examples/chat/)：群組、私訊、離線佇列和已讀回條。
- [叢集範例](examples/cluster/)：叢集合併、節點離開和故障復原。
- 在本機的專案根目錄執行 `cargo doc -p radiata --no-deps --open`，即可查看 API 參考文件和 `radiata::guide` 整合指南。

## 致謝

由 [Reverier-Xu](https://github.com/Reverier-Xu) 建立。感謝 [Tokio](https://tokio.rs/)、[rustls](https://github.com/rustls/rustls)、[redb](https://github.com/cberner/redb)、[sched](https://crates.io/crates/sched) 以及[其他相依套件](crates/radiata/Cargo.toml)的維護者。

本專案採用 [GPL-2.0-only](LICENSE) 授權條款。
