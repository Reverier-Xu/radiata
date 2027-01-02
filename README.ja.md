# radiata

[English](README.md) · [简体中文](README.zh-CN.md) · [繁體中文](README.zh-TW.md) · **日本語**

radiata は、ピアツーピアのアプリケーションを開発するための Rust ライブラリです。ノード同士が相互に認証し、メンバー情報や共有リソースを同期します。バイトストリームは相手に直接送ることも、ほかのメンバーを経由して送ることもできます。

データの扱いはアプリケーションが決めます。たとえばチャットアプリなら、連絡先を共有リソースとして同期し、メッセージは 1 件ずつストリームで送信できます。相手がストリームの受け入れを承認しても、メッセージを保存したとは限りません。受信確認や再送はアプリケーション側で行います。

## クイックスタート

Rust 1.100 以降が必要です。radiata はまだ crates.io で公開していないため、Git から直接追加してください。

```sh
cargo new radiata-demo
cd radiata-demo
cargo add radiata --git https://github.com/Reverier-Xu/radiata
cargo add tokio --features macros,rt-multi-thread
```

`src/main.rs` を次のコードに置き換えます。この例では、手元のマシンで 2 つのノードを起動します。最初のノードはループバックアドレスの空きポートで接続を待ち受け、統合用の認証情報を発行します。もう一方のノードは、その認証情報を使って TLS 経由で双方のクラスタを統合します。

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

`cargo run` を実行してください。プログラムは接続先のノード ID を確認し、成功すると何も出力せずに終了します。各ノードは自身の識別情報とメタデータを別々の `.redb` ファイルに保存します。ファイルは安全に保管し、統合用の認証情報は信頼できる相手だけに渡してください。本番環境では redb を使用してください。`memory_store()` はデバッグとテスト専用です。

## メタデータの書き込み

ストレージプロバイダーは、リビジョンとすべての条件の確認からバッチ全体の適用までをアトミックに行う必要があります。`CommitUnknown` は、書き込みがすでに成功している可能性を示します。ノードは結果を推測したり、バッチを再実行したりしません。ノードを停止してストアを開き直すまで、メタデータの書き込みは停止します。再試行の前に保存済みの状態を確認してください。

## クラスタの統合とメンバーの確認

Alice と Bob のクラスタには、それぞれほかのメンバーがいても構いません。認可を受けた `merge` を 1 回実行すれば、両クラスタがつながります。`wait()` が返すのは統合を行った 2 つのノードの識別情報であり、ネットワーク全体が一度に更新されたことを示すものではありません。メンバー情報、信頼する鍵の対応付け、リソースはその後、非同期に各ノードへ伝わります。

**統合時のクリーンアップ用チェックポイント**：統合後のクラスタは、双方の既存のチェックポイントのうち最も新しい基準時刻を両方の履歴に適用します。片方にしかない場合はその値を引き継ぎ、どちらにもない場合は新たに作成しません。基準時刻はメタデータの同期を通じて非同期に伝わります。統合前に、その時刻までの離脱情報が各クラスタ内で行き渡っていることを確認し、古いレプリカの使用を停止してください。そうしないと、離脱記録の回収後に復帰したノードが、削除済みのメンバーを名簿に戻すおそれがあります。

`node.members().get` と `list` は自ノードが把握している現在のメンバーだけを返します。`Reachable` と `Unreachable` は現在経路を確認できるかどうかを表し、メンバー資格には影響しません。離脱記録を適用すると `get` は `None` を返し、`list` にも表示されなくなります。ただし、見つからないだけでは離脱したとは限りません。離脱記録が残っているかどうかは、`node.trust().list` で対応する鍵の `has_leave()` を確認してください。

メンバーの権限はすべて同じです。各メンバーを引き続き信頼できることはホストアプリケーションが保証します。`node.leave(ack)` は自ノードの識別情報を置き換え、旧識別情報のコアメタデータを削除してノードを停止します。この操作は取り消せません。`node.remove(subject)` は他のメンバーについて同じ離脱記録に署名し、相手のデータは削除しません。[クリーンアップのチェックポイント](examples/cluster/#membership-changes) に基づいて離脱記録と鍵の対応付けが自動削除された後は、受信側の認証情報を更新し、`merge` で改めて認可を受けることができます。

- [チャットの例](examples/chat/) — グループ、ダイレクトメッセージ、オフラインキュー、既読通知。
- [クラスタの例](examples/cluster/) — クラスタの統合、ノードの離脱、障害からの復旧。
- このリポジトリをクローンし、ルートディレクトリで `cargo doc -p radiata --no-deps --open` を実行すると、API リファレンスと統合ガイド `radiata::guide` を参照できます。

## 謝辞

作者は [Reverier-Xu](https://github.com/Reverier-Xu) です。[Tokio](https://tokio.rs/)、[rustls](https://github.com/rustls/rustls)、[redb](https://github.com/cberner/redb)、[sched](https://crates.io/crates/sched) をはじめ、[依存ライブラリ](crates/radiata/Cargo.toml)を保守してくださる皆さまに感謝します。

ライセンスは [GPL-2.0-only](LICENSE) です。
