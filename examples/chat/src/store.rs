//! The chat message store: the customer-side source of truth for
//! everything outside radiata metadata. Inbox messages, outbound
//! messages, and their read states live in one JSON document under the
//! node's data directory, so a restarted node keeps its history and can
//! still emit (and receive) read receipts across restarts.

use std::{path::PathBuf, sync::Arc};

use serde::{Deserialize, Serialize};
use tokio::sync::{Mutex, OwnedMutexGuard};

/// One message received over the data channel.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct InboxMessage {
  pub msg_id: String,
  /// `dm` or `group`.
  pub kind: String,
  pub group: Option<String>,
  pub from_user: String,
  pub from_node: String,
  pub body: String,
  pub received_at_millis: u64,
  /// Set when the local user VIEWED the message (a `list` command).
  /// The read receipt is user-driven.
  pub seen: bool,
  pub seen_at_millis: Option<u64>,
}

/// One message (or receipt) this node sent, with its delivery state.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OutboxMessage {
  /// Local outbox id, also the wire id for ordinary messages.
  pub msg_id: String,
  /// A receipt references the author's message, not its own outbox id.
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub original_msg_id: Option<String>,
  /// `dm`, `group`, or `read`.
  pub kind: String,
  pub group: Option<String>,
  pub to_user: String,
  pub to_node: String,
  /// Absent for `read` receipts.
  pub body: Option<String>,
  pub created_at_millis: u64,
  /// `pending` (delivery not yet acknowledged), `sent`, or `read`.
  pub state: String,
  pub read_at_millis: Option<u64>,
}

impl OutboxMessage {
  /// Never substitute a local receipt id for a missing legacy reference.
  pub fn wire_id(&self) -> Option<&str> {
    if self.kind == "read" {
      self.original_msg_id.as_deref()
    } else {
      Some(&self.msg_id)
    }
  }
}

pub enum ReadResult {
  Ambiguous,
  Unchanged,
  Queued(Box<OutboxMessage>),
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct StoreData {
  inbox: Vec<InboxMessage>,
  outbox: Vec<OutboxMessage>,
  counter: u64,
}

/// The persisted chat state behind one node's HTTP surface.
#[derive(Debug)]
pub struct ChatStore {
  path: PathBuf,
  inner: Arc<Mutex<StoreData>>,
}

impl StoreData {
  fn next_id(&mut self, node: &str, millis: u64) -> Result<String, String> {
    self.counter = self
      .counter
      .checked_add(1)
      .ok_or("chat counter exhausted")?;
    Ok(format!("m-{millis}-{:04}-{node}", self.counter))
  }

  /// Only called on an unseen entry in the candidate document. The stream's
  /// declared origin survives relays; a later roster lookup could retarget it.
  fn see(&mut self, index: usize, node: &str) -> Result<OutboxMessage, String> {
    let now = now_millis();
    let msg_id = self.next_id(node, now)?;
    let message = &mut self.inbox[index];
    message.seen = true;
    message.seen_at_millis = Some(now);
    let receipt = OutboxMessage {
      msg_id,
      original_msg_id: Some(message.msg_id.clone()),
      kind: "read".to_owned(),
      group: message.group.clone(),
      to_user: message.from_user.clone(),
      to_node: message.from_node.clone(),
      body: None,
      created_at_millis: now,
      state: "pending".to_owned(),
      read_at_millis: None,
    };
    self.outbox.push(receipt.clone());
    Ok(receipt)
  }
}

fn now_millis() -> u64 {
  std::time::SystemTime::now()
    .duration_since(std::time::UNIX_EPOCH)
    .map(|age| age.as_millis() as u64)
    .unwrap_or(0)
}

impl ChatStore {
  /// Loads the persisted document, or starts empty when none exists. A
  /// corrupt document fails closed: the customer decides whether to
  /// delete it, the node never silently discards chat history.
  pub async fn open(path: PathBuf) -> Result<Self, String> {
    let data = match tokio::fs::read(&path).await {
      Ok(bytes) => serde_json::from_slice::<StoreData>(&bytes)
        .map_err(|error| format!("corrupt chat store {}: {error}", path.display()))?,
      Err(error) if error.kind() == std::io::ErrorKind::NotFound => StoreData::default(),
      Err(error) => return Err(format!("unreadable chat store: {error}")),
    };
    Ok(Self {
      path,
      inner: Arc::new(Mutex::new(data)),
    })
  }

  /// Keep the lock through rename and publication even if the HTTP request
  /// or stream consumer is cancelled while the filesystem work is running.
  async fn commit(
    &self, mut current: OwnedMutexGuard<StoreData>, next: StoreData,
  ) -> Result<(), String> {
    let path = self.path.clone();
    tokio::task::spawn_blocking(move || {
      let bytes = serde_json::to_vec(&next).map_err(|error| error.to_string())?;
      let temp = path.with_extension("json.tmp");
      std::fs::write(&temp, bytes).map_err(|error| error.to_string())?;
      std::fs::rename(temp, path).map_err(|error| error.to_string())?;
      *current = next;
      Ok(())
    })
    .await
    .map_err(|error| error.to_string())?
  }

  /// Legacy wire ids can collide across authors. Never rewrite an id: the
  /// author's outbox needs the original value to correlate the receipt.
  pub async fn record_inbox(
    &self, msg_id: &str, kind: &str, group: Option<String>, from_user: String, from_node: String,
    body: String,
  ) -> Result<(), String> {
    let current = self.inner.clone().lock_owned().await;
    if current.inbox.iter().any(|message| {
      message.msg_id == msg_id && message.from_node == from_node && message.from_user == from_user
    }) {
      return Ok(());
    }
    let mut data = current.clone();
    data.inbox.push(InboxMessage {
      msg_id: msg_id.to_owned(),
      kind: kind.to_owned(),
      group,
      from_user,
      from_node,
      body,
      received_at_millis: now_millis(),
      seen: false,
      seen_at_millis: None,
    });
    self.commit(current, data).await
  }

  /// Return the exact stored message so a first send and `/flush` agree.
  pub async fn record_outbox(
    &self, node: &str, group: Option<String>, to_user: String, to_node: String, body: String,
  ) -> Result<OutboxMessage, String> {
    let current = self.inner.clone().lock_owned().await;
    let mut data = current.clone();
    let now = now_millis();
    let message = OutboxMessage {
      msg_id: data.next_id(node, now)?,
      original_msg_id: None,
      kind: if group.is_some() { "group" } else { "dm" }.to_owned(),
      group,
      to_user,
      to_node,
      body: Some(body),
      created_at_millis: now,
      state: "pending".to_owned(),
      read_at_millis: None,
    };
    data.outbox.push(message.clone());
    self.commit(current, data).await?;
    Ok(message)
  }

  /// Marks one outbox entry delivered. Unknown ids are ignored: a
  /// duplicate delivery of the same wire message is idempotent.
  pub async fn mark_sent(&self, msg_id: &str) -> Result<(), String> {
    let current = self.inner.clone().lock_owned().await;
    let mut entries = current
      .outbox
      .iter()
      .enumerate()
      .filter(|(_, m)| m.msg_id == msg_id);
    let Some((index, message)) = entries.next() else {
      return Ok(());
    };
    if entries.next().is_some() {
      return Err("ambiguous local outbox id".to_owned());
    }
    if message.state != "pending" {
      return Ok(());
    }
    let mut data = current.clone();
    data.outbox[index].state = "sent".to_owned();
    self.commit(current, data).await
  }

  /// Only the matching recipient can acknowledge a DM or group fan-out entry.
  pub async fn mark_read(
    &self, msg_id: &str, by_user: &str, by_node: &str, group: Option<&str>,
  ) -> Result<bool, String> {
    let current = self.inner.clone().lock_owned().await;
    let mut entries = current.outbox.iter().enumerate().filter(|(_, m)| {
      m.msg_id == msg_id
        && m.to_user == by_user
        && m.to_node == by_node
        && m.group.as_deref() == group
        && m.kind == if group.is_some() { "group" } else { "dm" }
    });
    let Some((index, message)) = entries.next() else {
      return Ok(false);
    };
    if entries.next().is_some() {
      return Ok(false);
    }
    if message.state != "read" {
      let mut data = current.clone();
      data.outbox[index].state = "read".to_owned();
      data.outbox[index].read_at_millis = Some(now_millis());
      self.commit(current, data).await?;
    }
    Ok(true)
  }

  /// Viewing is the read event. Commit all newly seen entries and their
  /// pending receipts together before the caller attempts any network I/O.
  pub async fn list_inbox(
    &self, unread_only: bool, node: &str,
  ) -> Result<(Vec<InboxMessage>, Vec<OutboxMessage>), String> {
    let current = self.inner.clone().lock_owned().await;
    let mut next = None;
    let mut receipts = Vec::new();
    let mut selected = Vec::new();
    for (index, message) in current.inbox.iter().enumerate() {
      if !message.seen {
        let data = next.get_or_insert_with(|| current.clone());
        receipts.push(data.see(index, node)?);
        selected.push(data.inbox[index].clone());
      } else if !unread_only {
        selected.push(message.clone());
      }
    }
    selected.reverse();
    if let Some(data) = next {
      self.commit(current, data).await?;
    }
    Ok((selected, receipts))
  }

  pub async fn list_outbox(&self, pending_only: bool) -> Result<Vec<OutboxMessage>, String> {
    let data = self.inner.lock().await;
    let mut messages: Vec<OutboxMessage> = data
      .outbox
      .iter()
      .filter(|message| !pending_only || message.state == "pending")
      .cloned()
      .collect();
    messages.reverse();
    Ok(messages)
  }

  /// Pending entries for an explicit flush, including read receipts.
  pub async fn pending_outbound(&self) -> Result<Vec<OutboxMessage>, String> {
    let data = self.inner.lock().await;
    Ok(
      data
        .outbox
        .iter()
        .filter(|message| message.state == "pending")
        .cloned()
        .collect(),
    )
  }

  /// A bare legacy id can identify more than one author, even if only
  /// one of the matching messages remains unread.
  pub async fn mark_inbox_seen(&self, msg_id: &str, node: &str) -> Result<ReadResult, String> {
    let current = self.inner.clone().lock_owned().await;
    let mut entries = current
      .inbox
      .iter()
      .enumerate()
      .filter(|(_, m)| m.msg_id == msg_id);
    let Some((index, message)) = entries.next() else {
      return Ok(ReadResult::Unchanged);
    };
    if entries.next().is_some() {
      return Ok(ReadResult::Ambiguous);
    }
    if message.seen {
      return Ok(ReadResult::Unchanged);
    }
    let mut data = current.clone();
    let receipt = data.see(index, node)?;
    self.commit(current, data).await?;
    Ok(ReadResult::Queued(Box::new(receipt)))
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  async fn store(name: &str) -> ChatStore {
    let path = std::env::temp_dir().join(format!("chat-store-{name}-{}.json", std::process::id()));
    ChatStore::open(path).await.unwrap()
  }

  async fn receive(store: &ChatStore, author: &str) -> Result<(), String> {
    store
      .record_inbox(
        "m-123-0001-out",
        "dm",
        None,
        author.into(),
        format!("node-{author}"),
        format!("from {author}"),
      )
      .await
  }

  #[tokio::test]
  async fn legacy_id_collision_keeps_both_authors_after_restart() {
    let store = store("collision").await;
    receive(&store, "alice").await.unwrap();
    let store = ChatStore::open(store.path).await.unwrap();
    for (user, node) in [("alice", "node-bob"), ("bob", "node-alice")] {
      store
        .record_inbox(
          "m-123-0001-out",
          "dm",
          None,
          user.into(),
          node.into(),
          format!("{user} on {node}"),
        )
        .await
        .unwrap();
    }
    receive(&store, "alice").await.unwrap();
    assert!(matches!(
      store
        .mark_inbox_seen("m-123-0001-out", "reader")
        .await
        .unwrap(),
      ReadResult::Ambiguous
    ));
    assert!(store.pending_outbound().await.unwrap().is_empty());
    let (messages, receipts) = store.list_inbox(true, "reader").await.unwrap();
    std::fs::remove_file(store.path).unwrap();
    assert_eq!(receipts.len(), 3);
    assert_eq!(
      receipts
        .iter()
        .map(|r| &r.msg_id)
        .collect::<std::collections::BTreeSet<_>>()
        .len(),
      3
    );
    let targets = [
      ("alice", "node-alice"),
      ("alice", "node-bob"),
      ("bob", "node-alice"),
    ];
    for (receipt, (author, node)) in receipts.iter().zip(targets) {
      assert_eq!(receipt.to_user, author);
      assert_eq!(receipt.to_node, node);
      assert_eq!(receipt.wire_id(), Some("m-123-0001-out"));
    }
    assert_eq!(
      messages.iter().map(|m| m.body.as_str()).collect::<Vec<_>>(),
      ["bob on node-alice", "alice on node-bob", "from alice"]
    );
  }

  #[tokio::test]
  async fn seen_and_receipt_survive_restart_before_send() {
    let store = store("seen").await;
    receive(&store, "alice").await.unwrap();
    store.list_inbox(true, "reader").await.unwrap();
    let store = ChatStore::open(store.path).await.unwrap();
    assert!(store.list_inbox(true, "reader").await.unwrap().0.is_empty());
    let pending = store.pending_outbound().await.unwrap();
    std::fs::remove_file(store.path).unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(
      pending[0].original_msg_id.as_deref(),
      Some("m-123-0001-out")
    );
  }

  #[test]
  fn same_millisecond_and_counter_are_scoped_to_the_author_node() {
    let alice = StoreData::default().next_id("alice-node", 123).unwrap();
    let bob = StoreData::default().next_id("bob-node", 123).unwrap();
    assert_ne!(alice, bob);
  }

  #[tokio::test]
  async fn explicit_group_read_preserves_origin_and_legacy_pending_receipt() {
    let store = store("legacy").await;
    std::fs::write(
      &store.path,
      r#"{
      "inbox":[{"msg_id":"m-123-0001-out","kind":"group","group":"room","from_user":"alice",
                "from_node":"origin","body":"hello","received_at_millis":1,"seen":false}],
      "outbox":[{"msg_id":"m-124-0001-out","kind":"read","to_user":"alice","to_node":"origin",
                 "created_at_millis":2,"state":"pending"}],"counter":1
    }"#,
    )
    .unwrap();
    let store = ChatStore::open(store.path).await.unwrap();
    let ReadResult::Queued(receipt) = store
      .mark_inbox_seen("m-123-0001-out", "reader")
      .await
      .unwrap()
    else {
      panic!("missing receipt")
    };
    let store = ChatStore::open(store.path).await.unwrap();
    assert!(matches!(
      store
        .mark_inbox_seen("m-123-0001-out", "reader")
        .await
        .unwrap(),
      ReadResult::Unchanged
    ));
    let pending = store.pending_outbound().await.unwrap();
    std::fs::remove_file(store.path).unwrap();
    assert_eq!(pending.len(), 2);
    assert_eq!(pending[0].wire_id(), None);
    assert_eq!(pending[1].msg_id, receipt.msg_id);
    assert_eq!(pending[1].wire_id(), Some("m-123-0001-out"));
    assert_eq!(pending[1].group.as_deref(), Some("room"));
    assert_eq!(pending[1].to_node, "origin");
  }

  #[tokio::test]
  async fn group_receipt_only_matches_the_original_recipient_and_room() {
    let store = store("group").await;
    let id = store
      .record_outbox(
        "author",
        Some("room".into()),
        "bob".into(),
        "node-b".into(),
        "hello".into(),
      )
      .await
      .unwrap()
      .msg_id;
    let other = store
      .record_outbox(
        "author",
        Some("room".into()),
        "carol".into(),
        "node-c".into(),
        "hello".into(),
      )
      .await
      .unwrap();
    let store = ChatStore::open(store.path).await.unwrap();
    for (user, node, group) in [
      ("bob", "other", Some("room")),
      ("bob", "node-b", None),
      ("bob", "node-b", Some("other")),
      ("carol", "node-b", Some("room")),
    ] {
      assert!(!store.mark_read(&id, user, node, group).await.unwrap());
    }
    assert_eq!(store.pending_outbound().await.unwrap().len(), 2);
    assert!(
      store
        .mark_read(&id, "bob", "node-b", Some("room"))
        .await
        .unwrap()
    );
    let first_read = std::fs::read(&store.path).unwrap();
    store.mark_sent(&id).await.unwrap();
    assert!(
      store
        .mark_read(&id, "bob", "node-b", Some("room"))
        .await
        .unwrap()
    );
    assert_eq!(std::fs::read(&store.path).unwrap(), first_read);
    let store = ChatStore::open(store.path).await.unwrap();
    let messages = store.list_outbox(false).await.unwrap();
    std::fs::remove_file(store.path).unwrap();
    assert_eq!(messages[0].msg_id, other.msg_id);
    assert_eq!(messages[0].state, "pending");
    assert_eq!(messages[1].wire_id(), Some(id.as_str()));
    assert_eq!(messages[1].state, "read");
  }

  #[tokio::test]
  async fn failed_writes_publish_neither_seen_nor_outbox_changes() {
    let store = store("rollback").await;
    receive(&store, "alice").await.unwrap();
    let id = store
      .record_outbox(
        "reader",
        None,
        "alice".into(),
        "node-alice".into(),
        "hello".into(),
      )
      .await
      .unwrap()
      .msg_id;
    let temp = store.path.with_extension("json.tmp");
    std::fs::create_dir(&temp).unwrap();
    assert!(
      store
        .mark_inbox_seen("m-123-0001-out", "reader")
        .await
        .is_err()
    );
    assert!(store.list_inbox(false, "reader").await.is_err());
    assert!(
      store
        .record_outbox(
          "reader",
          None,
          "bob".into(),
          "node-bob".into(),
          "lost".into()
        )
        .await
        .is_err()
    );
    assert!(store.mark_sent(&id).await.is_err());
    assert!(
      store
        .mark_read(&id, "alice", "node-alice", None)
        .await
        .is_err()
    );
    std::fs::remove_dir(temp).unwrap();
    let disk = std::fs::read(&store.path).unwrap();
    assert_eq!(
      serde_json::to_vec(&*store.inner.lock().await).unwrap(),
      disk
    );
    assert!(matches!(
      store
        .mark_inbox_seen("m-123-0001-out", "reader")
        .await
        .unwrap(),
      ReadResult::Queued(_)
    ));
    let store = ChatStore::open(store.path).await.unwrap();
    assert_eq!(store.pending_outbound().await.unwrap().len(), 2);
    std::fs::remove_file(store.path).unwrap();
  }

  #[tokio::test]
  async fn failed_inbox_save_does_not_suppress_retry() {
    let store = store("failure").await;
    let temp = store.path.with_extension("json.tmp");
    std::fs::create_dir(&temp).unwrap();
    assert!(receive(&store, "alice").await.is_err());
    std::fs::remove_dir(temp).unwrap();
    receive(&store, "alice").await.unwrap();
    let reopened = ChatStore::open(store.path.clone()).await.unwrap();
    assert_eq!(reopened.inner.lock().await.inbox.len(), 1);
    std::fs::remove_file(store.path).unwrap();
  }
}
