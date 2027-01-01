//! The durable trust surface consumed by the membership sync lane: one
//! `NodeId`-to-`PublicKey` binding per node, held in the authoritative
//! identity-binding family.
//!
//! [`TrustedIdentityView`] exposes the retained key. A departed member's
//! key remains usable for verifying historical evidence, not for session
//! admission. Membership and reachability are separate observations.

use crate::{NodeId, PageCursor, PublicKey, view::page_view};

/// One public trust observation: an exact NodeId-to-key binding.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TrustedIdentityView {
  node_id: NodeId,
  public_key: PublicKey,
  has_leave: bool,
}

impl TrustedIdentityView {
  pub fn node_id(&self) -> &NodeId {
    &self.node_id
  }

  pub fn public_key(&self) -> &PublicKey {
    &self.public_key
  }

  /// Whether this snapshot also holds a Leave for this exact binding. Such a
  /// binding verifies historical records but cannot admit a session.
  /// Collection may remove both the Leave and this binding.
  pub fn has_leave(&self) -> bool {
    self.has_leave
  }

  pub(crate) const fn new(node_id: NodeId, public_key: PublicKey, has_leave: bool) -> Self {
    Self {
      node_id,
      public_key,
      has_leave,
    }
  }
}

page_view!(
  /// One bounded page of trust observations.
  TrustPage,
  TrustedIdentityView
);

#[cfg(test)]
mod tests {
  use super::TrustedIdentityView;
  use crate::NodeId;

  fn node(value: u8) -> NodeId {
    NodeId::parse(&format!("node-{value:021}")).unwrap()
  }

  fn key(value: u8) -> crate::PublicKey {
    crate::identity::testing::scripted_public_key(value.into())
  }

  fn factory() -> std::sync::Arc<dyn crate::provider::StorageFactory> {
    std::sync::Arc::new(crate::storage::contract::ReferenceFactory::new(
      crate::storage::contract::required_capabilities(),
    ))
  }

  /// One standalone store open over the factory: the restart harness
  /// (each call re-opens storage like a fresh process).
  async fn open(
    factory: &std::sync::Arc<dyn crate::provider::StorageFactory>,
  ) -> crate::storage::MetadataStore {
    crate::storage::MetadataStore::open(factory, std::time::Duration::from_secs(10))
      .await
      .unwrap()
  }

  /// Adopts one verified nonconflicting binding over a standalone
  /// factory handle.
  async fn adopt_binding(
    factory: &std::sync::Arc<dyn crate::provider::StorageFactory>, node: &NodeId,
    key: &crate::PublicKey,
  ) {
    let store = open(factory).await;
    super::store::adopt_binding(&store, &crate::api::SystemEntropy, node, key)
      .await
      .unwrap();
  }

  /// Paged trust observations over a standalone factory handle.
  async fn paged_trust(
    factory: &std::sync::Arc<dyn crate::provider::StorageFactory>, cursor: Option<&[u8]>,
    limit: usize,
  ) -> crate::paging::Paged<TrustedIdentityView> {
    let store = open(factory).await;
    let snapshot = store.snapshot().await.unwrap();
    super::store::paged_trust(snapshot.as_ref(), cursor, limit)
      .await
      .unwrap()
  }

  /// The paged trust view serves the adopted bindings in canonical node
  /// order across an offline restart: each store call opens and drops its
  /// own storage handle, so the second page reads a fresh open of the same
  /// provider: the adopted bindings are the durable record, nothing else.
  #[tokio::test]
  async fn paged_trust_pages_the_adopted_bindings_after_restart() {
    let factory = factory();
    adopt_binding(&factory, &node(2), &key(2)).await;
    adopt_binding(&factory, &node(3), &key(3)).await;

    let page = paged_trust(&factory, None, 1).await;
    assert_eq!(page.items.len(), 1);
    assert_eq!(
      page.items[0],
      TrustedIdentityView::new(node(2), key(2), false)
    );
    assert!(page.next.is_some());
    let page = paged_trust(&factory, page.next.as_deref(), 8).await;
    assert_eq!(page.items.len(), 1);
    assert_eq!(
      page.items[0],
      TrustedIdentityView::new(node(3), key(3), false)
    );
    assert!(page.next.is_none());
  }
}

/// The trust observation store: the durable identity-binding family,
/// served as a whole-set resolution and as bounded paged views.
pub(crate) mod store {
  use std::{collections::BTreeMap, sync::Arc};

  use super::TrustedIdentityView;
  use crate::{
    NodeId, PublicKey, Result, StoreExpectation, StoreOperation, TransactionId,
    api::Entropy,
    provider::StoreSnapshot,
    storage::{MetadataStore, RowEnvelope},
  };

  /// A pinned binding can still verify evidence, but cannot admit a
  /// departed member while the leave record exists.
  pub(crate) async fn require_not_left(snapshot: &dyn StoreSnapshot, node: &NodeId) -> Result<()> {
    if crate::identity::leave::is_left_in(snapshot, node).await? {
      return Err(crate::Error::not_trusted("member left"));
    }
    Ok(())
  }

  #[cfg(test)]
  pub(crate) async fn trusted_binding(store: &MetadataStore, peer: &NodeId) -> Result<PublicKey> {
    trusted_binding_in(store.snapshot().await?.as_ref(), peer).await
  }

  /// Reads the trusted member-mode binding for `peer` from durable
  /// storage.
  ///
  /// The typed contract distinguishes the two failure modes a dialer
  /// must not conflate: an **absent** binding is
  /// [`ErrorKind::NotFound`](crate::ErrorKind::NotFound), meaning the peer
  /// is not (yet) known here. That is a retryable convergence state while
  /// bindings spread over sync, and the healing planes (recovery,
  /// connection-degree maintenance) and caller retry policies treat it
  /// exactly that way. A departed member instead fails with `NotTrusted`.
  pub(crate) async fn trusted_binding_in(
    snapshot: &dyn StoreSnapshot, peer: &NodeId,
  ) -> Result<PublicKey> {
    require_not_left(snapshot, peer).await?;
    retained_key(snapshot, peer).await
  }

  /// A retained key can verify a signed departure even when the member
  /// itself can no longer establish a session.
  pub(crate) async fn retained_key(
    snapshot: &dyn StoreSnapshot, peer: &NodeId,
  ) -> Result<PublicKey> {
    let (namespace, key) = crate::identity::records::identity_binding_key(peer)?;
    let value = snapshot
      .get(&namespace, &key)
      .await?
      .ok_or_else(|| crate::Error::not_found("session binding"))?;
    let binding = crate::identity::records::IdentityBinding::decode(
      &RowEnvelope::open(value.as_bytes())
        .map_err(|_| crate::Error::authentication_failed("session binding"))?,
    )
    .map_err(|_| crate::Error::authentication_failed("session binding"))?;
    if binding.node() != peer {
      return Err(crate::Error::authentication_failed("session binding"));
    }
    Ok(binding.public_key().clone())
  }

  /// Paged trust observations over the running node's metadata store:
  /// distinct bindings from the authoritative identity-binding family (the
  /// one durable binding representation), keyset-paginated in the
  /// canonical node-text key order through the shared
  /// [`crate::paging::scan_paged`] loop: the continuation cursor is the
  /// page's last raw key, resumed strictly past it (one end-of-stream
  /// rule for every paged read).
  pub(crate) async fn paged_trust(
    snapshot: &dyn StoreSnapshot, cursor: Option<&[u8]>, limit: usize,
  ) -> Result<crate::paging::Paged<TrustedIdentityView>> {
    let namespace = crate::identity::records::identity_binding_namespace()?;
    let page = crate::paging::scan_paged(snapshot, &namespace, &[], cursor, limit, |key, bytes| {
      let binding = crate::identity::records::IdentityBinding::decode(
        &RowEnvelope::open(bytes)
          .map_err(|_| crate::Error::invalid_input("trust binding decode"))?,
      )
      .map_err(|_| crate::Error::invalid_input("trust binding decode"))?;
      if binding.node().as_str().as_bytes() != key {
        return Err(crate::Error::invalid_input("trust binding key"));
      }
      Ok(Some(binding))
    })
    .await?;
    let mut items = Vec::with_capacity(page.items.len());
    for binding in page.items {
      // A corrupt row must still prevent admission, but its key alone is not
      // evidence of a departure. Decode only the records for this page.
      let leave = crate::identity::leave::leave_in(snapshot, binding.node()).await?;
      let has_leave = leave.is_some_and(|(_, record)| record.public_key() == binding.public_key());
      items.push(TrustedIdentityView::new(
        binding.node().clone(),
        binding.public_key().clone(),
        has_leave,
      ));
    }
    Ok(crate::paging::Paged {
      items,
      next: page.next,
    })
  }

  #[cfg(test)]
  pub(crate) async fn trusted_bindings(
    store: &MetadataStore,
  ) -> Result<BTreeMap<NodeId, PublicKey>> {
    trusted_bindings_in(store.snapshot().await?.as_ref()).await
  }

  pub(crate) async fn trusted_bindings_in(
    snapshot: &dyn crate::provider::StoreSnapshot,
  ) -> Result<BTreeMap<NodeId, PublicKey>> {
    let namespace = crate::identity::records::identity_binding_namespace()?;
    let mut scan = snapshot.scan(&namespace, &[]).await?;
    let mut bindings = BTreeMap::new();
    while let Some(entry) = scan.next().await? {
      let binding = crate::identity::records::IdentityBinding::decode(
        &RowEnvelope::open(entry.value().as_bytes())
          .map_err(|_| crate::Error::invalid_input("trust binding decode"))?,
      )
      .map_err(|_| crate::Error::invalid_input("trust binding decode"))?;
      bindings.insert(binding.node().clone(), binding.public_key().clone());
    }
    Ok(bindings)
  }

  /// Whether the store holds more than `count` trusted bindings, resolved
  /// with an early-exit bounded read (the anti-entropy tick only needs to
  /// know whether membership exists).
  pub(crate) async fn has_more_than_bindings(store: &MetadataStore, count: usize) -> Result<bool> {
    let namespace = crate::identity::records::identity_binding_namespace()?;
    let snapshot = store.snapshot().await?;
    let mut scan = snapshot.scan(&namespace, &[]).await?;
    let mut seen = 0_usize;
    while let Some(entry) = scan.next().await? {
      crate::identity::records::IdentityBinding::decode(
        &RowEnvelope::open(entry.value().as_bytes())
          .map_err(|_| crate::Error::invalid_input("trust binding decode"))?,
      )
      .map_err(|_| crate::Error::invalid_input("trust binding decode"))?;
      seen += 1;
      if seen > count {
        return Ok(true);
      }
    }
    Ok(false)
  }

  #[cfg(test)]
  pub(crate) async fn adopt_binding(
    store: &MetadataStore, entropy: &dyn Entropy, node: &NodeId, key: &PublicKey,
  ) -> Result<()> {
    let permit = store.write_permit().await?;
    adopt_binding_under(&permit, store, entropy, node, key).await
  }

  /// Commits one verified binding into the authoritative identity-binding
  /// family (the single durable binding representation), so member-mode
  /// dialing, page verification, and the trust view can all use it (the
  /// grant-carrying reconnect path). A node already bound to a different
  /// key is a key-substitution conflict and fails closed. Re-delivery of
  /// an existing pinned binding is idempotent even after departure.
  pub(crate) async fn adopt_binding_under(
    _permit: &crate::storage::WriterPermit<'_>, store: &MetadataStore, entropy: &dyn Entropy,
    node: &NodeId, key: &PublicKey,
  ) -> Result<()> {
    let (namespace, store_key) = crate::identity::records::identity_binding_key(node)?;
    let snapshot = store.snapshot().await?;
    if let Some(existing) = snapshot.get(&namespace, &store_key).await? {
      let existing = crate::identity::records::IdentityBinding::decode(
        &RowEnvelope::open(existing.as_bytes())
          .map_err(|_| crate::Error::invalid_input("identity binding decode"))?,
      )
      .map_err(|_| crate::Error::invalid_input("identity binding decode"))?;
      if existing.public_key() != key {
        return Err(crate::Error::not_trusted("trust binding key substitution"));
      }
      return Ok(());
    }
    // Active leave wipes bindings but retains the signed departure. On
    // rejoining, recover only the pinned key for historical verification;
    // member-mode admission independently requires that it has not left.
    if let Some((_, record)) = crate::identity::leave::leave_in(snapshot.as_ref(), node).await?
      && record.public_key() != key
    {
      return Err(crate::Error::not_trusted("leave binding key substitution"));
    }
    let binding = crate::identity::records::IdentityBinding::new(node.clone(), key.clone());
    let transaction = store.prepare_core_verb_transaction(
      TransactionId::generate(entropy)?,
      snapshot.revision().clone(),
      vec![StoreOperation::Put {
        namespace: namespace.clone(),
        key: store_key.clone(),
        expected: StoreExpectation::Absent,
        value: RowEnvelope::seal(
          &namespace,
          &store_key,
          snapshot.revision(),
          &crate::LabelSet::new(),
          Arc::from(binding.encode()?),
        )?,
      }],
    )?;
    // A discarded commit outcome would report the binding as adopted
    // without a committed outcome behind it: Conflict/Aborted
    // definitively did not land, and Unknown leaves durability
    // indeterminate; the reconcile trust lane treats a surfaced conflict
    // as skippable and everything else as evidence failure.
    crate::provider::commit_verdict(
      store.commit(transaction.indexed(namespace)).await?,
      "trust binding adoption",
    )?;
    Ok(())
  }
}
