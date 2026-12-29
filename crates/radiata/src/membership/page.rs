//! Bounded membership apply batches and canonical descriptor decoding.

/// The schema of one membership sync page.
#[cfg(test)]
pub(crate) const MEMBERSHIP_PAGE_SCHEMA: &str = "radiata.woooo.tech/schemas/v1/membership-page";

#[cfg(test)]
use super::store;
use super::{DESCRIPTOR_RECORD_VERSION, DescriptorWire, NODE_DESCRIPTOR_SCHEMA, NodeDescriptor};
/// The maximum page size a receiver accepts, bounding one page's bytes.
pub(crate) use crate::paging::PAGE_MAX_ITEMS as MAX_PAGE_DESCRIPTORS;
use crate::{
  Error, LabelKey, LabelSet, LabelValue, NodeId, Result,
  protocol::{CONTROL_CBOR_LIMITS, decode_canonical_strict},
};

/// Decodes one stored descriptor row: the row envelope's payload element
/// is the canonical record bytes the wire codec decodes. The single
/// stored-row decoder, so every stored-row reader (the register read
/// path, the corrupt-incumbent policy, the derived-view and recovery
/// scans, and the reconcile lane's projection) opens the envelope the
/// same one way.
pub(crate) fn decode_stored_row(bytes: &[u8]) -> Result<NodeDescriptor> {
  crate::storage::RowEnvelope::open(bytes).and_then(|payload| decode_descriptor(&payload))
}

/// The single canonical descriptor decoder: wire rules and error strings
/// live in exactly one place. Entries are trusted through the session
/// that delivered them, so decoding checks only schema, version, and
/// canonical wire rules. Only record version 2 carries the required shape.
pub(crate) fn decode_descriptor(bytes: &[u8]) -> Result<NodeDescriptor> {
  let wire: DescriptorWire =
    decode_canonical_strict(bytes, CONTROL_CBOR_LIMITS, "node descriptor canonical").map_err(
      |error| {
        // Other versions can have a different shape. Inspect only the
        // header on failure so a stored version mismatch is never healed
        // as corruption. This path cannot accept a record.
        let mut header = minicbor::Decoder::new(bytes);
        if matches!(header.array(), Ok(Some(2..)))
          && let Ok(schema) = header.str()
          && let Ok(version) = header.u64()
          && (schema != NODE_DESCRIPTOR_SCHEMA || version != u64::from(DESCRIPTOR_RECORD_VERSION))
        {
          return Error::unsupported_schema("node descriptor schema");
        }
        error
      },
    )?;
  if wire.schema != NODE_DESCRIPTOR_SCHEMA || wire.record_version != DESCRIPTOR_RECORD_VERSION {
    return Err(Error::unsupported_schema("node descriptor schema"));
  }
  if wire.version != 1 {
    return Err(Error::unsupported_schema("node descriptor version"));
  }
  let node = NodeId::parse(&wire.node).map_err(|_| Error::invalid_input("node descriptor node"))?;
  let public_key = crate::identity::value::decode_public_key(wire.public_key.as_ref())
    .map_err(|_| Error::invalid_input("node descriptor key"))?;
  let mut endpoints = Vec::with_capacity(wire.endpoints.len());
  for text in &wire.endpoints {
    endpoints.push(
      crate::Endpoint::parse(text).map_err(|_| Error::invalid_input("node descriptor endpoint"))?,
    );
  }
  let mut labels = LabelSet::new();
  let mut previous_key: Option<&str> = None;
  for (key_text, value_text) in &wire.labels {
    // Strictly ascending canonical keys fail closed on reordered or
    // duplicate entries; values are validated bounded opaque text.
    if previous_key.is_some_and(|previous| previous >= key_text.as_str()) {
      return Err(Error::invalid_input("node descriptor label order"));
    }
    previous_key = Some(key_text);
    labels = labels.insert(
      LabelKey::parse(key_text).map_err(|_| Error::invalid_input("node descriptor label"))?,
      LabelValue::parse(value_text)
        .map_err(|_| Error::invalid_input("node descriptor label value"))?,
    )?;
  }
  Ok(
    NodeDescriptor::new(node, public_key, endpoints, wire.revision, wire.version)
      .with_labels(labels),
  )
}

#[cfg(test)]
mod tests {
  use std::sync::Arc;

  use super::NodeDescriptor;
  use crate::{Endpoint, NodeId, provider::StorageFactory};

  fn node(value: u8) -> NodeId {
    NodeId::parse(&format!("node-{value:021}")).unwrap()
  }

  fn key(value: u8) -> crate::PublicKey {
    crate::identity::testing::scripted_public_key(value.into())
  }

  fn descriptor(node_index: u8, revision: u64, host: &str) -> crate::membership::NodeDescriptor {
    crate::membership::NodeDescriptor::new(
      node(node_index),
      key(node_index),
      vec![Endpoint::parse(&format!("wss://{host}:9000")).unwrap()],
      revision,
      1,
    )
  }

  pub(super) fn factory() -> Arc<dyn StorageFactory> {
    Arc::new(crate::storage::contract::ReferenceFactory::new(
      crate::storage::contract::required_capabilities(),
    ))
  }

  /// Applies one received page over a standalone factory handle: the
  /// store accepts only a strictly greater revision, so stale, repeated,
  /// downgraded, and replayed descriptors cannot replace a newer record.
  /// One batched transaction for the whole page, so a page costs one
  /// durable commit. Returns the installed descriptor count.
  async fn apply_page(
    factory: &Arc<dyn StorageFactory>, page: &[NodeDescriptor],
  ) -> crate::Result<usize> {
    let store = crate::membership::testing::open_store(factory).await?;
    Ok(
      super::store::apply_descriptor_batch(&store, &crate::api::SystemEntropy, page)
        .await?
        .0
        .len(),
    )
  }

  /// Repeated pages repair missing revisions and stale peers converge to
  /// the highest revision.
  #[tokio::test]
  async fn apply_pages_repairs_and_converges() {
    // A stale receiver holds revision 1; the page carries revision 2.
    let receiver = factory();
    crate::membership::testing::store_descriptor(&receiver, &descriptor(1, 1, "one"))
      .await
      .unwrap();
    let page = [descriptor(1, 2, "one-updated")];
    // The repair slice: the page repairs the stale receiver exactly
    // once (the row applies), and re-applying is idempotent: no
    // downgrade, no duplicate install.
    assert_eq!(
      apply_page(&receiver, &page).await.unwrap(),
      1,
      "the stale receiver installs the fresher revision"
    );
    assert_eq!(
      apply_page(&receiver, &page).await.unwrap(),
      0,
      "re-applying installs nothing"
    );
    let current = crate::membership::testing::read_descriptor(&receiver, &node(1))
      .await
      .unwrap()
      .unwrap();
    assert_eq!(current.revision(), 2);
  }

  #[tokio::test]
  async fn membership_batch_enforces_capacity_and_installs_only_one_row_per_node() {
    let receiver = factory();
    let mut descriptors: Vec<_> = (1..=super::MAX_PAGE_DESCRIPTORS)
      .map(|index| descriptor(u8::try_from(index).unwrap(), 1, "x"))
      .collect();
    assert_eq!(
      apply_page(&receiver, &descriptors).await.unwrap(),
      descriptors.len()
    );
    descriptors.push(descriptor(0, 1, "x"));
    let error = apply_page(&receiver, &descriptors).await.unwrap_err();
    assert_eq!(error.kind(), crate::ErrorKind::ResourceExhausted);

    let repeated = [descriptor(1, 2, "one"), descriptor(1, 3, "one-again")];
    assert_eq!(apply_page(&receiver, &repeated).await.unwrap(), 1);
    assert_eq!(
      crate::membership::testing::read_descriptor(&receiver, &node(1))
        .await
        .unwrap(),
      Some(repeated[1].clone())
    );
  }
}

#[cfg(test)]
mod label_fixture_tests {
  use super::{
    super::{NODE_DESCRIPTOR_SCHEMA, NodeDescriptor},
    decode_descriptor,
  };
  use crate::{
    Endpoint, LabelKey, LabelSet, LabelValue, NodeId,
    membership::DescriptorWire,
    protocol::{CONTROL_CBOR_LIMITS, decode_canonical, encode_canonical},
  };

  fn node(value: u8) -> NodeId {
    NodeId::parse(&format!("node-{value:021}")).unwrap()
  }

  fn key(name: &str) -> LabelKey {
    LabelKey::parse(&format!("radiata.woooo.tech/labels/{name}")).unwrap()
  }

  fn base(node_index: u8) -> NodeDescriptor {
    NodeDescriptor::new(
      node(node_index),
      crate::identity::testing::scripted_public_key(u64::from(node_index)),
      vec![Endpoint::parse("wss://edge:9000").unwrap()],
      1,
      1,
    )
  }

  /// A version 2 descriptor round-trips its capability labels
  /// canonically.
  #[test]
  fn version_two_descriptor_round_trips_labels() {
    let descriptor = base(1).with_labels(
      LabelSet::new()
        .insert(key("zone"), LabelValue::parse("edge").unwrap())
        .unwrap()
        .insert(key("gpu"), LabelValue::parse("yes").unwrap())
        .unwrap(),
    );
    let bytes = descriptor.encode().unwrap();
    let decoded = decode_descriptor(&bytes).unwrap();
    assert_eq!(decoded.labels(), descriptor.labels());
    assert_eq!(decoded.labels().entries().count(), 2);
    // Canonical bytes are stable across re-encoding.
    assert_eq!(decoded.encode().unwrap(), bytes);
  }

  #[tokio::test]
  async fn unsupported_descriptors_are_rejected_and_not_overwritten() {
    use std::sync::Arc;

    use crate::{
      ErrorKind, StoreExpectation, StoreKey, StoreOperation, TransactionId,
      api::SystemEntropy,
      membership::{descriptor_namespace, store, testing},
      storage::{RowEnvelope, RowVersion},
    };

    let incoming = base(2);
    let wire = incoming.wire();
    assert_eq!(wire.record_version, 2);
    // The old seven-element record ends before the capability labels.
    let old = encode_canonical(
      &(
        NODE_DESCRIPTOR_SCHEMA,
        1_u16,
        wire.node,
        wire.public_key,
        wire.endpoints,
        wire.revision,
        wire.version,
      ),
      CONTROL_CBOR_LIMITS,
    )
    .unwrap();
    let mut future = incoming.wire();
    future.record_version = 3;
    for bytes in [old, encode_canonical(&future, CONTROL_CBOR_LIMITS).unwrap()] {
      assert_eq!(
        decode_descriptor(&bytes).unwrap_err().kind(),
        ErrorKind::UnsupportedSchema
      );
      let store = testing::open_store(&super::tests::factory()).await.unwrap();
      let namespace = descriptor_namespace().unwrap();
      let key = StoreKey::new(Arc::from(incoming.node().as_str().as_bytes()));
      let value = RowEnvelope::seal_versioned(
        &namespace,
        &key,
        RowVersion::record_revision(1),
        incoming.labels(),
        Arc::from(bytes),
      )
      .unwrap();
      let transaction = store
        .prepare_core_verb_transaction(
          TransactionId::generate(&SystemEntropy).unwrap(),
          store.snapshot().await.unwrap().revision().clone(),
          vec![StoreOperation::Put {
            namespace: namespace.clone(),
            key: key.clone(),
            expected: StoreExpectation::Absent,
            value: value.clone(),
          }],
        )
        .unwrap();
      store.commit(transaction).await.unwrap();
      let page = [incoming.clone()];
      assert_eq!(
        store::store_descriptor(&store, &SystemEntropy, &incoming)
          .await
          .unwrap_err()
          .kind(),
        ErrorKind::UnsupportedSchema
      );
      assert_eq!(
        store::apply_descriptor_batch(&store, &SystemEntropy, &page)
          .await
          .unwrap_err()
          .kind(),
        ErrorKind::UnsupportedSchema
      );
      let stored = store
        .snapshot()
        .await
        .unwrap()
        .get(&namespace, &key)
        .await
        .unwrap()
        .unwrap();
      assert_eq!(stored.as_bytes(), value.as_bytes());
    }
  }

  /// Reordered or duplicate capability labels fail closed, keeping
  /// descriptor digests deterministic.
  #[test]
  fn noncanonical_label_order_fails_closed() {
    let descriptor = base(3).with_labels(
      LabelSet::new()
        .insert(key("alpha"), LabelValue::parse("1").unwrap())
        .unwrap()
        .insert(key("zeta"), LabelValue::parse("2").unwrap())
        .unwrap(),
    );
    let good = decode_descriptor(&descriptor.encode().unwrap()).unwrap();

    // Swap the two entries on the wire.
    let mut tampered: DescriptorWire =
      decode_canonical(&descriptor.encode().unwrap(), CONTROL_CBOR_LIMITS).unwrap();
    tampered.labels.reverse();
    let bytes = encode_canonical(&tampered, CONTROL_CBOR_LIMITS).unwrap();
    assert!(decode_descriptor(&bytes).is_err());
    let _ = good;
  }
}
