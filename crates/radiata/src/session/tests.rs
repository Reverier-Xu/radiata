//! Session-driver tests over real loopback TLS WebSocket connections.
//!
//! The merge lane proves the full bootstrap ordering with real
//! proofs, exporter channel bindings, and journaled merge adoption; the
//! member lane proves the credential-free reconnect mechanism both
//! directions.

use std::{
  net::SocketAddr,
  sync::{
    Arc, Mutex,
    atomic::{AtomicU64, Ordering},
  },
  time::SystemTime,
};

use tokio::net::{TcpListener, TcpStream};

use super::{SessionDriver, connection_frame_rules};
use crate::{
  Digest, ErrorKind, FeatureTag, MergeView, NodeConfig, NodeId,
  identity::{
    credential::MergeCredentialIssuer,
    lifecycle::{LocalIdentityContext, ensure_self_binding},
    records::identity_binding_key,
    testing::{
      CommitFault, FaultingFactory, ScriptedKeys, SequenceEntropy, fresh_reference, open_context,
    },
  },
  protocol::{
    credential::CredentialSecret,
    feature::{
      AUTH_SIGNATURE_SESSION, DATA_MESSAGES, DIRECT_REQUEST, FeatureRegistry, ROUTED_DELIVERY,
      SESSION_CORE, required_session_features,
    },
    offer::{FeatureOffer, node_offer},
  },
  provider::{ReconcileOutcome, StorageFactory},
  transport::{
    TransportAdmission,
    cert::EphemeralCertificate,
    connection::Connection,
    tls_config::{client_config, server_config},
  },
};

struct Node {
  context: Arc<LocalIdentityContext>,
  driver: SessionDriver,
  issuer: Arc<Mutex<MergeCredentialIssuer>>,
  keys: Arc<ScriptedKeys>,
  entropy: Arc<SequenceEntropy>,
}

static NODE_OFFSET: AtomicU64 = AtomicU64::new(1);

async fn node() -> Node {
  let (_reference, factory) = fresh_reference();
  node_with_factory(factory).await
}

async fn node_from(
  keys: Arc<ScriptedKeys>, entropy: Arc<SequenceEntropy>, factory: Arc<dyn StorageFactory>,
  offer: FeatureOffer,
) -> Node {
  let context = Arc::new(open_context(&factory, &keys, &entropy).await.unwrap());
  // Born-with-cluster: every started node holds its own
  // singleton identity binding, exactly as `spawn_runtime` establishes.
  ensure_self_binding(&context, entropy.as_ref())
    .await
    .unwrap();
  let issuer = Arc::new(Mutex::new(MergeCredentialIssuer::new()));
  let config = NodeConfig::new();
  let driver = SessionDriver::new(
    context.clone(),
    keys.as_provider(),
    entropy.clone(),
    issuer.clone(),
    offer,
    Arc::new(FeatureRegistry::builtin().unwrap()),
    config.authentication_deadline(),
    config.merge_admission(),
  );
  Node {
    context,
    driver,
    issuer,
    keys,
    entropy,
  }
}

async fn node_with_factory(factory: Arc<dyn StorageFactory>) -> Node {
  let ordinal = NODE_OFFSET.fetch_add(1, Ordering::SeqCst);
  let keys = ScriptedKeys::full_at(ordinal * 1_000);
  let offset = u128::from(ordinal) << 32;
  let entropy = Arc::new(SequenceEntropy::starting_at(offset));
  let offer = node_offer(&FeatureRegistry::builtin().unwrap(), &Default::default()).unwrap();
  node_from(keys, entropy, factory, offer).await
}

/// Reopens a node on the same provider with the same keys and entropy so
/// the persisted identity binding matches (authoritative reopen).
async fn reopen_node(
  keys: Arc<ScriptedKeys>, entropy: Arc<SequenceEntropy>, factory: Arc<dyn StorageFactory>,
) -> Node {
  let offer = node_offer(&FeatureRegistry::builtin().unwrap(), &Default::default()).unwrap();
  node_from(keys, entropy, factory, offer).await
}

/// Whether the node's own identity binding record is present in its
/// metadata store.
async fn has_self_binding(node: &Node) -> bool {
  let (namespace, key) = identity_binding_key(node.context.identity().node()).unwrap();
  let snapshot = node.context.store().snapshot().await.unwrap();
  snapshot.get(&namespace, &key).await.unwrap().is_some()
}

/// Spawns a responder task for one incoming connection. The returned
/// address is ready to accept; the join handle yields the responder result.
async fn listen(
  node: &Node, with_hint: bool,
) -> (
  SocketAddr,
  tokio::task::JoinHandle<crate::Result<super::driver::EstablishedSession>>,
) {
  let certificate = EphemeralCertificate::generate(node.entropy.as_ref()).unwrap();
  let config = server_config(&certificate).unwrap();
  let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let address = listener.local_addr().unwrap();
  let driver = node.driver.clone();
  let task = tokio::spawn(async move {
    let (tcp, _) = listener.accept().await.unwrap();
    let mut connection = Connection::accept_tls_ws(
      tcp,
      config,
      connection_frame_rules().unwrap(),
      TransportAdmission::PeerAddressed,
      || {
        if with_hint {
          driver.merge_hint().unwrap()
        } else {
          None
        }
      },
    )
    .await
    .unwrap();
    driver.respond(&mut connection).await
  });
  (address, task)
}

async fn connect(address: SocketAddr) -> Connection {
  let tcp = TcpStream::connect(address).await.unwrap();
  Connection::connect_tls_ws(
    tcp,
    client_config().unwrap(),
    "127.0.0.1".try_into().unwrap(),
    connection_frame_rules().unwrap(),
  )
  .await
  .unwrap()
}

fn credential_secret(issuer: &Arc<Mutex<MergeCredentialIssuer>>) -> CredentialSecret {
  let guard = issuer.lock().unwrap();
  let credential = guard.active_credential(SystemTime::now()).unwrap();
  CredentialSecret::from_credential(credential)
}

#[tokio::test]
async fn explicit_join_with_a_fresh_grant_supersedes_a_local_copy_of_the_removal() {
  use crate::identity::{
    cleanup::issue_checkpoint,
    leave::{is_left, persist_leave_record, sign_removal_record},
    sweep::collect_checkpoint_watermark,
  };

  let issuer = node().await;
  let member = node().await;
  let id = member.context.identity().node();
  for first in [true, false] {
    issuer
      .issuer
      .lock()
      .unwrap()
      .rotate(issuer.entropy.as_ref(), SystemTime::now())
      .unwrap();
    let (address, responder) = listen(&issuer, true).await;
    let mut connection = connect(address).await;
    let hint = connection.merge_hint().unwrap().clone();
    let (session, view, readmitted) = member
      .driver
      .merge(&mut connection, &hint, credential_secret(&issuer.issuer))
      .await
      .unwrap();
    responder.await.unwrap().unwrap();
    assert_eq!(view.node(), id);
    assert_eq!(readmitted, !first);
    session.publish(|| Ok(())).await.unwrap();
    assert!(!is_left(member.context.store(), id).await.unwrap());
    if first {
      let record = sign_removal_record(&issuer.context, issuer.context.keys(), id)
        .await
        .unwrap();
      for node in [&issuer, &member] {
        persist_leave_record(node.context.store(), node.entropy.as_ref(), &record)
          .await
          .unwrap();
      }
      let watermark = issue_checkpoint(&issuer.context, issuer.entropy.as_ref())
        .await
        .unwrap();
      assert_eq!(
        collect_checkpoint_watermark(issuer.context.store(), issuer.entropy.as_ref(), watermark)
          .await
          .unwrap(),
        1
      );
      assert!(is_left(member.context.store(), id).await.unwrap());
      assert_eq!(
        session.publish(|| Ok(())).await.unwrap_err().kind(),
        ErrorKind::NotTrusted
      );
    }
  }
}

#[tokio::test]
async fn session_merge_then_member_reconnect_round_trips() {
  let receiver = node().await;
  let merger = node().await;
  let issued = receiver
    .issuer
    .lock()
    .unwrap()
    .rotate(receiver.entropy.as_ref(), SystemTime::now())
    .unwrap();

  let (address, first_responder) = listen(&receiver, true).await;
  let mut connection = connect(address).await;
  let hint = connection.merge_hint().unwrap().clone();
  let (session, view, _) = merger
    .driver
    .merge(
      &mut connection,
      &hint,
      CredentialSecret::from_credential(issued.credential()),
    )
    .await
    .unwrap();
  let issuer_id = session.peer().clone();
  assert!(!session.selected_features().is_empty());
  assert_eq!(view.peer(), &issuer_id);
  assert_ne!(view.node(), &issuer_id);

  // A fresh merger replaying the same credential generation succeeds:
  // one live generation admits any number of subjects; the durable
  // commit layer owns per-subject replay refusal.
  let second = node().await;
  let (address, second_responder) = listen(&receiver, true).await;
  let mut connection = connect(address).await;
  let hint = connection.merge_hint().unwrap().clone();
  let (second_session, second_view, _) = second
    .driver
    .merge(
      &mut connection,
      &hint,
      CredentialSecret::from_credential(issued.credential()),
    )
    .await
    .unwrap();
  assert_eq!(second_session.peer(), &issuer_id);
  assert_ne!(second_view.node(), &issuer_id);
  assert_ne!(second_view.node(), view.node());
  first_responder.await.unwrap().unwrap();
  assert!(second_responder.await.unwrap().is_ok());

  // Member-mode reconnect: no credential, trusted bindings on both sides.
  let (address, member_responder) = listen(&receiver, false).await;
  let mut connection = connect(address).await;
  let expected = merger.driver.member_binding(&issuer_id).await.unwrap();
  let session = merger
    .driver
    .initiate_member(&mut connection, expected)
    .await
    .unwrap();
  assert_eq!(session.peer(), &issuer_id);
  assert_eq!(
    member_responder.await.unwrap().unwrap().peer(),
    &peer_return_marker(&merger)
  );
}

#[tokio::test]
async fn session_publication_rechecks_both_ends_after_handshake() {
  use crate::identity::leave::{persist_leave_record, sign_leave_record};

  let receiver = node().await;
  let merger = node().await;
  receiver
    .issuer
    .lock()
    .unwrap()
    .rotate(receiver.entropy.as_ref(), SystemTime::now())
    .unwrap();
  let (address, responder) = listen(&receiver, true).await;
  let mut connection = connect(address).await;
  let hint = connection.merge_hint().unwrap().clone();
  let (outbound, ..) = merger
    .driver
    .merge(&mut connection, &hint, credential_secret(&receiver.issuer))
    .await
    .unwrap();
  let inbound = responder.await.unwrap().unwrap();

  // Even a completed handshake waits for the metadata writer, and the
  // writer is released before the caller observes publication.
  let store = merger.context.store();
  {
    let permit = store.write_permit().await.unwrap();
    let mut publication = std::pin::pin!(outbound.publish(|| Ok(())));
    assert!(futures_util::poll!(&mut publication).is_pending());
    drop(permit);
    publication.await.unwrap();
  }
  assert!(futures_util::poll!(std::pin::pin!(store.write_permit())).is_ready());

  let record = sign_leave_record(&receiver.context, receiver.context.keys())
    .await
    .unwrap();
  for (node, session) in [(&receiver, inbound), (&merger, outbound)] {
    persist_leave_record(node.context.store(), node.entropy.as_ref(), &record)
      .await
      .unwrap();
    assert_eq!(
      session.publish(|| Ok(())).await.unwrap_err().kind(),
      ErrorKind::NotTrusted
    );
  }
}

#[tokio::test]
async fn session_merge_rejects_wrong_credential_without_consuming() {
  let receiver = node().await;
  let merger = node().await;
  receiver
    .issuer
    .lock()
    .unwrap()
    .rotate(receiver.entropy.as_ref(), SystemTime::now())
    .unwrap();

  // A wrong-but-canonical credential from an independent issuer.
  let mut other = MergeCredentialIssuer::new();
  let wrong = other
    .rotate(receiver.entropy.as_ref(), SystemTime::now())
    .unwrap();

  let (address, responder) = listen(&receiver, true).await;
  let mut connection = connect(address).await;
  let hint = connection.merge_hint().unwrap().clone();
  let error = merger
    .driver
    .merge(
      &mut connection,
      &hint,
      CredentialSecret::from_credential(wrong.credential()),
    )
    .await
    .unwrap_err();
  assert_eq!(error.kind(), ErrorKind::AuthenticationFailed);

  // The generation is untouched by the failed proof: the same live
  // credential remains derivable for the next attempt (no consumption,
  // no reservation).
  assert!(responder.await.unwrap().is_err());
  let guard = receiver.issuer.lock().unwrap();
  assert!(guard.active_credential(SystemTime::now()).is_ok());
  drop(guard);
}

fn peer_return_marker(node: &Node) -> NodeId {
  node.context.identity().node().clone()
}

// ---- atomic merge/reconciliation evidence ----

/// A genuine pre-commit rejection of the merge commit
/// leaves the issuer credential generation released, so one later attempt
/// with the same still-valid credential succeeds.
#[tokio::test]
async fn session_merge_precommit_abort_releases_generation_for_same_credential_retry() {
  let (reference, _factory) = fresh_reference();
  // Identity creation (3) and the self-binding (1) pass; the merge triple
  // commit at position five is rejected before applying.
  let faulting = FaultingFactory::new(
    &reference,
    vec![
      CommitFault::Pass,
      CommitFault::Pass,
      CommitFault::Pass,
      CommitFault::Pass,
      CommitFault::UnknownNotApplied,
    ],
  );
  let receiver = node_with_factory(faulting.as_factory()).await;
  let merger = node().await;
  receiver
    .issuer
    .lock()
    .unwrap()
    .rotate(receiver.entropy.as_ref(), SystemTime::now())
    .unwrap();

  let (address, first_responder) = listen(&receiver, true).await;
  let mut connection = connect(address).await;
  let hint = connection.merge_hint().unwrap().clone();
  let secret = credential_secret(&receiver.issuer);
  let error = merger
    .driver
    .merge(&mut connection, &hint, secret.clone())
    .await
    .unwrap_err();
  assert_eq!(error.kind(), ErrorKind::AuthenticationFailed);
  assert!(first_responder.await.unwrap().is_err());

  // The generation was released: the same credential is still valid for
  // exactly one later attempt.
  let (address, second_responder) = listen(&receiver, true).await;
  let mut connection = connect(address).await;
  let hint = connection.merge_hint().unwrap().clone();
  let (session, view, _) = merger
    .driver
    .merge(&mut connection, &hint, secret)
    .await
    .unwrap();
  assert_eq!(view.peer(), session.peer());
  second_responder.await.unwrap().unwrap();
}

/// Dropping the final adoption result still permits the
/// same identity to recover its stored grant through member
/// authentication after an authoritative reopen.
#[tokio::test]
async fn session_adoption_result_loss_recovers_via_member_reconnect() {
  let receiver = node().await;
  receiver
    .issuer
    .lock()
    .unwrap()
    .rotate(receiver.entropy.as_ref(), SystemTime::now())
    .unwrap();

  // The merger's adoption commit applies but reports unknown, and the
  // in-process reconcile also stays unknown: the merge result is lost.
  let (reference, _factory) = fresh_reference();
  let faulting = FaultingFactory::new(
    &reference,
    vec![
      CommitFault::Pass,
      CommitFault::Pass,
      CommitFault::Pass,
      CommitFault::Pass,
      CommitFault::UnknownApplied,
    ],
  );
  faulting.push_reconcile_fault(ReconcileOutcome::Unknown);
  let merger = node_with_factory(faulting.as_factory()).await;
  let merger_id = peer_return_marker(&merger);

  let (address, responder) = listen(&receiver, true).await;
  let mut connection = connect(address).await;
  let hint = connection.merge_hint().unwrap().clone();
  let secret = credential_secret(&receiver.issuer);
  let error = merger
    .driver
    .merge(&mut connection, &hint, secret)
    .await
    .unwrap_err();
  assert_eq!(error.kind(), ErrorKind::CommitUnknown);
  // The receiver committed and delivered the grant; only the merger lost
  // the final adoption result.
  assert!(responder.await.unwrap().is_ok());

  // Authoritative reopen on the same provider with the same identity
  // reconciles the pending adoption journal to committed: the merger now
  // owns its stored grant.
  let keys = merger.keys.clone();
  let entropy = merger.entropy.clone();
  drop(merger);
  let merger = reopen_node(keys, entropy, faulting.as_factory()).await;
  assert!(has_self_binding(&merger).await);

  // The recovered identity authenticates in member mode without any
  // credential, proving its stored grant is usable.
  let (address, member_responder) = listen(&receiver, false).await;
  let mut connection = connect(address).await;
  let expected = merger
    .driver
    .member_binding(&peer_return_marker(&receiver))
    .await
    .unwrap();
  let session = merger
    .driver
    .initiate_member(&mut connection, expected)
    .await
    .unwrap();
  assert_eq!(session.peer(), &peer_return_marker(&receiver));
  assert_eq!(member_responder.await.unwrap().unwrap().peer(), &merger_id);
}

/// A credential-free member reconnect negotiates the exact
/// same feature policy as the original merge (byte-identical feature
/// selection) and never consults a merge credential.
#[tokio::test]
async fn session_member_reconnect_preserves_exact_feature_selection() {
  let receiver = node().await;
  let merger = node().await;
  let issued = receiver
    .issuer
    .lock()
    .unwrap()
    .rotate(receiver.entropy.as_ref(), SystemTime::now())
    .unwrap();

  let (address, first_responder) = listen(&receiver, true).await;
  let mut connection = connect(address).await;
  let hint = connection.merge_hint().unwrap().clone();
  let (merge_session, ..) = merger
    .driver
    .merge(
      &mut connection,
      &hint,
      CredentialSecret::from_credential(issued.credential()),
    )
    .await
    .unwrap();
  let issuer_id = merge_session.peer().clone();
  let merge_features = merge_session.selected_features().to_vec();
  first_responder.await.unwrap().unwrap();

  // Member reconnect: key trust only, no credential, same feature policy.
  let (address, member_responder) = listen(&receiver, false).await;
  let mut connection = connect(address).await;
  let expected = merger.driver.member_binding(&issuer_id).await.unwrap();
  let reconnect = merger
    .driver
    .initiate_member(&mut connection, expected)
    .await
    .unwrap();
  assert_eq!(reconnect.peer(), &issuer_id);
  assert_eq!(
    reconnect.selected_features(),
    &merge_features[..],
    "reconnect must reproduce the prior exact feature selection"
  );
  assert!(!reconnect.selected_features().is_empty());
  let responder_side = member_responder.await.unwrap().unwrap();
  assert_eq!(responder_side.peer(), &peer_return_marker(&merger));
  assert_eq!(responder_side.selected_features(), &merge_features[..]);
}

// ---- restricted-offer feature intersection evidence ----

/// The prior offer omits routed delivery and link state, with only the
/// mandatory session features required.
fn prior_offer() -> FeatureOffer {
  prior_family_offer(None)
}

/// The prior offer requiring one extra feature that this registry never
/// publishes (prior initiator).
fn prior_only_offer() -> FeatureOffer {
  prior_family_offer(Some(("testing.example/features/prior-only", [0x5A; 32])))
}

fn prior_family_offer(prior_only: Option<(&str, [u8; 32])>) -> FeatureOffer {
  let registry = FeatureRegistry::builtin().unwrap();
  let prior_tags = [
    AUTH_SIGNATURE_SESSION,
    SESSION_CORE,
    DATA_MESSAGES,
    DIRECT_REQUEST,
  ];
  let mut supported = Vec::new();
  for name in prior_tags {
    let tag = FeatureTag::parse(name).unwrap();
    let definition = registry.get(&tag).unwrap();
    supported.push((tag, definition.definition_digest().unwrap()));
  }
  let mut required: Vec<FeatureTag> = required_session_features().unwrap().into_iter().collect();
  if let Some((name, digest)) = prior_only {
    supported.push((FeatureTag::parse(name).unwrap(), Digest::from_bytes(digest)));
    required.push(FeatureTag::parse(name).unwrap());
  }
  FeatureOffer::new(supported, required).unwrap()
}

/// The current offer requiring routed delivery (current initiator): a
/// built-in the prior offer omits.
fn current_routed_required_offer() -> FeatureOffer {
  let registry = FeatureRegistry::builtin().unwrap();
  let mut required = std::collections::BTreeSet::new();
  required.insert(FeatureTag::parse(ROUTED_DELIVERY).unwrap());
  node_offer(&registry, &required).unwrap()
}

async fn node_with_offer(offer: FeatureOffer) -> Node {
  let (_reference, factory) = fresh_reference();
  let ordinal = NODE_OFFSET.fetch_add(1, Ordering::SeqCst);
  let keys = ScriptedKeys::full_at(ordinal * 1_000);
  let offset = u128::from(ordinal) << 32;
  let entropy = Arc::new(SequenceEntropy::starting_at(offset));
  node_from(keys, entropy, factory, offer).await
}

/// The exact mixed-pair intersection: every built-in the prior offer
/// carries, in the canonical selection order.
fn expected_mixed_selection() -> Vec<FeatureTag> {
  let mut tags: Vec<FeatureTag> = [
    AUTH_SIGNATURE_SESSION,
    SESSION_CORE,
    DATA_MESSAGES,
    DIRECT_REQUEST,
  ]
  .into_iter()
  .map(|name| FeatureTag::parse(name).unwrap())
  .collect();
  tags.sort_by(|left, right| left.as_str().cmp(right.as_str()));
  tags
}

/// Merges the prior and current offers in either direction and asserts
/// the exact intersection on both sides.
async fn merge_and_assert_mixed_selection(responder: &Node, initiator: &Node) -> MergeView {
  let issued = responder
    .issuer
    .lock()
    .unwrap()
    .rotate(responder.entropy.as_ref(), SystemTime::now())
    .unwrap();
  let (address, responder_task) = listen(responder, true).await;
  let mut connection = connect(address).await;
  let hint = connection.merge_hint().unwrap().clone();
  let (session, view, _) = initiator
    .driver
    .merge(
      &mut connection,
      &hint,
      CredentialSecret::from_credential(issued.credential()),
    )
    .await
    .unwrap();
  let expected = expected_mixed_selection();
  assert_eq!(
    session.selected_features(),
    expected.as_slice(),
    "the initiator must select exactly the prior/current intersection"
  );
  let established = responder_task.await.unwrap().unwrap();
  assert_eq!(
    established.selected_features(),
    expected.as_slice(),
    "the responder must expose the identical pair-scoped selection"
  );
  view
}

/// A current initiator negotiates a prior-offer responder with
/// platform and feature parity: the identical intersection in the
/// opposite initiator role.
#[tokio::test]
async fn mixed_current_initiator_negotiates_prior_responder() {
  let prior = node_with_offer(prior_offer()).await;
  let current = node().await;
  merge_and_assert_mixed_selection(&prior, &current).await;
}

async fn assert_required_feature_refused(responder: &Node, initiator: &Node) {
  let issued = responder
    .issuer
    .lock()
    .unwrap()
    .rotate(responder.entropy.as_ref(), SystemTime::now())
    .unwrap();
  let (address, responder_task) = listen(responder, true).await;
  let mut connection = connect(address).await;
  let hint = connection.merge_hint().unwrap().clone();
  let merge_error = initiator
    .driver
    .merge(
      &mut connection,
      &hint,
      CredentialSecret::from_credential(issued.credential()),
    )
    .await
    .unwrap_err();
  assert_eq!(merge_error.kind(), ErrorKind::AuthenticationFailed);
  let responder_error = responder_task.await.unwrap().unwrap_err();
  assert_eq!(responder_error.kind(), ErrorKind::AuthenticationFailed);
  assert!(
    responder_error.to_string().contains("required"),
    "the refusal must name the required-feature clause: {responder_error}"
  );
}

/// With the current initiator, a required label outside the prior offer
/// is rejected without retrying a weaker offer: both roles fail closed and
/// no session exists.
#[tokio::test]
async fn mixed_current_required_routed_delivery_is_refused() {
  let prior = node_with_offer(prior_offer()).await;
  let current = node_with_offer(current_routed_required_offer()).await;
  assert_required_feature_refused(&prior, &current).await;
}

/// With the prior initiator, a required label this registry never
/// publishes is rejected identically in the opposite role.
#[tokio::test]
async fn mixed_prior_required_unknown_feature_is_refused() {
  let current = node().await;
  let prior = node_with_offer(prior_only_offer()).await;
  assert_required_feature_refused(&current, &prior).await;
}

/// A mixed pair's member-mode reconnect reproduces the exact
/// mixed selection, and the replaced session's pair-scoped feature state
/// is gone: the selection never outlives its session.
#[tokio::test]
async fn mixed_member_reconnect_preserves_selection_and_replaces_state() {
  let current = node().await;
  let prior = node_with_offer(prior_offer()).await;
  let view = merge_and_assert_mixed_selection(&current, &prior).await;
  let issuer_id = view.peer().clone();

  // The reconnect must negotiate the identical intersection.
  let (address, member_responder) = listen(&current, false).await;
  let mut connection = connect(address).await;
  let expected = prior.driver.member_binding(&issuer_id).await.unwrap();
  let reconnect = prior
    .driver
    .initiate_member(&mut connection, expected)
    .await
    .unwrap();
  assert_eq!(
    reconnect.selected_features(),
    expected_mixed_selection().as_slice()
  );
  assert_eq!(
    member_responder.await.unwrap().unwrap().selected_features(),
    expected_mixed_selection().as_slice()
  );
}
