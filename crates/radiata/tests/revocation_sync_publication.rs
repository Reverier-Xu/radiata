//! Public-API integration test for the sync-delivered half of the
//! revocation/publication authorization boundary.
//!
//! The local revoke effect serializes its [commit -> retire] against
//! session publication through the shared authorization boundary, and a
//! revocation tombstone a peer applies from the reconciliation plane
//! serializes on the same boundary: the tombstone lane and session
//! publication never interleave. The interleave is made deterministic
//! the same way the local-path suite makes it: the peer's responder is
//! parked exactly at its identity-proof signature, strictly after the
//! binding checks that admitted the handshake, and the issuer's
//! revocation tombstone arrives on the peer through ordinary sync while
//! it is parked.

use std::{sync::Arc, time::Duration};

use radiata::{EventOptions, EventReceive, NodeHandle, NodeId, SessionChanged, TrustStatus};

mod common;
#[path = "common/publication.rs"]
mod publication;

use common::ScriptedKeys;
use publication::{
  GatedKeys, assert_publication_refused, listen, local_id, start_node, trust_status, trusted_key,
};

/// Polls until `observer` sees `subject` at `expected`, nudging the
/// observer's anti-entropy round each pass like the revocation suite's
/// convergence polls.
async fn await_trust(observer: &NodeHandle, subject: &NodeId, expected: TrustStatus, what: &str) {
  let deadline = std::time::Instant::now() + Duration::from_secs(30);
  loop {
    if trust_status(observer, subject).await == Some(expected) {
      return;
    }
    assert!(
      std::time::Instant::now() < deadline,
      "{what}: {subject} never reached {expected:?}"
    );
    observer.sync().await.unwrap();
    tokio::time::sleep(Duration::from_millis(5)).await;
  }
}

/// Drains every currently queued session change on the subscription.
fn drain_session_changes(events: &mut radiata::EventSubscription<SessionChanged>) {
  loop {
    match events.try_recv().unwrap() {
      EventReceive::Item(_) => continue,
      EventReceive::Empty | EventReceive::Closed => return,
      EventReceive::Lagged { .. } => panic!("test subscription lagged"),
      _ => panic!("unexpected event receive state"),
    }
  }
}

/// The revocation/publication interleaving on the sync-delivered path, driven
/// end to end: the member's handshake with the peer passes its binding checks,
/// the issuer's revocation tombstone lands on the peer through ordinary
/// sync while the handshake is mid-flight, the handshake then completes,
/// and the session it would publish never survives under the revoked
/// identity (the tombstone lane and session publication serialize on the
/// same authorization boundary as the local revoke effect).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sync_delivered_revocation_landing_mid_handshake_refuses_session_publication() {
  common::init_tracing();

  // The issuer owns the member's binding and revokes it; the peer is the
  // node where the tombstone lands through sync while its handshake with
  // the member is mid-flight.
  let issuer = start_node(Arc::new(ScriptedKeys::full_at(800_000))).await;
  let issuer_endpoint = listen(&issuer).await;

  let peer_keys = GatedKeys::new(ScriptedKeys::full_at(801_000));
  let peer = start_node(peer_keys.clone()).await;
  let peer_endpoint = listen(&peer).await;
  let peer_id = local_id(&peer).await;

  let member = start_node(Arc::new(ScriptedKeys::full_at(802_000))).await;
  let member_endpoint = listen(&member).await;
  common::merge_with_retry(&member, &issuer, issuer_endpoint.clone()).await;
  let member_id = local_id(&member).await;
  common::merge_with_retry(&peer, &issuer, issuer_endpoint).await;

  // Cluster convergence before the interleave: the peer must trust the
  // member (its inbound handshake admission reads the binding) and the
  // member must trust the peer (its dial authenticates the responder).
  await_trust(&peer, &member_id, TrustStatus::Trusted, "peer trust").await;
  await_trust(&member, &peer_id, TrustStatus::Trusted, "member trust").await;
  let member_key = trusted_key(&issuer, &member_id).await;

  // The interleave: arm the one-shot sign gate, then start the member's
  // dial. The peer's responder parks at its identity-proof signature,
  // strictly after the binding checks admitted the handshake, so at the
  // observed park the handshake is authorized and mid-flight.
  let mut peer_sessions = peer.watch::<SessionChanged>(EventOptions::new()).unwrap();
  let dial = peer_keys
    .park_dial(&member, peer_endpoint, peer_id.clone())
    .await;

  // The revocation commits on the issuer (the local lane), then its
  // tombstone lands on the peer through ordinary sync: durable
  // revocation observed while the handshake is still parked.
  let outcome = issuer
    .revoke(member_id.clone(), member_key)
    .await
    .unwrap()
    .wait()
    .await
    .unwrap();
  assert!(!outcome.was_already_revoked());
  await_trust(&peer, &member_id, TrustStatus::Revoked, "tombstone landing").await;
  assert!(
    peer_keys.is_parked(),
    "the handshake must still be mid-flight when the tombstone lands"
  );

  // Everything the peer published or retired before the tombstone (the
  // recovery lane may have raced a session in) is pre-revocation
  // history: drain it, because the assertion below is about sessions
  // that would arrive after the boundary closed.
  drain_session_changes(&mut peer_sessions);

  // Release the parked handshake: it completes on both sides (the member
  // publishes its own half), and the peer's publication must be refused:
  // the revoked identity never survives as a fresh session.
  peer_keys.release_dial(dial, peer_id).await;
  assert_publication_refused(&peer, &mut peer_sessions, member_endpoint, member_id).await;

  issuer.shutdown().await.unwrap();
  peer.shutdown().await.unwrap();
  member.shutdown().await.unwrap();
}
