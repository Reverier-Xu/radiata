//! A responder must recheck durable membership before publishing a session.
//! Park its proof signature after the handshake's initial binding checks,
//! then install a Leave locally or through ordinary sync.

use std::{sync::Arc, time::Duration};

use radiata::{EventOptions, EventReceive, MemberStatus, SessionChanged};

mod common;
#[path = "common/publication.rs"]
mod publication;

use common::{ScriptedKeys, wait_member_status};
use publication::{GatedKeys, assert_publication_refused, listen, local_id, start_node};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn local_remove_mid_handshake_refuses_session_publication() {
  common::init_tracing();

  let issuer_keys = GatedKeys::new(ScriptedKeys::full_at(800_000));
  let issuer = start_node(issuer_keys.clone()).await;
  let issuer_endpoint = listen(&issuer).await;
  let issuer_id = local_id(&issuer).await;

  let member = start_node(Arc::new(ScriptedKeys::full_at(801_000))).await;
  let member_endpoint = listen(&member).await;
  common::merge_with_retry(&member, &issuer, issuer_endpoint.clone()).await;
  let member_id = local_id(&member).await;
  wait_member_status(&issuer, &member_id, MemberStatus::Active).await;

  let dial = issuer_keys
    .park_dial(&member, issuer_endpoint, issuer_id.clone())
    .await;
  let mut events = issuer.watch::<SessionChanged>(EventOptions::new()).unwrap();
  issuer
    .remove(member_id.clone())
    .await
    .unwrap()
    .wait()
    .await
    .unwrap();
  wait_member_status(&issuer, &member_id, MemberStatus::Left).await;
  assert!(issuer_keys.is_parked());

  // The existing join session is retired exactly once. The in-flight
  // reconnect must not announce a replacement when its proof completes.
  let retired = tokio::time::timeout(Duration::from_secs(5), events.recv())
    .await
    .expect("the retirement must announce its session change")
    .expect("the event channel must stay open");
  match retired {
    EventReceive::Item(changed) => assert_eq!(changed.peer(), &member_id),
    _ => panic!("expected the retirement's session change"),
  }
  issuer_keys.release_dial(dial, issuer_id).await;
  assert_publication_refused(&issuer, &mut events, member_endpoint, member_id).await;

  issuer.shutdown().await.unwrap();
  member.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn synced_leave_mid_handshake_refuses_session_publication() {
  common::init_tracing();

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
  wait_member_status(&peer, &member_id, MemberStatus::Active).await;
  wait_member_status(&member, &peer_id, MemberStatus::Active).await;

  let dial = peer_keys
    .park_dial(&member, peer_endpoint, peer_id.clone())
    .await;
  issuer
    .remove(member_id.clone())
    .await
    .unwrap()
    .wait()
    .await
    .unwrap();
  wait_member_status(&peer, &member_id, MemberStatus::Left).await;
  assert!(peer_keys.is_parked());

  // Subscribe only after convergence: earlier session changes are unrelated
  // to publication of the parked handshake.
  let mut events = peer.watch::<SessionChanged>(EventOptions::new()).unwrap();
  peer_keys.release_dial(dial, peer_id).await;
  assert_publication_refused(&peer, &mut events, member_endpoint, member_id).await;

  issuer.shutdown().await.unwrap();
  peer.shutdown().await.unwrap();
  member.shutdown().await.unwrap();
}
