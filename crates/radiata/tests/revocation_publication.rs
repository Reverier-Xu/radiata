//! Public-API integration test for the revocation/publication
//! authorization boundary.
//!
//! A member handshake is admitted against the durable trusted binding
//! and then spends its round trips completing. The revocation that
//! commits inside that window must still decide the outcome: the
//! finishing handshake either never publishes or is retired
//! immediately. The interleave is made deterministic by parking the
//! issuer's responder exactly at its identity-proof signature, strictly
//! after the binding checks that admitted the handshake, and committing
//! the revoke while it is parked.

use std::{sync::Arc, time::Duration};

use radiata::{EventOptions, EventReceive, SessionChanged, TrustStatus};

mod common;
#[path = "common/publication.rs"]
mod publication;

use common::ScriptedKeys;
use publication::{
  GatedKeys, assert_publication_refused, listen, local_id, start_node, trust_status, trusted_key,
};

/// The revocation/publication interleaving, driven end to end: the handshake
/// passes its binding checks, the revocation commits while the handshake is
/// mid-flight, the handshake then completes, and the session it would
/// publish never survives under the revoked identity (publication is
/// refused at the shared authorization boundary, and the durable state
/// keeps denying every fresh dial).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn revocation_landing_mid_handshake_refuses_final_session_publication() {
  common::init_tracing();

  let issuer_keys = GatedKeys::new(ScriptedKeys::full_at(800_000));
  let issuer = start_node(issuer_keys.clone()).await;
  let issuer_endpoint = listen(&issuer).await;
  let issuer_id = local_id(&issuer).await;

  let member = start_node(Arc::new(ScriptedKeys::full_at(801_000))).await;
  let member_endpoint = listen(&member).await;
  common::merge_with_retry(&member, &issuer, issuer_endpoint.clone()).await;
  let member_id = local_id(&member).await;

  issuer.sync().await.unwrap();
  let member_key = trusted_key(&issuer, &member_id).await;
  assert_eq!(
    trust_status(&issuer, &member_id).await,
    Some(TrustStatus::Trusted),
    "the pre-revoke baseline must be a trusted, connected member"
  );

  // The interleave: arm the one-shot sign gate, then start the member's
  // reconnect dial. The issuer's responder parks at its identity-proof
  // signature, strictly after the binding checks admitted the handshake,
  // so at the observed park the handshake is authorized and mid-flight.
  let dial = issuer_keys
    .park_dial(&member, issuer_endpoint, issuer_id.clone())
    .await;

  // The revocation commits while the handshake is parked: it retires the
  // member's existing session and records the revoked subject inside the
  // shared authorization boundary.
  let mut events = issuer.watch::<SessionChanged>(EventOptions::new()).unwrap();
  let outcome = issuer
    .revoke(member_id.clone(), member_key)
    .await
    .unwrap()
    .wait()
    .await
    .unwrap();
  assert!(!outcome.was_already_revoked());

  // Release the parked handshake: it completes on both sides (the member
  // publishes its own half), and the issuer's publication must be
  // refused: the revoked identity never survives as a fresh session.
  issuer_keys.release_dial(dial, issuer_id).await;

  // The retirement announced exactly one session change (the revoked
  // identity's existing session); the refused publication must add none.
  let retired = tokio::time::timeout(Duration::from_secs(5), events.recv())
    .await
    .expect("the retirement must announce its session change")
    .expect("the event channel must stay open");
  match retired {
    EventReceive::Item(changed) => assert_eq!(changed.peer(), &member_id),
    _ => panic!("expected the retirement's session change"),
  }

  assert_publication_refused(&issuer, &mut events, member_endpoint, member_id).await;

  issuer.shutdown().await.unwrap();
  member.shutdown().await.unwrap();
}
