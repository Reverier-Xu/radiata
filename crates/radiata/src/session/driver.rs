//! Authenticated session driver over the framed TLS WebSocket transport.
//!
//! The driver sequences the private [`Handshake`] state machine over a
//! [`Connection`] under the configured authentication deadline
//! (`tokio::time::timeout_at`, wired from `NodeConfig` through the
//! runtime dependencies), shared through final publication. It owns the two
//! things the pure state machine deliberately does not:
//!
//! - signing order: the initiator calls `KeyProvider::sign` for its identity
//!   signature only after the responder credential proof and identity signature
//!   verified;
//! - merge wiring: a merge-mode responder commits the merge triple through
//!   [`commit_merge`] before delivering the signed grant at protocol position
//!   six; the merger verifies the delivered grant against the authenticated
//!   session (signed issuer key and exact subject) and persists it through
//!   [`adopt_merge`].
//!
//! Every peer-visible failure maps to a generic `AuthenticationFailed`
//! error; no handshake detail, credential, proof, or exporter bytes cross
//! into errors or logs. The one deliberate exception is an exhausted
//! authentication deadline: slow storage or scheduling can starve a
//! handshake whose credential is still valid, so it maps to the retryable
//! `NotReady` category.

use std::{
  sync::{Arc, Mutex, Weak},
  time::Duration,
};

use tokio::time::{Instant, timeout, timeout_at};

use crate::{
  Error, FeatureTag, NodeId, PublicKey, Result,
  api::Entropy,
  config::MergeAdmissionLimits,
  identity::{
    credential::{GenerationId, MergeCredentialIssuer},
    lifecycle::LocalIdentityContext,
    merge::{MergeId, MergeProposal, MergeView, adopt_merge, commit_merge},
    merge_rate::{AdmissionPool, MergeLimiter, MergeSource},
    records::{LocalIdentity, MergeGrant},
    trust::store as trust_store,
  },
  protocol::{
    credential::CredentialSecret,
    feature::FeatureRegistry,
    handshake::{
      Handshake, HandshakeConfig, HandshakeMode, initiator_session_message, peek_initiator_hello,
      responder_session_message,
    },
    offer::{FeatureOffer, Role},
    wire::{BASE_SCHEMA_ID, HandshakeKind},
  },
  provider::KeyProvider,
  time::now,
  transport::{
    connection::{Connection, Message},
    framing::MergeHint,
  },
};

/// The bounded grace for draining an in-flight initiator hello before a
/// rejection close (see `respond`); long enough to cover loopback and
/// lossy-metropolitan RTTs, short enough to keep hostile-connection
/// turnover fast.
pub(crate) const CLOSE_DRAIN_GRACE: Duration = Duration::from_millis(250);

/// One authenticated session at the end of the bootstrap exchange: the
/// peer's session-authenticated node ID and the exact negotiated feature
/// intersection, which gates packet-protocol admission.
#[derive(Clone, Debug)]
pub(crate) struct EstablishedSession {
  peer: NodeId,
  peer_key: PublicKey,
  context: Weak<LocalIdentityContext>,
  deadline: Instant,
  selected_features: Vec<FeatureTag>,
  #[cfg(test)]
  synthetic: bool,
}

impl EstablishedSession {
  pub(crate) fn peer(&self) -> &NodeId {
    &self.peer
  }

  pub(crate) fn selected_features(&self) -> &[FeatureTag] {
    &self.selected_features
  }

  /// Serialize the final binding check and table insertion with leave
  /// installation and collection. The caller retires any displaced session
  /// and wakes observers only after this returns.
  pub(super) async fn publish<T>(&self, insert: impl FnOnce() -> Result<T>) -> Result<T> {
    #[cfg(test)]
    if self.synthetic {
      return insert();
    }
    let context = self
      .context
      .upgrade()
      .ok_or_else(|| Error::shutting_down("session publication"))?;
    let store = context.store();
    let _permit = timeout_at(self.deadline, async {
      let permit = store.write_permit().await?;
      context.require_unblocked()?;
      let snapshot = store.snapshot().await?;
      trust_store::require_not_left(snapshot.as_ref(), context.identity().node()).await?;
      let current = trust_store::trusted_binding_in(snapshot.as_ref(), &self.peer).await?;
      if current != self.peer_key {
        return Err(Error::not_trusted("session publication binding"));
      }
      Ok(permit)
    })
    .await
    .map_err(|_| authentication_deadline_elapsed())??;
    // A ready inner future can win timeout_at even on a late first poll.
    if Instant::now() >= self.deadline {
      return Err(authentication_deadline_elapsed());
    }
    insert()
  }

  /// A minimal session summary for read-loop liveness tests: the peer
  /// identity is the only field those tests observe.
  #[cfg(test)]
  pub(crate) fn test_session(peer: NodeId) -> Self {
    Self {
      peer,
      peer_key: crate::identity::testing::scripted_public_key(1),
      context: Weak::new(),
      deadline: Instant::now(),
      selected_features: Vec::new(),
      synthetic: true,
    }
  }

  #[cfg(test)]
  pub(crate) fn test_authenticated(
    context: &Arc<LocalIdentityContext>, peer: NodeId, peer_key: PublicKey,
  ) -> Self {
    Self {
      peer,
      peer_key,
      context: Arc::downgrade(context),
      deadline: Instant::now() + crate::NodeConfig::new().authentication_deadline(),
      selected_features: Vec::new(),
      synthetic: false,
    }
  }
}

/// Extracts the established-session summary from a completed handshake.
fn established(
  handshake: &Handshake, context: &Arc<LocalIdentityContext>, deadline: Instant,
) -> Result<EstablishedSession> {
  let (peer, peer_key) = handshake
    .peer_identity()
    .ok_or_else(|| Error::internal("handshake peer"))?;
  let selected_features = handshake
    .selected_features()
    .ok_or_else(|| Error::internal("handshake selection"))?;
  Ok(EstablishedSession {
    peer: peer.clone(),
    peer_key: peer_key.clone(),
    context: Arc::downgrade(context),
    deadline,
    selected_features,
    #[cfg(test)]
    synthetic: false,
  })
}

/// The shared node context every session driver run needs.
#[derive(Clone)]
pub(crate) struct SessionDriver {
  context: Arc<LocalIdentityContext>,
  keys: Arc<dyn KeyProvider>,
  entropy: Arc<dyn Entropy>,
  issuer: Arc<Mutex<MergeCredentialIssuer>>,
  offer: FeatureOffer,
  /// The merged negotiation registry (built-ins plus caller-registered
  /// features) that built this driver's offer. Every handshake role
  /// selects against it, so a caller-registered feature survives into
  /// the session's feature intersection.
  features: Arc<FeatureRegistry>,
  authentication_deadline: Duration,
  limiter: MergeLimiter,
}

impl SessionDriver {
  #[allow(clippy::too_many_arguments)]
  pub(crate) fn new(
    context: Arc<LocalIdentityContext>, keys: Arc<dyn KeyProvider>, entropy: Arc<dyn Entropy>,
    issuer: Arc<Mutex<MergeCredentialIssuer>>, offer: FeatureOffer, features: Arc<FeatureRegistry>,
    authentication_deadline: Duration, merge_admission: MergeAdmissionLimits,
  ) -> Self {
    Self {
      context,
      keys,
      entropy,
      issuer,
      offer,
      features,
      authentication_deadline,
      limiter: MergeLimiter::new(merge_admission),
    }
  }

  pub(crate) fn issuer(&self) -> &Arc<Mutex<MergeCredentialIssuer>> {
    &self.issuer
  }

  /// The current non-secret merge hint for accepted connections: the
  /// active credential generation ID. `None` (no active generation, or an
  /// indeterminate metadata store awaiting authoritative reopen) means the
  /// listener publishes no hint and cannot admit mergers.
  pub(crate) fn merge_hint(&self) -> Result<Option<MergeHint>> {
    if self.context.store().is_blocked()? {
      tracing::debug!("merge hint withheld: metadata store awaiting reconciliation");
      return Ok(None);
    }
    let generation = match self.issuer.lock() {
      Ok(issuer) => match issuer.generation_id() {
        Some(generation) => generation,
        // No active generation is a normal transient state: the listener
        // publishes no hint and keeps accepting.
        None => return Ok(None),
      },
      // A poisoned issuer lock is an internal fault: surface it so it
      // stays observable and never reads as "no active generation".
      Err(_) => {
        tracing::warn!("merge credential issuer lock poisoned");
        return Err(Error::poisoned("join credential issuer"));
      }
    };
    Ok(Some(MergeHint::new(generation)))
  }

  /// The negotiation registry for one handshake state machine.
  /// `Handshake` owns its registry by value, so the shared merged
  /// registry is rebuilt from the same immutable definitions per
  /// handshake: deterministic validation over the set that built the
  /// node offer, cheap next to the TLS round trips around it.
  fn handshake_registry(&self) -> Result<FeatureRegistry> {
    FeatureRegistry::build(
      self
        .features
        .iter()
        .map(|(_, definition)| definition.clone())
        .collect(),
    )
  }

  fn authentication_expires_at(&self) -> Result<Instant> {
    Instant::now()
      .checked_add(self.authentication_deadline)
      .ok_or_else(|| Error::invalid_input("authentication deadline"))
  }

  /// Runs the responder (listener) side of one accepted connection.
  /// Returns the authenticated session. In join mode this commits
  /// the admission triple and delivers the signed grant before returning.
  pub(crate) async fn respond(&self, connection: &mut Connection) -> Result<EstablishedSession> {
    // The admission source is the accepted peer socket address,
    // normalized here because the identity domain owns merge-admission
    // semantics and transport only carries the raw address. A medium that
    // attributes its connections to peers (every TCP class) fails closed
    // on a missing address: with no source there is no bucket to charge,
    // so admitting it would let an unattributable connection bypass the
    // fixed policy. An addressless medium (a caller-registered custom
    // transport) shares one per-medium bucket derived from its class
    // binding.
    let source = match connection.peer_addr() {
      Some(address) => MergeSource::normalize(address),
      None if !connection.attributable() => MergeSource::medium(connection.channel_binding()),
      None => {
        // Only this rejection precedes the first read. Drain one in-flight
        // hello so unread bytes cannot turn the close into a reset.
        let _ = timeout(
          CLOSE_DRAIN_GRACE,
          receive_kind(connection, HandshakeKind::InitiatorHello),
        )
        .await;
        let _ = connection.close().await;
        return Err(Error::authentication_failed("admission source"));
      }
    };
    let deadline = self.authentication_expires_at()?;
    let result = timeout_at(deadline, self.respond_inner(connection, source, deadline))
      .await
      .map_err(|_| authentication_deadline_elapsed())?;
    if result.is_err() {
      // A clean close lets the initiator observe a typed authentication
      // failure. Never wait for another hello after the first read.
      let _ = connection.close().await;
    }
    result
  }

  async fn respond_inner(
    &self, connection: &mut Connection, source: MergeSource, deadline: Instant,
  ) -> Result<EstablishedSession> {
    // The bounded hello peek classifies the attempt before admission:
    // joins (credentials from strangers) and member reconnects (holders
    // of a trusted binding, the self-healing path) draw from separate
    // pools. Reading one parser-bounded frame before admission is the
    // price of that classification; every credential, signing, and
    // commit step still sits behind the limiter.
    let first = receive_kind(connection, HandshakeKind::InitiatorHello).await?;
    let peek = peek_initiator_hello(&first.body)?;
    let pool = match peek.mode {
      HandshakeMode::Merge => AdmissionPool::Join,
      HandshakeMode::Member => AdmissionPool::Member,
    };
    let _slot = self.limiter.begin(source, pool)?;
    // The frozen-store gate refuses before credential verification or
    // any identity signature; draining the initiator hello first keeps
    // the graceful close free of unread inbound bytes (whose reset would
    // mask the typed rejection on some platforms).
    self.require_unblocked()?;

    let identity = self.context.identity();
    let snapshot = self.context.store().snapshot().await?;
    trust_store::require_not_left(snapshot.as_ref(), identity.node()).await?;

    // Resolve the mode-specific inputs before the state machine exists. In
    // join mode the generation hint is checked against the single active
    // generation and the credential is taken for proof verification: one
    // live generation admits any number of subjects concurrently (the
    // durable admission commit owns per-subject replay refusal). In member
    // mode the peer must already hold a trusted binding.
    let (expected_peer, generation, credential) = match peek.mode {
      HandshakeMode::Merge => {
        trust_store::require_not_left(snapshot.as_ref(), &peek.node_id).await?;
        let generation = peek
          .generation
          .ok_or_else(|| Error::authentication_failed("join credential"))?;
        let issuer = self
          .issuer
          .lock()
          .map_err(|_| Error::poisoned("join credential issuer"))?;
        let credential =
          CredentialSecret::from_credential(issuer.credential_for(&generation, now())?);
        (None, Some(generation), Some(credential))
      }
      HandshakeMode::Member => {
        let binding = trust_store::trusted_binding_in(snapshot.as_ref(), &peek.node_id).await?;
        // Early rejection: the advertised public key must match the trusted
        // binding before any signing work. A missing binding already
        // surfaced as the retryable NotFound above; a mismatching one is
        // a genuine authentication failure.
        if peek.public_key != binding {
          return Err(Error::authentication_failed("session binding"));
        }
        (Some((peek.node_id.clone(), binding)), None, None)
      }
    };
    drop(snapshot);

    let mut nonce = [0_u8; 32];
    self.entropy.fill(&mut nonce)?;
    let mut handshake = Handshake::new(
      HandshakeConfig {
        mode: peek.mode,
        role: Role::Responder,
        local_id: identity.node().clone(),
        local_key: identity.public_key().clone(),
        expected_peer,
        generation: generation.clone(),
        credential,
        local_nonce: nonce,
        local_offer: self.offer.clone(),
        crypto: self.context.crypto().clone(),
        channel_binding: *connection.channel_binding(),
      },
      self.handshake_registry()?,
    )?;

    handshake.receive(&first.body)?;
    send(
      connection,
      HandshakeKind::ResponderHello,
      &handshake.responder_hello()?,
    )
    .await?;
    let transcript = handshake
      .transcript_bytes()
      .ok_or_else(|| Error::internal("handshake transcript"))?;
    let signature = self
      .keys
      .sign(identity.handle(), &responder_session_message(transcript))
      .await?;
    send(
      connection,
      HandshakeKind::ResponderProof,
      &handshake.responder_proof(signature)?,
    )
    .await?;
    let proof = receive_kind(connection, HandshakeKind::InitiatorProof).await?;
    handshake.receive(&proof.body)?;
    send(
      connection,
      HandshakeKind::SelectionConfirmation,
      &handshake.selection_confirmation()?,
    )
    .await?;

    let (peer_id, _peer_key) = handshake
      .peer_identity()
      .ok_or_else(|| Error::internal("handshake peer"))?;
    let peer_id = peer_id.clone();

    if peek.mode == HandshakeMode::Merge {
      // The durable admission commit owns per-subject replay refusal; a
      // failed commit needs no credential-side rollback, because
      // multi-admission generations stay live until rotation or expiry.
      self
        .commit_and_deliver(&mut handshake, connection, generation)
        .await?;
    }
    let session = established(&handshake, &self.context, deadline)?;
    debug_assert_eq!(session.peer(), &peer_id);
    Ok(session)
  }

  /// Commits the join admission and delivers the signed grant at protocol
  /// position six.
  async fn commit_and_deliver(
    &self, handshake: &mut Handshake, connection: &mut Connection, generation: Option<GenerationId>,
  ) -> Result<()> {
    let (peer_id, peer_key) = handshake
      .peer_identity()
      .ok_or_else(|| Error::internal("handshake peer"))?;
    let generation = generation.ok_or_else(|| Error::internal("merge credential generation"))?;
    let proposal = MergeProposal::new(
      peer_id.clone(),
      peer_key.clone(),
      generation,
      MergeId::generate(self.entropy.as_ref())?,
    );
    // Serialize authorization with rotation after both proofs, not at
    // Hello. A later rotation does not cancel an authorized commit.
    self
      .issuer
      .lock()
      .map_err(|_| Error::poisoned("join credential issuer"))?
      .credential_for(proposal.generation(), now())?;
    let grant = commit_merge(&self.context, &self.keys, self.entropy.as_ref(), &proposal).await?;
    let payload = grant.encode()?;
    let message = handshake.merge_grant_delivery(&payload)?;
    send(connection, HandshakeKind::MergeGrantDelivery, &message).await
  }

  /// Runs the initiator side of a merge-mode connection. Returns the
  /// authenticated session, adopted view and whether a prior removal was
  /// cleared.
  ///
  /// The credential is consumed from the caller; the signing order is
  /// enforced here: the local identity signature is produced only after
  /// the responder proof verifies.
  pub(crate) async fn merge(
    &self, connection: &mut Connection, hint: &MergeHint, credential: CredentialSecret,
  ) -> Result<(EstablishedSession, MergeView, bool)> {
    let deadline = self.authentication_expires_at()?;
    timeout_at(
      deadline,
      self.merge_inner(connection, hint, credential, deadline),
    )
    .await
    .map_err(|_| authentication_deadline_elapsed())?
  }

  async fn merge_inner(
    &self, connection: &mut Connection, hint: &MergeHint, credential: CredentialSecret,
    deadline: Instant,
  ) -> Result<(EstablishedSession, MergeView, bool)> {
    self.require_unblocked()?;
    let identity = self.context.identity();
    let removal = crate::identity::leave::prior_removal(
      self.context.store().snapshot().await?.as_ref(),
      identity,
    )
    .await?;
    let mut nonce = [0_u8; 32];
    self.entropy.fill(&mut nonce)?;
    let mut handshake = Handshake::new(
      HandshakeConfig {
        mode: HandshakeMode::Merge,
        role: Role::Initiator,
        local_id: identity.node().clone(),
        local_key: identity.public_key().clone(),
        expected_peer: None,
        generation: Some(hint.generation().clone()),
        credential: Some(credential),
        local_nonce: nonce,
        local_offer: self.offer.clone(),
        crypto: self.context.crypto().clone(),
        channel_binding: *connection.channel_binding(),
      },
      self.handshake_registry()?,
    )?;
    self.initiate(connection, &mut handshake, identity).await?;

    let delivery = receive_kind(connection, HandshakeKind::MergeGrantDelivery).await?;
    handshake.receive(&delivery.body)?;
    let payload = handshake
      .grant_delivery()
      .ok_or_else(|| Error::internal("handshake grant"))?;
    let (issuer, issuer_key) = handshake
      .peer_identity()
      .ok_or_else(|| Error::internal("handshake peer"))?;
    let grant = decode_grant_payload(
      payload,
      identity.node(),
      identity.public_key(),
      issuer,
      issuer_key,
      self.context.crypto(),
    )?;
    let readmitted = adopt_merge(
      &self.context,
      self.entropy.as_ref(),
      &grant,
      issuer_key,
      removal,
    )
    .await?;
    let view = MergeView::new(identity.node().clone(), issuer.clone());
    Ok((
      established(&handshake, &self.context, deadline)?,
      view,
      readmitted,
    ))
  }

  /// Resolve the expected identity before opening a transport. An offline
  /// endpoint must not mask a locally known departure as a retryable IO error.
  ///
  /// A binding that has not spread to this node yet fails with
  /// [`ErrorKind::NotFound`](crate::ErrorKind::NotFound): the retryable
  /// convergence state, distinct from the non-retryable authentication
  /// failures (a contradicted binding or a departed peer). The healing planes
  /// (recovery, connection-degree maintenance) re-dial on their own
  /// cadence; a caller that needs the session sooner retries with its
  /// own bounded budget.
  pub(crate) async fn member_binding(&self, peer: &NodeId) -> Result<(NodeId, PublicKey)> {
    self.require_unblocked()?;
    let snapshot = self.context.store().snapshot().await?;
    trust_store::require_not_left(snapshot.as_ref(), self.context.identity().node()).await?;
    let binding = trust_store::trusted_binding_in(snapshot.as_ref(), peer).await?;
    Ok((peer.clone(), binding))
  }

  /// Authenticate the peer against the pre-dial binding. Final session
  /// publication rechecks both members under the writer permit.
  pub(crate) async fn initiate_member(
    &self, connection: &mut Connection, expected: (NodeId, PublicKey),
  ) -> Result<EstablishedSession> {
    let deadline = self.authentication_expires_at()?;
    timeout_at(deadline, self.member_inner(connection, expected, deadline))
      .await
      .map_err(|_| authentication_deadline_elapsed())?
  }

  async fn member_inner(
    &self, connection: &mut Connection, expected: (NodeId, PublicKey), deadline: Instant,
  ) -> Result<EstablishedSession> {
    self.require_unblocked()?;
    let identity = self.context.identity();
    let mut nonce = [0_u8; 32];
    self.entropy.fill(&mut nonce)?;
    let mut handshake = Handshake::new(
      HandshakeConfig {
        mode: HandshakeMode::Member,
        role: Role::Initiator,
        local_id: identity.node().clone(),
        local_key: identity.public_key().clone(),
        expected_peer: Some(expected),
        generation: None,
        credential: None,
        local_nonce: nonce,
        local_offer: self.offer.clone(),
        crypto: self.context.crypto().clone(),
        channel_binding: *connection.channel_binding(),
      },
      self.handshake_registry()?,
    )?;
    self.initiate(connection, &mut handshake, identity).await?;
    established(&handshake, &self.context, deadline)
  }

  /// Drives the initiator's half of a built handshake: the hello, the
  /// responder hello and proof, the local signature (produced only after
  /// the responder proof verifies), and the feature-selection
  /// confirmation. The merge flow continues with grant delivery
  /// afterwards; the member flow ends here.
  async fn initiate(
    &self, connection: &mut Connection, handshake: &mut Handshake, identity: &LocalIdentity,
  ) -> Result<()> {
    send(
      connection,
      HandshakeKind::InitiatorHello,
      &handshake.initiator_hello()?,
    )
    .await?;
    let hello = receive_kind(connection, HandshakeKind::ResponderHello).await?;
    handshake.receive(&hello.body)?;
    let proof = receive_kind(connection, HandshakeKind::ResponderProof).await?;
    handshake.receive(&proof.body)?;
    // The initiator signs only after the responder proof verified.
    let transcript = handshake
      .transcript_bytes()
      .ok_or_else(|| Error::internal("handshake transcript"))?;
    let signature = self
      .keys
      .sign(identity.handle(), &initiator_session_message(transcript))
      .await?;
    send(
      connection,
      HandshakeKind::InitiatorProof,
      &handshake.initiator_proof(signature)?,
    )
    .await?;
    let confirmation = receive_kind(connection, HandshakeKind::SelectionConfirmation).await?;
    handshake.receive(&confirmation.body)?;
    Ok(())
  }
  /// Blocks new session establishment while the local metadata store is
  /// frozen on an indeterminate outcome: the node refuses to
  /// sign or admit until an authoritative reopen reconciles the exact
  /// transaction or proves absence.
  fn require_unblocked(&self) -> Result<()> {
    self.context.require_unblocked()
  }
}

/// The exhausted authentication deadline: a transient, retryable outcome.
/// Slow storage or scheduling can consume the deadline for a handshake
/// whose credential and identity proofs are still valid, so the failure
/// must stay distinguishable from a permanent identity rejection: it is
/// the `NotReady` convergence category the retry schedules already
/// absorb, never `AuthenticationFailed` (audit O4).
fn authentication_deadline_elapsed() -> Error {
  Error::not_ready("authentication deadline")
}

/// Sends one handshake state machine message under its published kind.
async fn send(connection: &mut Connection, kind: HandshakeKind, body: &[u8]) -> Result<()> {
  connection
    .send(BASE_SCHEMA_ID, kind.kind_id(), 0, body)
    .await
}

/// Receives the next wire message, requiring exactly `expected`. A closed
/// connection or any other message fails authentication generically.
async fn receive_kind(connection: &mut Connection, expected: HandshakeKind) -> Result<Message> {
  match connection.receive().await? {
    Some(message)
      if message.schema_id == BASE_SCHEMA_ID && message.kind_id == expected.kind_id() =>
    {
      Ok(message)
    }
    Some(_) => Err(Error::authentication_failed("handshake message kind")),
    None => Err(Error::authentication_failed("handshake closed")),
  }
}

/// Decodes and strictly validates a position-six grant delivery payload
/// against the authenticated session: the subject must be exactly the local
/// identity, the issuer must be the authenticated peer, and the issuer
/// signature must verify against the peer's session key.
fn decode_grant_payload(
  payload: &[u8], subject: &NodeId, subject_key: &PublicKey, issuer: &NodeId,
  issuer_key: &PublicKey, crypto: &crate::CryptoRegistry,
) -> Result<MergeGrant> {
  let grant =
    MergeGrant::decode(payload).map_err(|_| Error::authentication_failed("merge grant"))?;
  if grant.subject() != subject
    || grant.subject_key() != subject_key
    || grant.issuer() != issuer
    || grant.issuer() == subject
  {
    return Err(Error::authentication_failed("merge grant"));
  }
  grant.verify_with(issuer_key, crypto)?;
  Ok(grant)
}

#[cfg(test)]
mod deadline_tests {
  use std::{sync::Arc, time::Duration};

  use tokio::net::{TcpListener, TcpStream};

  use super::SessionDriver;
  use crate::{
    ErrorKind, NodeConfig,
    identity::{
      credential::MergeCredentialIssuer,
      lifecycle::ensure_self_binding,
      testing::{ScriptedKeys, SequenceEntropy, fresh_reference, open_context},
    },
    protocol::{feature::FeatureRegistry, offer::node_offer, wire::connection_frame_rules},
    transport::{
      cert::EphemeralCertificate,
      connection::Connection,
      tls_config::{client_config, server_config},
    },
  };

  async fn responder(deadline: Duration) -> (SessionDriver, Arc<SequenceEntropy>) {
    driver_at(deadline, 0).await
  }

  async fn driver_at(deadline: Duration, offset: u64) -> (SessionDriver, Arc<SequenceEntropy>) {
    let (_reference, factory) = fresh_reference();
    let keys = ScriptedKeys::full_at(offset);
    let entropy = Arc::new(SequenceEntropy::starting_at(u128::from(offset) << 32));
    let context = Arc::new(open_context(&factory, &keys, &entropy).await.unwrap());
    ensure_self_binding(&context, entropy.as_ref())
      .await
      .unwrap();
    let registry = Arc::new(FeatureRegistry::builtin().unwrap());
    let offer = node_offer(&registry, &Default::default()).unwrap();
    let driver = SessionDriver::new(
      context,
      keys.as_provider(),
      entropy.clone(),
      Arc::new(std::sync::Mutex::new(MergeCredentialIssuer::new())),
      offer,
      registry,
      deadline,
      NodeConfig::new().merge_admission(),
    );
    (driver, entropy)
  }

  async fn raw_peer(address: Option<std::net::SocketAddr>) -> (Connection, Connection) {
    use crate::transport::TransportAdmission;

    let (client, server) = tokio::io::duplex(512);
    let (read, write) = tokio::io::split(server);
    let rules = connection_frame_rules().unwrap();
    let server = Connection::accept_raw(
      Box::new(read),
      Box::new(write),
      [0; 32],
      rules,
      address,
      TransportAdmission::PeerAddressed,
      None,
    )
    .await
    .unwrap();
    let (read, write) = tokio::io::split(client);
    let client = Connection::connect_raw(Box::new(read), Box::new(write), [0; 32], rules)
      .await
      .unwrap();
    (client, server)
  }

  #[tokio::test(start_paused = true)]
  async fn rotation_during_an_unfinished_join_prevents_new_membership() {
    let budget = Duration::from_secs(2);
    let (receiver, entropy) = responder(budget).await;
    let (merger, _) = driver_at(budget, 1_000).await;
    let issued = receiver
      .issuer()
      .lock()
      .unwrap()
      .rotate(entropy.as_ref(), super::now())
      .unwrap();
    let hint = receiver.merge_hint().unwrap().unwrap();
    let secret = super::CredentialSecret::from_credential(issued.credential());
    let (mut client, mut server) = raw_peer(Some("127.0.0.1:1234".parse().unwrap())).await;
    let mut merge = std::pin::pin!(merger.merge(&mut client, &hint, secret));
    let mut respond = std::pin::pin!(receiver.respond(&mut server));
    // The responder draws its nonce after accepting the hello. Stop before
    // the initiator gets to finish the exchange, without sleeps or test hooks.
    let before = entropy.fills();
    for _ in 0..128 {
      assert!(futures_util::poll!(&mut merge).is_pending());
      assert!(futures_util::poll!(&mut respond).is_pending());
      if entropy.fills() > before {
        break;
      }
      tokio::task::yield_now().await;
    }
    assert!(entropy.fills() > before);
    receiver
      .issuer()
      .lock()
      .unwrap()
      .rotate(entropy.as_ref(), super::now())
      .unwrap();
    let (outbound, inbound) = tokio::join!(merge, respond);
    assert!(matches!(inbound, Err(error) if error.kind() == ErrorKind::AuthenticationFailed));
    assert!(outbound.is_err());
    let bindings = super::trust_store::trusted_bindings(receiver.context.store())
      .await
      .unwrap();
    assert!(!bindings.contains_key(merger.context.identity().node()));
  }

  #[tokio::test(start_paused = true)]
  async fn publication_waits_only_for_the_remaining_authentication_budget() {
    let budget = Duration::from_secs(2);
    let (receiver, entropy) = responder(budget).await;
    let (merger, _) = driver_at(budget, 1_000).await;
    let issued = receiver
      .issuer()
      .lock()
      .unwrap()
      .rotate(entropy.as_ref(), super::now())
      .unwrap();
    let hint = receiver.merge_hint().unwrap().unwrap();
    let secret = super::CredentialSecret::from_credential(issued.credential());
    let (mut client, mut server) = raw_peer(Some("127.0.0.1:1234".parse().unwrap())).await;

    // Spend half the initiator's budget before the responder starts.
    let mut merge = std::pin::pin!(merger.merge(&mut client, &hint, secret));
    assert!(futures_util::poll!(&mut merge).is_pending());
    tokio::time::advance(budget / 2).await;
    let (outbound, inbound) = tokio::join!(merge, receiver.respond(&mut server));
    let (outbound, ..) = outbound.unwrap();
    let inbound = inbound.unwrap();

    let permit = merger.context.store().write_permit().await.unwrap();
    let late_insert = || -> crate::Result<()> { panic!("published after authentication expired") };
    let start = tokio::time::Instant::now();
    let result = tokio::time::timeout(budget, outbound.publish(late_insert))
      .await
      .unwrap();
    assert_eq!(result.unwrap_err().kind(), ErrorKind::NotReady);
    assert_eq!(start.elapsed(), budget / 2);
    drop(permit);
    // Ready storage must not let an expired session publish on its first poll.
    assert_eq!(
      outbound.publish(late_insert).await.unwrap_err().kind(),
      ErrorKind::NotReady
    );
    inbound.publish(|| Ok(())).await.unwrap();
    tokio::time::advance(budget / 2).await;
    assert_eq!(
      inbound.publish(late_insert).await.unwrap_err().kind(),
      ErrorKind::NotReady
    );
  }

  #[tokio::test(start_paused = true)]
  async fn rejected_hello_does_not_wait_for_a_second_hello() {
    let (driver, _) = responder(Duration::from_secs(1)).await;
    let (mut peer, mut server) = raw_peer(Some("127.0.0.1:1234".parse().unwrap())).await;
    super::send(&mut peer, super::HandshakeKind::InitiatorHello, b"invalid")
      .await
      .unwrap();
    let start = tokio::time::Instant::now();
    assert!(driver.respond(&mut server).await.is_err());
    assert_eq!(start.elapsed(), Duration::ZERO);
    assert!(peer.receive().await.unwrap().is_none());
  }

  #[tokio::test(start_paused = true)]
  async fn missing_admission_source_drains_only_one_hello_with_bounded_grace() {
    let (driver, _) = responder(Duration::from_millis(50)).await;
    let (mut peer, mut server) = raw_peer(None).await;
    for body in [b"first".as_slice(), b"second"] {
      super::send(&mut peer, super::HandshakeKind::InitiatorHello, body)
        .await
        .unwrap();
    }
    assert_eq!(
      driver.respond(&mut server).await.unwrap_err().kind(),
      ErrorKind::AuthenticationFailed
    );
    assert_eq!(server.receive().await.unwrap().unwrap().body, b"second");

    let (_silent, mut server) = raw_peer(None).await;
    let start = tokio::time::Instant::now();
    assert!(driver.respond(&mut server).await.is_err());
    assert_eq!(start.elapsed(), super::CLOSE_DRAIN_GRACE);
  }

  /// An exhausted authentication deadline is a transient scheduling/storage
  /// outcome: the responder whose peer never sends its hello surfaces the
  /// retryable `NotReady` category, distinguishable from
  /// `AuthenticationFailed` (audit O4).
  #[tokio::test]
  async fn authentication_deadline_exhaustion_is_retryable_not_a_permanent_rejection() {
    let (driver, entropy) = responder(Duration::from_millis(50)).await;
    let certificate = EphemeralCertificate::generate(entropy.as_ref()).unwrap();
    let server = server_config(&certificate).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    // A peer that completes the TLS/WebSocket upgrade and then withholds
    // the initiator hello: only the authentication deadline ends the
    // responder's attempt.
    let silent_peer = tokio::spawn(async move {
      let tcp = TcpStream::connect(address).await.unwrap();
      // The returned connection keeps the silent peer alive: dropping it
      // would close the socket and end the responder's wait early.
      Connection::connect_tls_ws(
        tcp,
        client_config().unwrap(),
        "127.0.0.1".try_into().unwrap(),
        connection_frame_rules().unwrap(),
      )
      .await
      .unwrap()
    });
    let (tcp, _) = listener.accept().await.unwrap();
    let mut connection = Connection::accept_tls_ws(
      tcp,
      server,
      connection_frame_rules().unwrap(),
      crate::transport::TransportAdmission::PeerAddressed,
      || None,
    )
    .await
    .unwrap();

    let error = driver.respond(&mut connection).await.unwrap_err();
    assert_eq!(
      error.kind(),
      ErrorKind::NotReady,
      "a deadline expiry must stay retryable"
    );
    assert_ne!(
      error.kind(),
      ErrorKind::AuthenticationFailed,
      "a deadline expiry must not read as a permanent identity rejection"
    );
    drop(silent_peer.await.unwrap());
  }
}
