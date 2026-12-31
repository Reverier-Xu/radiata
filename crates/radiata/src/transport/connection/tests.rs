//! Loopback tests for framed TLS WebSocket and raw byte-stream connections.

use std::sync::Arc;

use futures_util::SinkExt;
use rustls::{
  ProtocolVersion, ServerConfig, SignatureAlgorithm, SignatureScheme,
  pki_types::CertificateDer,
  server::{ClientHello, ResolvesServerCert},
  sign::{CertifiedKey, Signer, SigningKey},
  version::TLS13,
};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{TlsAcceptor, TlsConnector, TlsStream};
use tokio_tungstenite::{WebSocketStream, tungstenite::Message as WsMessage};

use super::{CHANNEL_BINDING_LEN, Connection, EXPORTER_LABEL, FrameRules};
use crate::{
  ErrorKind, Result,
  identity::credential::GenerationId,
  transport::{
    cert::EphemeralCertificate,
    framing::MergeHint,
    testing::{SeedEntropy, server_name},
    tls_config::{client_config, crypto_provider, server_config},
    ws_upgrade::{self, MAX_MESSAGE_BYTES},
  },
};

fn rules() -> FrameRules {
  FrameRules {
    allowed_flags: 0,
    message_limit: 1_024,
    receive_limit: 1_024,
    is_declared: |schema, kind| schema == 1 && kind == 1,
  }
}

fn certificate(seed: u8) -> EphemeralCertificate {
  EphemeralCertificate::generate(&SeedEntropy(seed)).unwrap()
}

async fn loopback_pair() -> (Connection, Connection) {
  loopback_pair_with(client_config().unwrap(), certificate(11)).await
}

#[tokio::test]
async fn tls_transport_merge_hint_round_trips_inside_the_tls_channel() {
  let hint = MergeHint::new(GenerationId::parse("gen-000000000000000000005").unwrap());
  let config = server_config(&certificate(23)).unwrap();
  let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let address = listener.local_addr().unwrap();
  let server = tokio::spawn({
    let hint = hint.clone();
    async move {
      let (tcp, _) = listener.accept().await.unwrap();
      Connection::accept_tls_ws(
        tcp,
        config,
        rules(),
        crate::transport::TransportAdmission::PeerAddressed,
        || Some(hint),
      )
      .await
    }
  });

  let tcp = TcpStream::connect(address).await.unwrap();
  let client = Connection::connect_tls_ws(tcp, client_config().unwrap(), server_name(), rules())
    .await
    .unwrap();
  assert_eq!(client.merge_hint(), Some(&hint));
  let server = server.await.unwrap().unwrap();
  assert_eq!(server.merge_hint(), None);

  // A listener without join capability publishes no hint headers.
  let (client, _server) = loopback_pair().await;
  assert_eq!(client.merge_hint(), None);
}

// The upgrade authority is the canonical endpoint name plus the dialed
// port, with IPv6 literals in the bracketed authority form.
#[test]
fn upgrade_authority_names_the_canonical_endpoint() {
  let dns = rustls::pki_types::ServerName::try_from("relay.example.com".to_owned()).unwrap();
  assert_eq!(
    super::upgrade_authority(&dns, 8_443),
    "relay.example.com:8443"
  );
  let v4 = rustls::pki_types::ServerName::IpAddress(
    "127.0.0.1".parse::<std::net::IpAddr>().unwrap().into(),
  );
  assert_eq!(super::upgrade_authority(&v4, 7_000), "127.0.0.1:7000");
  let v6 = rustls::pki_types::ServerName::IpAddress(
    "2001:db8::1".parse::<std::net::IpAddr>().unwrap().into(),
  );
  assert_eq!(super::upgrade_authority(&v6, 443), "[2001:db8::1]:443");
}

// A WSS service that routes by Host (a reverse proxy's contract)
// observes the canonical endpoint authority in the upgrade request:
// the name the endpoint carried, never the IP the dial resolved to.
#[tokio::test]
async fn websocket_upgrade_names_the_canonical_endpoint_authority() {
  use tokio_tungstenite::tungstenite::handshake::server::{Request, Response};

  let config = server_config(&certificate(53)).unwrap();
  let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let address = listener.local_addr().unwrap();
  let server = tokio::spawn(async move {
    let (tcp, _) = listener.accept().await.unwrap();
    let tls = TlsAcceptor::from(config).accept(tcp).await.unwrap();
    let (host_tx, host_rx) = tokio::sync::oneshot::channel();
    #[allow(clippy::result_large_err)]
    let observe = move |request: &Request, response: Response| {
      // The authority a Host-routing reverse proxy acts on lives in the
      // request's Host header.
      let _ = host_tx.send(
        request
          .headers()
          .get("Host")
          .map(|host| host.to_str().unwrap_or_default().to_owned())
          .unwrap_or_default(),
      );
      Ok(response)
    };
    let upgrade = tokio_tungstenite::accept_hdr_async(TlsStream::from(tls), observe).await;
    (upgrade, host_rx.await)
  });

  let tcp = TcpStream::connect(address).await.unwrap();
  let endpoint_name = rustls::pki_types::ServerName::try_from("relay.example.com".to_owned())
    .unwrap()
    .to_owned();
  let mut client =
    Connection::connect_tls_ws(tcp, client_config().unwrap(), endpoint_name, rules())
      .await
      .unwrap();
  client.send(1, 1, 0, b"hosted").await.unwrap();

  let (upgrade, authority) = server.await.unwrap();
  upgrade.unwrap();
  // The upgrade names the endpoint with the dialed port attached, and
  // never the socket address the endpoint name resolved to.
  assert_eq!(
    authority.unwrap(),
    format!("relay.example.com:{}", address.port())
  );
}

async fn loopback_pair_with(
  client_config: Arc<rustls::ClientConfig>, certificate: EphemeralCertificate,
) -> (Connection, Connection) {
  let config = server_config(&certificate).unwrap();
  let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let address = listener.local_addr().unwrap();
  let server = tokio::spawn(async move {
    let (tcp, _) = listener.accept().await.unwrap();
    Connection::accept_tls_ws(
      tcp,
      config,
      rules(),
      crate::transport::TransportAdmission::PeerAddressed,
      || None,
    )
    .await
  });

  let tcp = TcpStream::connect(address).await.unwrap();
  let client = Connection::connect_tls_ws(tcp, client_config, server_name(), rules())
    .await
    .unwrap();
  let server = server.await.unwrap().unwrap();
  (client, server)
}

/// Establishes a full TLS WebSocket pair and returns both raw WebSocket
/// ends so tests can send arbitrary frames into a [`Connection`].
async fn raw_loopback() -> (
  WebSocketStream<TlsStream<TcpStream>>,
  WebSocketStream<TlsStream<TcpStream>>,
) {
  let config = server_config(&certificate(13)).unwrap();
  let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let address = listener.local_addr().unwrap();
  let server = tokio::spawn(async move {
    let (tcp, _) = listener.accept().await.unwrap();
    let tls = TlsAcceptor::from(config).accept(tcp).await.unwrap();
    ws_upgrade::accept(TlsStream::from(tls), || None)
      .await
      .unwrap()
  });

  let tcp = TcpStream::connect(address).await.unwrap();
  let authority = tcp.peer_addr().unwrap().to_string();
  let tls = TlsConnector::from(client_config().unwrap())
    .connect(server_name(), tcp)
    .await
    .unwrap();
  let (client, hint) = ws_upgrade::connect(TlsStream::from(tls), &authority)
    .await
    .unwrap();
  assert_eq!(hint, None);
  (client, server.await.unwrap())
}

fn framed(stream: WebSocketStream<TlsStream<TcpStream>>) -> Connection {
  Connection {
    io: super::TransportIo::Ws(Box::new(stream)),
    rules: rules(),
    channel_binding: [0; CHANNEL_BINDING_LEN],
    merge_hint: None,
    peer_addr: None,
    attributable: true,
  }
}

/// A server certificate resolver that always presents one fixed
/// (possibly hostile) certified key.
#[derive(Debug)]
struct StaticResolver(Arc<CertifiedKey>);

impl ResolvesServerCert for StaticResolver {
  fn resolve(&self, _client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
    Some(self.0.clone())
  }
}

fn hostile_server_config(certified: CertifiedKey) -> Arc<ServerConfig> {
  let mut config = ServerConfig::builder_with_provider(crypto_provider())
    .with_protocol_versions(&[&TLS13])
    .unwrap()
    .with_no_client_auth()
    .with_cert_resolver(Arc::new(StaticResolver(Arc::new(certified))));
  config.send_tls13_tickets = 0;
  Arc::new(config)
}

fn signing_key(certificate: &EphemeralCertificate) -> Arc<dyn SigningKey> {
  rustls::crypto::aws_lc_rs::sign::any_supported_type(&certificate.private_key()).unwrap()
}

/// A signing key that produces a valid signature over a *different*
/// message than rustls asked it to sign (a forged CertificateVerify).
#[derive(Debug)]
struct WrongMessageKey {
  inner: Arc<dyn SigningKey>,
}

impl SigningKey for WrongMessageKey {
  fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
    self
      .inner
      .choose_scheme(offered)
      .map(|signer| Box::new(WrongMessageSigner { inner: signer }) as Box<dyn Signer>)
  }

  fn algorithm(&self) -> SignatureAlgorithm {
    self.inner.algorithm()
  }
}

#[derive(Debug)]
struct WrongMessageSigner {
  inner: Box<dyn Signer>,
}

impl Signer for WrongMessageSigner {
  fn sign(&self, message: &[u8]) -> std::result::Result<Vec<u8>, rustls::Error> {
    let mut forged = b"forged certificate verify message".to_vec();
    forged.extend_from_slice(message);
    self.inner.sign(&forged)
  }

  fn scheme(&self) -> SignatureScheme {
    self.inner.scheme()
  }
}

/// A signing key that claims the TLS 1.2-only RSA PKCS#1 v1.5 scheme, which
/// is never valid for a TLS 1.3 CertificateVerify.
#[derive(Debug)]
struct Pkcs1SchemeKey {
  inner: Arc<dyn SigningKey>,
}

impl SigningKey for Pkcs1SchemeKey {
  fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
    let _ = offered;
    self
      .inner
      .choose_scheme(&[SignatureScheme::ML_DSA_65])
      .map(|signer| Box::new(Pkcs1SchemeSigner { inner: signer }) as Box<dyn Signer>)
  }

  fn algorithm(&self) -> SignatureAlgorithm {
    self.inner.algorithm()
  }
}

#[derive(Debug)]
struct Pkcs1SchemeSigner {
  inner: Box<dyn Signer>,
}

impl Signer for Pkcs1SchemeSigner {
  fn sign(&self, message: &[u8]) -> std::result::Result<Vec<u8>, rustls::Error> {
    self.inner.sign(message)
  }

  fn scheme(&self) -> SignatureScheme {
    SignatureScheme::RSA_PKCS1_SHA256
  }
}

async fn connect_to_hostile_server(
  config: Arc<ServerConfig>,
) -> (Result<Connection>, std::io::Error) {
  let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let address = listener.local_addr().unwrap();
  let server = tokio::spawn(async move {
    let (tcp, _) = listener.accept().await.unwrap();
    TlsAcceptor::from(config).accept(tcp).await
  });

  let tcp = TcpStream::connect(address).await.unwrap();
  let client =
    Connection::connect_tls_ws(tcp, client_config().unwrap(), server_name(), rules()).await;
  let outcome = server.await.unwrap();
  (
    client,
    outcome
      .err()
      .unwrap_or_else(|| std::io::Error::other("server unexpectedly accepted")),
  )
}

#[tokio::test]
async fn tls_transport_loopback_derives_identical_exporter_channel_binding() {
  let config = server_config(&certificate(17)).unwrap();
  let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let address = listener.local_addr().unwrap();
  let server = tokio::spawn(async move {
    let (tcp, _) = listener.accept().await.unwrap();
    TlsAcceptor::from(config).accept(tcp).await.unwrap()
  });

  let tcp = TcpStream::connect(address).await.unwrap();
  let client_tls = TlsConnector::from(client_config().unwrap())
    .connect(server_name(), tcp)
    .await
    .unwrap();
  let server_tls = server.await.unwrap();

  // Exactly TLS 1.3 was negotiated on both ends.
  assert_eq!(
    client_tls.get_ref().1.protocol_version(),
    Some(ProtocolVersion::TLSv1_3)
  );
  assert_eq!(
    server_tls.get_ref().1.protocol_version(),
    Some(ProtocolVersion::TLSv1_3)
  );

  // Both sides derive byte-identical 32-byte channel bindings.
  let client_binding = super::exporter_channel_binding(client_tls.get_ref().1).unwrap();
  let server_binding = super::exporter_channel_binding(server_tls.get_ref().1).unwrap();
  assert_eq!(client_binding, server_binding);
  assert_ne!(client_binding, [0; CHANNEL_BINDING_LEN]);

  // Exact context semantics: an absent context and an explicit empty
  // context are the same RFC 5705 input, while a different label derives
  // different bytes.
  let none_context = client_tls
    .get_ref()
    .1
    .export_keying_material([0; CHANNEL_BINDING_LEN], EXPORTER_LABEL.as_bytes(), None)
    .unwrap();
  assert_eq!(none_context, client_binding);
  let other_label = client_tls
    .get_ref()
    .1
    .export_keying_material([0; CHANNEL_BINDING_LEN], b"EXPORTER-other", Some(&[]))
    .unwrap();
  assert_ne!(other_label, client_binding);
}

#[tokio::test]
async fn tls_transport_framed_round_trip_over_websocket() {
  let (mut client, mut server) = loopback_pair().await;

  client.send(1, 1, 0, b"hello relay").await.unwrap();
  let received = server.receive().await.unwrap().unwrap();
  assert_eq!(received.schema_id, 1);
  assert_eq!(received.kind_id, 1);
  assert_eq!(received.flags, 0);
  assert_eq!(received.body, b"hello relay");

  server.send(1, 1, 0, &[]).await.unwrap();
  let reply = client.receive().await.unwrap().unwrap();
  assert_eq!(reply.body, Vec::<u8>::new());

  // Both ends derived the same channel binding for this connection.
  assert_eq!(client.channel_binding(), server.channel_binding());

  client.close().await.unwrap();
  assert_eq!(server.receive().await.unwrap(), None);
}

#[tokio::test]
async fn tls_transport_send_enforces_local_rules() {
  let (mut client, _server) = loopback_pair().await;

  assert_eq!(
    client.send(1, 99, 0, &[]).await.unwrap_err().kind(),
    ErrorKind::InvalidInput
  );
  assert_eq!(
    client.send(2, 1, 0, &[]).await.unwrap_err().kind(),
    ErrorKind::InvalidInput
  );
  assert_eq!(
    client.send(1, 1, 1, &[]).await.unwrap_err().kind(),
    ErrorKind::InvalidInput
  );
  assert_eq!(
    client
      .send(1, 1, 0, &vec![0; 2_048])
      .await
      .unwrap_err()
      .kind(),
    ErrorKind::InvalidInput
  );
}

#[tokio::test]
async fn tls_transport_receive_rejects_text_message() {
  let (client_stream, mut raw) = raw_loopback().await;
  let mut connection = framed(client_stream);

  raw.send(WsMessage::text("hostile text")).await.unwrap();
  let error = connection.receive().await.unwrap_err();
  assert_eq!(error.kind(), ErrorKind::InvalidInput);
  assert_eq!(error.context(), "websocket text message");
}

#[tokio::test]
async fn tls_transport_receive_rejects_trailing_bytes_and_length_mismatch() {
  use crate::protocol::Prelude;

  let (client_stream, mut raw) = raw_loopback().await;
  let mut connection = framed(client_stream);

  // A valid message followed by one trailing byte.
  let mut trailing = Vec::from(Prelude::new(1, 1, 0, 2).encode());
  trailing.extend_from_slice(&[1, 2]);
  trailing.push(0);
  raw.send(WsMessage::binary(trailing)).await.unwrap();
  assert_eq!(
    connection.receive().await.unwrap_err().kind(),
    ErrorKind::InvalidInput
  );

  // Declared body length exceeds the actual message length.
  let mut short = Vec::from(Prelude::new(1, 1, 0, 2).encode());
  short.push(1);
  raw.send(WsMessage::binary(short)).await.unwrap();
  assert_eq!(
    connection.receive().await.unwrap_err().kind(),
    ErrorKind::InvalidInput
  );
}

#[tokio::test]
async fn tls_transport_receive_rejects_undeclared_and_over_limit_messages() {
  use crate::protocol::Prelude;

  let (client_stream, mut raw) = raw_loopback().await;
  let mut connection = framed(client_stream);

  // Unknown kind within the declared schema.
  raw
    .send(WsMessage::binary(Vec::from(
      Prelude::new(1, 99, 0, 0).encode(),
    )))
    .await
    .unwrap();
  assert_eq!(
    connection.receive().await.unwrap_err().kind(),
    ErrorKind::InvalidInput
  );

  // Declared kind whose body exceeds the configured class limit.
  let mut over_limit = Vec::from(Prelude::new(1, 1, 0, 2_048).encode());
  over_limit.resize(16 + 2_048, 0);
  raw.send(WsMessage::binary(over_limit)).await.unwrap();
  assert_eq!(
    connection.receive().await.unwrap_err().kind(),
    ErrorKind::InvalidInput
  );
}

#[tokio::test]
async fn tls_transport_receive_rejects_oversize_aggregate_message() {
  let (client_stream, mut raw) = raw_loopback().await;
  let mut connection = framed(client_stream);

  // Above the 65,552-byte aggregate WebSocket limit: tungstenite fails the
  // stream before the body reaches the prelude decoder.
  raw
    .send(WsMessage::binary(vec![0; MAX_MESSAGE_BYTES + 1]))
    .await
    .unwrap();
  assert!(connection.receive().await.is_err());
}

#[tokio::test]
async fn tls_transport_rejects_forged_certificate_verify_wrong_key() {
  // The server presents certificate A but signs CertificateVerify with the
  // private key of certificate B.
  let presented = certificate(41);
  let certified = CertifiedKey::new(presented.chain(), signing_key(&certificate(42)));

  let (client, _server) = connect_to_hostile_server(hostile_server_config(certified)).await;
  let error = client.unwrap_err();
  assert_eq!(error.kind(), ErrorKind::AuthenticationFailed);
}

#[tokio::test]
async fn tls_transport_rejects_forged_certificate_verify_wrong_message() {
  // The server signs a different message than the handshake transcript.
  let presented = certificate(43);
  let key = WrongMessageKey {
    inner: signing_key(&presented),
  };
  let certified = CertifiedKey::new(presented.chain(), Arc::new(key));

  let (client, _server) = connect_to_hostile_server(hostile_server_config(certified)).await;
  assert_eq!(client.unwrap_err().kind(), ErrorKind::AuthenticationFailed);
}

#[tokio::test]
async fn tls_transport_rejects_unsupported_signature_scheme() {
  // The server claims the TLS 1.2-only RSA PKCS#1 v1.5 scheme in its
  // CertificateVerify; TLS 1.3 forbids it.
  let presented = certificate(45);
  let key = Pkcs1SchemeKey {
    inner: signing_key(&presented),
  };
  let certified = CertifiedKey::new(presented.chain(), Arc::new(key));

  let (client, _server) = connect_to_hostile_server(hostile_server_config(certified)).await;
  assert_eq!(client.unwrap_err().kind(), ErrorKind::AuthenticationFailed);
}

#[tokio::test]
async fn tls_transport_rejects_malformed_presented_chain() {
  // The server presents undecodable certificate bytes with a valid key.
  let presented = certificate(47);
  let certified = CertifiedKey::new(
    vec![CertificateDer::from(vec![0x30, 0x03, 0x02, 0x01])],
    signing_key(&presented),
  );

  let (client, _server) = connect_to_hostile_server(hostile_server_config(certified)).await;
  assert_eq!(client.unwrap_err().kind(), ErrorKind::AuthenticationFailed);
}

#[tokio::test]
async fn tls_transport_split_halves_deliver_many_messages_in_order() {
  let (client, server) = loopback_pair_with(client_config().unwrap(), certificate(17)).await;
  // The fixed session rule declares packet kind 0x10 only.
  let mut declared_rules = rules();
  declared_rules.is_declared = |schema, kind| schema == 1 && kind == 0x10;
  let client = Connection {
    rules: declared_rules,
    ..client
  };
  let mut server_rules = rules();
  server_rules.is_declared = |schema, kind| schema == 1 && kind == 0x10;
  let server = Connection {
    rules: server_rules,
    ..server
  };
  let (mut client_writer, _client_reader) = client.into_split();
  let (_server_writer, mut server_reader) = server.into_split();

  for index in 0..8_u16 {
    let body = format!("message-{index}").into_bytes();
    client_writer.send(0x10, &body).await.unwrap();
  }

  for index in 0..8_u16 {
    let received = tokio::time::timeout(
      std::time::Duration::from_secs(2),
      server_reader.receive_event(),
    )
    .await
    .expect("reader must not stall")
    .unwrap()
    .unwrap()
    .expect_message();
    assert_eq!(received.schema_id, 1);
    assert_eq!(received.kind_id, 0x10);
    assert_eq!(received.body, format!("message-{index}").into_bytes());
  }

  drop(client_writer);
  drop(_client_reader);
}

#[tokio::test]
async fn tls_transport_split_burst_after_round_trip_delivers_all_messages() {
  let (client, server) = loopback_pair_with(client_config().unwrap(), certificate(19)).await;
  let mut both_rules = rules();
  both_rules.is_declared = |schema, kind| schema == 1 && kind == 0x10;
  let client = Connection {
    rules: both_rules,
    ..client
  };
  let server = Connection {
    rules: both_rules,
    ..server
  };
  let (mut client_writer, mut client_reader) = client.into_split();
  let (mut server_writer, mut server_reader) = server.into_split();

  // Open round trip: client writes, server reads, server acks, client reads.
  client_writer.send(0x10, b"open").await.unwrap();
  let open = server_reader
    .receive_event()
    .await
    .unwrap()
    .unwrap()
    .expect_message();
  assert_eq!(open.body, b"open");
  server_writer.send(0x10, b"ack").await.unwrap();
  let ack = client_reader
    .receive_event()
    .await
    .unwrap()
    .unwrap()
    .expect_message();
  assert_eq!(ack.body, b"ack");

  // Burst: three chunks plus end, exactly the packet data plane pattern.
  for index in 0..3_u8 {
    client_writer
      .send(0x10, format!("chunk-{index}").as_bytes())
      .await
      .unwrap();
  }
  client_writer.send(0x10, b"end").await.unwrap();

  for expected in ["chunk-0", "chunk-1", "chunk-2", "end"] {
    let received = tokio::time::timeout(
      std::time::Duration::from_secs(2),
      server_reader.receive_event(),
    )
    .await
    .expect("reader must not stall")
    .unwrap()
    .unwrap()
    .expect_message();
    assert_eq!(received.body, expected.as_bytes());
  }
}

#[tokio::test]
async fn websocket_split_answers_pings_without_a_raw_writer_wake() {
  let (client, server) = loopback_pair().await;
  let (mut client_writer, mut client_reader) = client.into_split();
  let (mut server_writer, mut server_reader) = server.into_split();
  client_writer.ping().await.unwrap();
  tokio::time::timeout(std::time::Duration::from_secs(1), async {
    let (message, ()) = tokio::join!(server_reader.receive_event(), async {
      assert!(matches!(
        client_reader.receive_event().await.unwrap(),
        Some(super::Received::Pong)
      ));
      client_writer.send(1, b"after pong").await.unwrap();
    });
    assert_eq!(
      message.unwrap().unwrap().expect_message().body,
      b"after pong"
    );
    assert!(futures_util::poll!(std::pin::pin!(server_writer.next_pong())).is_pending());
  })
  .await
  .expect("tungstenite answers pings without running the writer");
}

#[tokio::test]
async fn a_missing_hint_is_not_a_malformed_hint() {
  use crate::transport::framing;

  let connect = |bytes: Vec<u8>| {
    Connection::connect_raw(
      Box::new(std::io::Cursor::new(bytes)),
      Box::new(tokio::io::sink()),
      [0; CHANNEL_BINDING_LEN],
      rules(),
    )
  };
  let mut empty_hint = Vec::new();
  framing::write_hint(&mut empty_hint, None).await.unwrap();
  assert!(connect(empty_hint).await.unwrap().merge_hint().is_none());
  let mut pong = Vec::new();
  framing::write_pong(&mut pong).await.unwrap();
  assert_eq!(
    connect(pong).await.err().unwrap().kind(),
    crate::ErrorKind::InvalidInput
  );
  assert_eq!(
    connect(Vec::new()).await.err().unwrap().kind(),
    crate::ErrorKind::Io
  );
}

async fn raw_pair(capacity: usize) -> (Connection, Connection) {
  use tokio::io::{duplex, split};

  use crate::transport::TransportAdmission;

  let (client, server) = duplex(capacity);
  let (client_read, client_write) = split(client);
  let (server_read, server_write) = split(server);
  let binding = [0; CHANNEL_BINDING_LEN];
  tokio::try_join!(
    Connection::connect_raw(
      Box::new(client_read),
      Box::new(client_write),
      binding,
      rules()
    ),
    Connection::accept_raw(
      Box::new(server_read),
      Box::new(server_write),
      binding,
      rules(),
      None,
      TransportAdmission::Addressless,
      None,
    ),
  )
  .unwrap()
}

#[tokio::test]
async fn raw_split_pings_do_not_block_bidirectional_data() {
  for with_ping in [false, true] {
    let (client, server) = raw_pair(64).await;
    let (mut client_writer, mut client_reader) = client.into_split();
    let (mut server_writer, mut server_reader) = server.into_split();
    if with_ping {
      client_writer.ping().await.unwrap();
      server_writer.ping().await.unwrap();
    }

    // Fill both directions before either reader can answer a ping. Neither
    // writer can finish its frame until the opposite reader consumes data.
    let mut client_send = std::pin::pin!(client_writer.send(1, &[1; 256]));
    let mut server_send = std::pin::pin!(server_writer.send(1, &[2; 256]));
    assert!(futures_util::poll!(&mut client_send).is_pending());
    assert!(futures_util::poll!(&mut server_send).is_pending());
    tokio::time::timeout(std::time::Duration::from_secs(1), async {
      let ((), (), client_data, server_data) = tokio::try_join!(
        client_send,
        server_send,
        client_reader.receive_event(),
        server_reader.receive_event(),
      )
      .unwrap();
      assert_eq!(client_data.unwrap().expect_message().body, [2; 256]);
      assert_eq!(server_data.unwrap().expect_message().body, [1; 256]);
      if with_ping {
        let (client_pong, server_pong) =
          tokio::try_join!(client_reader.receive_event(), server_reader.receive_event()).unwrap();
        assert!(matches!(client_pong, Some(super::Received::Pong)));
        assert!(matches!(server_pong, Some(super::Received::Pong)));
      }
    })
    .await
    .expect("both directions must make progress");
  }
}

#[tokio::test]
async fn raw_split_writer_answers_a_ping_after_the_reader_returns() {
  let (client, server) = raw_pair(64).await;
  let (mut client_writer, mut client_reader) = client.into_split();
  let (mut server_writer, mut server_reader) = server.into_split();
  client_writer.ping().await.unwrap();
  client_writer.send(1, b"request").await.unwrap();
  let mut send = std::pin::pin!(server_writer.send(1, &[2; 256]));
  assert!(futures_util::poll!(&mut send).is_pending());
  tokio::time::timeout(std::time::Duration::from_secs(1), async {
    let request = server_reader.receive_event().await.unwrap().unwrap();
    assert_eq!(request.expect_message().body, b"request");
    // No further server read or write is started. The in-flight frame must
    // carry the pending reply across the reader's return, at its boundary.
    let ((), data) = tokio::try_join!(send, client_reader.receive_event()).unwrap();
    assert_eq!(data.unwrap().expect_message().body, [2; 256]);
    assert!(matches!(
      client_reader.receive_event().await.unwrap(),
      Some(super::Received::Pong)
    ));
  })
  .await
  .expect("a pending reply must not require another server read");
}

/// Pongs surface as keepalive wakes (never swallowed): the session read
/// loop stamps its activity mark on every pong wake.
#[tokio::test]
async fn pongs_surface_as_keepalive_wakes() {
  let pong = || WsMessage::Pong(tokio_tungstenite::tungstenite::Bytes::from_static(b"ka"));
  let mut stream = futures_util::stream::iter(vec![
    Ok(pong()),
    Ok(pong()),
    Ok(WsMessage::Binary(
      super::encode_frame(rules(), 1, 1, 0, b"payload")
        .unwrap()
        .into(),
    )),
  ]);

  let first = super::next_message(&mut stream, rules())
    .await
    .unwrap()
    .unwrap();
  assert!(matches!(first, super::Received::Pong));
  let second = super::next_message(&mut stream, rules())
    .await
    .unwrap()
    .unwrap();
  assert!(matches!(second, super::Received::Pong));

  // The message following the pongs arrives intact.
  let third = super::next_message(&mut stream, rules())
    .await
    .unwrap()
    .unwrap();
  assert_eq!(third.expect_message().body, b"payload");
}

/// A transient transport IO failure during the TLS handshake is the
/// provider's `Io` kind, never an authentication failure: the socket died,
/// nothing about the peer's identity was decided.
#[tokio::test]
async fn tls_transport_maps_a_transient_io_handshake_failure_to_io() {
  let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let address = listener.local_addr().unwrap();
  let server = tokio::spawn(async move {
    // Accept the TCP connection and drop it before the TLS handshake can
    // complete: the dialer observes a transport fault.
    let (tcp, _) = listener.accept().await.unwrap();
    drop(tcp);
  });

  let tcp = TcpStream::connect(address).await.unwrap();
  let error = Connection::connect_tls_ws(tcp, client_config().unwrap(), server_name(), rules())
    .await
    .unwrap_err();
  assert_eq!(error.kind(), ErrorKind::Io);
  server.await.unwrap();
}

/// The accept side classifies the same transient fault identically: a dialer
/// that connects and drops mid-handshake is a transport IO failure.
#[tokio::test]
async fn tls_transport_maps_a_transient_io_accept_failure_to_io() {
  let config = server_config(&certificate(53)).unwrap();
  let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let address = listener.local_addr().unwrap();
  let dialer = tokio::spawn(async move {
    let tcp = TcpStream::connect(address).await.unwrap();
    drop(tcp);
  });

  let (tcp, _) = listener.accept().await.unwrap();
  let error = Connection::accept_tls_ws(
    tcp,
    config,
    rules(),
    crate::transport::TransportAdmission::PeerAddressed,
    || None,
  )
  .await
  .unwrap_err();
  assert_eq!(error.kind(), ErrorKind::Io);
  dialer.await.unwrap();
}

/// The WebSocket upgrade classifier: an underlying IO failure is the
/// provider's `Io` kind under the caller's context, and every other
/// tungstenite failure stays unclassified so the caller keeps its
/// malformed-upgrade rejection.
#[test]
fn ws_io_error_classifies_only_transport_failures() {
  use tokio_tungstenite::tungstenite::{Error as WsError, error::ProtocolError};

  let io = WsError::Io(std::io::Error::new(
    std::io::ErrorKind::ConnectionReset,
    "reset",
  ));
  let error = super::ws_io_error(&io, crate::ProviderErrorContext::TransportAccept)
    .expect("an IO upgrade failure is a transport fault");
  assert_eq!(error.kind(), ErrorKind::Io);
  assert_eq!(error.context(), "transport accept");

  let protocol = WsError::Protocol(ProtocolError::HandshakeIncomplete);
  assert!(
    super::ws_io_error(&protocol, crate::ProviderErrorContext::TransportConnect).is_none(),
    "a malformed upgrade is not a transport IO failure"
  );
}

/// A transient IO failure during the WebSocket upgrade is the provider's
/// `Io` kind, never the malformed-upgrade rejection: the peer disappeared
/// mid-handshake.
#[tokio::test]
async fn ws_upgrade_maps_a_transient_io_failure_to_io() {
  let (client, server) = tokio::io::duplex(1_024);
  drop(server);
  let error = match ws_upgrade::connect(client, "example.test:443").await {
    Ok(_) => panic!("a closed peer cannot complete the upgrade"),
    Err(error) => error,
  };
  assert_eq!(error.kind(), ErrorKind::Io);
}
