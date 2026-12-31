//! Framed connection over a transport stream.
//!
//! A [`Connection`] carries exactly one wire message per transport
//! message: one 16-byte prelude followed by one body. Two stream classes
//! exist behind one type:
//!
//! - the WebSocket class (`TransportIo::Ws`): TLS 1.3 with one binary WebSocket
//!   message per wire message, tungstenite enforcing the aggregate message
//!   bound and answering pings;
//! - the raw class (`TransportIo::Raw`): any ordered reliable byte stream (the
//!   direct TLS stream, the plaintext TCP stream, or a caller-registered custom
//!   transport stream) framed by the `framing` module's tag discipline with the
//!   same message bounds and keepalive semantics.
//!
//! Encode and decode reuse the `protocol::envelope` prelude and
//! [`split_message`] semantics on every class, so kind declaration,
//! flag, class-limit, receive-limit, and trailing-byte checks are
//! identical to the in-memory handshake harness. Receive is bounded
//! twice on both classes: the stream layer enforces the aggregate bound
//! while assembling the message, and `split_message`/`read_data`
//! re-check every configured limit before the body is exposed or
//! allocated.
//!
//! The channel binding is the RFC 9266 `tls-exporter` channel binding
//! on the TLS classes: exactly
//! `TLS-Exporter("EXPORTER-Channel-Binding", "", 32)`. It is read from
//! the local TLS connection immediately after the handshake completes,
//! never received as a wire field, never logged, and never treated as a
//! secret. The byte-stream classes without TLS bind to a fixed per-class
//! constant instead (see [`plaintext_channel_binding`] and the custom
//! transport adapter): a distinct derivation salt per transport class,
//! so a proof derived on one class never verifies on another. Such a
//! constant provides no man-in-the-middle protection: on those classes
//! the session handshake's identity proofs carry the authentication.

use std::{net::SocketAddr, sync::Arc};

use futures_util::{
  FutureExt, SinkExt, StreamExt,
  stream::{SplitSink, SplitStream},
};
use rustls::{ClientConfig, ConnectionCommon, ServerConfig, pki_types::ServerName};
use sha2::Digest;
use tokio::{
  io::{AsyncRead, AsyncWrite, AsyncWriteExt},
  net::TcpStream,
  sync::Notify,
};
use tokio_rustls::{TlsAcceptor, TlsConnector, TlsStream};
use tokio_tungstenite::{
  WebSocketStream,
  tungstenite::{Bytes as WsBytes, Message as WsMessage},
};

use super::{
  framing::{self, MergeHint, PingResponse},
  registry::TransportAdmission,
  ws_upgrade,
};
/// The local policy applied to every sent and received wire message
/// (defined in the protocol domain; re-exported for connection callers).
pub(crate) use crate::protocol::wire::FrameRules;
use crate::{
  Error, ProviderErrorContext, ProviderErrorKind, Result,
  protocol::{PRELUDE_LEN, Prelude, check_frame, split_message, wire::BASE_SCHEMA_ID},
};

/// The exact RFC 9266 exporter label.
pub(crate) const EXPORTER_LABEL: &str = "EXPORTER-Channel-Binding";

/// The channel binding length in bytes.
pub(crate) const CHANNEL_BINDING_LEN: usize = 32;

/// The derivation label of every non-TLS channel-binding class constant.
const CLASS_BINDING_LABEL: &str = "radiata:transport-binding:";

/// The raw byte-stream write half. After splitting only the writer owns it.
type RawWrite = Box<dyn AsyncWrite + Unpin + Send>;

/// The stream class one connection rides on.
pub(crate) enum TransportIo {
  /// TLS 1.3 with the WebSocket message layer.
  Ws(Box<WebSocketStream<TlsStream<TcpStream>>>),
  /// A framed bare byte stream (direct TLS, plaintext TCP, or a custom
  /// transport stream).
  Raw {
    read: Box<dyn AsyncRead + Unpin + Send>,
    write: RawWrite,
  },
}

/// One decoded wire message.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Message {
  /// The prelude schema ID.
  pub(crate) schema_id: u16,
  /// The prelude kind ID.
  pub(crate) kind_id: u16,
  /// The prelude flags.
  pub(crate) flags: u16,
  /// The exact body bytes.
  pub(crate) body: Vec<u8>,
}

impl Message {
  /// Builds one fully validated wire message, emitting the receive-side
  /// trace event at the single place both stream classes produce a
  /// `Message` through.
  pub(crate) fn from_parts(schema_id: u16, kind_id: u16, flags: u16, body: Vec<u8>) -> Self {
    tracing::trace!(
      schema_id,
      kind_id,
      flags,
      body_len = body.len(),
      "wire message received"
    );
    Self {
      schema_id,
      kind_id,
      flags,
      body,
    }
  }
}

#[cfg(test)]
impl Received {
  /// Unwraps the message variant for tests exercising the message-only
  /// reader contract; a pong there means the wake contract regressed.
  pub(crate) fn expect_message(self) -> Message {
    match self {
      Received::Message(message) => message,
      Received::Pong => panic!("unexpected keepalive pong wake"),
    }
  }
}

/// One framed connection over a transport stream.
pub(crate) struct Connection {
  io: TransportIo,
  rules: FrameRules,
  channel_binding: [u8; CHANNEL_BINDING_LEN],
  merge_hint: Option<MergeHint>,
  /// The accepted peer's socket address, carried raw for the upper
  /// layer: this transport knows nothing about admission semantics and
  /// never normalizes or interprets the address. It is `None` only when
  /// the medium could not report a peer address (transport providers
  /// always; the kernel failing on a TCP accept); dialer-side
  /// connections carry none.
  peer_addr: Option<SocketAddr>,
  /// Whether the medium attributes its accepted connections to peers at
  /// all. The transport declares this through
  /// [`TransportAdmission`](crate::transport::TransportAdmission): a
  /// peer-addressed medium (every builtin transport, and any provider
  /// that declares the same state) always does: a kernel or medium
  /// failure to report the address is a transport fault. An addressless
  /// medium attributes to its shared class bucket. Admission semantics
  /// consume this distinction:
  /// a missing address on an attributing medium fails closed.
  attributable: bool,
}

impl Connection {
  /// Accepts one WebSocket-class connection: TLS 1.3 handshake, exporter
  /// derivation, then the WebSocket upgrade. No application frame is
  /// read before the TLS handshake completes. When the listener can
  /// admit joiners, `hint` publishes the non-secret credential
  /// generation ID as an upgrade response header inside the TLS channel.
  pub(crate) async fn accept_tls_ws(
    tcp: TcpStream, config: Arc<ServerConfig>, rules: FrameRules, admission: TransportAdmission,
    hint: impl FnOnce() -> Option<MergeHint> + Unpin,
  ) -> Result<Self> {
    let (tls, peer_addr, channel_binding) = accept_tls_raw(tcp, config).await?;
    let stream = ws_upgrade::accept(tls, hint).await?;
    let (peer_addr, attributable) = admission_parts(admission, peer_addr);
    Ok(Self {
      io: TransportIo::Ws(Box::new(stream)),
      rules,
      channel_binding,
      merge_hint: None,
      peer_addr,
      attributable,
    })
  }

  /// Connects to one WebSocket-class listener: TLS 1.3 handshake,
  /// exporter derivation, then the WebSocket upgrade on the fixed
  /// `/mrly` path. The upgrade request names the canonical endpoint
  /// authority the SNI extension already presented (never the resolved
  /// peer address), so a reverse proxy that routes by Host forwards the
  /// upgrade to the virtual host the endpoint addressed. The listener's
  /// non-secret join hint headers, when present, are retained for the
  /// session driver and are never trusted without the handshake and
  /// signed grant checks.
  pub(crate) async fn connect_tls_ws(
    tcp: TcpStream, config: Arc<ClientConfig>, server_name: ServerName<'static>, rules: FrameRules,
  ) -> Result<Self> {
    let port = tcp
      .peer_addr()
      .map_err(|_| {
        Error::provider(
          ProviderErrorKind::Io,
          ProviderErrorContext::TransportConnect,
        )
      })?
      .port();
    let authority = upgrade_authority(&server_name, port);
    let (tls, channel_binding) = connect_tls_raw(tcp, config, server_name).await?;
    let (stream, merge_hint) = ws_upgrade::connect(tls, &authority).await?;
    Ok(Self {
      io: TransportIo::Ws(Box::new(stream)),
      rules,
      channel_binding,
      merge_hint,
      peer_addr: None,
      attributable: true,
    })
  }

  /// Accepts one raw-class connection over an established stream (the
  /// TLS handshake, when any, already completed). Publishes the single
  /// hint frame (empty when the listener cannot admit mergers) so the
  /// dialer's connect-time read always completes.
  pub(crate) async fn accept_raw(
    read: Box<dyn AsyncRead + Unpin + Send>, mut write: RawWrite,
    channel_binding: [u8; CHANNEL_BINDING_LEN], rules: FrameRules, peer_addr: Option<SocketAddr>,
    admission: TransportAdmission, hint: Option<&MergeHint>,
  ) -> Result<Self> {
    framing::write_hint(&mut write, hint).await?;
    let (peer_addr, attributable) = admission_parts(admission, peer_addr);
    Ok(Self {
      io: TransportIo::Raw { read, write },
      rules,
      channel_binding,
      merge_hint: None,
      peer_addr,
      attributable,
    })
  }

  /// Connects to one raw-class listener over an established stream.
  /// Reads the listener's single hint frame before returning, so the
  /// join flow observes the same hint availability as the WebSocket
  /// class.
  pub(crate) async fn connect_raw(
    mut read: Box<dyn AsyncRead + Unpin + Send>, mut write: RawWrite,
    channel_binding: [u8; CHANNEL_BINDING_LEN], rules: FrameRules,
  ) -> Result<Self> {
    // The framing layer handles keepalive traffic before the hint.
    let merge_hint =
      match framing::read_frame(&mut *read, PingResponse::Direct(&mut write), rules).await? {
        Some(framing::RawFrame::Hint(hint)) => hint,
        Some(_) => return Err(Error::invalid_input("transport hint")),
        None => {
          return Err(Error::provider(
            ProviderErrorKind::Io,
            ProviderErrorContext::TransportConnect,
          ));
        }
      };
    Ok(Self {
      io: TransportIo::Raw { read, write },
      rules,
      channel_binding,
      merge_hint,
      peer_addr: None,
      attributable: true,
    })
  }

  /// The listener's non-secret join hints captured during establishment
  /// (client side only).
  pub(crate) const fn merge_hint(&self) -> Option<&MergeHint> {
    self.merge_hint.as_ref()
  }

  /// The locally derived channel binding.
  pub(crate) fn channel_binding(&self) -> &[u8; CHANNEL_BINDING_LEN] {
    &self.channel_binding
  }

  /// Sends one wire message. The message is checked against the local rules
  /// before encoding so a local bug fails fast and no bytes the peer must
  /// reject reach the wire.
  pub(crate) async fn send(
    &mut self, schema_id: u16, kind_id: u16, flags: u16, body: &[u8],
  ) -> Result<()> {
    match &mut self.io {
      TransportIo::Ws(stream) => {
        let frame = encode_frame(self.rules, schema_id, kind_id, flags, body)?;
        stream
          .send(WsMessage::binary(frame))
          .await
          .map_err(|_| Error::provider(ProviderErrorKind::Io, ProviderErrorContext::TransportSend))
      }
      TransportIo::Raw { write, .. } => {
        framing::write_data(write, self.rules, schema_id, kind_id, flags, body).await
      }
    }
  }

  /// Receives the next wire message. Returns `Ok(None)` on an orderly
  /// close. Text messages, raw frames, oversize messages, and every
  /// prelude/limit violation fail closed. Pings are answered by the
  /// stream layer; pongs are skipped.
  pub(crate) async fn receive(&mut self) -> Result<Option<Message>> {
    loop {
      return match self.receive_once().await? {
        Some(Received::Message(message)) => Ok(Some(message)),
        Some(Received::Pong) => continue,
        None => Ok(None),
      };
    }
  }

  /// One receive wake of the unsplit connection, class-dispatched.
  async fn receive_once(&mut self) -> Result<Option<Received>> {
    match &mut self.io {
      TransportIo::Ws(stream) => next_message(stream, self.rules).await,
      TransportIo::Raw { read, write } => {
        next_raw_frame(&mut *read, PingResponse::Direct(write), self.rules).await
      }
    }
  }

  /// The accepted peer's raw socket address; dialer-side connections
  /// carry none (the initiator rate-limits nothing here). `None` on an
  /// accepted connection means the medium could not report a peer
  /// address; interpreting that case is the admission layer's explicit
  /// decision, never this transport's.
  pub(crate) const fn peer_addr(&self) -> Option<SocketAddr> {
    self.peer_addr
  }

  /// Whether the medium attributes accepted connections to peers by
  /// design. A missing address on an attributing medium is a transport
  /// fault; on an addressless medium it is the normal state.
  pub(crate) const fn attributable(&self) -> bool {
    self.attributable
  }

  /// Sends a class-appropriate close (WebSocket close frame, TLS
  /// close_notify, or a stream shutdown) and flushes.
  pub(crate) async fn close(&mut self) -> Result<()> {
    match &mut self.io {
      TransportIo::Ws(stream) => (**stream)
        .close(None)
        .await
        .map_err(|_| Error::provider(ProviderErrorKind::Io, ProviderErrorContext::TransportClose)),
      TransportIo::Raw { write, .. } => AsyncWriteExt::shutdown(write)
        .await
        .map_err(|_| Error::provider(ProviderErrorKind::Io, ProviderErrorContext::TransportClose)),
    }
  }

  /// Splits the connection into independent writer and reader halves for
  /// the post-authentication session phase. Drive both halves: an idle raw
  /// writer must also wait for [`ConnectionWriter::next_pong`].
  pub(crate) fn into_split(self) -> (ConnectionWriter, ConnectionReader) {
    match self.io {
      TransportIo::Ws(stream) => {
        let (sink, stream) = stream.split();
        (
          ConnectionWriter {
            sink: WriterSink::Ws(sink),
            rules: self.rules,
          },
          ConnectionReader {
            source: ReaderSource::Ws(stream),
            rules: self.rules,
          },
        )
      }
      TransportIo::Raw { read, write } => {
        let pong = Arc::new(Notify::new());
        (
          ConnectionWriter {
            sink: WriterSink::Raw {
              write,
              pong: Arc::clone(&pong),
            },
            rules: self.rules,
          },
          ConnectionReader {
            source: ReaderSource::Raw { read, pong },
            rules: self.rules,
          },
        )
      }
    }
  }
}

impl core::fmt::Debug for Connection {
  fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
    formatter.write_str("Connection(..)")
  }
}

/// The write half of a split session-phase connection.
pub(crate) struct ConnectionWriter {
  sink: WriterSink,
  rules: FrameRules,
}

enum WriterSink {
  Ws(SplitSink<Box<WebSocketStream<TlsStream<TcpStream>>>, WsMessage>),
  Raw { write: RawWrite, pong: Arc<Notify> },
}

/// A consumed ping notification. Only the wait belongs in a select; the
/// actual frame write and flush must run to completion once selected.
pub(crate) struct Pong<'a>(&'a mut RawWrite);

impl Pong<'_> {
  pub(crate) async fn send(self) -> Result<()> {
    framing::write_pong(self.0).await
  }
}

impl ConnectionWriter {
  pub(crate) async fn next_pong(&mut self) -> Pong<'_> {
    match &mut self.sink {
      WriterSink::Ws(_) => std::future::pending().await,
      WriterSink::Raw { write, pong } => {
        pong.notified().await;
        Pong(write)
      }
    }
  }

  /// Check the same single permit at frame boundaries, including when a
  /// ping arrived during the last write and the caller starts no more I/O.
  async fn answer_pending_ping(&mut self) -> Result<()> {
    if let Some(pong) = self.next_pong().now_or_never() {
      pong.send().await?;
    }
    Ok(())
  }

  /// Sends one keepalive ping.
  pub(crate) async fn ping(&mut self) -> Result<()> {
    self.answer_pending_ping().await?;
    match &mut self.sink {
      WriterSink::Ws(sink) => sink
        .send(WsMessage::Ping(WsBytes::new()))
        .await
        .map_err(|_| Error::provider(ProviderErrorKind::Io, ProviderErrorContext::TransportSend)),
      WriterSink::Raw { write, .. } => {
        framing::write_ping(write).await?;
        self.answer_pending_ping().await
      }
    }
  }

  /// Sends one base-schema wire message of `kind_id` with no flags.
  pub(crate) async fn send(&mut self, kind_id: u16, body: &[u8]) -> Result<()> {
    tracing::trace!(kind_id, body_len = body.len(), "wire message sent");
    self.answer_pending_ping().await?;
    match &mut self.sink {
      WriterSink::Ws(sink) => {
        let frame = encode_frame(self.rules, BASE_SCHEMA_ID, kind_id, 0, body)?;
        sink
          .send(WsMessage::binary(frame))
          .await
          .map_err(|_| Error::provider(ProviderErrorKind::Io, ProviderErrorContext::TransportSend))
      }
      WriterSink::Raw { write, .. } => {
        framing::write_data(write, self.rules, BASE_SCHEMA_ID, kind_id, 0, body).await?;
        self.answer_pending_ping().await
      }
    }
  }
}

/// The read half of a split session-phase connection, with exactly the
/// receive semantics of [`Connection::receive`].
pub(crate) struct ConnectionReader {
  source: ReaderSource,
  rules: FrameRules,
}

enum ReaderSource {
  Ws(SplitStream<Box<WebSocketStream<TlsStream<TcpStream>>>>),
  Raw {
    read: Box<dyn AsyncRead + Unpin + Send>,
    pong: Arc<Notify>,
  },
}

impl ConnectionReader {
  /// Receives the next wire message or keepalive pong. Returns `Ok(None)`
  /// on an orderly close; every limit or framing violation fails closed.
  /// The session read loop consumes this event form: a pong wake must
  /// reach the loop so it can stamp the session's activity mark.
  pub(crate) async fn receive_event(&mut self) -> Result<Option<Received>> {
    match &mut self.source {
      ReaderSource::Ws(stream) => next_message(stream, self.rules).await,
      ReaderSource::Raw { read, pong } => {
        next_raw_frame(&mut *read, PingResponse::Deferred(pong), self.rules).await
      }
    }
  }
}

/// What one receive wake observed: a wire message, or a keepalive pong
/// the caller must reflect into its own activity mark. Surfacing pongs
/// lets a frame-silent session stay alive on keepalive responses alone.
pub(crate) enum Received {
  Message(Message),
  Pong,
}

/// Resolves one accepted connection's admission record: the attributable
/// peer address and whether the medium attributes by design. The declared
/// admission state is authoritative: an addressless medium never charges
/// a peer bucket, even if it reported an address, and a peer-addressed
/// medium reports exactly the address the admission plane must charge.
fn admission_parts(
  admission: TransportAdmission, peer_addr: Option<SocketAddr>,
) -> (Option<SocketAddr>, bool) {
  (
    match admission {
      TransportAdmission::PeerAddressed => peer_addr,
      TransportAdmission::Addressless => None,
    },
    admission == TransportAdmission::PeerAddressed,
  )
}

/// Builds the canonical HTTP upgrade authority of one WebSocket dial:
/// the endpoint's TLS server name (the exact name the SNI extension
/// already presented) plus the dialed port. The kernel's peer address
/// never names the upgrade: the dial resolved that name to the address,
/// and a Host-routing reverse proxy must see the name, or it accepts the
/// TLS handshake and then misroutes the HTTP upgrade to another virtual
/// host. IPv6 literals take the bracketed authority form.
fn upgrade_authority(server_name: &ServerName<'_>, port: u16) -> String {
  let host = server_name.to_str();
  match host.parse::<std::net::IpAddr>() {
    // An IPv6 literal carries the bracketed authority form.
    Ok(std::net::IpAddr::V6(address)) => format!("[{address}]:{port}"),
    // A DNS name or an IPv4 literal joins the port directly.
    _ => format!("{host}:{port}"),
  }
}

/// The single receive loop of the WebSocket class: binary messages are
/// split and limit-checked, pongs surface as [`Received::Pong`], and
/// every other control shape fails closed or is skipped exactly as
/// documented.
async fn next_message<S>(stream: &mut S, rules: FrameRules) -> Result<Option<Received>>
where
  S: futures_util::Stream<
      Item = std::result::Result<WsMessage, tokio_tungstenite::tungstenite::Error>,
    > + Unpin, {
  loop {
    let Some(item) = stream.next().await else {
      return Ok(None);
    };
    let message = item.map_err(receive_error)?;
    match message {
      WsMessage::Binary(bytes) => {
        let (prelude, body) = split_message(
          &bytes,
          rules.allowed_flags,
          rules.message_limit,
          rules.receive_limit,
          rules.is_declared,
        )?;
        return Ok(Some(Received::Message(Message::from_parts(
          prelude.schema_id(),
          prelude.kind_id(),
          prelude.flags(),
          body.to_vec(),
        ))));
      }
      WsMessage::Text(_) => return Err(Error::invalid_input("websocket text message")),
      WsMessage::Ping(_) => continue,
      WsMessage::Pong(_) => {
        // The peer answered a keepalive ping (tungstenite answers pings
        // itself, so this observes the peer's own pong responses); wake
        // the caller so it can stamp the session's activity mark.
        return Ok(Some(Received::Pong));
      }
      WsMessage::Close(_) => return Ok(None),
      WsMessage::Frame(_) => return Err(Error::invalid_input("websocket raw frame")),
    }
  }
}

/// The raw class's receive translation, shared by the unsplit
/// connection and the split reader: one framed read mapped onto the
/// receive-event vocabulary, a keepalive pong waking the caller.
async fn next_raw_frame<R>(
  read: &mut R, response: PingResponse<'_>, rules: FrameRules,
) -> Result<Option<Received>>
where
  R: AsyncRead + Send + Unpin, {
  match framing::read_frame(&mut *read, response, rules).await? {
    Some(framing::RawFrame::Data(message)) => Ok(Some(Received::Message(message))),
    Some(framing::RawFrame::Pong) => {
      // The peer answered a keepalive ping; wake the caller so it can
      // stamp its own activity mark.
      Ok(Some(Received::Pong))
    }
    Some(framing::RawFrame::Hint(_)) => Err(Error::invalid_input("transport hint")),
    None => Ok(None),
  }
}

/// Encodes one wire message after checking it against the local frame
/// rules, so a local bug fails fast and no bytes the peer must reject
/// reach the wire. The single frame builder for both classes.
pub(crate) fn encode_frame(
  rules: FrameRules, schema_id: u16, kind_id: u16, flags: u16, body: &[u8],
) -> Result<Vec<u8>> {
  let mut frame = Vec::with_capacity(PRELUDE_LEN + body.len());
  encode_frame_into(&mut frame, rules, schema_id, kind_id, flags, body)?;
  Ok(frame)
}

/// Appends one rule-checked frame (prelude then body, in one allocation)
/// to `buffer`, which the caller may already hold other
/// bytes in (the byte-stream framing prepends its tag byte into the same
/// buffer). [`encode_frame`] is the fresh-buffer form of the same
/// builder, so both classes emit identical bytes.
pub(crate) fn encode_frame_into(
  buffer: &mut Vec<u8>, rules: FrameRules, schema_id: u16, kind_id: u16, flags: u16, body: &[u8],
) -> Result<()> {
  let body_len = u32::try_from(body.len()).map_err(|_| Error::invalid_input("wire body length"))?;
  let prelude = Prelude::new(schema_id, kind_id, flags, body_len);
  // The send side shares the declared/flags/message-limit trio with the
  // decode direction and deliberately skips `receive_limit`: that bound
  // protects the receiving peer's allocation, so only `split_message`
  // applies it on arrival.
  check_frame(
    prelude,
    rules.allowed_flags,
    rules.message_limit,
    rules.is_declared,
  )?;
  buffer.extend_from_slice(&prelude.encode());
  buffer.extend_from_slice(body);
  Ok(())
}

/// Reads the RFC 9266 `tls-exporter` channel binding from the local TLS
/// connection. Called only after the handshake completed, so the exporter
/// is always available; the empty context is an explicit empty slice.
pub(crate) fn exporter_channel_binding<Data>(
  connection: &ConnectionCommon<Data>,
) -> Result<[u8; CHANNEL_BINDING_LEN]> {
  connection
    .export_keying_material(
      [0_u8; CHANNEL_BINDING_LEN],
      EXPORTER_LABEL.as_bytes(),
      Some(&[]),
    )
    .map_err(|_| Error::internal("channel binding"))
}

/// The channel-binding class constant of the plaintext TCP transport: a
/// fixed derivation over the transport class label. It salts the
/// handshake proofs so a proof derived on this class never verifies on a
/// TLS class (whose exporter bindings are unpredictable), and it must
/// never be mistaken for man-in-the-middle protection: the plaintext
/// class has none; the handshake identity proofs carry authentication.
pub(crate) fn plaintext_channel_binding() -> Result<[u8; CHANNEL_BINDING_LEN]> {
  class_channel_binding("tcp-plaintext:v1")
}

/// The channel-binding class constant of one caller-registered transport
/// provider, derived over its canonical tag so proofs stay distinct per
/// transport class.
pub(crate) fn custom_channel_binding(tag: &str) -> Result<[u8; CHANNEL_BINDING_LEN]> {
  class_channel_binding(&format!("custom:{tag}"))
}

fn class_channel_binding(label: &str) -> Result<[u8; CHANNEL_BINDING_LEN]> {
  let mut hasher = sha2::Sha256::new();
  hasher.update(CLASS_BINDING_LABEL.as_bytes());
  hasher.update(label.as_bytes());
  hasher
    .finalize()
    .as_slice()
    .try_into()
    .map_err(|_| Error::internal("channel binding class"))
}

fn receive_error(error: tokio_tungstenite::tungstenite::Error) -> Error {
  use tokio_tungstenite::tungstenite::Error as WsError;
  if let Some(error) = ws_io_error(&error, ProviderErrorContext::TransportReceive) {
    return error;
  }
  match error {
    WsError::Capacity(_) => Error::provider(
      ProviderErrorKind::Overloaded,
      ProviderErrorContext::TransportReceive,
    ),
    _ => Error::invalid_input("websocket message"),
  }
}

/// The shared tungstenite IO classification: an underlying transport
/// failure is the provider's `Io` kind under `context`, so a transient
/// socket fault never reads as a malformed message or an authentication
/// failure. `None` means the failure is not IO and the caller applies its
/// own classification (a malformed message, an exhausted message bound, or
/// a rejected upgrade).
pub(crate) fn ws_io_error(
  error: &tokio_tungstenite::tungstenite::Error, context: ProviderErrorContext,
) -> Option<Error> {
  match error {
    tokio_tungstenite::tungstenite::Error::Io(_) => {
      Some(Error::provider(ProviderErrorKind::Io, context))
    }
    _ => None,
  }
}

/// Classifies one TLS handshake failure: a transport IO failure (the
/// socket died, or rustls surfaced its own IO error) is the provider's
/// `Io` kind under `context`, while every verification or protocol failure
/// stays the typed authentication failure named by `auth_context`.
///
/// rustls 0.23 reports socket failures as plain `io::Error`s and wraps only
/// its own protocol/verification errors (`InvalidData`), so "no wrapped
/// rustls error" is exactly the transport-IO case; a wrapped rustls error
/// is never a transient socket fault.
pub(crate) fn tls_handshake_error(
  error: &std::io::Error, context: ProviderErrorContext, auth_context: &'static str,
) -> Error {
  if error
    .get_ref()
    .is_some_and(|source| source.is::<rustls::Error>())
  {
    return Error::authentication_failed(auth_context);
  }
  Error::provider(ProviderErrorKind::Io, context)
}

/// Performs the inbound TLS 1.3 handshake over one accepted TCP stream
/// and derives the exporter channel binding. Shared by every TLS-class
/// listener accept: the WebSocket class upgrades the returned stream, the
/// raw class frames it directly.
pub(crate) async fn accept_tls_raw(
  tcp: TcpStream, config: Arc<ServerConfig>,
) -> Result<(
  TlsStream<TcpStream>,
  Option<SocketAddr>,
  [u8; CHANNEL_BINDING_LEN],
)> {
  let peer_addr = tcp.peer_addr().ok();
  let server = TlsAcceptor::from(config)
    .accept(tcp)
    .await
    .map_err(|error| {
      tls_handshake_error(&error, ProviderErrorContext::TransportAccept, "tls accept")
    })?;
  tracing::debug!("tls connection accepted");
  let channel_binding = exporter_channel_binding(server.get_ref().1)?;
  let tls = TlsStream::from(server);
  Ok((tls, peer_addr, channel_binding))
}

/// Performs the outbound TLS 1.3 handshake to `server_name` over one
/// dialed TCP stream and derives the exporter channel binding. Shared by
/// every TLS-class dial.
pub(crate) async fn connect_tls_raw(
  tcp: TcpStream, config: Arc<ClientConfig>, server_name: ServerName<'static>,
) -> Result<(TlsStream<TcpStream>, [u8; CHANNEL_BINDING_LEN])> {
  let client = TlsConnector::from(config)
    .connect(server_name, tcp)
    .await
    .map_err(|error| {
      tls_handshake_error(
        &error,
        ProviderErrorContext::TransportConnect,
        "tls connect",
      )
    })?;
  tracing::debug!("tls connection established");
  let channel_binding = exporter_channel_binding(client.get_ref().1)?;
  let tls = TlsStream::from(client);
  Ok((tls, channel_binding))
}

#[cfg(test)]
mod tests;
