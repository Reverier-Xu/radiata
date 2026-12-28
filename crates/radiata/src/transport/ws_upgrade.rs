//! WebSocket layer over the TLS stream.
//!
//! - Every connection upgrades on the fixed `/mrly` path, a protocol constant
//!   defined by [`WS_PATH`] in this module.
//! - Messages are binary only; text messages are rejected by
//!   [`super::connection`].
//! - Per-message compression is disabled: no permessage-deflate feature of
//!   tungstenite is compiled in, so no compression extension is offered or
//!   accepted.
//! - The aggregate message limit is 65,552 bytes: the handshake/control CBOR
//!   body ceiling (65,536) plus one 16-byte prelude. tungstenite enforces it
//!   while reassembling fragments, and the frame guard is bound to the same
//!   ceiling, so a fragmented hostile message is bounded before the body is
//!   exposed.

use tokio::io::{AsyncRead, AsyncWrite};
use tokio_tungstenite::{
  WebSocketStream, accept_hdr_async_with_config, client_async_with_config,
  tungstenite::{
    handshake::server::{ErrorResponse, Request, Response},
    http::{HeaderValue, StatusCode},
    protocol::WebSocketConfig,
  },
};

use super::{connection::ws_io_error, framing::MergeHint};
use crate::{
  Error, ProviderErrorContext, Result,
  identity::credential::GenerationId,
  protocol::{MAX_BODY_BYTES, PRELUDE_LEN},
};

/// The fixed WebSocket upgrade path.
pub(crate) const WS_PATH: &str = "/mrly";

/// The response header carrying the listener's non-secret merge credential
/// generation ID hint (one canonical generation identifier).
pub(crate) const GENERATION_HINT_HEADER: &str = "mrly-generation";

fn parse_generation(text: &str) -> Result<GenerationId> {
  GenerationId::parse(text).map_err(|_| Error::invalid_input("websocket hint"))
}

/// The aggregate WebSocket message limit: the protocol handshake/control
/// body ceiling plus one 16-byte prelude.
pub(crate) const MAX_MESSAGE_BYTES: usize = MAX_BODY_BYTES + PRELUDE_LEN;

fn config() -> WebSocketConfig {
  let mut config = WebSocketConfig::default();
  // Bound the per-frame guard as well as the aggregate message guard: an
  // unbounded frame size lets tungstenite reserve the attacker-declared
  // frame length before the aggregate limit is evaluated.
  config.max_message_size = Some(MAX_MESSAGE_BYTES);
  config.max_frame_size = Some(MAX_MESSAGE_BYTES);
  config
}

/// Accepts the server half of a WebSocket upgrade over an established TLS
/// stream. Only `GET /mrly` upgrades are accepted. When the listener can
/// admit mergers, `hint` publishes the non-secret credential generation ID
/// as a response header inside the TLS channel.
pub(crate) async fn accept<Stream>(
  stream: Stream, hint: impl FnOnce() -> Option<MergeHint> + Unpin,
) -> Result<WebSocketStream<Stream>>
where
  Stream: AsyncRead + AsyncWrite + Unpin, {
  #[allow(clippy::result_large_err)]
  let check = move |request: &Request, response: Response| check_path(request, response, hint);
  accept_hdr_async_with_config(stream, check, Some(config()))
    .await
    .map_err(|error| {
      ws_io_error(&error, ProviderErrorContext::TransportAccept)
        .unwrap_or_else(|| Error::invalid_input("websocket accept"))
    })
}

/// Runs the client half of a WebSocket upgrade over an established TLS
/// stream, requesting the fixed `/mrly` path. Returns the stream and the
/// listener's non-secret merge hint, when it published any.
pub(crate) async fn connect<Stream>(
  stream: Stream, authority: &str,
) -> Result<(WebSocketStream<Stream>, Option<MergeHint>)>
where
  Stream: AsyncRead + AsyncWrite + Unpin, {
  let request = format!("wss://{authority}{WS_PATH}");
  let (stream, response) = client_async_with_config(request, stream, Some(config()))
    .await
    .map_err(|error| {
      ws_io_error(&error, ProviderErrorContext::TransportConnect)
        .unwrap_or_else(|| Error::invalid_input("websocket connect"))
    })?;
  Ok((stream, parse_hint(response.headers())?))
}

fn parse_hint(
  headers: &tokio_tungstenite::tungstenite::http::HeaderMap,
) -> Result<Option<MergeHint>> {
  let error = || Error::invalid_input("websocket hint");
  let generations: Vec<_> = headers.get_all(GENERATION_HINT_HEADER).iter().collect();
  if generations.is_empty() {
    return Ok(None);
  }
  if generations.len() != 1 {
    return Err(error());
  }
  let generation = parse_generation(generations[0].to_str().map_err(|_| error())?)?;
  Ok(Some(MergeHint::new(generation)))
}

// The tungstenite callback signature fixes the error type; the response
// headers make the Err variant large, which is inherent to the callback
// contract and not a result channel for secrets.
#[allow(clippy::result_large_err)]
fn check_path(
  request: &Request, mut response: Response, hint: impl FnOnce() -> Option<MergeHint>,
) -> std::result::Result<Response, ErrorResponse> {
  if request.uri().path() == WS_PATH {
    // The client can delay its request across a rotation, even after TLS.
    if let Some(hint) = hint() {
      // The hint value is canonical ASCII by construction; a failure to
      // encode it is an internal bug and rejects the upgrade outright, so
      // no partial hint is emitted.
      let Ok(generation) = HeaderValue::from_str(hint.generation().as_str()) else {
        let mut rejection = ErrorResponse::new(Some("invalid merge hint".to_owned()));
        *rejection.status_mut() = StatusCode::INTERNAL_SERVER_ERROR;
        return Err(rejection);
      };
      response
        .headers_mut()
        .insert(GENERATION_HINT_HEADER, generation);
    }
    return Ok(response);
  }

  // The rejection body carries no request data: hostile paths never echo
  // into responses or failure artifacts.
  let mut rejection = ErrorResponse::new(Some("unsupported websocket path".to_owned()));
  *rejection.status_mut() = StatusCode::NOT_FOUND;
  Err(rejection)
}
