//! Length-disciplined framing for byte-stream transports.
//!
//! The WebSocket transport is message-oriented and frames through
//! tungstenite; every other stream (direct TLS, plaintext TCP, and every
//! caller-registered transport provider) is a bare byte stream and frames
//! through this module. One frame is one tag byte followed by a
//! tag-specific payload:
//!
//! - `0x00` data: one 16-byte prelude followed by its declared body. The
//!   prelude is the length prefix: the body length is validated against the
//!   frame rules *before* any body allocation, so a hostile declared length can
//!   never reserve attacker-chosen memory.
//! - `0x01` ping / `0x02` pong: keepalive control frames with no payload. A
//!   received ping is answered directly before the split and by the session
//!   writer afterwards, mirroring tungstenite's automatic WS-level answering; a
//!   received pong surfaces to the session's liveness clock exactly like a WS
//!   pong.
//! - `0x03` hint: `u16` big-endian payload length plus the listener's
//!   non-secret join hint (a present flag and the credential generation ID).
//!   Every byte-stream listener sends exactly one hint frame as its first
//!   application frame (an empty one when it cannot admit mergers), the dialer
//!   reads it before returning from connect, and the join flow therefore
//!   observes the same `merge_hint()` availability the WebSocket upgrade
//!   headers provide.
//!
//! All bounds are fixed: data frames cannot exceed the aggregate WS
//! message ceiling, and the hint payload carries one present flag plus
//! one canonical generation identifier text.

use std::io;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use super::connection::{FrameRules, Message, encode_frame_into};
use crate::{
  Error, ProviderErrorContext, ProviderErrorKind, Result,
  identity::credential::GenerationId,
  protocol::{PRELUDE_LEN, Prelude, check_frame},
};

/// One data frame.
pub(crate) const TAG_DATA: u8 = 0x00;
/// One keepalive ping (no payload).
pub(crate) const TAG_PING: u8 = 0x01;
/// One keepalive pong answer (no payload).
pub(crate) const TAG_PONG: u8 = 0x02;
/// One listener join hint.
pub(crate) const TAG_HINT: u8 = 0x03;

/// The hint-present flag of a hint payload.
const HINT_PRESENT: u8 = 0x01;

/// The non-secret merge hint a listener publishes inside its transport
/// channel before the handshake: the credential generation ID (a
/// handshake transcript input, never trusted on receipt).
///
/// The WebSocket transport encodes the same value as an upgrade response
/// header (`ws` module); byte-stream transports encode it as the hint
/// frame. Availability semantics are identical: a listener that cannot
/// admit mergers publishes no hint, and a merge dial fails typed.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct MergeHint {
  generation: GenerationId,
}

impl MergeHint {
  pub(crate) const fn new(generation: GenerationId) -> Self {
    Self { generation }
  }

  pub(crate) const fn generation(&self) -> &GenerationId {
    &self.generation
  }
}

/// One decoded frame from a byte stream.
pub(crate) enum RawFrame {
  /// One wire message (validated against the frame rules).
  Data(Message),
  /// The peer answered our keepalive ping.
  Pong,
  /// The listener's join hint (the first application frame).
  Hint(Option<MergeHint>),
}

/// Writes one data frame: the tag byte followed by the rule-checked
/// prelude and body, composed into a single buffer and therefore a
/// single write, with the tag pushed ahead of the frame in that buffer.
pub(crate) async fn write_data<Write>(
  write: &mut Write, rules: FrameRules, schema_id: u16, kind_id: u16, flags: u16, body: &[u8],
) -> Result<()>
where
  Write: AsyncWrite + Unpin + Send, {
  let mut bytes = Vec::with_capacity(1 + PRELUDE_LEN + body.len());
  bytes.push(TAG_DATA);
  encode_frame_into(&mut bytes, rules, schema_id, kind_id, flags, body)?;
  write_all(write, &bytes).await
}

/// Writes one keepalive ping.
pub(crate) async fn write_ping<Write>(write: &mut Write) -> Result<()>
where
  Write: AsyncWrite + Unpin + Send, {
  write_all(write, &[TAG_PING]).await
}

/// Writes the listener's single hint frame. `None` publishes an empty
/// hint so the dialer's connect-time read always completes.
pub(crate) async fn write_hint<Write>(write: &mut Write, hint: Option<&MergeHint>) -> Result<()>
where
  Write: AsyncWrite + Unpin + Send, {
  let Some(hint) = hint else {
    return write_all(write, &[TAG_HINT, 0x00, 0x00]).await;
  };
  let generation = hint.generation().as_str().as_bytes();
  let mut payload = Vec::with_capacity(1 + generation.len());
  payload.push(HINT_PRESENT);
  payload.extend_from_slice(generation);
  let mut bytes = Vec::with_capacity(3 + payload.len());
  bytes.push(TAG_HINT);
  bytes.extend_from_slice(&(payload.len() as u16).to_be_bytes());
  bytes.extend_from_slice(&payload);
  write_all(write, &bytes).await
}

/// Split readers never wait on outbound backpressure: only the writer
/// consumes the single permit shared by outstanding payload-free pings.
pub(super) enum PingResponse<'a> {
  Direct(&'a mut (dyn AsyncWrite + Unpin + Send)),
  Deferred(&'a tokio::sync::Notify),
}

pub(super) async fn write_pong(write: &mut (dyn AsyncWrite + Unpin + Send)) -> Result<()> {
  write_all(write, &[TAG_PONG]).await
}

/// Reads one frame from a byte stream. `Ok(None)` on a clean EOF before
/// the first byte of a frame. A received ping is answered inside the
/// framing layer and the read continues: a keepalive must never surface
/// as an orderly close, or every Raw-class session dies on its first
/// keepalive round. A truncated frame fails closed.
pub(super) async fn read_frame(
  read: &mut (dyn AsyncRead + Unpin + Send), mut response: PingResponse<'_>, rules: FrameRules,
) -> Result<Option<RawFrame>> {
  loop {
    let tag = match read.read_u8().await {
      Ok(tag) => tag,
      // An empty read is an orderly close; every later truncation is a
      // framing violation.
      Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
      Err(_) => {
        return Err(Error::provider(
          ProviderErrorKind::Io,
          ProviderErrorContext::TransportReceive,
        ));
      }
    };
    match tag {
      TAG_DATA => return read_data(read, rules).await.map(Some),
      TAG_PONG => return Ok(Some(RawFrame::Pong)),
      TAG_PING => match &mut response {
        PingResponse::Direct(write) => write_pong(*write).await?,
        PingResponse::Deferred(pong) => pong.notify_one(),
      },
      TAG_HINT => return read_hint(read).await.map(Some),
      _ => return Err(Error::invalid_input("wire frame tag")),
    }
  }
}

/// Reads and validates one data frame: the prelude first, every rule
/// check before the body allocation, then the declared body.
async fn read_data(
  read: &mut (dyn AsyncRead + Unpin + Send), rules: FrameRules,
) -> Result<RawFrame> {
  let mut prelude_bytes = [0_u8; PRELUDE_LEN];
  read_exact(read, &mut prelude_bytes).await?;
  let prelude = Prelude::decode(&prelude_bytes)?;
  check_frame(
    prelude,
    rules.allowed_flags,
    rules.message_limit,
    rules.is_declared,
  )?;
  if prelude.body_len() > rules.receive_limit {
    return Err(Error::invalid_input("wire limits"));
  }
  let body_len =
    usize::try_from(prelude.body_len()).map_err(|_| Error::invalid_input("wire body length"))?;
  let mut body = vec![0_u8; body_len];
  read_exact(read, &mut body).await?;
  Ok(RawFrame::Data(Message::from_parts(
    prelude.schema_id(),
    prelude.kind_id(),
    prelude.flags(),
    body,
  )))
}

/// Reads the single hint frame payload. A truncated or malformed hint
/// fails closed: the first application frame is part of the transport
/// contract, never optional.
async fn read_hint(read: &mut (dyn AsyncRead + Unpin + Send)) -> Result<RawFrame> {
  let payload_len = read.read_u16().await.map_err(frame_read_error)?;
  // An empty payload is the listener's no-hint publication; anything
  // else must carry the present flag and the generation.
  if payload_len == 0 {
    return Ok(RawFrame::Hint(None));
  }
  let mut payload = vec![0_u8; payload_len as usize];
  read_exact(read, &mut payload).await?;
  match payload.split_first() {
    Some((&HINT_PRESENT, rest)) => {
      let text = std::str::from_utf8(rest).map_err(|_| Error::invalid_input("transport hint"))?;
      let generation =
        GenerationId::parse(text).map_err(|_| Error::invalid_input("transport hint"))?;
      Ok(RawFrame::Hint(Some(MergeHint::new(generation))))
    }
    _ => Err(Error::invalid_input("transport hint")),
  }
}

async fn read_exact(read: &mut (dyn AsyncRead + Unpin + Send), buffer: &mut [u8]) -> Result<()> {
  read
    .read_exact(buffer)
    .await
    .map(|_| ())
    .map_err(frame_read_error)
}

async fn write_all<Write>(write: &mut Write, bytes: &[u8]) -> Result<()>
where
  Write: AsyncWrite + Unpin + Send + ?Sized, {
  write.write_all(bytes).await.map_err(send_io)?;
  write.flush().await.map_err(send_io)
}

fn frame_read_error(error: io::Error) -> Error {
  if error.kind() == io::ErrorKind::UnexpectedEof {
    return Error::invalid_input("wire frame");
  }
  Error::provider(
    ProviderErrorKind::Io,
    ProviderErrorContext::TransportReceive,
  )
}

fn send_io(_: io::Error) -> Error {
  Error::provider(ProviderErrorKind::Io, ProviderErrorContext::TransportSend)
}

#[cfg(test)]
mod tests {
  use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex, split};

  use super::{
    FrameRules, MergeHint, PingResponse, RawFrame, read_frame, write_data, write_hint, write_ping,
  };
  use crate::{Result, identity::credential::GenerationId};

  fn rules() -> FrameRules {
    FrameRules {
      allowed_flags: 0,
      message_limit: 1_024,
      receive_limit: 1_024,
      is_declared: |schema, kind| schema == 1 && kind == 7,
    }
  }

  #[tokio::test]
  async fn partial_frames_distinguish_truncation_from_transport_failure() {
    use std::{
      io,
      pin::Pin,
      task::{Context, Poll},
    };

    use tokio::io::{AsyncRead, ReadBuf};

    struct Reset;
    impl AsyncRead for Reset {
      fn poll_read(
        self: Pin<&mut Self>, _: &mut Context<'_>, _: &mut ReadBuf<'_>,
      ) -> Poll<io::Result<()>> {
        Poll::Ready(Err(io::ErrorKind::ConnectionReset.into()))
      }
    }

    let mut write = tokio::io::sink();
    let mut data = Vec::new();
    write_data(&mut data, rules(), 1, 7, 0, b"payload")
      .await
      .unwrap();
    for partial in [
      &data[..2],
      &data[..data.len() - 1],
      &[super::TAG_HINT, 0],
      &[super::TAG_HINT, 0, 2, 1],
    ] {
      let mut truncated = partial;
      let truncated = read_frame(&mut truncated, PingResponse::Direct(&mut write), rules())
        .await
        .err()
        .unwrap();
      assert_eq!(truncated.kind(), crate::ErrorKind::InvalidInput);
      let reset = read_frame(
        &mut partial.chain(Reset),
        PingResponse::Direct(&mut write),
        rules(),
      )
      .await
      .err()
      .unwrap();
      assert_eq!(reset.kind(), crate::ErrorKind::Io);
    }
  }

  /// A received keepalive ping is answered on the unsplit connection and
  /// the read CONTINUES to the next frame. The regression this guards is
  /// the ping surfacing as `Ok(None)` (the orderly-close value every
  /// caller maps to a peer close), which would tear down every Raw-class
  /// session (tls, tcp, and custom media) on its first keepalive round.
  #[tokio::test]
  async fn a_ping_is_answered_and_the_read_continues_to_the_next_frame() -> Result<()> {
    let (mut client, server) = duplex(64);
    let (mut read, mut write) = split(server);

    write_ping(&mut client).await?;
    write_data(&mut client, rules(), 1, 7, 0, b"payload").await?;

    let frame = read_frame(&mut read, PingResponse::Direct(&mut write), rules()).await?;
    let Some(RawFrame::Data(message)) = frame else {
      panic!("the data frame after the answered ping must arrive");
    };
    assert_eq!(message.body, b"payload");

    // The framing layer answered the ping on the write half: the
    // peer reads exactly one pong byte before any data.
    let mut pong = [0_u8; 1];
    client.read_exact(&mut pong).await.expect("pong byte");
    assert_eq!(pong[0], super::TAG_PONG);
    Ok(())
  }

  #[tokio::test]
  async fn a_blocked_pong_flush_resumes_without_repeating_the_byte() -> Result<()> {
    let (mut client, server) = duplex(64);
    let (mut read, mut write) = split(server);
    // Fill the stream but leave room in the writer's own buffer: the pong
    // byte is accepted immediately, only its flush is backpressured.
    write.write_all(&[0; 64]).await.unwrap();
    let mut write = tokio::io::BufWriter::new(write);
    let pong = tokio::sync::Notify::new();
    write_ping(&mut client).await?;
    let mut receive = std::pin::pin!(read_frame(
      &mut read,
      PingResponse::Deferred(&pong),
      rules()
    ));
    assert!(futures_util::poll!(&mut receive).is_pending());
    assert!(futures_util::poll!(std::pin::pin!(pong.notified())).is_ready());
    let mut reply = Box::pin(super::write_pong(&mut write));
    assert!(futures_util::poll!(&mut reply).is_pending());
    write_data(&mut client, rules(), 1, 7, 0, b"payload").await?;
    assert!(matches!(
      futures_util::poll!(&mut receive),
      std::task::Poll::Ready(Ok(Some(RawFrame::Data(_))))
    ));
    client.read_exact(&mut [0; 64]).await.unwrap();
    // Completing a read never cancels the writer's blocked flush.
    reply.await?;
    assert!(matches!(
      futures_util::poll!(std::pin::pin!(client.read_u8())),
      std::task::Poll::Ready(Ok(super::TAG_PONG))
    ));
    write_ping(&mut write).await?;
    assert_eq!(client.read_u8().await.unwrap(), super::TAG_PING);
    Ok(())
  }

  /// A ping followed by a clean peer close still reads as an orderly
  /// close: the ping is answered first, then the next read reports EOF.
  #[tokio::test]
  async fn a_ping_before_a_clean_close_still_reads_as_orderly_eof() -> Result<()> {
    let (mut client, server) = duplex(64);
    let (mut read, mut write) = split(server);

    write_ping(&mut client).await.expect("ping write");
    // Close the client's write half only: the pong answer below must
    // still be deliverable to the client's read half.
    client.shutdown().await.expect("orderly client shutdown");

    let frame = read_frame(&mut read, PingResponse::Direct(&mut write), rules()).await?;
    assert!(
      frame.is_none(),
      "the close after the answered ping is orderly"
    );
    drop(client);
    Ok(())
  }

  /// The hint frame carries exactly the present flag and the credential
  /// generation text: no leaf SPKI tail rides along with the join hint.
  #[tokio::test]
  async fn a_hint_frame_carries_only_the_generation() -> Result<()> {
    let hint = MergeHint::new(GenerationId::parse("gen-000000000000000000005").unwrap());
    let mut wire = Vec::new();
    write_hint(&mut wire, Some(&hint)).await?;

    let text = hint.generation().as_str().as_bytes();
    let payload_len = u16::try_from(1 + text.len()).unwrap();
    let mut expected = vec![super::TAG_HINT];
    expected.extend_from_slice(&payload_len.to_be_bytes());
    expected.push(super::HINT_PRESENT);
    expected.extend_from_slice(text);
    assert_eq!(wire, expected);

    let mut read = wire.as_slice();
    let mut write = tokio::io::sink();
    match read_frame(&mut read, PingResponse::Direct(&mut write), rules()).await? {
      Some(RawFrame::Hint(Some(decoded))) => assert_eq!(decoded, hint),
      _ => panic!("the hint frame must decode to its generation"),
    }
    Ok(())
  }
}
