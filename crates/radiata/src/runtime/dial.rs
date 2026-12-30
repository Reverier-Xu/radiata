//! The outbound dial helpers shared by the supervisor's control verbs,
//! the task effects' join/connect effects, and the recovery controller's
//! detached dial tasks: one deadline-bounded transport connect, one
//! member-mode handshake, and one keep-open session pump.

use std::{future::Future, pin::Pin, sync::Arc, time::Duration};

use tokio::sync::watch;

use super::task_effects::{ConnectionTasks, track_connection_task};
use crate::{
  Endpoint, Error, NodeId, ProviderErrorContext, ProviderErrorKind, Result,
  audit::{DialInitiator, dial_settled, dial_started},
  session::{
    EstablishedSession, SessionDriver,
    stream::{
      DialClass, DialDirection, SessionPacketContext, SessionPublication, SessionTable, run_session,
    },
  },
  transport::{connection::Connection, registry::Transport},
};

/// Dials one transport connection under the configured dial deadline: the
/// deadline bounds local target resolution, TCP dial, TLS handshake and
/// WebSocket upgrade, so a peer that accepts and then goes silent
/// cannot stall the supervisor's control loop or hold a recovery slot
/// forever. An elapsed deadline maps onto the same coarse typed
/// transport-connect failure as any other dial error; the connect
/// future is cancelled, so the deadline and endpoint are the only real
/// cause a diagnostic can carry.
pub(super) async fn connect_with_deadline<T>(
  receiver: &Endpoint, deadline: Duration, dial: impl Future<Output = Result<T>>,
) -> Result<T> {
  match tokio::time::timeout(deadline, dial).await {
    Ok(result) => result,
    Err(_) => {
      tracing::debug!(
        endpoint = %receiver.as_str(),
        deadline = ?deadline,
        "transport dial deadline elapsed"
      );
      Err(Error::provider(
        ProviderErrorKind::Io,
        ProviderErrorContext::TransportConnect,
      ))
    }
  }
}

/// Runs one member-mode dial against an already-admitted peer: the
/// member-mode handshake proves both identities over a fresh transcript
/// and exporter binding, then the session is kept open for packet streams.
/// Called by `connect_member` and by the recovery controller's detached
/// dial tasks. The dial deadline travels with the call so a detached
/// recovery dial releases its in-flight slot within the bound. The kept
/// session pump joins the node's tracked connection tasks through the
/// same registration the join effect uses, so the recovery tick reaps
/// it and the shutdown path owns it.
#[allow(clippy::too_many_arguments)]
pub(super) async fn dial_member(
  transport: Arc<dyn Transport>, driver: SessionDriver, sessions: SessionTable,
  packet: Arc<SessionPacketContext>, shutdown: watch::Receiver<()>,
  connection_tasks: ConnectionTasks, receiver: Endpoint, peer: &NodeId, class: DialClass,
  dial_deadline: Duration,
) -> Result<NodeId> {
  let initiator = match class {
    DialClass::Caller => DialInitiator::Caller,
    DialClass::Recovery => DialInitiator::Recovery,
    DialClass::Probe => DialInitiator::Probe,
  };
  dial_started(peer.as_str(), initiator);
  let result = async {
    let (mut connection, expected) = connect_with_deadline(&receiver, dial_deadline, async {
      let expected = driver.member_binding(peer).await?;
      let connection = transport.connect(receiver.clone()).await?;
      Ok((connection, expected))
    })
    .await?;
    let session = driver.initiate_member(&mut connection, expected).await?;
    let authenticated = session.peer().clone();
    // The member-mode dial returns only after the session table settles, so
    // the caller's first packet cannot race registration (including the
    // crossed-dial outcome, which keeps the live deterministic winner).
    let tracked_tasks = Arc::clone(&connection_tasks);
    keep_outbound_session(
      connection,
      session,
      packet,
      sessions,
      shutdown,
      receiver.clone(),
      class,
      |session_task| track_connection_task(&tracked_tasks, session_task),
    )
    .await?;
    Ok(authenticated)
  }
  .await;
  dial_settled(peer.as_str(), initiator, result.is_ok());
  result
}

/// The keep-open tail shared by join and member dials: spawns the
/// outbound session pump through the caller's spawner and returns only
/// after publication selects a live session or reports its actual error.
#[allow(clippy::too_many_arguments)]
pub(super) async fn keep_outbound_session(
  connection: Connection, session: EstablishedSession, packet: Arc<SessionPacketContext>,
  sessions: SessionTable, shutdown: watch::Receiver<()>, attachment: Endpoint, class: DialClass,
  spawn: impl FnOnce(Pin<Box<dyn Future<Output = ()> + Send>>),
) -> Result<SessionPublication> {
  let (registered_tx, registered_rx) = tokio::sync::oneshot::channel();
  spawn(Box::pin(run_session(
    connection,
    session,
    packet,
    sessions,
    shutdown,
    DialDirection::Outgoing,
    attachment,
    Some(registered_tx),
    class,
  )));
  registered_rx
    .await
    .map_err(|_| Error::internal("session registration"))?
}

#[cfg(test)]
mod publication_tests {
  use std::sync::Arc;

  use super::{DialClass, EstablishedSession, Transport, keep_outbound_session};
  use crate::{
    Endpoint, ErrorKind,
    identity::{
      leave::{persist_leave_record, sign_removal_record},
      lifecycle::ensure_self_binding,
    },
    runtime::supervisor::test_support,
    transport::tcp::TcpTransport,
  };

  #[tokio::test]
  async fn outbound_dial_reports_final_publication_failures() {
    let (factory, config) = test_support::reference_and_config();
    let (supervisor, entropy, sessions) =
      test_support::supervisor_over(factory.clone(), config).await;
    let packet = &supervisor.packet;
    let context = supervisor.context().unwrap();
    ensure_self_binding(&context, entropy.as_ref())
      .await
      .unwrap();
    test_support::install_member(&supervisor, &factory, 42, &[9000]).await;
    let peer = test_support::member_id(42);
    let session =
      EstablishedSession::test_authenticated(&context, peer.clone(), test_support::member_key(42));
    let transport = TcpTransport::new();
    let listener = transport
      .bind(Endpoint::parse("tcp://127.0.0.1:0").unwrap())
      .await
      .unwrap();
    let endpoint = listener.local_endpoint();
    let dial = async |shutdown, authenticated| {
      let (connection, accepted) = tokio::join!(
        transport.connect(endpoint.clone()),
        listener.accept(&|| None)
      );
      let _accepted = accepted.unwrap();
      let mut tasks = tokio::task::JoinSet::new();
      let result = keep_outbound_session(
        connection.unwrap(),
        authenticated,
        Arc::clone(packet),
        Arc::clone(&sessions),
        shutdown,
        endpoint.clone(),
        DialClass::Caller,
        |task| {
          tasks.spawn(task);
        },
      )
      .await;
      tasks.shutdown().await;
      result
    };
    let (_tx, running) = tokio::sync::watch::channel(());
    let stale =
      EstablishedSession::test_authenticated(&context, peer.clone(), test_support::member_key(43));
    assert_eq!(
      dial(running.clone(), stale).await.unwrap_err().kind(),
      ErrorKind::NotTrusted
    );
    assert!(sessions.lock().unwrap().is_empty());
    let (tx, shutdown) = tokio::sync::watch::channel(());
    tx.send(()).unwrap();
    assert_eq!(
      dial(shutdown, session.clone()).await.unwrap_err().kind(),
      ErrorKind::ShuttingDown
    );
    assert!(sessions.lock().unwrap().is_empty());
    // The handshake authenticated the correct key before removal, but
    // cannot publish it after the durable leave has landed.
    let record = sign_removal_record(&context, context.keys(), &peer)
      .await
      .unwrap();
    persist_leave_record(context.store(), entropy.as_ref(), &record)
      .await
      .unwrap();
    assert_eq!(
      dial(running.clone(), session).await.unwrap_err().kind(),
      ErrorKind::NotTrusted
    );
    assert!(sessions.lock().unwrap().is_empty());
    let poisoned = Arc::clone(&sessions);
    let _ = std::thread::spawn(move || {
      let _guard = poisoned.lock().unwrap();
      panic!("poison the session table");
    })
    .join();
    assert_eq!(
      dial(running, EstablishedSession::test_session(peer))
        .await
        .unwrap_err()
        .kind(),
      ErrorKind::Internal
    );
  }
}

#[cfg(test)]
mod dial_deadline_tests {
  use std::{
    sync::Arc,
    time::{Duration, Instant},
  };

  use super::connect_with_deadline;
  use crate::{Endpoint, ErrorKind, transport::wss::WssTransport};

  /// A peer that accepts TCP and then goes silent must surface the typed
  /// dial failure within the configured deadline. This exercises the one
  /// helper every production dial path shares (`reconcile_join`, and
  /// `reconcile_connect` plus the detached recovery and
  /// connection-degree dials through `dial_member`); a connect with no
  /// bound at all would stall the supervisor's control loop and pin
  /// recovery slots forever.
  #[tokio::test]
  async fn a_silent_peer_fails_the_dial_within_the_deadline() {
    // The listener accepts and then holds the socket without ever
    // speaking TLS: the TCP connect succeeds, then the handshake stalls
    // on a socket that never answers. Holding it open matters: an early
    // drop would reset the connection, let the TLS handshake fail fast,
    // and bypass the timeout path under test.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let holder = tokio::spawn(async move {
      let (_held, _) = listener.accept().await.unwrap();
      tokio::time::sleep(Duration::from_secs(30)).await;
    });

    let transport: Arc<dyn crate::transport::registry::Transport> = Arc::new(WssTransport::new());
    let endpoint = Endpoint::parse(&format!("wss://127.0.0.1:{}", address.port())).unwrap();
    let deadline = Duration::from_millis(100);
    let started = Instant::now();
    let error = connect_with_deadline(&endpoint, deadline, transport.connect(endpoint.clone()))
      .await
      .unwrap_err();
    let elapsed = started.elapsed();

    // The same coarse typed classification as any other dial failure.
    assert_eq!(error.kind(), ErrorKind::Io);
    assert_eq!(error.context(), "transport connect");
    // The failure lands on the deadline: it neither returns at once on an
    // early socket error nor waits for the unbounded OS connect timeout.
    assert!(elapsed >= deadline);
    assert!(
      elapsed < Duration::from_secs(5),
      "the dial took {elapsed:?}"
    );

    holder.abort();
  }
}
