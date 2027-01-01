//! The anti-entropy subsystem: the sync driver that runs the membership
//! maintenance tick and the reconciliation plane over every authenticated
//! session on the configured `sched` cadence, plus the on-demand round
//! requests that run the identical round for deterministic convergence
//! checks.

use std::sync::Arc;

use crate::{
  Result,
  api::Entropy,
  identity::lifecycle::LocalIdentityContext,
  membership::sync::{PublishedEndpoints, membership_maintenance_tick},
  node::{EventHub, MemberRevisionSignal},
  reconcile::plane::ReconcilePlane,
  runtime::RuntimeClient,
  session::stream::SessionPacketContext,
};

pub(super) type SyncRoundReply = tokio::sync::oneshot::Sender<Result<()>>;

/// Spawns the anti-entropy sync driver: every scheduled tick runs the
/// membership maintenance (local descriptor publication) and drives the
/// reconciliation plane (priming, epoch-driven local changes, the
/// cadence root exchange, and the backlog drain across every reconciled
/// lane). Scheduled rounds only log local failures; requested rounds
/// return the first one. Neither waits for remote convergence.
///
/// The cadence is the caller's `sched` expression (forwarded as
/// written); a tick whose previous body is still in flight is skipped,
/// and a stale tick is skipped, never replayed. On-demand rounds share
/// the same single loop, so a scheduled round and a requested round never
/// run concurrently.
#[allow(clippy::too_many_arguments)]
pub(super) fn spawn_sync_driver(
  context: &Arc<LocalIdentityContext>, entropy: Arc<dyn Entropy>, runtime: RuntimeClient,
  published_endpoints: Arc<PublishedEndpoints>, schedule: &str,
  shutdown: tokio::sync::watch::Receiver<()>,
  round_requests: tokio::sync::mpsc::Receiver<SyncRoundReply>, events: Arc<EventHub>,
  revision: MemberRevisionSignal, reconcile: Option<ReconcilePlane>,
  packet: Arc<SessionPacketContext>,
) -> tokio::task::JoinHandle<()> {
  let context = Arc::clone(context);
  let schedule = schedule.to_owned();
  tokio::spawn(async move {
    // Dispatches one full round: the membership maintenance tick, then
    // the reconciliation plane's tick.
    #[allow(clippy::too_many_arguments)]
    async fn dispatch_round(
      context: &Arc<LocalIdentityContext>, entropy: &Arc<dyn Entropy>, runtime: &RuntimeClient,
      endpoints: &PublishedEndpoints, events: &Arc<EventHub>, revision: &MemberRevisionSignal,
      reconcile: Option<&ReconcilePlane>, packet: &SessionPacketContext,
    ) -> Result<()> {
      // Keep driving independent stages even if an earlier one failed.
      let mut first_error = None;
      if let Err(error) = packet.publish_links() {
        tracing::warn!(kind = ?error.kind(), "link state publication failed");
        first_error = Some(error);
      }
      if let Err(error) =
        membership_maintenance_tick(context, entropy, endpoints, events, revision).await
      {
        tracing::warn!(kind = ?error.kind(), "membership maintenance tick failed");
        first_error.get_or_insert(error);
      }
      // A driver spawned without a plane (the supervisor always passes
      // one) runs the maintenance alone.
      if let Some(reconcile) = reconcile
        && let Err(error) = reconcile.tick(runtime).await
      {
        tracing::warn!(kind = ?error.kind(), "reconcile tick failed");
        first_error.get_or_insert(error);
      }
      first_error.map_or(Ok(()), Err)
    }

    let requests = tokio_stream::wrappers::ReceiverStream::new(round_requests);
    super::cadence::run_with_requests(&schedule, shutdown, requests, move |reply| {
      let context = Arc::clone(&context);
      let entropy = Arc::clone(&entropy);
      let runtime = runtime.clone();
      let endpoints = Arc::clone(&published_endpoints);
      let events = Arc::clone(&events);
      let revision = revision.clone();
      let reconcile = reconcile.clone();
      let packet = Arc::clone(&packet);
      async move {
        let result = dispatch_round(
          &context,
          &entropy,
          &runtime,
          &endpoints,
          &events,
          &revision,
          reconcile.as_ref(),
          &packet,
        )
        .await;
        if let Some(reply) = reply {
          let _ = reply.send(result);
        }
      }
    })
    .await;
  })
}

#[cfg(test)]
mod tests {
  use std::sync::Arc;

  use crate::{
    Endpoint, ErrorKind, NodeBuilder, NodeConfig, PageSpec, StoreKey,
    adapters::memory_store,
    identity::{
      cleanup::{CHECKPOINT_NAMESPACE, checkpoint_key},
      testing::{FaultingFactory, fresh_reference},
    },
    membership::descriptor_namespace,
    storage::families::namespace,
  };

  #[tokio::test]
  async fn manual_sync_reports_local_round_errors_and_keeps_driving() -> crate::Result<()> {
    // Leave the first scan of the live session to the manual round.
    let cadence = "2099-01-01T00:00:00Z";
    let config = NodeConfig::new()
      .with_anti_entropy_schedule(cadence)?
      .with_recovery_schedule(cadence)?;
    let issuer = NodeBuilder::new(memory_store())
      .config(config.clone())
      .start()
      .await?;
    let endpoint = Endpoint::parse("wss://127.0.0.1:0")?;
    let listener = issuer
      .listeners()
      .create(endpoint.clone())
      .await?
      .wait()
      .await?;
    let issued = issuer.credentials().rotate().await?.wait().await?;
    let (reference, _) = fresh_reference();
    let faults = FaultingFactory::new(&reference, vec![]);
    let member = NodeBuilder::new(faults.as_factory())
      .config(config)
      .start()
      .await?;
    member.listeners().create(endpoint).await?.wait().await?;
    member
      .merge(listener.endpoint().clone(), issued.into_credential())
      .await?
      .wait()
      .await?;
    let sessions = member.sessions().list(PageSpec::first(1)?).await?;
    assert_eq!(sessions.items().len(), 1);

    // Priming the reconciliation plane reads the checkpoint. Maintenance
    // checks the local descriptor every round while a listener is bound.
    let local = member.local_node().await?;
    for location in [
      (namespace(CHECKPOINT_NAMESPACE)?, checkpoint_key()),
      (
        descriptor_namespace()?,
        StoreKey::new(Arc::from(local.node_id().as_str().as_bytes())),
      ),
    ] {
      faults.fail_next_get(location);
      let error = member.sync().await.unwrap_err();
      assert_eq!(error.kind(), ErrorKind::NotReady);
      assert_eq!(error.context(), "injected read fault");
    }
    member.sync().await?;
    member.shutdown().await?;
    assert_eq!(
      member.sync().await.unwrap_err().kind(),
      ErrorKind::ShuttingDown
    );
    issuer.shutdown().await?;
    Ok(())
  }
}
