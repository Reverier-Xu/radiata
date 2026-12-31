//! The anti-entropy subsystem: the sync driver that runs the membership
//! maintenance tick and the reconciliation plane over every authenticated
//! session on the configured `sched` cadence, plus the on-demand round
//! requests that run the identical round for deterministic convergence
//! checks.

use std::{sync::Arc, time::Duration};

use crate::{
  Result,
  api::Entropy,
  identity::lifecycle::LocalIdentityContext,
  membership::sync::{PublishedEndpoints, membership_maintenance_tick},
  node::{EventHub, MemberRevisionSignal},
  reconcile::plane::ReconcilePlane,
  runtime::RuntimeClient,
  session::stream::SessionPacketContext,
  trigger::{timestamp_now, wait_until},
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
  mut round_requests: tokio::sync::mpsc::Receiver<SyncRoundReply>, events: Arc<EventHub>,
  revision: MemberRevisionSignal, reconcile: Option<ReconcilePlane>,
  packet: Arc<SessionPacketContext>,
) -> tokio::task::JoinHandle<()> {
  let driver_context = Arc::clone(context);
  let driver_entropy = entropy;
  let driver_runtime = runtime;
  let driver_endpoints = published_endpoints;
  let driver_events = events;
  let driver_revision = revision;
  let driver_reconcile = reconcile;
  let driver_schedule = schedule.to_owned();
  let mut driver_shutdown = shutdown;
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

    // The scheduled body: clone the shared handles per run and dispatch one
    // round.
    let body_context = Arc::clone(&driver_context);
    let body_entropy = Arc::clone(&driver_entropy);
    let body_runtime = driver_runtime.clone();
    let body_endpoints = Arc::clone(&driver_endpoints);
    let body_events = Arc::clone(&driver_events);
    let body_revision = driver_revision.clone();
    let body_reconcile = driver_reconcile.clone();
    let body_packet = Arc::clone(&packet);
    let body = move || {
      let context = Arc::clone(&body_context);
      let entropy = Arc::clone(&body_entropy);
      let runtime = body_runtime.clone();
      let endpoints = Arc::clone(&body_endpoints);
      let events = Arc::clone(&body_events);
      let revision = body_revision.clone();
      let reconcile = body_reconcile.clone();
      let packet = Arc::clone(&body_packet);
      async move {
        let _ = dispatch_round(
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
      }
    };
    let mut trigger = sched::Trigger::new();
    if let Err(error) =
      trigger.register_at(timestamp_now(), &driver_schedule, move |_scheduled_at| {
        body()
      })
    {
      tracing::error!(
        %error,
        schedule = %driver_schedule,
        "the anti-entropy cadence registration failed"
      );
      return;
    }
    loop {
      let now = timestamp_now();
      let next = trigger.next(now);
      let wait = next.map(|at| wait_until(now, at));
      tokio::select! {
        changed = driver_shutdown.changed() => {
          let _ = changed;
          break;
        }
        _ = tokio::time::sleep(wait.unwrap_or(Duration::ZERO)), if next.is_some() => {
          let Some(scheduled_at) = next else {
            continue;
          };
          let started_at = timestamp_now();
          // Run the scheduled round inline: the on-demand round and the
          // scheduled round share one serialized loop, never overlap.
          for run in trigger.fire_due(scheduled_at, started_at) {
            run.await;
          }
        }
        // The on-demand round runs the same stages and reports their local result.
        Some(round) = round_requests.recv() => {
          let result = dispatch_round(
            &driver_context,
            &driver_entropy,
            &driver_runtime,
            &driver_endpoints,
            &driver_events,
            &driver_revision,
            driver_reconcile.as_ref(),
            &packet,
          )
          .await;
          let _ = round.send(result);
        }
      }
    }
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
      .join(listener.endpoint().clone(), issued.into_credential())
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
