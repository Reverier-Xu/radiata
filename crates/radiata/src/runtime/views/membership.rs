use super::{super::supervisor::Supervisor, connected_peers};
use crate::{
  MemberPage, MemberView, NodeId, PageCursor, PageSpec, Result,
  membership::{
    descriptor_namespace, observed_member, page::decode_stored_row, store as membership_store,
  },
  paging::{finish_page, scan_paged},
};

impl Supervisor {
  /// Schedules the local descriptor's lazy publication without awaiting
  /// it: the member read views stay
  /// pure reads, and the publication's storage IO (which awaited inline
  /// in this loop would park every control-plane operation behind a slow
  /// descriptor commit) runs in the single-flight task
  /// the kick schedules (at most one alive; none in steady state). The
  /// listener transition publishes synchronously in the listen effect,
  /// so a read that follows a bound listener observes the local node
  /// deterministically.
  fn kick_self_descriptor(&self) {
    if let Some(operations) = self.dependencies.operations.as_ref() {
      super::super::task_effects::kick_self_descriptor_publication(operations);
    }
  }

  /// One member's public observation from the signed descriptor store and
  /// the session table. The removal status comes from the same memoized
  /// departed set the member page annotates with, so the exact lookup and
  /// the page agree.
  pub(in crate::runtime) async fn member(&self, node: NodeId) -> Result<Option<MemberView>> {
    self.kick_self_descriptor();
    let connected = connected_peers(&self.dependencies.sessions)?.contains(&node);
    // The checkpoint can remove both records atomically. Never combine a
    // pre-collection descriptor with post-collection removal status.
    let snapshot = self.context()?.store().snapshot().await?;
    let Some(descriptor) = membership_store::read_descriptor_in(snapshot.as_ref(), &node).await?
    else {
      return Ok(None);
    };
    let departed = self.departed_exclusions(snapshot.as_ref()).await?;
    observed_member(&descriptor, connected, departed.contains(&node)).map(Some)
  }
  /// Pages the signed descriptors, annotating connectivity from the
  /// session table.
  pub(in crate::runtime) async fn page_members(&self, page: PageSpec) -> Result<MemberPage> {
    self.kick_self_descriptor();
    // Snapshot the connected set under the lock, then release it before
    // any await so the supervisor future stays `Send`.
    let connected = connected_peers(&self.dependencies.sessions)?;
    let namespace = descriptor_namespace()?;
    // The descriptor store retains departed members until collection.
    // Read the leave records once per page from the same snapshot.
    let snapshot = self.context()?.store().snapshot().await?;
    let departed = self.departed_exclusions(snapshot.as_ref()).await?;
    let paged = scan_paged(
      snapshot.as_ref(),
      &namespace,
      &[],
      page.cursor().map(PageCursor::as_bytes),
      page.limit(),
      |_key, bytes| {
        let descriptor = decode_stored_row(bytes)?;
        let node = descriptor.node();
        observed_member(
          &descriptor,
          connected.contains(node),
          departed.contains(node),
        )
        .map(Some)
      },
    )
    .await?;
    finish_page(paged, MemberPage::new)
  }
}

#[cfg(test)]
mod connectivity_tests {
  use std::sync::Arc;

  use crate::{
    ConnectivityStatus, PageSpec,
    runtime::supervisor::test_support::{
      insert_live_session, install_member, member_id, reference_and_config, supervisor_over,
    },
  };

  #[tokio::test]
  async fn member_connectivity_uses_live_sessions_then_descriptor_endpoints() {
    use crate::session::stream::{DialClass, retire};

    let (reference, config) = reference_and_config();
    let (supervisor, entropy, sessions) = supervisor_over(
      Arc::clone(&reference) as Arc<dyn crate::provider::StorageFactory>,
      config,
    )
    .await;
    for (seed, ports, disconnected) in [
      (7, &[9_443][..], ConnectivityStatus::Reachable),
      (8, &[][..], ConnectivityStatus::Unknown),
    ] {
      let peer = member_id(seed);
      install_member(&supervisor, &reference, seed, ports).await;
      insert_live_session(&sessions, peer.clone(), entropy.as_ref(), DialClass::Caller);
      for expected in [ConnectivityStatus::Connected, disconnected] {
        let view = supervisor.member(peer.clone()).await.unwrap().unwrap();
        let page = supervisor
          .page_members(PageSpec::first(8).unwrap())
          .await
          .unwrap();
        let paged = page
          .items()
          .iter()
          .find(|view| view.node_id() == &peer)
          .unwrap();
        assert_eq!(paged, &view);
        assert_eq!(view.connectivity(), expected);
        // A retired entry can remain in the table until teardown.
        if expected == ConnectivityStatus::Connected {
          retire(&sessions.lock().unwrap()[&peer]);
        }
      }
    }
  }
}
