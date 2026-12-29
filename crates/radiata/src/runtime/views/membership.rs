use super::{super::supervisor::Supervisor, connected_peers};
use crate::{
  MemberPage, MemberView, NodeId, PageCursor, PageSpec, Result,
  membership::{
    descriptor_namespace, member_connectivity, member_view, page::decode_stored_row,
    store as membership_store,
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
  pub(in crate::runtime) async fn member(&mut self, node: NodeId) -> Result<Option<MemberView>> {
    self.kick_self_descriptor();
    let connected = connected_peers(&self.dependencies.sessions)?.contains(&node);
    // The checkpoint can remove both records atomically. Never combine a
    // pre-collection descriptor with post-collection removal status.
    let snapshot = self.context()?.store().snapshot().await?;
    let Some(descriptor) = membership_store::read_descriptor_in(snapshot.as_ref(), &node).await?
    else {
      return Ok(None);
    };
    let status = self
      .departed_exclusions(snapshot.as_ref())
      .await?
      .status(&node);
    let connectivity = member_connectivity(connected);
    Ok(Some(
      member_view(&descriptor, connectivity)?.with_status(status),
    ))
  }
  /// Pages the signed descriptors, annotating connectivity from the
  /// session table.
  pub(in crate::runtime) async fn page_members(&mut self, page: PageSpec) -> Result<MemberPage> {
    self.kick_self_descriptor();
    // Snapshot the connected set under the lock, then release it before
    // any await so the supervisor future stays `Send`.
    let connected = connected_peers(&self.dependencies.sessions)?;
    let namespace = descriptor_namespace()?;
    // The removal state comes from the terminal-record stores, collected
    // once per page: the descriptor store deliberately retains left and
    // cleaned members as verification evidence, so the page annotates
    // their status.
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
        let status = departed.status(descriptor.node());
        let connectivity = member_connectivity(connected.contains(descriptor.node()));
        member_view(&descriptor, connectivity).map(|view| Some(view.with_status(status)))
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
      install_member, member_id, reference_and_config, supervisor_over,
    },
  };

  /// A session entry whose reader loop ended (`alive == false`, entry not
  /// yet removed) is not a connected peer: the exact member lookup and
  /// the member page report the same `Reachable` connectivity for it.
  #[tokio::test]
  async fn a_dead_session_entry_is_not_reported_connected() {
    let (reference, config) = reference_and_config();
    let (mut supervisor, entropy, sessions) = supervisor_over(
      Arc::clone(&reference) as Arc<dyn crate::provider::StorageFactory>,
      config,
    )
    .await;
    let peer = member_id(7);
    install_member(&supervisor, &reference, 7, &[9_443]).await;

    // The session's reader loop ended: the entry stays in the table until
    // its teardown removes it, but it no longer serves the connection.
    let entry = crate::session::stream::SessionEntry::synthetic_entry(
      entropy.as_ref(),
      crate::Endpoint::parse("wss://127.0.0.1:9").expect("test endpoint"),
      crate::session::stream::DialClass::Caller,
    )
    .expect("synthetic session entry");
    crate::session::stream::retire(&entry);
    assert!(!entry.alive(), "the fixture entry must be dead");
    sessions
      .lock()
      .expect("session table")
      .insert(peer.clone(), entry);

    let view = supervisor
      .member(peer.clone())
      .await
      .expect("member lookup")
      .expect("the installed member has a descriptor");
    assert_eq!(view.connectivity(), ConnectivityStatus::Reachable);

    let page = supervisor
      .page_members(PageSpec::first(8).expect("page spec"))
      .await
      .expect("member page");
    let paged = page
      .items()
      .iter()
      .find(|view| view.node_id() == &peer)
      .expect("the installed member is on the page");
    assert_eq!(paged.connectivity(), ConnectivityStatus::Reachable);
  }
}
