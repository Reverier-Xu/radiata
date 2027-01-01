use super::{super::supervisor::Supervisor, member_projection};
use crate::{
  MemberPage, MemberView, NodeId, PageCursor, PageSpec, Result,
  membership::{descriptor_namespace, page::decode_stored_row, store as membership_store},
  paging::{finish_page, scan_paged},
};

impl Supervisor {
  /// Kick (never await) single-flight publication. Listener changes publish
  /// synchronously; a first read on a listenerless node can precede its row.
  async fn member_snapshot(&self) -> Result<Box<dyn crate::provider::StoreSnapshot>> {
    if let Some(operations) = self.dependencies.operations.as_ref() {
      super::super::task_effects::kick_self_descriptor_publication(operations);
    }
    self.context()?.store().snapshot().await
  }

  async fn observed_members(
    &self, snapshot: Box<dyn crate::provider::StoreSnapshot>,
  ) -> Result<crate::membership::MemberProjection> {
    member_projection(
      snapshot,
      self.packet.local(),
      &self.dependencies.sessions,
      &self.dependencies.extensions,
      &self.exclusion_cache,
    )
    .await
  }

  pub(in crate::runtime) async fn member(&self, node: NodeId) -> Result<Option<MemberView>> {
    let snapshot = self.member_snapshot().await?;
    let Some(descriptor) = membership_store::read_descriptor_in(snapshot.as_ref(), &node).await?
    else {
      return Ok(None);
    };
    self.observed_members(snapshot).await?.project(&descriptor)
  }

  pub(in crate::runtime) async fn page_members(&self, page: PageSpec) -> Result<MemberPage> {
    let projection = self.observed_members(self.member_snapshot().await?).await?;
    let paged = scan_paged(
      projection.snapshot.as_ref(),
      &descriptor_namespace()?,
      &[],
      page.cursor().map(PageCursor::as_bytes),
      page.limit(),
      |_key, bytes| projection.project(&decode_stored_row(bytes)?),
    )
    .await?;
    finish_page(paged, MemberPage::new)
  }
}

#[cfg(test)]
mod reachability_tests {
  use std::sync::Arc;

  use crate::{
    MemberStatus, PageSpec,
    runtime::supervisor::test_support::{
      insert_live_session, install_member, member_id, reference_and_config, supervisor_over,
    },
  };

  #[tokio::test]
  async fn a_retired_session_is_not_a_path_even_with_advertised_endpoints() {
    use crate::session::stream::{DialClass, retire};

    let (reference, config) = reference_and_config();
    let (supervisor, entropy, sessions) = supervisor_over(
      Arc::clone(&reference) as Arc<dyn crate::provider::StorageFactory>,
      config,
    )
    .await;
    for (seed, ports) in [(7, &[9_443][..]), (8, &[][..])] {
      let peer = member_id(seed);
      install_member(&supervisor, &reference, seed, ports).await;
      insert_live_session(&sessions, peer.clone(), entropy.as_ref(), DialClass::Caller);
      let mut digest = None;
      for expected in [MemberStatus::Reachable, MemberStatus::Unreachable] {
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
        assert_eq!(view.status(), expected);
        assert_eq!(view.endpoints().len(), ports.len());
        assert_eq!(
          digest.get_or_insert_with(|| view.digest().clone()),
          view.digest()
        );
        // A retired entry can remain in the table until teardown.
        if expected == MemberStatus::Reachable {
          retire(&sessions.lock().unwrap()[&peer]);
        }
      }
    }
  }
}
