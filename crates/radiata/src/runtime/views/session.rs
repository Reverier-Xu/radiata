use super::{super::supervisor::Supervisor, connected_peers};
use crate::{
  Error, ListenerPage, ListenerView, PageCursor, PageSpec, Result, SessionFeatureView, SessionPage,
  SessionView, TopologyEdgeView, TopologyPage,
  paging::{finish_page, page_keys},
  time::now,
};

impl Supervisor {
  /// Pages the node's bound listeners in canonical id order.
  pub(in crate::runtime) async fn page_listeners(
    &mut self, page: PageSpec,
  ) -> Result<ListenerPage> {
    let entries = self
      .dependencies
      .listeners
      .lock()
      .map_err(|_| Error::poisoned("listener registry"))?
      .iter()
      .map(|(id, (endpoint, ..))| {
        (
          id.as_str().as_bytes().to_vec(),
          ListenerView::new(id.clone(), endpoint.clone()),
        )
      })
      .collect::<Vec<_>>();
    let paged = page_keys(
      entries,
      page.cursor().map(PageCursor::as_bytes),
      page.limit(),
    );
    finish_page(paged, ListenerPage::new)
  }
  /// Pages the live authenticated sessions in canonical peer order;
  /// selected features resolve their exact definition digests at query
  /// time.
  pub(in crate::runtime) async fn page_sessions(&mut self, page: PageSpec) -> Result<SessionPage> {
    let connected = connected_peers(&self.dependencies.sessions)?;
    let entries: Vec<(Vec<u8>, SessionView)> = {
      let sessions = self
        .dependencies
        .sessions
        .lock()
        .map_err(|_| Error::poisoned("session table"))?;
      sessions
        .iter()
        .filter(|(peer, _)| connected.contains(*peer))
        .map(|(peer, entry)| {
          let features = entry
            .meta
            .features
            .iter()
            .filter_map(|tag| {
              self
                .dependencies
                .extensions
                .feature_digest(tag)
                .map(|digest| SessionFeatureView::new(tag.clone(), digest))
            })
            .collect();
          (
            peer.as_str().as_bytes().to_vec(),
            SessionView::new(
              entry.meta.id.clone(),
              entry.meta.generation,
              peer.clone(),
              entry.meta.endpoint.clone(),
              features,
            ),
          )
        })
        .collect()
    };
    let paged = page_keys(
      entries,
      page.cursor().map(PageCursor::as_bytes),
      page.limit(),
    );
    finish_page(paged, SessionPage::new)
  }
  /// Pages the authenticated sessions as directed topology edges.
  pub(in crate::runtime) async fn page_topology(&mut self, page: PageSpec) -> Result<TopologyPage> {
    // Build the edge list entirely under the lock (no await inside), so the
    // guard drops before the future completes.
    let context_node = self.context()?.identity().node().clone();
    let paged = page_keys(
      self
        .dependencies
        .sessions
        .lock()
        .map_err(|_| Error::poisoned("session table"))?
        .iter()
        .map(|(peer, entry)| {
          (
            peer.as_str().as_bytes().to_vec(),
            TopologyEdgeView::new(
              context_node.clone(),
              peer.clone(),
              entry.alive(),
              entry.link_cost(),
              now(),
            ),
          )
        })
        .collect::<Vec<_>>(),
      page.cursor().map(PageCursor::as_bytes),
      page.limit(),
    );
    finish_page(paged, TopologyPage::new)
  }
}
