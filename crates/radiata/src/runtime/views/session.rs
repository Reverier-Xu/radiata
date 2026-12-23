use super::{super::supervisor::Supervisor, connected_peers};
use crate::{
  Error, ListenerPage, ListenerView, PageCursor, Result, SessionFeatureView, SessionPage,
  SessionView, TopologyEdgeView, TopologyPage,
  paging::{MAX_VIEW_PAGE_ITEMS, finish_page, page_keys},
  time::now,
};

impl Supervisor {
  /// Pages the node's bound listeners in canonical id order.
  pub(in crate::runtime) async fn page_listeners(
    &mut self, cursor: Option<PageCursor>, limit: usize,
  ) -> Result<ListenerPage> {
    let limit = limit.clamp(1, MAX_VIEW_PAGE_ITEMS);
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
      cursor.as_ref().map(|cursor| cursor.as_bytes()),
      limit,
    );
    finish_page(paged, ListenerPage::new)
  }
  /// Pages the live authenticated sessions in canonical peer order;
  /// selected features resolve their exact definition digests at query
  /// time.
  pub(in crate::runtime) async fn page_sessions(
    &mut self, cursor: Option<PageCursor>, limit: usize,
  ) -> Result<SessionPage> {
    let limit = limit.clamp(1, MAX_VIEW_PAGE_ITEMS);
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
      cursor.as_ref().map(|cursor| cursor.as_bytes()),
      limit,
    );
    finish_page(paged, SessionPage::new)
  }
  /// Pages the authenticated sessions as directed topology edges.
  pub(in crate::runtime) async fn page_topology(
    &mut self, cursor: Option<PageCursor>, limit: usize,
  ) -> Result<TopologyPage> {
    let limit = limit.clamp(1, MAX_VIEW_PAGE_ITEMS);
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
            TopologyEdgeView::new(context_node.clone(), peer.clone(), entry.alive(), now()),
          )
        })
        .collect::<Vec<_>>(),
      cursor.as_ref().map(|cursor| cursor.as_bytes()),
      limit,
    );
    finish_page(paged, TopologyPage::new)
  }
}
