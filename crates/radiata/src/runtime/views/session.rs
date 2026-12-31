use super::super::supervisor::Supervisor;
use crate::{
  Error, ListenerPage, ListenerView, PageCursor, PageSpec, Result, SessionFeatureView, SessionPage,
  SessionView, TopologyEdgeView, TopologyPage,
  paging::{finish_page, id_range, page_keys},
  time::now,
};

impl Supervisor {
  /// Pages the node's bound listeners in canonical id order.
  pub(in crate::runtime) fn page_listeners(&self, page: PageSpec) -> Result<ListenerPage> {
    let listeners = self
      .dependencies
      .listeners
      .lock()
      .map_err(|_| Error::poisoned("listener registry"))?;
    let cursor = page.cursor().map(PageCursor::as_bytes);
    let entries =
      id_range(&listeners, cursor).map(|(id, (endpoint, _))| (id.as_str(), (id, endpoint)));
    let paged = page_keys(entries, cursor, page.limit(), |(id, endpoint)| {
      ListenerView::new(id.clone(), endpoint.clone())
    });
    finish_page(paged, ListenerPage::new)
  }

  /// Observe each session under the same lock as its liveness. Resolve
  /// feature digests only for the page being returned.
  pub(in crate::runtime) fn page_sessions(&self, page: PageSpec) -> Result<SessionPage> {
    let sessions = self
      .dependencies
      .sessions
      .lock()
      .map_err(|_| Error::poisoned("session table"))?;
    let cursor = page.cursor().map(PageCursor::as_bytes);
    let entries = id_range(&sessions, cursor)
      .filter(|(_, entry)| entry.alive())
      .map(|(peer, entry)| (peer.as_str(), (peer, &entry.meta)));
    let paged = page_keys(entries, cursor, page.limit(), |(peer, meta)| {
      let features = meta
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
      SessionView::new(
        meta.id.clone(),
        meta.generation,
        peer.clone(),
        meta.endpoint.clone(),
        features,
      )
    });
    finish_page(paged, SessionPage::new)
  }

  /// Pages the authenticated sessions as directed topology edges.
  pub(in crate::runtime) fn page_topology(&self, page: PageSpec) -> Result<TopologyPage> {
    let context = self.context()?;
    let local = context.identity().node();
    let sessions = self
      .dependencies
      .sessions
      .lock()
      .map_err(|_| Error::poisoned("session table"))?;
    let cursor = page.cursor().map(PageCursor::as_bytes);
    let entries = id_range(&sessions, cursor).map(|(peer, entry)| (peer.as_str(), (peer, entry)));
    let paged = page_keys(entries, cursor, page.limit(), |(peer, entry)| {
      TopologyEdgeView::new(
        local.clone(),
        peer.clone(),
        entry.alive(),
        entry.link_cost(),
        now(),
      )
    });
    finish_page(paged, TopologyPage::new)
  }
}
