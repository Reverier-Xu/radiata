use super::super::supervisor::Supervisor;
use crate::{
  LocalNodeView, PageCursor, PageSpec, Result, TrustPage, identity::trust::store::paged_trust,
  paging::finish_page,
};

impl Supervisor {
  /// Pages the public trust observations: the exact
  /// NodeId-to-key bindings verified locally, deterministically ordered
  /// and bounded (keyset-paginated like every other view).
  pub(in crate::runtime) async fn page_trust(&self, page: PageSpec) -> Result<TrustPage> {
    let context = self.context()?;
    let snapshot = context.store().snapshot().await?;
    let paged = paged_trust(
      snapshot.as_ref(),
      page.cursor().map(PageCursor::as_bytes),
      page.limit(),
    )
    .await?;
    finish_page(paged, TrustPage::new)
  }
  pub(in crate::runtime) fn local_node(&self) -> Result<LocalNodeView> {
    let context = self.context()?;
    Ok(LocalNodeView::new(
      context.identity().node().clone(),
      context.identity().public_key().clone(),
    ))
  }
}
