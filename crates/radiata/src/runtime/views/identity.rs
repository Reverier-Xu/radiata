use super::super::supervisor::Supervisor;
use crate::{
  LocalNodeView, PageCursor, Result, TrustPage, TrustStatus, TrustedIdentityView,
  identity::{revocation::revoked_subject_key, trust::store::paged_trust},
  paging::{MAX_VIEW_PAGE_ITEMS, Paged, finish_page},
};

impl Supervisor {
  /// Pages the public trust observations: the exact
  /// NodeId-to-key bindings verified locally, deterministically ordered
  /// and bounded (keyset-paginated like every other view).
  pub(in crate::runtime) async fn page_trust(
    &mut self, cursor: Option<PageCursor>, limit: usize,
  ) -> Result<TrustPage> {
    let limit = limit.clamp(1, MAX_VIEW_PAGE_ITEMS);
    let context = self.context()?;
    let paged = paged_trust(
      context.store(),
      cursor.as_ref().map(|cursor| cursor.as_bytes()),
      limit,
    )
    .await?;
    let mut items = Vec::with_capacity(paged.items.len());
    for binding in &paged.items {
      // A locally revoked binding reports its exact status; the binding
      // itself is never erased (revoke is an authorization boundary, not
      // content erasure).
      let status = match revoked_subject_key(context.store(), binding.node()).await? {
        Some(revoked) if &revoked == binding.key() => TrustStatus::Revoked,
        _ => TrustStatus::Trusted,
      };
      items.push(TrustedIdentityView::new(
        binding.node().clone(),
        binding.key().clone(),
        status,
      ));
    }
    finish_page(
      Paged {
        items,
        next: paged.next,
      },
      TrustPage::new,
    )
  }
  pub(in crate::runtime) async fn local_node(&mut self) -> Result<LocalNodeView> {
    let context = self.context()?;
    Ok(LocalNodeView::new(
      context.identity().node().clone(),
      context.identity().public_key().clone(),
    ))
  }
}
