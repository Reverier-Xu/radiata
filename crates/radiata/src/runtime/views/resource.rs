use super::super::supervisor::Supervisor;
use crate::{
  PageCursor, ResourceName, ResourcePage, ResourceView, ResourceWatch, ResourceWatchOptions,
  Result, Selector,
  resource::{RESERVED_TYPE_LABEL_KEY, select as resource_select, store as resource_store},
};

impl Supervisor {
  /// Pages the live resource winners matching one selector.
  pub(in crate::runtime) async fn select_resources(
    &mut self, selector: &Selector, cursor: Option<PageCursor>, limit: usize,
  ) -> Result<ResourcePage> {
    // The public read seam consults the family's declared visibility
    // before reading (fail-closed; see `resource::store::require_public_read`).
    resource_store::require_public_read()?;
    resource_select::select_page(self.context()?.store(), selector, cursor.as_ref(), limit).await
  }
  /// Pages every live resource winner in canonical name order:
  /// the reserved type label is always present, so its existence selector
  /// is exactly the unfiltered catalog.
  pub(in crate::runtime) async fn page_resources(
    &mut self, cursor: Option<PageCursor>, limit: usize,
  ) -> Result<ResourcePage> {
    let all = Selector::parse(RESERVED_TYPE_LABEL_KEY)?;
    self.select_resources(&all, cursor, limit).await
  }
  /// Reads the live winner of one named resource; a removed or
  /// unknown name reads as absent.
  pub(in crate::runtime) async fn get_resource(
    &mut self, name: &ResourceName,
  ) -> Result<Option<ResourceView>> {
    // The public read seam consults the family's declared visibility
    // before reading (fail-closed; see `resource::store::require_public_read`).
    resource_store::require_public_read()?;
    let record = resource_store::read_record(self.context()?.store(), name).await?;
    Ok(match record {
      Some(record) if !record.removed() => Some(resource_select::resource_view(&record)),
      _ => None,
    })
  }
  /// Creates one watch over the durable resource change feed from the
  /// caller's options: a resume version and an optional subscription
  /// predicate pushed down into the replay. The watch holds the
  /// store, so it reads the persisted feed and survives a restart.
  pub(in crate::runtime) async fn watch_resources(
    &mut self, options: ResourceWatchOptions,
  ) -> Result<ResourceWatch> {
    ResourceWatch::subscribe(self.context()?.store_handle(), options).await
  }
}
