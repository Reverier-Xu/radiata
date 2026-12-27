use crate::{Error, PageCursor, Result, paging::MAX_VIEW_PAGE_ITEMS};

/// Generates one bounded page type over its item view: the same
/// nominal public type, docs, and accessor shape for every paged
/// surface (items slice, continuation cursor, constructor).
macro_rules! page_view {
  ($(#[$doc:meta])* $name:ident, $item:ty) => {
    $(#[$doc])*
    #[derive(Clone, Debug, Eq, PartialEq)]
    pub struct $name {
      items: Vec<$item>,
      next: Option<PageCursor>,
    }

    impl $name {
      pub fn items(&self) -> &[$item] {
        &self.items
      }

      pub fn next(&self) -> Option<&PageCursor> {
        self.next.as_ref()
      }

      pub(crate) fn new(items: Vec<$item>, next: Option<PageCursor>) -> Self {
        Self { items, next }
      }
    }
  };
}

pub(crate) use page_view;

/// One paged query spec: a bounded first page or a continuation after a
/// cursor.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PageSpec {
  cursor: Option<PageCursor>,
  limit: usize,
}

impl PageSpec {
  /// The first page of a paged view, holding at most `limit` items. A
  /// zero `limit` is refused as [`crate::ErrorKind::InvalidInput`]; a
  /// `limit` above the shared page maximum (64) is clamped to it, and the
  /// returned page carries a continuation cursor when more items follow.
  pub fn first(limit: usize) -> Result<Self> {
    Self::build(None, limit)
  }

  /// The page after `cursor`, with the same `limit` contract as
  /// [`Self::first`].
  pub fn after(cursor: PageCursor, limit: usize) -> Result<Self> {
    Self::build(Some(cursor), limit)
  }

  /// The single limit check behind both constructors: a first page and a
  /// continuation differ only in their cursor.
  fn build(cursor: Option<PageCursor>, limit: usize) -> Result<Self> {
    if limit == 0 {
      return Err(Error::invalid_input("page limit"));
    }
    Ok(Self {
      cursor,
      limit: limit.min(MAX_VIEW_PAGE_ITEMS),
    })
  }

  pub(crate) const fn cursor(&self) -> Option<&PageCursor> {
    self.cursor.as_ref()
  }

  pub(crate) const fn limit(&self) -> usize {
    self.limit
  }
}
