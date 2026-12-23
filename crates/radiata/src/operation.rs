pub(crate) mod private {
  pub trait Sealed {}
}

#[allow(private_bounds)]
pub trait Event: private::Sealed + Clone + Send + Sync + 'static {}
