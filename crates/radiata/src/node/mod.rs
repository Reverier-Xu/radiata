mod api;
mod builder;
mod event;
mod handle;
mod predicate;
mod revision;

use crate::identity::id::{Id, IdFamily, IdGenerator, Sealed};

pub struct NodeFamily;
impl Sealed for NodeFamily {}
impl IdFamily for NodeFamily {
  const GENERATOR: IdGenerator = IdGenerator::new("NodeId", "node", "node id");
}
pub type NodeId = Id<NodeFamily>;

pub use api::{
  Credentials, Listeners, Members, Resources, Routes, Sessions, Tasks, Topology, Triggers, Trust,
};
pub use builder::NodeBuilder;
pub(crate) use event::EventHub;
pub use event::{EventOptions, EventReceive, EventSubscription, TaggedEvent};
pub use handle::NodeHandle;
pub use predicate::SubscriptionPredicate;
pub use revision::MemberRevision;
pub(crate) use revision::MemberRevisionSignal;
