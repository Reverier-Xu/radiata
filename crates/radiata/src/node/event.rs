use std::{
  any::{Any, TypeId},
  collections::{BTreeMap, HashMap},
  mem,
  panic::{AssertUnwindSafe, catch_unwind},
  pin::Pin,
  sync::{Arc, Mutex, MutexGuard, Weak},
  task::{Context, Poll},
};

use tokio::sync::broadcast;

use crate::{BoxFuture, Error, Event, EventTag, Result, SubscriptionPredicate};

/// One caller-published event on the node's tag-keyed channel: the
/// [`EventTag`] key it was published under and its opaque payload bytes.
/// The core never inspects the payload; the tag is the publish/subscribe
/// key and travels with every delivered item.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TaggedEvent {
  tag: EventTag,
  payload: Arc<[u8]>,
}

impl TaggedEvent {
  /// The tag the event was published under.
  pub const fn tag(&self) -> &EventTag {
    &self.tag
  }

  /// The publisher's opaque payload bytes.
  pub const fn payload(&self) -> &Arc<[u8]> {
    &self.payload
  }

  pub(crate) const fn new(tag: EventTag, payload: Arc<[u8]>) -> Self {
    Self { tag, payload }
  }
}

impl crate::operation::private::Sealed for TaggedEvent {}

impl crate::operation::Event for TaggedEvent {}

const DEFAULT_EVENT_CAPACITY: usize = 256;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EventOptions {
  capacity: usize,
  /// The optional subscription predicate. Only a
  /// [`crate::ResourceChanged`] subscription accepts one: the handle
  /// validates that at `watch` time, so a predicate attached to any
  /// other event type (or to the tag-keyed channel) fails closed.
  predicate: Option<SubscriptionPredicate>,
}

impl EventOptions {
  pub fn new() -> Self {
    Self::default()
  }

  pub fn capacity(mut self, value: usize) -> Result<Self> {
    validate_capacity(value)?;
    self.capacity = value;
    Ok(self)
  }

  /// Attaches a [`crate::SubscriptionPredicate`]: the event hub
  /// evaluates it emit-side, at the publication site where the
  /// committed record's labels are already in hand, and a
  /// non-matching event is never delivered to this subscriber. Absent
  /// predicate: every event is delivered.
  pub fn predicate(mut self, predicate: SubscriptionPredicate) -> Self {
    self.predicate = Some(predicate);
    self
  }

  /// The attached predicate, when one is set (the handle's fail-closed
  /// validation reads this).
  pub(crate) const fn predicate_ref(&self) -> Option<&SubscriptionPredicate> {
    self.predicate.as_ref()
  }
}

impl Default for EventOptions {
  fn default() -> Self {
    Self {
      capacity: DEFAULT_EVENT_CAPACITY,
      predicate: None,
    }
  }
}

pub struct EventSubscription<E: Event> {
  state: SubscriptionState<E>,
  _tagged: Option<Box<TaggedRegistration>>,
}

enum SubscriptionState<E: Event> {
  Idle(broadcast::Receiver<E>),
  InFlight(PendingReceive<E>, ReceiveOwner),
  Terminated,
}

/// Only the last poll registered a waker. A `recv` still pending when
/// `try_recv` gains exclusive access was cancelled; a stream poll was not.
enum ReceiveOwner {
  Recv,
  Stream,
}

type RawReceive<E> = Result<E, broadcast::error::RecvError>;

/// One parked receive future and the receiver it hands back on
/// resolution.
type PendingReceive<E> = BoxFuture<'static, (RawReceive<E>, broadcast::Receiver<E>)>;

/// Maps one raw broadcast receive to the contract item plus the terminal
/// flag: `Closed` is terminal (yielded once, then the stream ends).
fn map_receive<E: Event>(raw: RawReceive<E>) -> (EventReceive<E>, bool) {
  match raw {
    Ok(event) => (EventReceive::Item(event), false),
    Err(broadcast::error::RecvError::Lagged(missed)) => (EventReceive::Lagged { missed }, false),
    Err(broadcast::error::RecvError::Closed) => (EventReceive::Closed, true),
  }
}

impl<E: Event> EventSubscription<E> {
  fn poll_receive(
    &mut self, cx: &mut Context<'_>, owner: ReceiveOwner,
  ) -> Poll<Option<EventReceive<E>>> {
    let mut pending: PendingReceive<E> =
      match mem::replace(&mut self.state, SubscriptionState::Terminated) {
        SubscriptionState::Terminated => return Poll::Ready(None),
        SubscriptionState::Idle(mut receiver) => {
          Box::pin(async move { (receiver.recv().await, receiver) })
        }
        SubscriptionState::InFlight(pending, _) => pending,
      };
    match pending.as_mut().poll(cx) {
      Poll::Pending => {
        self.state = SubscriptionState::InFlight(pending, owner);
        Poll::Pending
      }
      Poll::Ready((raw, receiver)) => {
        let (item, terminated) = map_receive(raw);
        if !terminated {
          self.state = SubscriptionState::Idle(receiver);
        }
        Poll::Ready(Some(item))
      }
    }
  }

  pub async fn recv(&mut self) -> Result<EventReceive<E>> {
    // Borrow an idle receiver directly: cancelling the wait unregisters
    // its waker and leaves the channel position available to `try_recv`.
    if let SubscriptionState::Idle(receiver) = &mut self.state {
      let (item, terminated) = map_receive(receiver.recv().await);
      if terminated {
        self.state = SubscriptionState::Terminated;
      }
      return Ok(item);
    }
    // Resume a receive already parked by the stream view.
    Ok(
      std::future::poll_fn(|cx| self.poll_receive(cx, ReceiveOwner::Recv))
        .await
        .unwrap_or(EventReceive::Closed),
    )
  }

  /// The non-blocking receive. `Empty` is poll-level pending: while a
  /// `Stream` poll owns the channel position, this reports `Empty` and
  /// leaves the parked receive (and the waker it registered) untouched,
  /// so the stream's owner still wakes on the next event.
  pub fn try_recv(&mut self) -> Result<EventReceive<E>> {
    match &mut self.state {
      SubscriptionState::Terminated => Ok(EventReceive::Closed),
      SubscriptionState::Idle(receiver) => match receiver.try_recv() {
        Ok(event) => Ok(EventReceive::Item(event)),
        Err(broadcast::error::TryRecvError::Empty) => Ok(EventReceive::Empty),
        Err(broadcast::error::TryRecvError::Lagged(missed)) => Ok(EventReceive::Lagged { missed }),
        Err(broadcast::error::TryRecvError::Closed) => {
          self.state = SubscriptionState::Terminated;
          Ok(EventReceive::Closed)
        }
      },
      SubscriptionState::InFlight(_, ReceiveOwner::Stream) => Ok(EventReceive::Empty),
      SubscriptionState::InFlight(_, ReceiveOwner::Recv) => {
        use futures_util::FutureExt;

        self
          .recv()
          .now_or_never()
          .unwrap_or(Ok(EventReceive::Empty))
      }
    }
  }
}

#[non_exhaustive]
pub enum EventReceive<E> {
  Item(E),
  Empty,
  Lagged { missed: u64 },
  Closed,
}

/// The additive standard-stream view: the same items `recv` yields,
/// in the same order. Lag stays explicit as `EventReceive::Lagged`; the
/// terminal `EventReceive::Closed` item is yielded once, then the stream
/// ends. `try_recv`'s `Empty` is poll-level pending and never appears as
/// an item.
impl<E: Event> futures_core::Stream for EventSubscription<E> {
  type Item = EventReceive<E>;

  fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
    self.poll_receive(cx, ReceiveOwner::Stream)
  }
}

/// One typed subscriber's channel: the bounded broadcast sender plus
/// the optional subscription predicate the emit path evaluates per
/// subscriber, so filtering never costs the emitter an extra pass and a
/// non-matching event is never delivered to this subscriber.
#[derive(Debug)]
struct TypedSender<E: Event> {
  sender: broadcast::Sender<E>,
  predicate: Option<SubscriptionPredicate>,
}

type TaggedSubscribers = Mutex<BTreeMap<EventTag, Vec<Arc<TypedSender<TaggedEvent>>>>>;

/// A tag may never be visited again. Unregister on drop, without keeping
/// the hub or its senders alive after shutdown.
struct TaggedRegistration {
  subscribers: Weak<TaggedSubscribers>,
  tag: EventTag,
  sender: Weak<TypedSender<TaggedEvent>>,
}

impl Drop for TaggedRegistration {
  fn drop(&mut self) {
    let (Some(subscribers), Some(sender)) = (self.subscribers.upgrade(), self.sender.upgrade())
    else {
      return;
    };
    let mut subscribers = EventHub::lock(&subscribers);
    if let Some(entries) = subscribers.get_mut(&self.tag) {
      entries.retain(|entry| !Arc::ptr_eq(entry, &sender));
      if entries.is_empty() {
        subscribers.remove(&self.tag);
      }
    }
  }
}

/// The runtime event hub: one typed subscriber set per event type, plus
/// one subscriber set per tag on the caller-facing tag-keyed channel.
/// Events are transient: an emission with no live subscriber is
/// dropped, a lagging subscriber observes `Lagged` and must re-read
/// through the paged queries, and nothing is retained for replay after
/// restart.
///
/// The hub holds each subscription's sender strongly so the channel stays
/// open for the subscriber's receiver. Typed senders are pruned on the
/// next emission or subscription; tagged subscriptions unregister on drop.
#[derive(Debug, Default)]
pub(crate) struct EventHub {
  subscribers: Mutex<HashMap<TypeId, Vec<Box<dyn Any + Send + Sync>>>>,
  tagged: Arc<TaggedSubscribers>,
  // Each active delivery holds a receiver while it can still own senders.
  deliveries: tokio::sync::watch::Sender<()>,
}

impl EventHub {
  pub(crate) fn new() -> Self {
    Self::default()
  }

  /// After registration has stopped and the runtime has finished emitting,
  /// release the senders independently of any remaining owners of the hub.
  /// Dropping the last sender wakes user code just like `deliver` does.
  pub(crate) async fn close(&self) {
    self.release_senders();
    self.deliveries.closed().await;
  }

  // Runtime loss cannot await deliveries, but must still close the registry.
  pub(crate) fn release_senders(&self) {
    fn release<T>(sender: T) {
      if catch_unwind(AssertUnwindSafe(|| drop(sender))).is_err() {
        tracing::warn!("event subscriber panicked on close");
      }
    }

    let typed = mem::take(&mut *Self::lock(&self.subscribers));
    let tagged = mem::take(&mut *Self::lock(&self.tagged));
    typed.into_values().flatten().for_each(release);
    tagged.into_values().flatten().for_each(release);
  }

  /// Locks a subscriber map, recovering from a poisoned lock: the maps
  /// hold only plain subscriber vectors, so a panicking emitter cannot
  /// leave them inconsistent.
  fn lock<M>(mutex: &Mutex<M>) -> MutexGuard<'_, M> {
    mutex
      .lock()
      .unwrap_or_else(|poisoned| poisoned.into_inner())
  }

  /// Subscribes with an independent bounded channel per subscription, so
  /// one slow subscriber's lag never backpressures emitters or other
  /// subscribers. The options' predicate, when present, rides the
  /// subscription and filters its deliveries at emit time.
  pub(crate) fn subscribe<E: Event>(&self, options: EventOptions) -> EventSubscription<E> {
    let (sender, receiver) = broadcast::channel(options.capacity);
    let mut subscribers = Self::lock(&self.subscribers);
    let entries = subscribers.entry(TypeId::of::<E>()).or_default();
    Self::prune::<E>(entries);
    entries.push(Box::new(Arc::new(TypedSender {
      sender,
      predicate: options.predicate,
    })));
    EventSubscription {
      state: SubscriptionState::Idle(receiver),
      _tagged: None,
    }
  }

  /// Emits one event to every live subscriber of its type; a subscriber
  /// whose channel is full lags, so the emitter never blocks, and a
  /// subscriber whose predicate does not admit the event is not
  /// delivered it at all (evaluated here, at the publication site, with
  /// zero extra I/O).
  pub(crate) fn emit<E: Event>(&self, event: E) {
    let mut subscribers = Self::lock(&self.subscribers);
    let Some(entries) = subscribers.get_mut(&TypeId::of::<E>()) else {
      return;
    };
    let _delivery = self.deliveries.subscribe();
    let recipients = Self::recipients::<E>(entries);
    drop(subscribers);
    Self::deliver(recipients, event);
  }

  fn recipients<E: Event>(
    entries: &mut Vec<Box<dyn Any + Send + Sync>>,
  ) -> Vec<Arc<TypedSender<E>>> {
    Self::prune::<E>(entries);
    entries
      .iter()
      .filter_map(|entry| entry.downcast_ref::<Arc<TypedSender<E>>>().cloned())
      .collect()
  }

  /// Sending wakes user futures synchronously. Never hold the subscriber
  /// map across that boundary or let one waker unwind the publishing task.
  fn deliver<E: Event>(recipients: Vec<Arc<TypedSender<E>>>, event: E) {
    for subscriber in recipients {
      if subscriber
        .predicate
        .as_ref()
        .is_none_or(|predicate| predicate.admits_event(&event))
      {
        let item = event.clone();
        if catch_unwind(AssertUnwindSafe(|| subscriber.sender.send(item))).is_err() {
          tracing::warn!(
            event = std::any::type_name::<E>(),
            "event subscriber panicked on wake"
          );
        }
      }
    }
  }

  /// Drops senders whose subscribers have all gone away.
  fn prune<E: Event>(entries: &mut Vec<Box<dyn Any + Send + Sync>>) {
    entries.retain(|entry| {
      entry
        .downcast_ref::<Arc<TypedSender<E>>>()
        .is_some_and(|subscriber| subscriber.sender.receiver_count() > 0)
    });
  }

  /// Publishes one caller event to every live subscriber of its tag: the
  /// same bounded broadcast plumbing as the typed channel, with the
  /// [`EventTag`] as the key and the payload as opaque bytes. A publish
  /// with no live subscriber is dropped; a subscriber whose channel is
  /// full lags, so the publisher never blocks.
  pub(crate) fn prepare_publication(
    &self, tag: EventTag, payload: Arc<[u8]>,
  ) -> impl FnOnce() + use<> {
    let delivery = self.deliveries.subscribe();
    let recipients = Self::lock(&self.tagged)
      .get(&tag)
      .cloned()
      .unwrap_or_default();
    move || {
      Self::deliver(recipients, TaggedEvent::new(tag, payload));
      drop(delivery);
    }
  }

  /// Subscribes to one tag's channel with an independent bounded channel
  /// per subscription, so one slow subscriber's lag never backpressures
  /// publishers or other subscribers.
  pub(crate) fn subscribe_tagged(
    &self, tag: EventTag, options: EventOptions,
  ) -> EventSubscription<TaggedEvent> {
    let (sender, receiver) = broadcast::channel(options.capacity);
    let sender = Arc::new(TypedSender {
      sender,
      predicate: None,
    });
    let registration = TaggedRegistration {
      subscribers: Arc::downgrade(&self.tagged),
      tag: tag.clone(),
      sender: Arc::downgrade(&sender),
    };
    Self::lock(&self.tagged)
      .entry(tag)
      .or_default()
      .push(sender);
    EventSubscription {
      state: SubscriptionState::Idle(receiver),
      _tagged: Some(Box::new(registration)),
    }
  }
}

fn validate_capacity(value: usize) -> Result<()> {
  if value == 0 {
    return Err(Error::invalid_input("event subscription capacity"));
  }
  let represented = value
    .checked_next_power_of_two()
    .ok_or_else(|| Error::invalid_input("event subscription capacity"))?;
  let mut allocation_probe = Vec::<u8>::new();
  allocation_probe
    .try_reserve_exact(represented)
    .map_err(|_| Error::resource_exhausted("event subscription capacity"))?;
  Ok(())
}

#[cfg(test)]
fn event_channel<E: Event>(options: EventOptions) -> (broadcast::Sender<E>, EventSubscription<E>) {
  let (sender, receiver) = broadcast::channel(options.capacity);
  (
    sender,
    EventSubscription {
      state: SubscriptionState::Idle(receiver),
      _tagged: None,
    },
  )
}

#[cfg(test)]
mod tests {
  use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
  };

  use super::{EventHub, event_channel};
  use crate::{ErrorKind, Event, EventOptions, EventReceive, EventTag, operation::private};

  #[derive(Clone, Debug, Eq, PartialEq)]
  struct TestEvent(u8);

  impl private::Sealed for TestEvent {}
  impl Event for TestEvent {}

  #[test]
  fn lifecycle_event_capacity_accepts_values_without_a_fixed_maximum() {
    EventOptions::new().capacity(1_025).unwrap();
    EventOptions::new().capacity(4_097).unwrap();
    assert_eq!(
      EventOptions::new().capacity(0).unwrap_err().kind(),
      ErrorKind::InvalidInput,
    );
    assert_eq!(
      EventOptions::new().capacity(usize::MAX).unwrap_err().kind(),
      ErrorKind::InvalidInput,
    );
    assert_eq!(
      EventOptions::new()
        .capacity(isize::MAX as usize)
        .unwrap_err()
        .kind(),
      ErrorKind::ResourceExhausted,
    );
  }

  #[tokio::test]
  async fn lifecycle_event_subscription_reports_empty_lagged_and_closed() {
    let options = EventOptions::new().capacity(2).unwrap();
    let (sender, mut subscription) = event_channel::<TestEvent>(options);

    assert!(matches!(
      subscription.try_recv().unwrap(),
      EventReceive::Empty
    ));
    sender.send(TestEvent(1)).unwrap();
    sender.send(TestEvent(2)).unwrap();
    sender.send(TestEvent(3)).unwrap();

    assert!(matches!(
      subscription.try_recv().unwrap(),
      EventReceive::Lagged { missed: 1 }
    ));
    assert!(matches!(
      subscription.recv().await.unwrap(),
      EventReceive::Item(TestEvent(2))
    ));
    assert!(matches!(
      subscription.recv().await.unwrap(),
      EventReceive::Item(TestEvent(3))
    ));

    drop(sender);
    assert!(matches!(
      subscription.recv().await.unwrap(),
      EventReceive::Closed
    ));
  }

  #[tokio::test]
  async fn event_subscription_recv_survives_cancellation() {
    use futures_util::FutureExt;

    let (sender, mut subscription) = event_channel::<TestEvent>(EventOptions::new());
    assert!(subscription.recv().now_or_never().is_none());
    assert!(matches!(
      subscription.try_recv().unwrap(),
      EventReceive::Empty
    ));
    sender.send(TestEvent(7)).unwrap();
    assert!(matches!(
      subscription.try_recv().unwrap(),
      EventReceive::Item(TestEvent(7))
    ));

    assert!(subscription.recv().now_or_never().is_none());
    sender.send(TestEvent(9)).unwrap();
    assert!(matches!(
      subscription.recv().await.unwrap(),
      EventReceive::Item(TestEvent(9))
    ));

    assert!(subscription.recv().now_or_never().is_none());
    drop(sender);
    assert!(matches!(
      subscription.try_recv().unwrap(),
      EventReceive::Closed
    ));
  }

  #[tokio::test]
  async fn try_recv_after_cancelling_a_recv_that_resumed_a_stream_poll() {
    use futures_util::{FutureExt, StreamExt};

    let options = EventOptions::new().capacity(1).unwrap();
    let (sender, mut subscription) = event_channel::<TestEvent>(options);
    assert!(subscription.next().now_or_never().is_none());
    assert!(subscription.recv().now_or_never().is_none());
    assert!(matches!(
      subscription.try_recv().unwrap(),
      EventReceive::Empty
    ));
    sender.send(TestEvent(1)).unwrap();
    sender.send(TestEvent(2)).unwrap();
    assert!(matches!(
      subscription.try_recv().unwrap(),
      EventReceive::Lagged { missed: 1 }
    ));
    assert!(matches!(
      subscription.next().await,
      Some(EventReceive::Item(TestEvent(2)))
    ));
  }

  /// The additive `Stream` view yields exactly the items
  /// `recv`/`try_recv` report, keeps lag explicit, and terminates after
  /// one `Closed` item.
  #[tokio::test]
  async fn event_subscription_stream_matches_recv_parity() {
    use futures_util::StreamExt;

    let options = EventOptions::new().capacity(2).unwrap();
    let (sender, subscription) = event_channel::<TestEvent>(options);
    tokio::pin!(subscription);

    // Pending is poll-level, never an Empty item.
    futures_util::future::poll_fn(|cx| {
      assert!(futures_core::Stream::poll_next(subscription.as_mut(), cx).is_pending());
      std::task::Poll::Ready(())
    })
    .await;

    sender.send(TestEvent(1)).unwrap();
    sender.send(TestEvent(2)).unwrap();
    sender.send(TestEvent(3)).unwrap();

    assert!(matches!(
      subscription.as_mut().next().await,
      Some(EventReceive::Lagged { missed: 1 })
    ));
    assert!(matches!(
      subscription.as_mut().next().await,
      Some(EventReceive::Item(TestEvent(2)))
    ));
    assert!(matches!(
      subscription.as_mut().next().await,
      Some(EventReceive::Item(TestEvent(3)))
    ));

    drop(sender);
    assert!(matches!(
      subscription.as_mut().next().await,
      Some(EventReceive::Closed)
    ));
    assert!(subscription.as_mut().next().await.is_none());
    assert!(subscription.as_mut().next().await.is_none());
  }

  /// A waker that only records whether it was woken.
  struct RecordingWaker(AtomicBool);

  impl futures_util::task::ArcWake for RecordingWaker {
    fn wake_by_ref(arc_self: &Arc<Self>) {
      arc_self.0.store(true, Ordering::SeqCst);
    }
  }

  #[tokio::test]
  async fn closing_the_hub_waits_for_an_accepted_tagged_publication() {
    struct Pause(
      tokio::sync::Notify,
      std::sync::Mutex<std::sync::mpsc::Receiver<()>>,
    );
    impl futures_util::task::ArcWake for Pause {
      fn wake_by_ref(wake: &Arc<Self>) {
        wake.0.notify_one();
        let _ = wake.1.lock().unwrap().recv();
      }
    }
    let hub = Arc::new(EventHub::new());
    let tag = EventTag::parse("example.com/events/in-flight").unwrap();
    let mut first = hub.subscribe_tagged(tag.clone(), EventOptions::new());
    let mut second = hub.subscribe_tagged(tag.clone(), EventOptions::new());
    let (release, gate) = std::sync::mpsc::channel();
    let pause = Arc::new(Pause(
      tokio::sync::Notify::new(),
      std::sync::Mutex::new(gate),
    ));
    let waker = futures_util::task::waker(pause.clone());
    let mut parked = std::pin::pin!(first.recv());
    assert!(
      parked
        .as_mut()
        .poll(&mut std::task::Context::from_waker(&waker))
        .is_pending()
    );
    let publish = hub.prepare_publication(tag, Arc::from([1]));
    // Stop between admission and the first send, then again while a
    // synchronous subscriber wake is holding up delivery to the second.
    let mut closing = std::pin::pin!(hub.close());
    assert!(futures_util::poll!(&mut closing).is_pending());
    let thread = std::thread::spawn(publish);
    pause.0.notified().await;
    let observed = futures_util::poll!(&mut closing);
    release.send(()).unwrap();
    thread.join().unwrap();
    assert!(
      observed.is_pending(),
      "shutdown overtook an admitted publication"
    );
    closing.await;
    assert!(matches!(second.try_recv().unwrap(), EventReceive::Item(_)));
    assert!(matches!(second.try_recv().unwrap(), EventReceive::Closed));
  }

  #[tokio::test]
  async fn closing_the_hub_wakes_parked_subscribers_even_if_one_waker_panics() {
    struct PanickingWaker;
    impl futures_util::task::ArcWake for PanickingWaker {
      fn wake_by_ref(_: &Arc<Self>) {
        panic!("subscriber wake failed");
      }
    }

    let hub = EventHub::new();
    let mut typed = hub.subscribe::<TestEvent>(EventOptions::new());
    let tag = EventTag::parse("example.com/events/close").unwrap();
    let mut tagged = hub.subscribe_tagged(tag, EventOptions::new());
    let panic_waker = futures_util::task::waker(Arc::new(PanickingWaker));
    let recorder = Arc::new(RecordingWaker(AtomicBool::new(false)));
    let waker = futures_util::task::waker(Arc::clone(&recorder));
    let mut first = std::pin::pin!(typed.recv());
    let mut second = std::pin::pin!(tagged.recv());
    assert!(
      first
        .as_mut()
        .poll(&mut std::task::Context::from_waker(&panic_waker))
        .is_pending()
    );
    assert!(
      second
        .as_mut()
        .poll(&mut std::task::Context::from_waker(&waker))
        .is_pending()
    );

    hub.close().await;
    assert!(recorder.0.load(Ordering::SeqCst));
  }

  /// `try_recv` must leave the waker a pending stream poll registered in
  /// place: polling the parked future with its own waker would replace it
  /// and the stream's owner would never be woken again.
  #[tokio::test]
  async fn try_recv_leaves_the_stream_poll_waker_registered() {
    let (sender, subscription) = event_channel::<TestEvent>(EventOptions::new());
    tokio::pin!(subscription);
    let recorder = Arc::new(RecordingWaker(AtomicBool::new(false)));
    let waker = futures_util::task::waker(Arc::clone(&recorder));
    let mut context = std::task::Context::from_waker(&waker);

    assert!(
      futures_core::Stream::poll_next(subscription.as_mut(), &mut context).is_pending(),
      "an empty subscription parked instead of yielding an item"
    );
    assert!(matches!(
      subscription.try_recv().unwrap(),
      EventReceive::Empty
    ));

    sender.send(TestEvent(1)).unwrap();
    assert!(
      recorder.0.load(Ordering::SeqCst),
      "try_recv replaced the waker the pending stream poll registered"
    );
    assert!(matches!(
      subscription.try_recv().unwrap(),
      EventReceive::Empty
    ));
    assert!(matches!(
      futures_core::Stream::poll_next(subscription.as_mut(), &mut context),
      std::task::Poll::Ready(Some(EventReceive::Item(TestEvent(1))))
    ));
  }

  /// The terminal state is idempotent across every receive shape: after
  /// the channel closes, `recv`, `try_recv`, and the stream each report
  /// the terminal.
  #[tokio::test]
  async fn a_closed_subscription_reports_the_terminal_from_every_receive_shape() {
    use futures_util::StreamExt;

    let (sender, mut subscription) = event_channel::<TestEvent>(EventOptions::new());
    drop(sender);
    assert!(matches!(
      subscription.recv().await.unwrap(),
      EventReceive::Closed
    ));
    assert!(matches!(
      subscription.recv().await.unwrap(),
      EventReceive::Closed
    ));
    assert!(matches!(
      subscription.try_recv().unwrap(),
      EventReceive::Closed
    ));
    assert!(subscription.next().await.is_none());
  }

  #[test]
  fn tagged_subscription_churn_reclaims_unpublished_tags_and_preserves_live_peers() {
    let hub = EventHub::new();
    let options = EventOptions::new().capacity(1).unwrap();
    let live = EventTag::parse("example.com/events/live").unwrap();
    let mut subscription = hub.subscribe_tagged(live.clone(), options.clone());
    for index in 0..256 {
      let tag = EventTag::parse(&format!("example.com/events/transient-{index}")).unwrap();
      drop(hub.subscribe_tagged(tag, options.clone()));
      drop(hub.subscribe_tagged(live.clone(), options.clone()));
    }
    {
      let subscribers = EventHub::lock(&hub.tagged);
      assert_eq!(subscribers.len(), 1);
      assert_eq!(subscribers[&live].len(), 1);
    }
    hub.prepare_publication(live.clone(), Arc::from([1_u8]))();
    assert!(matches!(
      subscription.try_recv().unwrap(),
      EventReceive::Item(_)
    ));
    drop(hub);
    assert!(matches!(
      subscription.try_recv().unwrap(),
      EventReceive::Closed
    ));
  }

  #[tokio::test]
  async fn a_fully_dropped_tag_subscription_is_pruned() {
    let hub = EventHub::new();
    let alpha = EventTag::parse("example.com/events/alpha").unwrap();
    drop(hub.subscribe_tagged(alpha.clone(), EventOptions::new()));
    assert!(EventHub::lock(&hub.tagged).is_empty());
    // The pruned map re-subscribes cleanly.
    let mut resubscribed = hub.subscribe_tagged(alpha.clone(), EventOptions::new());
    hub.prepare_publication(alpha.clone(), Arc::from([2_u8]))();
    assert!(matches!(
      resubscribed.recv().await.unwrap(),
      EventReceive::Item(_)
    ));
  }

  fn change(name_text: &str, owner: &str) -> crate::ResourceChanged {
    use crate::{LabelKey, LabelValue, ResourceLabels, ResourceName, ResourceUri};
    let view = crate::ResourceView::new(
      ResourceName::parse(name_text).unwrap(),
      ResourceLabels::new(
        LabelValue::parse("document").unwrap(),
        ResourceUri::parse("file:///hub").unwrap(),
      )
      .custom(
        LabelKey::parse("example.org/labels/owner").unwrap(),
        LabelValue::parse(owner).unwrap(),
      )
      .unwrap(),
      crate::ResourceVersion::from_parts(
        std::time::SystemTime::UNIX_EPOCH,
        crate::NodeId::parse("node-000000000000000000001").unwrap(),
        false,
        crate::Digest::from_bytes([1; 32]),
      ),
    );
    crate::ResourceChanged::new(view, crate::ResourceOrigin::Local)
  }

  /// The live-watch contract, at the hub: a subscriber carrying a
  /// predicate is evaluated emit-side and a non-matching event is never
  /// delivered to it, while an unfiltered subscriber of the same event
  /// type still receives everything. Matching events still reach the
  /// filtered subscriber with their labels attached.
  #[tokio::test]
  async fn a_predicate_filters_only_its_own_subscriber_at_emit() {
    use crate::SubscriptionPredicate;

    let hub = EventHub::new();
    let mut filtered = hub.subscribe::<crate::ResourceChanged>(
      EventOptions::new().predicate(SubscriptionPredicate::new().domain("example.net").unwrap()),
    );
    let mut unfiltered = hub.subscribe::<crate::ResourceChanged>(EventOptions::new());

    // A non-matching event reaches only the unfiltered subscriber.
    hub.emit(change("radiata.woooo.tech/resources/miss", "team-a"));
    assert!(matches!(
      unfiltered.recv().await.unwrap(),
      EventReceive::Item(_)
    ));
    assert!(matches!(filtered.try_recv().unwrap(), EventReceive::Empty));

    // A matching event reaches both, and carries the committed labels.
    hub.emit(change("example.net/resources/hit", "team-b"));
    let EventReceive::Item(hit) = filtered.recv().await.unwrap() else {
      panic!("the filtered subscriber must receive a matching event")
    };
    assert_eq!(hit.resource().domain(), "example.net");
    assert_eq!(
      hit
        .labels()
        .custom_labels()
        .get(&crate::LabelKey::parse("example.org/labels/owner").unwrap())
        .map(|value| value.as_str()),
      Some("team-b")
    );
    assert!(matches!(
      unfiltered.recv().await.unwrap(),
      EventReceive::Item(_)
    ));
  }
}
