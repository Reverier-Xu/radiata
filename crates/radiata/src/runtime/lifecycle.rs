use tokio::sync::{mpsc, oneshot, watch};

use super::task_manager::TaskClient;
use crate::{
  ConnectionDegreeView, Error, ErrorKind, ListenerPage, MemberPage, MemberView, NodeId,
  ObservabilitySnapshot, PageCursor, PublicKey, RecoveryView, ResourceName, ResourcePage,
  ResourceView, ResourceWatch, ResourceWatchOptions, Result, RouteStatusView, Selector,
  SessionPage, TaskId, TaskPage, TaskView, TopologyPage, TrustPage,
  packet::{OutboundRequest, RouteHandle},
  paging::MAX_VIEW_PAGE_ITEMS,
  routing::RouteTable,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum NodeStatus {
  Starting,
  Running,
  ShuttingDown,
  Stopped,
  Failed,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum ShutdownReason {
  Explicit,
  ActiveLeave,
  Fatal(ErrorKind),
}

/// The local node's identity.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LocalNodeView {
  node_id: NodeId,
  public_key: PublicKey,
}

impl LocalNodeView {
  pub fn node_id(&self) -> &NodeId {
    &self.node_id
  }

  pub fn public_key(&self) -> &PublicKey {
    &self.public_key
  }

  pub(crate) const fn new(node_id: NodeId, public_key: PublicKey) -> Self {
    Self {
      node_id,
      public_key,
    }
  }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ShutdownOutcome {
  reason: ShutdownReason,
}

impl ShutdownOutcome {
  pub fn reason(&self) -> &ShutdownReason {
    &self.reason
  }

  pub(crate) const fn new(reason: ShutdownReason) -> Self {
    Self { reason }
  }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct LifecycleSnapshot {
  status: NodeStatus,
  reason: Option<ShutdownReason>,
}

impl LifecycleSnapshot {
  pub(crate) const fn starting() -> Self {
    Self {
      status: NodeStatus::Starting,
      reason: None,
    }
  }

  pub(crate) const fn running() -> Self {
    Self {
      status: NodeStatus::Running,
      reason: None,
    }
  }

  pub(crate) const fn shutting_down() -> Self {
    Self {
      status: NodeStatus::ShuttingDown,
      reason: None,
    }
  }

  pub(crate) const fn stopped(reason: ShutdownReason) -> Self {
    Self {
      status: NodeStatus::Stopped,
      reason: Some(reason),
    }
  }

  pub(crate) const fn failed() -> Self {
    Self {
      status: NodeStatus::Failed,
      reason: Some(ShutdownReason::Fatal(ErrorKind::Internal)),
    }
  }

  pub(crate) const fn status(self) -> NodeStatus {
    self.status
  }

  pub(crate) const fn reason(self) -> Option<ShutdownReason> {
    self.reason
  }
}

/// The leave plane's signal from the task manager (and, for the fatal
/// case, the leave effect itself) to the supervisor's control loop. A
/// successful leave starts the active-leave shutdown; a leave whose
/// network teardown failed after it began cannot leave the node running
/// (its listeners and sessions are already down), so it starts the fatal
/// shutdown with the failure's kind.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum LeaveSignal {
  /// The leave task published `Succeeded`.
  Complete,
  /// The leave failed after its teardown began.
  Fatal(ErrorKind),
}

pub(crate) enum Control {
  Shutdown {
    reply: oneshot::Sender<ShutdownOutcome>,
  },
  GetLocalNode {
    reply: oneshot::Sender<Result<LocalNodeView>>,
  },
  GetMember {
    node: NodeId,
    reply: oneshot::Sender<Result<Option<MemberView>>>,
  },
  GetRecovery {
    reply: oneshot::Sender<Result<RecoveryView>>,
  },
  GetConnectionDegree {
    reply: oneshot::Sender<Result<ConnectionDegreeView>>,
  },
  PageMembers {
    cursor: Option<PageCursor>,
    limit: usize,
    reply: oneshot::Sender<Result<MemberPage>>,
  },
  SelectResources {
    selector: Selector,
    cursor: Option<PageCursor>,
    limit: usize,
    reply: oneshot::Sender<Result<ResourcePage>>,
  },
  GetResource {
    name: ResourceName,
    reply: oneshot::Sender<Result<Option<ResourceView>>>,
  },
  PageResources {
    cursor: Option<PageCursor>,
    limit: usize,
    reply: oneshot::Sender<Result<ResourcePage>>,
  },
  WatchResources {
    options: ResourceWatchOptions,
    reply: oneshot::Sender<Result<ResourceWatch>>,
  },
  PageListeners {
    cursor: Option<PageCursor>,
    limit: usize,
    reply: oneshot::Sender<Result<ListenerPage>>,
  },
  PageSessions {
    cursor: Option<PageCursor>,
    limit: usize,
    reply: oneshot::Sender<Result<SessionPage>>,
  },
  PageTopology {
    cursor: Option<PageCursor>,
    limit: usize,
    reply: oneshot::Sender<Result<TopologyPage>>,
  },
  PageTrust {
    cursor: Option<PageCursor>,
    limit: usize,
    reply: oneshot::Sender<Result<TrustPage>>,
  },
  Observability {
    reply: oneshot::Sender<Result<ObservabilitySnapshot>>,
  },
}

#[derive(Clone)]
pub(crate) struct RuntimeClient {
  control: Option<mpsc::Sender<Control>>,
  state: watch::Receiver<LifecycleSnapshot>,
  routes: RouteTable,
  packet: mpsc::Sender<OutboundRequest>,
  /// The node's task-manager client, carried by every handle-creating
  /// client the way the control sender is: a live handle keeps the manager
  /// admitting, and a routing-only client deliberately holds none.
  tasks: Option<super::task_manager::TaskClient>,
}

impl RuntimeClient {
  pub(crate) fn new(
    control: mpsc::Sender<Control>, state: watch::Receiver<LifecycleSnapshot>, routes: RouteTable,
    packet: mpsc::Sender<OutboundRequest>, tasks: Option<super::task_manager::TaskClient>,
  ) -> Self {
    Self {
      control: Some(control),
      state,
      routes,
      packet,
      tasks,
    }
  }

  /// A routing-only client for the packet session context: it can route
  /// outbound packets but holds no node-command sender and no task client,
  /// so an admitted packet's reply capability never keeps the supervisor's
  /// command channel or the task manager open after the last `NodeHandle`
  /// drops.
  pub(crate) fn routing_only(packet: mpsc::Sender<OutboundRequest>, routes: RouteTable) -> Self {
    Self {
      control: None,
      state: watch::channel(LifecycleSnapshot::running()).1,
      routes,
      packet,
      tasks: None,
    }
  }

  /// An internal engine client: the task surface and lifecycle watch
  /// without the node-command sender, so a runtime-owned engine holding
  /// it (the trigger dispatch engine's reconciler contexts) never keeps
  /// the supervisor's command channel open after the last external
  /// `NodeHandle` drops, so the drop-detection contract stays with the
  /// caller's handles.
  pub(crate) fn internal_engine_client(
    state: watch::Receiver<LifecycleSnapshot>, routes: RouteTable,
    packet: mpsc::Sender<OutboundRequest>, tasks: TaskClient,
  ) -> Self {
    Self {
      control: None,
      state,
      routes,
      packet,
      tasks: Some(tasks),
    }
  }

  /// The task manager's client for one mutating verb. Both halves of the
  /// admission gate live here: mutation admits only while the node runs
  /// (exactly like [`crate::NodeHandle::watch`]), and only a node handle
  /// carries a task client (a routing-only client deliberately does not).
  pub(crate) fn admit(&self) -> Result<&super::task_manager::TaskClient> {
    if self.status() != NodeStatus::Running {
      return Err(Error::shutting_down("node operations"));
    }
    self
      .tasks
      .as_ref()
      .ok_or_else(|| Error::not_ready("node operations"))
  }

  /// The task manager's observation client: the `node.tasks()` accessor
  /// reads the shared table and submits custom kinds through it.
  pub(crate) fn task_client(&self) -> Result<&super::task_manager::TaskClient> {
    self
      .tasks
      .as_ref()
      .ok_or_else(|| Error::not_ready("node tasks"))
  }

  /// One task's current status, when live or inside the bounded terminal
  /// history. The read is local (no supervisor round trip) and refuses
  /// typed once the node stopped: the table's post-shutdown state is not
  /// part of the public contract.
  pub(crate) fn get_task(&self, id: TaskId) -> Result<Option<TaskView>> {
    self.require_running_tasks()?;
    Ok(self.task_client()?.observer.table.view(&id))
  }

  /// Tasks in admission ordinal order (newest last). Local
  /// read like [`Self::get_task`]; see its shutdown note.
  pub(crate) fn page_tasks(&self, cursor: Option<&PageCursor>, limit: usize) -> Result<TaskPage> {
    self.require_running_tasks()?;
    let limit = limit.clamp(1, MAX_VIEW_PAGE_ITEMS);
    self
      .task_client()?
      .observer
      .table
      .page_views(cursor.map(|cursor| cursor.as_bytes()), limit)
  }

  fn require_running_tasks(&self) -> Result<()> {
    if self.status() != NodeStatus::Running {
      return Err(Error::shutting_down("node tasks"));
    }
    Ok(())
  }

  pub(crate) fn status(&self) -> NodeStatus {
    self.state.borrow().status()
  }

  pub(crate) async fn shutdown(&self) -> Result<ShutdownOutcome> {
    if let Some(reason) = self.state.borrow().reason() {
      return Ok(ShutdownOutcome::new(reason));
    }

    let (reply, response) = oneshot::channel();
    let Some(control) = self.control.as_ref() else {
      return Err(Error::not_ready("node command channel"));
    };
    if control.send(Control::Shutdown { reply }).await.is_err() {
      return self.wait_for_shutdown().await.map(ShutdownOutcome::new);
    }

    match response.await {
      Ok(outcome) => Ok(outcome),
      Err(_) => self.wait_for_shutdown().await.map(ShutdownOutcome::new),
    }
  }

  pub(crate) async fn send_command<Output, Build>(&self, build: Build) -> Result<Output>
  where
    Build: FnOnce(oneshot::Sender<Result<Output>>) -> Control,
    Output: Send + 'static, {
    let (reply, response) = oneshot::channel();
    let control = self
      .control
      .as_ref()
      .ok_or_else(|| Error::not_ready("node command channel"))?;
    control
      .send(build(reply))
      .await
      .map_err(|_| Error::shutting_down("node control"))?;
    match response.await {
      Ok(result) => result,
      // The command's executor is gone: a shutdown races the reply, and
      // the lifecycle state names it with a typed shutdown error.
      Err(_) => {
        if self.status() != NodeStatus::Running {
          return Err(Error::shutting_down("node control"));
        }
        Err(Error::internal("node control reply"))
      }
    }
  }

  /// Hands one outbound packet to the supervisor over the dedicated packet
  /// routing channel; routing outcomes flow back through the request's
  /// acknowledgement channel and route records, never through the node
  /// command bus.
  pub(crate) async fn send_packet(&self, request: OutboundRequest) -> Result<()> {
    self
      .packet
      .send(request)
      .await
      .map_err(|_| Error::shutting_down("node routing"))
  }

  /// The non-blocking variant behind `send_async`: queue saturation is a
  /// typed overload, never an unbounded queue.
  pub(crate) fn try_send_packet(&self, request: OutboundRequest) -> Result<()> {
    self.packet.try_send(request).map_err(|error| match error {
      mpsc::error::TrySendError::Full(_) => Error::overloaded("node routing"),
      mpsc::error::TrySendError::Closed(_) => Error::shutting_down("node routing"),
    })
  }

  /// Reads one in-memory route record (bounded trace metadata only, no
  /// durability claim).
  pub(crate) fn route_status(&self, handle: &RouteHandle) -> Result<RouteStatusView> {
    let routes = self
      .routes
      .lock()
      .map_err(|_| Error::poisoned("route records"))?;
    let record = routes
      .get(handle.trace_id())
      .ok_or_else(|| Error::not_found("route"))?;
    Ok(record.view())
  }

  pub(crate) async fn wait_for_shutdown(&self) -> Result<ShutdownReason> {
    let mut state = self.state.clone();
    loop {
      if let Some(reason) = state.borrow().reason() {
        return Ok(reason);
      }
      state
        .changed()
        .await
        .map_err(|_| Error::internal("node shutdown state"))?;
    }
  }
}
