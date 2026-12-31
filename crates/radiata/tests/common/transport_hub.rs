//! In-memory transport shared by the custom-scheme and builtin-override tests.

use std::{
  collections::HashMap,
  sync::{Arc, Mutex},
};

use radiata::{
  AcceptedStream, BoxFuture, Endpoint, Error, ExtensionRegistry, NodeBuilder, NodeHandle,
  ProviderListener, Result, TransportName, TransportProvider, TransportStream,
};
use tokio::sync::mpsc;

use crate::common::{self, MemoryStorageFactory, ScriptedKeys};

/// Each test selects the routing key appropriate to its registered scheme.
#[derive(Debug)]
pub struct Hub {
  scheme: TransportName,
  address: fn(&Endpoint) -> Result<&str>,
  resolved: Option<Endpoint>,
  listeners: Mutex<HashMap<String, mpsc::Sender<Box<dyn TransportStream>>>>,
}

impl Hub {
  pub fn new(
    scheme: &str, resolved: Option<Endpoint>, address: fn(&Endpoint) -> Result<&str>,
  ) -> Arc<Self> {
    Arc::new(Self {
      scheme: TransportName::parse(scheme).unwrap(),
      address,
      resolved,
      listeners: Mutex::default(),
    })
  }

  pub async fn start_node(self: &Arc<Self>, seed: u64) -> NodeHandle {
    common::init_tracing();
    let factory = Arc::new(MemoryStorageFactory::new(common::required_capabilities()));
    let mut extensions = ExtensionRegistry::new();
    extensions
      .register_transport(
        self.scheme.clone(),
        Arc::new(HubTransport(Arc::clone(self))),
      )
      .unwrap();
    NodeBuilder::new(factory)
      .keys(Arc::new(ScriptedKeys::full_at(seed)))
      .extensions(extensions)
      .start()
      .await
      .unwrap()
  }
}

#[derive(Debug)]
struct HubTransport(Arc<Hub>);

impl TransportProvider for HubTransport {
  fn bind(&self, endpoint: Endpoint) -> BoxFuture<'static, Result<Box<dyn ProviderListener>>> {
    let hub = Arc::clone(&self.0);
    Box::pin(async move {
      let endpoint = hub.resolved.clone().unwrap_or(endpoint);
      let address = (hub.address)(&endpoint)?;
      let (sender, receiver) = mpsc::channel(1);
      hub
        .listeners
        .lock()
        .unwrap()
        .insert(address.to_owned(), sender);
      Ok(Box::new(HubListener {
        endpoint,
        receiver: tokio::sync::Mutex::new(receiver),
      }) as Box<dyn ProviderListener>)
    })
  }

  fn connect(&self, endpoint: Endpoint) -> BoxFuture<'static, Result<Box<dyn TransportStream>>> {
    let hub = Arc::clone(&self.0);
    Box::pin(async move {
      let address = (hub.address)(&endpoint)?;
      let (client_side, server_side) = tokio::io::duplex(64 * 1024);
      let sender = hub
        .listeners
        .lock()
        .unwrap()
        .get(address)
        .cloned()
        .ok_or_else(|| Error::caller("hub listener not bound"))?;
      sender
        .try_send(Box::new(server_side))
        .map_err(|_| Error::caller("hub listener queue full"))?;
      Ok(Box::new(client_side) as Box<dyn TransportStream>)
    })
  }
}

#[derive(Debug)]
struct HubListener {
  endpoint: Endpoint,
  receiver: tokio::sync::Mutex<mpsc::Receiver<Box<dyn TransportStream>>>,
}

impl ProviderListener for HubListener {
  fn local_endpoint(&self) -> Endpoint {
    self.endpoint.clone()
  }

  fn accept(&self) -> BoxFuture<'_, Result<AcceptedStream>> {
    Box::pin(async {
      let mut receiver = self.receiver.lock().await;
      receiver
        .recv()
        .await
        .map(AcceptedStream::new)
        .ok_or_else(|| Error::caller("hub listener closed"))
    })
  }

  fn close(&self) -> BoxFuture<'_, Result<()>> {
    Box::pin(async { Ok(()) })
  }
}
