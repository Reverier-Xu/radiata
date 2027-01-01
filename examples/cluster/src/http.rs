//! The HTTP surface: a resource getter/setter plus cluster operations
//! (merge, connect, status), all backed by radiata's public facade.

use std::sync::Arc;

use axum::{
  Json, Router,
  extract::{Path as AxumPath, Query, State},
  http::StatusCode,
  routing::{get, post},
};
use radiata::{
  Digest, LabelKey, LabelValue, MergeCredential, NodeHandle, NodeId, NodeMetadataPatch, PageCursor,
  PageSpec, ProtocolTag, QualifiedTag, ReplaceIdentityAndDeleteOldCoreMetadata, ResourceLabels,
  ResourceName, ResourceUri, ResourceVersion, ResourceWrite, RoutingPolicy, Selector, StreamPolicy,
  StreamTarget,
};
use serde_json::{Value, json};

use crate::http_client;

pub struct AppState {
  pub node: NodeHandle,
  pub node_id: NodeId,
  pub probe: Arc<crate::ProbeConsumer>,
  pub started: std::time::Instant,
}

pub type SharedState = Arc<AppState>;

/// The load-balancer tag the routed-probe lane selects: the node
/// registers a first-match policy under this tag at build time.
pub const FIRST_MATCH_BALANCER: &str = "example.org/balancers/first-match";

/// The application-owned protocol shared by registration and both probes.
pub(crate) const PROBE_PROTOCOL: &str = "example.org/protocols/probe";

fn status_tag(name: &str) -> QualifiedTag {
  QualifiedTag::parse(&format!("radiata.woooo.tech/status/{name}")).unwrap()
}

/// The page bound every demo list lane shares: one caller-visible page
/// never exceeds the store's own page capacity, so a cursor walk
/// exercises the exact continuation contract the sync lanes use.
const PAGE_LIMIT: usize = 64;

fn to_hex(bytes: &[u8]) -> String {
  bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn from_hex(value: &str) -> Option<Vec<u8>> {
  if !value.len().is_multiple_of(2) || !value.as_bytes().iter().all(u8::is_ascii_hexdigit) {
    return None;
  }
  (0..value.len())
    .step_by(2)
    .map(|offset| u8::from_str_radix(&value[offset..offset + 2], 16).ok())
    .collect()
}

fn bad_request(error: radiata::Error) -> (StatusCode, Json<Value>) {
  (
    StatusCode::BAD_REQUEST,
    Json(json!({"error": error.to_string()})),
  )
}

/// Builds one page spec from the demo's query parameters: the cursor is
/// the hex encoding of the opaque continuation bytes the previous page
/// returned, and the limit stays inside the shared page bound.
fn page_spec(
  limit: Option<usize>, cursor: Option<String>,
) -> Result<PageSpec, (StatusCode, Json<Value>)> {
  let limit = limit.unwrap_or(PAGE_LIMIT).clamp(1, PAGE_LIMIT);
  match cursor {
    Some(text) if !text.is_empty() => {
      let bytes = from_hex(&text)
        .filter(|bytes| !bytes.is_empty())
        .ok_or_else(|| {
          (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "malformed cursor"})),
          )
        })?;
      let cursor = PageCursor::new(bytes.into_boxed_slice().into()).map_err(bad_request)?;
      PageSpec::after(cursor, limit).map_err(bad_request)
    }
    _ => PageSpec::first(limit).map_err(bad_request),
  }
}

async fn status(state: State<SharedState>) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
  let node = &state.node;
  let observability = node.metrics().await;
  let members = node
    .members()
    .list(PageSpec::first(PAGE_LIMIT).map_err(internal_error)?)
    .await
    .map_err(internal_error)?;
  // Membership is presence in this directory. Status describes only
  // observed reachability; retained leave evidence lives in /trust.
  let mut member_statuses = std::collections::BTreeMap::new();
  let mut member_metadata = serde_json::Map::new();
  for view in members.items() {
    let id = view.node_id().as_str();
    member_statuses.insert(id, format!("{:?}", view.status()).to_lowercase());
    let labels: serde_json::Map<String, Value> = view
      .labels()
      .entries()
      .map(|(key, value)| (key.as_str().to_owned(), json!(value.as_str())))
      .collect();
    member_metadata.insert(
      id.to_owned(),
      json!({"revision": view.owner_revision(), "labels": labels}),
    );
  }
  let sessions = node
    .sessions()
    .list(PageSpec::first(PAGE_LIMIT).map_err(internal_error)?)
    .await
    .map_err(internal_error)?;
  let links: serde_json::Map<String, Value> = sessions
    .items()
    .iter()
    .map(|session| {
      (
        session.peer().as_str().to_owned(),
        json!({"id": session.id().as_str(), "endpoint": session.endpoint().as_str()}),
      )
    })
    .collect();
  let counter = |name: &str| {
    observability
      .as_ref()
      .ok()
      .and_then(|snapshot| snapshot.counter(&status_tag(name)))
  };
  Ok(Json(json!({
    "node_id": state.node_id.as_str(),
    "uptime_secs": state.started.elapsed().as_secs(),
    "members": members.items().len(),
    "member_statuses": member_statuses,
    "member_metadata": member_metadata,
    "sessions": counter("sessions"),
    "links": links,
    "listeners": counter("listeners"),
    "store_available": counter("metadata-store-available"),
    "queued_session_messages": counter("queued-session-messages"),
    "probe_streams_consumed": state.probe.streams_consumed.load(std::sync::atomic::Ordering::Relaxed),
  })))
}

/// Concurrent merges by distinct members share the live generation.
async fn merge_token(state: State<SharedState>) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
  let issued = state
    .node
    .credentials()
    .issue()
    .await
    .map_err(internal_error)?
    .wait()
    .await
    .map_err(internal_error)?;
  Ok(Json(json!({
    "credential": issued.credential().expose_secret(),
    "node_id": state.node_id.as_str(),
  })))
}

/// Explicitly retire the bootstrap's current generation before readmission.
/// The next /merge fetches the new credential through /merge-token as usual.
async fn rotate_merge_token(
  state: State<SharedState>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
  state
    .node
    .credentials()
    .rotate()
    .await
    .map_err(internal_error)?
    .wait()
    .await
    .map_err(internal_error)?;
  Ok(Json(
    json!({"rotated": true, "node_id": state.node_id.as_str()}),
  ))
}

#[derive(serde::Deserialize)]
pub struct MergeRequest {
  /// Bootstrap node's HTTP address, e.g. "n1:8080".
  pub bootstrap_http: String,
  /// Bootstrap node's wss endpoint, e.g. "wss://n1:9443".
  pub bootstrap_wss: String,
}

fn dial_error(error: radiata::Error) -> (StatusCode, Json<Value>) {
  let status = match error.kind() {
    radiata::ErrorKind::NotTrusted | radiata::ErrorKind::AuthenticationFailed => {
      StatusCode::FORBIDDEN
    }
    _ => StatusCode::BAD_GATEWAY,
  };
  (
    status,
    Json(json!({"error": error.to_string(), "kind": format!("{:?}", error.kind())})),
  )
}

async fn merge(
  state: State<SharedState>, Json(request): Json<MergeRequest>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
  let endpoint = radiata::Endpoint::parse(&request.bootstrap_wss).map_err(bad_request)?;
  let token = http_client::get_json(&request.bootstrap_http, "/merge-token")
    .await
    .map_err(|error| {
      (
        StatusCode::BAD_GATEWAY,
        Json(json!({"error": error.to_string()})),
      )
    })?;
  let secret = token["credential"].as_str().ok_or_else(|| {
    (
      StatusCode::BAD_GATEWAY,
      Json(json!({"error": "no credential"})),
    )
  })?;
  let credential = MergeCredential::parse(secret).map_err(|error| {
    (
      StatusCode::BAD_GATEWAY,
      Json(json!({"error": error.to_string()})),
    )
  })?;
  // The task manager owns the retry budget for transient dial failures.
  let view = state
    .node
    .merge(endpoint, credential)
    .await
    .map_err(dial_error)?
    .wait()
    .await
    .map_err(dial_error)?;
  Ok(Json(json!({
    "merged": true,
    "peer": view.peer().as_str(),
  })))
}

#[derive(serde::Deserialize)]
pub struct ConnectRequest {
  pub endpoint: String,
  pub node_id: String,
}

async fn connect(
  state: State<SharedState>, Json(request): Json<ConnectRequest>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
  let endpoint = radiata::Endpoint::parse(&request.endpoint).map_err(|error| {
    (
      StatusCode::BAD_REQUEST,
      Json(json!({"error": error.to_string()})),
    )
  })?;
  let node_id = NodeId::parse(&request.node_id).map_err(|error| {
    (
      StatusCode::BAD_REQUEST,
      Json(json!({"error": error.to_string()})),
    )
  })?;
  let connected = state
    .node
    .connect(endpoint, node_id)
    .await
    .map_err(dial_error)?
    .wait()
    .await
    .map_err(dial_error)?;
  Ok(Json(json!({"connected": connected.as_str()})))
}

#[derive(serde::Deserialize)]
pub struct SubjectRequest {
  pub node_id: String,
}

/// Leaves the cluster: the node's identity is replaced and the old
/// identity's local core metadata is wiped (the operator acknowledges
/// this deliberately). The runtime shuts down after the outcome is
/// returned; the process stays up only long enough to serve it.
async fn leave(state: State<SharedState>) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
  let outcome = state
    .node
    .leave(ReplaceIdentityAndDeleteOldCoreMetadata::new())
    .await
    .map_err(|error| {
      (
        StatusCode::INTERNAL_SERVER_ERROR,
        Json(json!({"error": error.to_string()})),
      )
    })?
    .wait()
    .await
    .map_err(|error| {
      (
        StatusCode::INTERNAL_SERVER_ERROR,
        Json(json!({"error": error.to_string()})),
      )
    })?;
  Ok(Json(json!({
    "left": true,
    "former_identity": outcome.former_identity().as_str(),
    "replacement_identity": outcome.replacement_identity().as_str(),
  })))
}

fn version_json(view: &radiata::ResourceView) -> Value {
  let version = view.version();
  let digest: String = version
    .digest()
    .as_bytes()
    .iter()
    .map(|byte| format!("{byte:02x}"))
    .collect();
  json!({
    "timestamp_millis": version
      .timestamp()
      .duration_since(std::time::UNIX_EPOCH)
      .map(|age| age.as_millis() as u64)
      .unwrap_or(0),
    "writer": version.writer().as_str(),
    "digest": digest,
    "removal": version.is_removal(),
  })
}

fn labels_json(view: &radiata::ResourceView) -> Value {
  let labels = view.labels();
  let custom: serde_json::Map<String, Value> = labels
    .custom_labels()
    .entries()
    .map(|(key, value)| (key.as_str().to_owned(), json!(value.as_str())))
    .collect();
  json!({
    "type": labels.resource_type().as_str(),
    "uri": labels.uri().as_str(),
    "custom": custom,
  })
}

async fn get_resource(
  state: State<SharedState>, AxumPath(name): AxumPath<String>,
) -> Result<Json<Value>, StatusCode> {
  let name = ResourceName::parse(&name).map_err(|_| StatusCode::NOT_FOUND)?;
  match state.node.resources().get(name).await {
    Ok(Some(view)) => Ok(Json(json!({
      "name": view.name().as_str(),
      "labels": labels_json(&view),
      "version": version_json(&view),
    }))),
    Ok(None) => Err(StatusCode::NOT_FOUND),
    Err(_) => Err(StatusCode::INTERNAL_SERVER_ERROR),
  }
}

#[derive(serde::Deserialize)]
pub struct ResourcePut {
  #[serde(rename = "type")]
  pub resource_type: String,
  pub uri: String,
  #[serde(default)]
  pub labels: std::collections::BTreeMap<String, String>,
}

async fn put_resource(
  state: State<SharedState>, AxumPath(name): AxumPath<String>, Json(request): Json<ResourcePut>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
  let name = ResourceName::parse(&name).map_err(|error| {
    (
      StatusCode::BAD_REQUEST,
      Json(json!({"error": error.to_string()})),
    )
  })?;
  let resource_type = LabelValue::parse(&request.resource_type).map_err(|error| {
    (
      StatusCode::BAD_REQUEST,
      Json(json!({"error": error.to_string()})),
    )
  })?;
  let uri = ResourceUri::parse(&request.uri).map_err(|error| {
    (
      StatusCode::BAD_REQUEST,
      Json(json!({"error": error.to_string()})),
    )
  })?;
  let mut labels = ResourceLabels::new(resource_type, uri);
  for (key, value) in request.labels {
    let key = LabelKey::parse(&key).map_err(|error| {
      (
        StatusCode::BAD_REQUEST,
        Json(json!({"error": error.to_string()})),
      )
    })?;
    let value = LabelValue::parse(&value).map_err(|error| {
      (
        StatusCode::BAD_REQUEST,
        Json(json!({"error": error.to_string()})),
      )
    })?;
    labels = labels.custom(key, value).map_err(|error| {
      (
        StatusCode::BAD_REQUEST,
        Json(json!({"error": error.to_string()})),
      )
    })?;
  }
  let outcome = state
    .node
    .resources()
    .put(ResourceWrite::new(name, labels))
    .await
    .map_err(|error| {
      (
        StatusCode::CONFLICT,
        Json(json!({"error": error.to_string()})),
      )
    })?
    .wait()
    .await
    .map_err(|error| {
      (
        StatusCode::CONFLICT,
        Json(json!({"error": error.to_string()})),
      )
    })?;
  Ok(Json(json!({
    "accepted": true,
    "is_winner": outcome.is_current_winner(),
    "version": version_json(outcome.accepted()),
  })))
}

#[derive(serde::Deserialize)]
pub struct ListQuery {
  pub limit: Option<usize>,
  /// Hex-encoded continuation cursor from the previous page.
  pub cursor: Option<String>,
}

async fn list_resources(
  state: State<SharedState>, Query(query): Query<ListQuery>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
  let spec = page_spec(query.limit, query.cursor)?;
  let page = state
    .node
    .resources()
    .list(spec)
    .await
    .map_err(internal_error)?;
  let items: Vec<Value> = page
    .items()
    .iter()
    .map(|view| {
      json!({
        "name": view.name().as_str(),
        "version": version_json(view),
      })
    })
    .collect();
  Ok(Json(json!({
    "items": items,
    "count": items.len(),
    "next": page.next().map(|cursor| to_hex(cursor.as_bytes())),
  })))
}

/// The selector surface: one canonical label-selector expression over
/// the live resource winners, paged exactly like the full listing.
#[derive(serde::Deserialize)]
pub struct SelectRequest {
  pub selector: String,
  pub limit: Option<usize>,
  pub cursor: Option<String>,
}

async fn select_resources(
  state: State<SharedState>, Json(request): Json<SelectRequest>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
  let selector = Selector::parse(&request.selector).map_err(bad_request)?;
  let spec = page_spec(request.limit, request.cursor)?;
  let page = state
    .node
    .resources()
    .select(selector, spec)
    .await
    .map_err(internal_error)?;
  let items: Vec<Value> = page
    .items()
    .iter()
    .map(|view| {
      json!({
        "name": view.name().as_str(),
        "labels": labels_json(view),
        "version": version_json(view),
      })
    })
    .collect();
  Ok(Json(json!({
    "items": items,
    "count": items.len(),
    "next": page.next().map(|cursor| to_hex(cursor.as_bytes())),
  })))
}

/// Conditional removal: the caller echoes the exact version tuple it
/// observed, and the removal commits only while that tuple is still the
/// local winner, so a stale request never removes newer metadata.
#[derive(serde::Deserialize)]
pub struct RemoveRequest {
  pub expected: ExpectedVersion,
}

#[derive(serde::Deserialize)]
pub struct ExpectedVersion {
  pub timestamp_millis: u64,
  pub writer: String,
  pub digest: String,
  #[serde(default)]
  pub removal: bool,
}

async fn remove_resource(
  state: State<SharedState>, AxumPath(name): AxumPath<String>, Json(request): Json<RemoveRequest>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
  let name = ResourceName::parse(&name).map_err(bad_request)?;
  let writer = NodeId::parse(&request.expected.writer).map_err(bad_request)?;
  let bytes = from_hex(&request.expected.digest).ok_or_else(|| {
    (
      StatusCode::BAD_REQUEST,
      Json(json!({"error": "malformed digest"})),
    )
  })?;
  let digest: [u8; 32] = bytes.try_into().map_err(|_| {
    (
      StatusCode::BAD_REQUEST,
      Json(json!({"error": "digest must be 32 bytes"})),
    )
  })?;
  let expected = ResourceVersion::from_parts(
    std::time::SystemTime::UNIX_EPOCH
      + std::time::Duration::from_millis(request.expected.timestamp_millis),
    writer,
    request.expected.removal,
    Digest::from_bytes(digest),
  );
  let outcome = state
    .node
    .resources()
    .delete(name, expected)
    .await
    .map_err(|error| {
      // A stale expectation surfaces as a conflict: the caller must
      // re-observe and retry.
      (
        StatusCode::CONFLICT,
        Json(json!({"error": error.to_string()})),
      )
    })?
    .wait()
    .await
    .map_err(|error| {
      // A stale expectation surfaces as a conflict: the caller must
      // re-observe and retry.
      (
        StatusCode::CONFLICT,
        Json(json!({"error": error.to_string()})),
      )
    })?;
  Ok(Json(json!({
    "removed": true,
    "is_winner": outcome.is_current_winner(),
    "version": version_json(outcome.accepted()),
  })))
}

/// Verification bindings, not membership status: a left member's key
/// stays available until its leave evidence is collected.
async fn trust(
  state: State<SharedState>, Query(query): Query<ListQuery>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
  let page = state
    .node
    .trust()
    .list(page_spec(query.limit, query.cursor)?)
    .await
    .map_err(internal_error)?;
  let items: Vec<Value> = page
    .items()
    .iter()
    .map(|view| {
      json!({
        "node_id": view.node_id().as_str(),
        "has_leave": view.has_leave(),
        "algorithm": view.public_key().algorithm().as_str(),
        "public_key": to_hex(view.public_key().as_bytes()),
      })
    })
    .collect();
  Ok(Json(json!({
    "items": items,
    "count": items.len(),
    "next": page.next().map(|cursor| to_hex(cursor.as_bytes())),
  })))
}

/// Signs a leave for another member. Completion confirms local persistence,
/// not cluster-wide convergence or deletion of any remote data.
async fn remove_member(
  state: State<SharedState>, Json(request): Json<SubjectRequest>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
  let subject = NodeId::parse(&request.node_id).map_err(bad_request)?;
  state
    .node
    .remove(subject)
    .await
    .map_err(internal_error)?
    .wait()
    .await
    .map_err(|error| match error.kind() {
      radiata::ErrorKind::InvalidInput => bad_request(error),
      _ => internal_error(error),
    })?;
  Ok(Json(json!({"removed": true})))
}

/// Starts a cleanup checkpoint GC epoch at the current wall clock
/// (max-wins across nodes). Issued only against a converged cluster.
async fn cleanup_checkpoint(
  state: State<SharedState>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
  let watermark = state
    .node
    .issue_cleanup_checkpoint()
    .await
    .map_err(internal_error)?
    .wait()
    .await
    .map_err(internal_error)?;
  Ok(Json(json!({"watermark": watermark})))
}

/// Time to the peer's admission ACK, not body consumption or an application
/// receipt.
async fn stream_probe(state: State<SharedState>) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
  let sessions = state
    .node
    .sessions()
    .list(PageSpec::first(64).map_err(internal_error)?)
    .await
    .map_err(internal_error)?;
  let peer = sessions
    .items()
    .first()
    .map(|session| session.peer().clone())
    .ok_or_else(|| {
      (
        StatusCode::SERVICE_UNAVAILABLE,
        Json(json!({"error": "no established session to probe"})),
      )
    })?;
  let started = std::time::Instant::now();
  let body = futures_util::stream::iter([Ok(Arc::from(vec![0xA5u8; 1024].into_boxed_slice()))]);
  state
    .node
    .send(
      StreamTarget::Exact(peer),
      ProtocolTag::parse(PROBE_PROTOCOL).map_err(bad_request)?,
      StreamPolicy::new(RoutingPolicy::DIRECT, 8).unwrap(),
      body,
    )
    .await
    .map_err(|error| {
      (
        StatusCode::INTERNAL_SERVER_ERROR,
        Json(json!({"error": error.to_string()})),
      )
    })?;
  let acked = started.elapsed();
  Ok(Json(json!({"admission_ack_us": acked.as_micros() as u64})))
}

/// Owner-revision node metadata write: reads the node's current revision
/// through the public membership page, applies the label patch, and
/// retries bounded on the explicit conflict a concurrent descriptor
/// ensure can produce between observation and command.
async fn update_metadata(
  state: State<SharedState>, Json(body): Json<Value>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
  let labels = body
    .get("labels")
    .and_then(Value::as_object)
    .ok_or_else(|| {
      (
        StatusCode::BAD_REQUEST,
        Json(json!({"error": "body must be {\"labels\": {key: value, ...}}"})),
      )
    })?;
  let mut patch = NodeMetadataPatch::new();
  for (key, value) in labels {
    let Some(value) = value.as_str() else {
      return Err((
        StatusCode::BAD_REQUEST,
        Json(json!({"error": "label values must be strings"})),
      ));
    };
    let key = LabelKey::parse(key).map_err(bad_request)?;
    let value = LabelValue::parse(value).map_err(bad_request)?;
    patch = patch.set_capability(key, value).map_err(bad_request)?;
  }
  let mut revision = self_owner_revision(&state).await?;
  // The revision is re-observed after every conflict: the owner-revision
  // register only ever accepts the exact current revision.
  let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
  loop {
    let outcome = match state.node.patch_metadata(revision, patch.clone()).await {
      Ok(task) => task.wait().await,
      Err(error) => Err(error),
    };
    match outcome {
      Ok(view) => {
        return Ok(Json(json!({"revision": view.owner_revision()})));
      }
      Err(error) if error.kind() == radiata::ErrorKind::Conflict => {
        if tokio::time::Instant::now() >= deadline {
          return Err(internal_error(error));
        }
        revision = self_owner_revision(&state).await?;
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
      }
      Err(error) => return Err(internal_error(error)),
    }
  }
}

async fn self_owner_revision(state: &SharedState) -> Result<u64, (StatusCode, Json<Value>)> {
  let page = state
    .node
    .members()
    .list(PageSpec::first(PAGE_LIMIT).map_err(internal_error)?)
    .await
    .map_err(internal_error)?;
  page
    .items()
    .iter()
    .find(|view| view.node_id() == &state.node_id)
    .map(|view| view.owner_revision())
    .ok_or_else(|| {
      (
        StatusCode::SERVICE_UNAVAILABLE,
        Json(json!({"error": "own descriptor not yet visible"})),
      )
    })
}

/// Label-selected packet send: the registered first-match load balancer
/// picks one member whose owned labels match the selector, and the
/// packet rides the authenticated data plane (multi-hop relay within
/// the hop budget when the pair is not directly connected). The SLO
/// harness times the admission round-trip, not consumer completion.
async fn routed_probe(
  state: State<SharedState>, Json(body): Json<Value>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
  let Some(selector_text) = body.get("selector").and_then(Value::as_str) else {
    return Err((
      StatusCode::BAD_REQUEST,
      Json(json!({"error": "body must be {\"selector\": \"domain/labels/k=v\"}"})),
    ));
  };
  let selector = Selector::parse(selector_text).map_err(bad_request)?;
  // The budget covers the mesh's longest simple path: routes are
  // loop-free by validation, so a generous budget only costs one check
  // per hop.
  let policy = StreamPolicy::new(RoutingPolicy::DIRECT, 128)
    .map_err(internal_error)?
    .load_balancer(QualifiedTag::parse(FIRST_MATCH_BALANCER).map_err(bad_request)?);
  let started = std::time::Instant::now();
  let body = futures_util::stream::iter([Ok(Arc::from(vec![0xA5_u8; 1024].into_boxed_slice()))]);
  let ack = state
    .node
    .send(
      StreamTarget::MatchingNodes(selector),
      ProtocolTag::parse(PROBE_PROTOCOL).map_err(bad_request)?,
      policy,
      body,
    )
    .await
    .map_err(|error| {
      (
        StatusCode::INTERNAL_SERVER_ERROR,
        Json(json!({"error": error.to_string()})),
      )
    })?;
  let acked = started.elapsed();
  Ok(Json(json!({
    "admission_ack_us": acked.as_micros() as u64,
    "destination": ack.destination().as_str(),
  })))
}

pub fn internal_error(error: radiata::Error) -> (StatusCode, Json<Value>) {
  (
    StatusCode::INTERNAL_SERVER_ERROR,
    Json(json!({"error": error.to_string()})),
  )
}

/// The public recovery-plane view: whether every known online member has
/// an authenticated path, how many members remain unreachable, and the
/// next scheduled attempt (operator debugging for partition healing).
async fn recovery(state: State<SharedState>) -> Json<Value> {
  match state.node.recovery().await {
    Ok(view) => Json(json!({
      "connected": view.is_connected(),
      "unreachable_members": view.unreachable_members(),
      "next_attempt_at": view.next_attempt_at()
        .and_then(|at| at.duration_since(std::time::SystemTime::UNIX_EPOCH).ok())
        .map(|duration| duration.as_secs()),
    })),
    Err(error) => Json(json!({"error": error.to_string()})),
  }
}

pub fn router(state: SharedState) -> Router {
  Router::new()
    .route("/status", get(status))
    .route("/merge-token", get(merge_token))
    .route("/rotate-merge-token", post(rotate_merge_token))
    .route("/merge", post(merge))
    .route("/connect", post(connect))
    .route("/leave", post(leave))
    .route("/resources", get(list_resources))
    .route(
      "/resources/{*name}",
      get(get_resource).put(put_resource).delete(remove_resource),
    )
    .route("/resources/select", post(select_resources))
    .route("/trust", get(trust))
    .route("/remove", post(remove_member))
    .route("/cleanup-checkpoint", post(cleanup_checkpoint))
    .route("/recovery", get(recovery))
    .route("/stream-probe", post(stream_probe))
    .route("/metadata", post(update_metadata))
    .route("/packets/routed", post(routed_probe))
    .with_state(state)
}

#[cfg(test)]
mod tests {
  use std::{sync::Arc, time::Duration};

  use axum::{Json, extract::State};
  use futures_util::{StreamExt, stream};
  use radiata::{ExtensionRegistry, NodeBuilder, ProtocolTag, StreamPolicy, StreamTarget};

  use super::{AppState, PROBE_PROTOCOL, SharedState, status, update_metadata};

  #[test]
  fn page_cursors_are_hexadecimal_bytes() {
    assert_eq!(super::from_hex("0AFf"), Some(vec![10, 255]));
    for cursor in ["0", "+1", "0界"] {
      assert!(matches!(
        super::page_spec(None, Some(cursor.into())),
        Err((axum::http::StatusCode::BAD_REQUEST, _))
      ));
    }
  }
  use crate::ProbeConsumer;

  async fn test_state() -> SharedState {
    let mut extensions = ExtensionRegistry::new();
    let probe = ProbeConsumer::register(&mut extensions).unwrap();
    let node = NodeBuilder::new(radiata::adapters::memory_store())
      .extensions(extensions)
      .start()
      .await
      .unwrap();
    let node_id = node.local_node().await.unwrap().node_id().clone();
    Arc::new(AppState {
      node,
      node_id,
      probe,
      started: std::time::Instant::now(),
    })
  }

  #[tokio::test]
  async fn status_reports_member_labels_at_the_returned_owner_revision() {
    let state = test_state().await;
    state
      .node
      .listeners()
      .create(radiata::Endpoint::parse("wss://127.0.0.1:0").unwrap())
      .await
      .unwrap()
      .wait()
      .await
      .unwrap();
    let labels = serde_json::json!({"example.org/labels/slo": "sample-1"});
    let response = update_metadata(
      State(state.clone()),
      Json(serde_json::json!({"labels": labels})),
    )
    .await
    .unwrap();
    let observed = status(State(state.clone())).await.unwrap();
    let id = state.node_id.as_str();
    assert_eq!(observed["member_statuses"][id], "reachable");
    assert!(response["revision"].is_u64());
    assert_eq!(
      observed["member_metadata"][id],
      serde_json::json!({"revision": response["revision"], "labels": labels})
    );
    state.node.shutdown().await.unwrap();
  }

  #[tokio::test]
  async fn status_counts_one_multi_chunk_probe_only_after_clean_eof() {
    let state = test_state().await;
    let (finish, wait) = tokio::sync::oneshot::channel();
    let body = stream::iter([Ok(Arc::from([1_u8])), Ok(Arc::from([2_u8]))]).chain(stream::once(
      async move {
        wait.await.unwrap();
        Ok(Arc::from([3_u8]))
      },
    ));
    tokio::time::timeout(Duration::from_secs(5), async {
      let ack = state
        .node
        .send(
          StreamTarget::Exact(state.node_id.clone()),
          ProtocolTag::parse(PROBE_PROTOCOL).unwrap(),
          StreamPolicy::direct(1).unwrap(),
          body,
        )
        .await
        .unwrap();
      assert_eq!(ack.destination(), &state.node_id);
      let before = status(State(state.clone())).await.unwrap();
      assert_eq!(before["links"], serde_json::json!({}));
      assert_eq!(before["probe_streams_consumed"], 0);
      finish.send(()).unwrap();
      loop {
        let after = status(State(state.clone())).await.unwrap();
        if after["probe_streams_consumed"] != 0 {
          assert_eq!(after["probe_streams_consumed"], 1);
          break;
        }
        tokio::task::yield_now().await;
      }
    })
    .await
    .expect("admission must precede EOF and the consumer must finish");
    state.node.shutdown().await.unwrap();
  }
}
