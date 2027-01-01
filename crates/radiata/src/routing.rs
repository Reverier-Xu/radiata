//! Packet route targets, selection, and the checked route envelope.
//!
//! A packet target is either an exact [`NodeId`] or a selector evaluated
//! against node-owned labels. Label targets expose matching members
//! incrementally through the sealed [`CandidateNodeReader`], and the
//! registered [`LoadBalancingPolicy`] selects exactly one eligible
//! destination; core validates that selection against the authoritative
//! descriptor store before any frame moves.
//!
//! The [`RouteContext`] is the per-hop routing envelope: it names the
//! trace, both route endpoints, the current upstream holder, the remaining
//! path, the visited chain, and the remaining hop budget. Every receiving
//! node re-validates the context against its session-authenticated peer
//! before any forwarding work, so a frame whose claimed current holder is
//! not the peer that handed it over fails closed before a body byte moves.
//! Authenticity is per hop: each hop authenticates its
//! immediate predecessor through the mutually authenticated session
//! transcript (exporter binding), so the origin identity and the visited
//! chain are hop-attested claims. Under the
//! post-admission mutual-trust model every admitted peer is trusted to
//! relay, so a relay may rewrite the fields it forwards; what no peer can
//! do is hand a frame to this node while claiming to be someone else.
//!
//! Caller-named paths and explicit policy prefixes are binding. Once a
//! prefix ends, the holder plans again. The built-in policy uses only
//! the first hop of its weighted plan and excludes visited neighbours;
//! a stale topology never overrides a session or the relay budget.

use std::{
  collections::{BTreeMap, BTreeSet},
  fmt,
  hash::{DefaultHasher, Hash, Hasher},
  mem,
  sync::{Arc, OnceLock},
};

use crate::{
  ConnectivityStatus, Error, LabelKey, LabelSet, MemberPage, NodeId, PageCursor, QualifiedTag,
  Result, RoutingPolicy,
  api::{BoxFuture, insert_once},
  identity::leave::{LEAVE_NAMESPACE, leave_record_key},
  label::validate_bounded_value,
  membership::{descriptor_namespace, member_view, page::decode_stored_row},
  paging::{PAGE_MAX_ITEMS, Paged, finish_page, scan_paged},
  protocol::tag::{CATEGORY_LABELS, CATEGORY_RESOURCES, require_caller_domain},
  provider::StoreSnapshot,
  resource::RESERVED_RESOURCE_LABEL_KEYS,
  storage::families,
};

pub(crate) mod forward;
pub(crate) mod graph;
pub(crate) mod links;
pub(crate) mod outbound;
pub(crate) mod table;
pub(crate) mod trace;

pub(crate) use graph::{RouteOutcome, TopologyGraph};
pub(crate) use table::{RouteTable, insert_route, update_route};
pub use trace::TraceId;

/// One route's state changed. Transient: subscribers re-read
/// the route status for the current state.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RouteChanged {
  handle: crate::packet::RouteHandle,
}

impl RouteChanged {
  pub fn handle(&self) -> &crate::packet::RouteHandle {
    &self.handle
  }

  pub(crate) const fn new(handle: crate::packet::RouteHandle) -> Self {
    Self { handle }
  }
}

impl crate::operation::private::Sealed for RouteChanged {}

impl crate::operation::Event for RouteChanged {}

/// The maximum byte length of one selector input. The bound keeps parsing
/// work finite and independent of caller payloads; longer inputs are
/// rejected whole.
pub(crate) const SELECTOR_INPUT_MAX_BYTES: usize = 1_024;

/// The maximum number of predicates in one selector.
pub(crate) const SELECTOR_MAX_PREDICATES: usize = 16;

/// The maximum number of values in one set (`in`/`notin`) predicate.
pub(crate) const SELECTOR_MAX_SET_VALUES: usize = 16;

/// One bounded label selector: a conjunction of predicates over the
/// closed selector key space.
///
/// Grammar (whitespace separates predicates):
///
/// ```text
/// predicate := key                          # existence
///            | "!" key                      # non-existence
///            | key "=" value                # equality
///            | key "!=" value               # inequality
///            | key WS+ "in" WS* "(" list ")"
///            | key WS+ "notin" WS* "(" list ")"
/// list      := value *( WS* "," WS* value )
/// ```
///
/// Keys are qualified tags in the closed `labels` category or one of the
/// two reserved resource label keys (`resources/type`, `resources/uri`);
/// every other category fails parsing. Values are bounded opaque UTF-8;
/// the characters `\`, whitespace (space, tab, LF, CR), `,`, `(`, `)`,
/// `=`, and `!` appear only escaped (`\X`, with whitespace as `\ `,
/// `\t`, `\n`, `\r`), so any representable label value round-trips
/// through the canonical form exactly. Set semantics follow the usual
/// label-selector rules: inequality and `notin` also match entries whose
/// key is absent, while equality and `in` require presence.
///
/// Parsing normalizes to one canonical representation (predicates sorted
/// by their canonical text with exact duplicates removed, set members
/// sorted and deduplicated, single spaces), so equal inputs converge to
/// one selector and distinct selectors stay distinguishable.
#[derive(Clone, Eq, PartialEq)]
pub struct Selector {
  canonical: Arc<str>,
  predicates: Vec<Predicate>,
}

/// One parsed predicate.
#[derive(Clone, Debug, Eq, PartialEq)]
enum Predicate {
  Exists(QualifiedTag),
  NotExists(QualifiedTag),
  Equals(QualifiedTag, Arc<str>),
  NotEquals(QualifiedTag, Arc<str>),
  In(QualifiedTag, Box<[Arc<str>]>),
  NotIn(QualifiedTag, Box<[Arc<str>]>),
}

impl Predicate {
  fn matches<'a>(&self, lookup: &impl Fn(&QualifiedTag) -> Option<&'a str>) -> bool {
    match self {
      Self::Exists(key) => lookup(key).is_some(),
      Self::NotExists(key) => lookup(key).is_none(),
      Self::Equals(key, value) => lookup(key) == Some(value.as_ref()),
      Self::NotEquals(key, value) => lookup(key).is_none_or(|found| found != value.as_ref()),
      Self::In(key, values) => {
        lookup(key).is_some_and(|found| values.iter().any(|v| v.as_ref() == found))
      }
      Self::NotIn(key, values) => {
        lookup(key).is_none_or(|found| !values.iter().any(|v| v.as_ref() == found))
      }
    }
  }

  /// The canonical text of this predicate: values escaped canonically,
  /// set members sorted and deduplicated.
  fn canonical(&self) -> String {
    match self {
      Self::Exists(key) => key.as_str().to_owned(),
      Self::NotExists(key) => format!("!{}", key.as_str()),
      Self::Equals(key, value) => format!("{}={}", key.as_str(), escape_value(value)),
      Self::NotEquals(key, value) => format!("{}!={}", key.as_str(), escape_value(value)),
      Self::In(key, values) => format!("{} in ({})", key.as_str(), canonical_set(values)),
      Self::NotIn(key, values) => {
        format!("{} notin ({})", key.as_str(), canonical_set(values))
      }
    }
  }
}

/// The canonical comma-joined text of one sorted, deduplicated value set.
fn canonical_set(values: &[Arc<str>]) -> String {
  let mut sorted: Vec<&str> = values.iter().map(AsRef::as_ref).collect();
  sorted.sort_unstable();
  sorted.dedup();
  sorted
    .into_iter()
    .map(escape_value)
    .collect::<Vec<_>>()
    .join(",")
}

/// The canonical escaping of one value: exactly the special characters
/// are escaped, whitespace by name (`\t`, `\n`, `\r`) except the space
/// (`\ `), everything else by literal backslash prefix.
fn escape_value(value: &str) -> String {
  let mut out = String::with_capacity(value.len());
  for character in value.chars() {
    match character {
      ' ' => out.push_str("\\ "),
      '\t' => out.push_str("\\t"),
      '\n' => out.push_str("\\n"),
      '\r' => out.push_str("\\r"),
      '\\' | ',' | '(' | ')' | '=' | '!' => {
        out.push('\\');
        out.push(character);
      }
      _ => out.push(character),
    }
  }
  out
}

/// Maps one escape letter to its character; every other escape is
/// malformed input.
fn unescape(escaped: char) -> Option<char> {
  Some(match escaped {
    ' ' => ' ',
    't' => '\t',
    'n' => '\n',
    'r' => '\r',
    '\\' | ',' | '(' | ')' | '=' | '!' => escaped,
    _ => return None,
  })
}

/// Only the four whitespace characters escaped by `escape_value` are
/// syntax. Other Unicode whitespace is opaque value data.
fn is_selector_whitespace(character: char) -> bool {
  matches!(character, ' ' | '\t' | '\n' | '\r')
}

/// A cursor over the selector input. The grammar is flat (parentheses
/// nest at most one level inside a set list), so a hand-rolled cursor
/// keeps the bounds and failure modes explicit.
struct SelectorParser<'a> {
  input: &'a str,
  position: usize,
}

impl<'a> SelectorParser<'a> {
  fn new(input: &'a str) -> Self {
    Self { input, position: 0 }
  }

  fn rest(&self) -> &'a str {
    &self.input[self.position..]
  }

  fn peek(&self) -> Option<char> {
    self.rest().chars().next()
  }

  fn advance(&mut self) {
    if let Some(character) = self.peek() {
      self.position += character.len_utf8();
    }
  }

  fn skip_whitespace(&mut self) {
    while self.peek().is_some_and(is_selector_whitespace) {
      self.advance();
    }
  }

  /// Parses one predicate key: tag characters up to the next operator or
  /// delimiter, validated against the closed selector key space.
  fn parse_key(&mut self) -> Result<QualifiedTag> {
    let start = self.position;
    while let Some(character) = self.peek() {
      if is_selector_whitespace(character)
        || matches!(character, '=' | '!' | '(' | ')' | ',' | '\\')
      {
        break;
      }
      self.advance();
    }
    let text = &self.input[start..self.position];
    let tag = QualifiedTag::parse(text)?;
    // The closed selector key space: custom labels live in the `labels`
    // category; the only `resources` keys are the reserved labels.
    match tag.category() {
      CATEGORY_LABELS => Ok(tag),
      CATEGORY_RESOURCES if RESERVED_RESOURCE_LABEL_KEYS.contains(&tag.as_str()) => Ok(tag),
      _ => Err(Error::invalid_input("selector key")),
    }
  }

  /// Parses one value: literal characters and escapes up to the next
  /// unescaped delimiter (whitespace, or `,`/`)` inside a set list).
  fn parse_value(&mut self, in_list: bool) -> Result<Arc<str>> {
    let mut value = String::new();
    while let Some(character) = self.peek() {
      match character {
        '\\' => {
          self.advance();
          let escaped = self
            .peek()
            .and_then(unescape)
            .ok_or_else(|| Error::invalid_input("selector escape"))?;
          self.advance();
          value.push(escaped);
        }
        _ if is_selector_whitespace(character) => break,
        ',' | ')' if in_list => break,
        '(' | ')' | ',' | '=' | '!' => {
          return Err(Error::invalid_input("selector value"));
        }
        _ => {
          self.advance();
          value.push(character);
        }
      }
    }
    validate_bounded_value(&value, "selector value")?;
    Ok(Arc::from(value))
  }

  /// Parses the parenthesized value list of a set predicate; the list is
  /// the grammar's only nesting level. Items are comma-separated; a
  /// missing comma, a leading or trailing comma, and an empty list are
  /// malformed.
  fn parse_set(&mut self) -> Result<Vec<Arc<str>>> {
    if self.peek() != Some('(') {
      return Err(Error::invalid_input("selector set"));
    }
    self.advance();
    let mut values = Vec::new();
    loop {
      self.skip_whitespace();
      if values.len() >= SELECTOR_MAX_SET_VALUES {
        return Err(Error::resource_exhausted("selector set values"));
      }
      // parse_value fails on an empty item, which covers `()`, `(,a)`,
      // and `(a,)` fail-closed.
      values.push(self.parse_value(true)?);
      self.skip_whitespace();
      match self.peek() {
        Some(',') => self.advance(),
        Some(')') => {
          self.advance();
          break;
        }
        _ => return Err(Error::invalid_input("selector set")),
      }
    }
    Ok(values)
  }

  /// Attempts the operator tail after a key: equality, inequality, or a
  /// set membership. Returns `None` (restoring the cursor) when the key
  /// stands alone as an existence predicate.
  fn parse_operator_tail(&mut self, key: &QualifiedTag) -> Result<Option<Predicate>> {
    let checkpoint = self.position;
    self.skip_whitespace();
    match self.peek() {
      Some('=') => {
        self.advance();
        self.skip_whitespace();
        Ok(Some(Predicate::Equals(
          key.clone(),
          self.parse_value(false)?,
        )))
      }
      Some('!') => {
        self.advance();
        if self.peek() != Some('=') {
          // A bare `!` starts the next predicate (non-existence); the
          // parsed key stands alone as an existence predicate.
          self.position = checkpoint;
          return Ok(None);
        }
        self.advance();
        self.skip_whitespace();
        Ok(Some(Predicate::NotEquals(
          key.clone(),
          self.parse_value(false)?,
        )))
      }
      _ => {
        // Set membership requires the keyword as a whitespace-delimited
        // word so keys containing "in" never collide with the operator.
        for (keyword, set_variant) in [("in", true), ("notin", false)] {
          if let Some(after) = self.rest().strip_prefix(keyword) {
            let boundary = after
              .chars()
              .next()
              .is_none_or(|character| is_selector_whitespace(character) || character == '(');
            if boundary {
              for _ in keyword.chars() {
                self.advance();
              }
              self.skip_whitespace();
              let values = self.parse_set()?;
              return Ok(Some(if set_variant {
                Predicate::In(key.clone(), values.into_boxed_slice())
              } else {
                Predicate::NotIn(key.clone(), values.into_boxed_slice())
              }));
            }
          }
        }
        self.position = checkpoint;
        Ok(None)
      }
    }
  }
}

impl Selector {
  /// Parses, bounds, and canonicalizes one selector expression.
  pub fn parse(value: &str) -> Result<Self> {
    if value.is_empty() || value.len() > SELECTOR_INPUT_MAX_BYTES {
      return Err(Error::invalid_input("selector input"));
    }
    let mut parser = SelectorParser::new(value);
    let predicates = Self::parse_predicate_stream(&mut parser, true)?;
    if predicates.is_empty() {
      return Err(Error::invalid_input("selector input"));
    }
    // Canonical order: by canonical predicate text, with exact duplicates
    // removed (conjunction is idempotent).
    let mut canonical: Vec<String> = predicates.iter().map(Predicate::canonical).collect();
    canonical.sort();
    canonical.dedup();
    let canonical = canonical.join(" ");
    // The canonical form is the stored, compared, and re-parsed
    // representation, so it must obey the same frozen input bound as the
    // raw expression: an escaping expansion that would push the canonical
    // form past the bound fails closed here (the round-trip invariant the
    // selector fuzz target found).
    if canonical.len() > SELECTOR_INPUT_MAX_BYTES {
      return Err(Error::invalid_input("selector input"));
    }
    // Reparse the joined canonical text so the stored predicate list is
    // exactly the canonical form's parse (canonical text round-trips).
    let reparsed = Self::parse_predicates(&canonical)?;
    Ok(Self {
      canonical: Arc::from(canonical),
      predicates: reparsed,
    })
  }

  /// Parses the already-canonical text back into predicates; the
  /// canonical form is inside every bound, so this cannot fail, and a
  /// failure is an internal invariant break.
  fn parse_predicates(canonical: &str) -> Result<Vec<Predicate>> {
    let mut parser = SelectorParser::new(canonical);
    Self::parse_predicate_stream(&mut parser, false)
  }

  /// The one predicate-parsing loop behind both entry points: raw input
  /// enforces the predicate-count bound, the canonical reparse does not
  /// (deduplication can only shrink it).
  fn parse_predicate_stream(
    parser: &mut SelectorParser<'_>, enforce_predicate_bound: bool,
  ) -> Result<Vec<Predicate>> {
    let mut predicates = Vec::new();
    loop {
      parser.skip_whitespace();
      if parser.peek().is_none() {
        break;
      }
      if enforce_predicate_bound && predicates.len() >= SELECTOR_MAX_PREDICATES {
        return Err(Error::resource_exhausted("selector predicates"));
      }
      let predicate = if parser.peek() == Some('!') {
        parser.advance();
        Predicate::NotExists(parser.parse_key()?)
      } else {
        let key = parser.parse_key()?;
        parser
          .parse_operator_tail(&key)?
          .unwrap_or(Predicate::Exists(key))
      };
      predicates.push(predicate);
    }
    Ok(predicates)
  }

  pub fn as_str(&self) -> &str {
    &self.canonical
  }

  /// Whether every predicate is satisfied under `lookup` (the single
  /// evaluator shared by node-label selection and reserved-aware resource
  /// selection).
  pub(crate) fn matches_with<'a>(&self, lookup: impl Fn(&QualifiedTag) -> Option<&'a str>) -> bool {
    self
      .predicates
      .iter()
      .all(|predicate| predicate.matches(&lookup))
  }

  /// Whether every predicate is satisfied by the node-owned `labels`.
  /// Node descriptors never carry reserved resource labels, so lookups
  /// resolve only the `labels` category.
  pub(crate) fn matches(&self, labels: &LabelSet) -> bool {
    fn lookup<'a>(labels: &'a LabelSet) -> impl Fn(&QualifiedTag) -> Option<&'a str> {
      move |tag| {
        LabelKey::from_label_tag(tag)
          .and_then(|key| labels.get(&key))
          .map(|value| value.as_str())
      }
    }
    self.matches_with(lookup(labels))
  }
}

impl fmt::Debug for Selector {
  fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
    formatter
      .debug_tuple("Selector")
      .field(&self.canonical)
      .finish()
  }
}

/// The sealed incremental view of label-matching member candidates. Core
/// implements it over the owner-marked descriptor store; external load
/// balancers consume pages but cannot substitute an unvalidated population.
pub trait CandidateNodeReader: private::Sealed + fmt::Debug + Send + Sync {
  /// Emits the next bounded page of descriptor-bearing members whose
  /// owned labels satisfy `selector`, in canonical node order.
  fn next_matching_nodes<'a>(
    &'a self, selector: &'a Selector, cursor: Option<PageCursor>, limit: usize,
  ) -> BoxFuture<'a, Result<MemberPage>>;
}

/// Prevents external implementations of the sealed reader traits.
pub(crate) mod private {
  pub trait Sealed {}
}

/// The caller-registered policy that picks exactly one eligible
/// destination from the incrementally exposed matching candidates.
pub trait LoadBalancingPolicy: fmt::Debug + Send + Sync + 'static {
  /// Selects exactly one eligible NodeId among the matching candidates.
  /// Implementations consume bounded pages; core independently validates
  /// the returned ID against the authoritative descriptor store, so an ID
  /// outside the observed pages fails closed at the route boundary.
  fn select<'a>(
    &'a self, selector: &'a Selector, candidates: &'a dyn CandidateNodeReader,
  ) -> BoxFuture<'a, Result<NodeId>>;
}

/// Parses one built-in policy's canonical tag once per static slot: the
/// literal is a fixed canonical constant, so the impossible parse failure
/// surfaces as an internal error.
fn builtin_tag(
  slot: &'static OnceLock<std::result::Result<QualifiedTag, ()>>, literal: &'static str,
  what: &'static str,
) -> Result<QualifiedTag> {
  slot
    .get_or_init(|| QualifiedTag::parse(literal).map_err(|_| ()))
    .clone()
    .map_err(|_| Error::internal(what))
}

/// The built-in load-balancing policy: the first matching candidate in
/// canonical node order. It is the default lane for label-addressed
/// delivery: the node builder installs it under its well-known tag, and a
/// caller that wants a different selection rule registers their own
/// [`LoadBalancingPolicy`] and names that tag; builtin and
/// caller policies have no functional difference.
#[derive(Debug, Default)]
pub struct DefaultLoadBalancer;

impl DefaultLoadBalancer {
  /// The well-known tag the built-in policy is registered under.
  pub const TAG: &str = "radiata.woooo.tech/route-policies/first-match";

  /// The built-in policy's canonical tag, parsed once. The literal is a
  /// fixed canonical constant; the impossible parse failure surfaces as
  /// an internal error.
  pub(crate) fn tag() -> Result<QualifiedTag> {
    static TAG: OnceLock<std::result::Result<QualifiedTag, ()>> = OnceLock::new();
    builtin_tag(&TAG, Self::TAG, "built-in load balancer tag")
  }
}

impl LoadBalancingPolicy for DefaultLoadBalancer {
  fn select<'a>(
    &'a self, selector: &'a Selector, candidates: &'a dyn CandidateNodeReader,
  ) -> BoxFuture<'a, Result<NodeId>> {
    Box::pin(async move {
      // The first page's first member: candidates stream in canonical
      // node order, so this is the canonical first match. Core
      // re-validates the pick against the descriptor store.
      let page = candidates.next_matching_nodes(selector, None, 1).await?;
      page
        .items()
        .first()
        .map(|view| view.node_id().clone())
        .ok_or_else(|| Error::route_unavailable("packet candidates"))
    })
  }
}

/// The per-hop route state carried in one open frame beyond the identity
/// fields the frame itself already holds (trace, source, destination).
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct HopState {
  pub(crate) current: NodeId,
  pub(crate) visited: Vec<NodeId>,
  pub(crate) remaining_hops: u32,
  /// The remaining path after `current`, ending at the destination. Empty
  /// means the next holder plans the remainder from itself.
  pub(crate) path: Vec<NodeId>,
}

/// The checked outcome of receiving one routed packet at `local`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum RouteProgress {
  /// This node is the selected destination; the stream is admitted
  /// locally through the ordinary incoming-stream admission path.
  Arrive,
  /// Forward along exactly one validated next hop with the advanced
  /// context. The forwarder never branches the body.
  Continue {
    next_hop: NodeId,
    context: RouteContext,
  },
}

/// The routing envelope of one packet (trace metadata: identity, selected
/// destination, progress, never payload bytes). The per-hop route state
/// is embedded whole ([`HopState`]), so the wire projection is a move,
/// never a field-for-field copy.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RouteContext {
  trace_id: TraceId,
  source: NodeId,
  destination: NodeId,
  hop: HopState,
}

impl RouteContext {
  /// Builds the origin envelope: the source holds the packet, the planned
  /// path is the route the attempt will walk (empty for a direct
  /// delivery), and the full caller-selected budget remains.
  pub(crate) fn new(
    trace_id: TraceId, source: NodeId, destination: NodeId, path: Vec<NodeId>, max_hops: u32,
  ) -> Self {
    Self {
      trace_id,
      hop: HopState {
        current: source.clone(),
        visited: Vec::new(),
        remaining_hops: max_hops,
        path,
      },
      source,
      destination,
    }
  }

  /// The trace this routing context was opened for. Test-only: no
  /// production reader and no fuzz target observes it, so it is not
  /// compiled into either shipped surface.
  #[cfg(test)]
  pub fn trace_id(&self) -> &TraceId {
    &self.trace_id
  }

  pub fn source(&self) -> &NodeId {
    &self.source
  }

  /// The selected destination: the exact target node or the node the
  /// registered load balancer selected for a matching-label target.
  #[cfg(any(test, fuzzing))]
  pub fn destination(&self) -> &NodeId {
    &self.destination
  }

  /// The node that most recently held (and sent) this packet.
  pub fn current(&self) -> &NodeId {
    &self.hop.current
  }

  /// The ordered chain of holders before the current one, starting at the
  /// source.
  pub fn visited(&self) -> &[NodeId] {
    &self.hop.visited
  }

  /// The remaining path after the current holder, ending at the
  /// destination. Empty when the current holder must plan the remainder
  /// itself.
  pub fn path(&self) -> &[NodeId] {
    &self.hop.path
  }

  /// The hop budget still available to this delivery attempt.
  pub fn remaining_hops(&self) -> u32 {
    self.hop.remaining_hops
  }

  /// Projects the wire-carried per-hop state out of the envelope: a move,
  /// because the state is embedded whole.
  pub(crate) fn into_hop_state(self) -> HopState {
    self.hop
  }

  /// The same envelope with its remaining path dropped: a re-dispatched
  /// alternative branch at this hop plans its own path.
  pub(crate) fn replanned(mut self) -> Self {
    self.hop.path = Vec::new();
    self
  }

  /// Rebuilds the envelope from one decoded open frame. A frame without a
  /// route state is a direct delivery: the authenticated source
  /// held the packet and sent it directly.
  pub(crate) fn from_frame(
    trace_id: TraceId, source: NodeId, destination: NodeId, route: Option<HopState>,
  ) -> Self {
    match route {
      Some(hop) => Self {
        trace_id,
        source,
        destination,
        hop,
      },
      None => Self::new(trace_id, source, destination, Vec::new(), 1),
    }
  }

  /// Splits off the first hop, leaving the plan's tail in the envelope.
  /// The origin dispatches directly; relays advance the holder and charge
  /// the hop budget before dispatch.
  pub(crate) fn dispatch(self) -> Result<(NodeId, Self)> {
    let mut hops = self.hop.path.into_iter();
    let next_hop = hops
      .next()
      .ok_or_else(|| Error::invalid_input("route path"))?;
    Ok((
      next_hop,
      Self {
        hop: HopState {
          path: hops.collect(),
          ..self.hop
        },
        trace_id: self.trace_id,
        source: self.source,
        destination: self.destination,
      },
    ))
  }

  /// Authenticate the holder and check arrival before charging this relay.
  /// Both planning and validation use the budget left for downstream relays.
  fn begin_forwarding(&mut self, local: &NodeId, peer: &NodeId) -> Result<bool> {
    if self.hop.current != *peer {
      return Err(Error::not_trusted("route holder"));
    }
    if self.destination == *local {
      return Ok(false);
    }
    self.hop.remaining_hops = self
      .hop
      .remaining_hops
      .checked_sub(1)
      .ok_or_else(|| Error::resource_exhausted("route hops"))?;
    Ok(true)
  }

  /// The path is followed without per-hop re-validation: it was planned
  /// (or named and validated) once at the origin, and its construction is
  /// what makes the walk loop-free. The `plan` closure runs only when the
  /// remaining path is exhausted at a node that is not the destination
  /// (the unlearned fallback, and the alternative branch of a re-dispatch),
  /// and core re-validates what it returns (`InvalidInput` unless it is
  /// non-empty and duplicate-free, `ResourceExhausted` beyond the budget).
  pub(crate) fn receive(
    mut self, local: &NodeId, peer: &NodeId, plan: impl FnOnce(&Self) -> Result<Vec<NodeId>>,
  ) -> Result<RouteProgress> {
    if !self.begin_forwarding(local, peer)? {
      return Ok(RouteProgress::Arrive);
    }
    let planned = if self.path().is_empty() {
      let path = plan(&self)?;
      validate_planned_path(&path, self.remaining_hops())?;
      Some(path)
    } else {
      None
    };
    let (next_hop, context) = self.forward(local, planned)?;
    Ok(RouteProgress::Continue { next_hop, context })
  }

  /// After `begin_forwarding` charges this relay, join the checked plan
  /// to the route so far and advance the holder.
  fn forward(mut self, local: &NodeId, planned: Option<Vec<NodeId>>) -> Result<(NodeId, Self)> {
    if let Some(path) = planned {
      // `plan_of` or `receive` checked the plan in isolation. Filtering
      // live candidates protects only its first hop, not a policy suffix.
      if path
        .iter()
        .any(|hop| hop == self.source() || hop == self.current() || self.visited().contains(hop))
      {
        return Err(Error::invalid_input("route path"));
      }
      self.hop.path = path;
    }
    if self.remaining_hops() == 0 && self.path().first() != Some(&self.destination) {
      return Err(Error::route_unavailable("route hops"));
    }
    let previous = mem::replace(&mut self.hop.current, local.clone());
    self.hop.visited.push(previous);
    self.dispatch()
  }
}

/// Validates one planned path at the route boundary: non-empty,
/// duplicate-free, and inside the remaining hop budget. A plan is a
/// prefix of a route (it may stop short of the destination, in which case
/// the node that receives its last entry plans the rest), so the plan's
/// own end is not the destination. The first hop's liveness is the
/// dispatching node's own check (it holds the session table).
///
/// The budget counts relays, not path entries: the origin's dispatch
/// consumes no budget, each relay consumes one, and arrival is checked
/// before the budget, so a path of `remaining_hops + 1` entries (the
/// relays plus the destination) is exactly what the walk can carry.
pub(crate) fn validate_planned_path(path: &[NodeId], remaining_hops: u32) -> Result<()> {
  validate_path_shape(path, path_entry_bound(remaining_hops), "route path")
}

/// The path-entry bound of one hop budget, shared by every path
/// validator: the origin's dispatch consumes no budget and arrival is
/// checked before it, so `max_hops` relays carry at most
/// `max_hops + 1` entries.
pub(crate) fn path_entry_bound(max_hops: u32) -> usize {
  usize::try_from(max_hops)
    .unwrap_or(usize::MAX)
    .saturating_add(1)
}

/// Validates the shared route-path shape: non-empty, no longer than
/// `max_entries` entries, and duplicate-free. Every named-path and
/// planned-path admission goes through this one check so the shape rules
/// cannot drift between boundaries.
pub(crate) fn validate_path_shape(
  path: &[NodeId], max_entries: usize, context: &'static str,
) -> Result<()> {
  if path.is_empty() {
    return Err(Error::invalid_input(context));
  }
  if path.len() > max_entries {
    return Err(Error::resource_exhausted(context));
  }
  if !path_duplicate_free(path) {
    return Err(Error::invalid_input(context));
  }
  Ok(())
}

/// The duplicate-free test shared by every path and chain check,
/// including the wire decode's structural checks.
pub(crate) fn path_duplicate_free(path: &[NodeId]) -> bool {
  path.iter().collect::<BTreeSet<_>>().len() == path.len()
}

/// Validates one decoded open frame's routing envelope at the local
/// admission boundary (stream admission, not forwarding). The envelope is
/// re-checked against the session-authenticated `peer` before anything
/// else, and a frame with no route state (a direct delivery) authenticates
/// only through the exact source-peer match. Forwarding is never a valid
/// outcome at this boundary (the frame either arrives exactly at `local`
/// or fails closed), so the plan is hardcoded to a typed refusal.
pub(crate) fn receive_open_envelope(
  trace_id: TraceId, source: NodeId, destination: NodeId, route: Option<HopState>, local: &NodeId,
  peer: &NodeId,
) -> Result<RouteProgress> {
  RouteContext::from_frame(trace_id, source, destination, route)
    .receive(local, peer, |_| Err(Error::unsupported("route forwarding")))
}

/// The descriptor-store-backed candidate reader: streams bounded pages of
/// live members whose owned labels satisfy the selector, in canonical node
/// order (candidates are exposed incrementally, never as a
/// whole-population allocation).
#[derive(Debug)]
pub(crate) struct StoreCandidateReader {
  snapshot: Box<dyn StoreSnapshot>,
}

impl StoreCandidateReader {
  pub(crate) fn new(snapshot: Box<dyn StoreSnapshot>) -> Self {
    Self { snapshot }
  }
}

impl private::Sealed for StoreCandidateReader {}

impl CandidateNodeReader for StoreCandidateReader {
  fn next_matching_nodes<'a>(
    &'a self, selector: &'a Selector, cursor: Option<PageCursor>, limit: usize,
  ) -> BoxFuture<'a, Result<MemberPage>> {
    Box::pin(async move {
      let limit = limit.clamp(1, PAGE_MAX_ITEMS);
      let namespace = descriptor_namespace()?;
      let snapshot = self.snapshot.as_ref();
      let leave = families::namespace(LEAVE_NAMESPACE)?;
      let mut items = Vec::new();
      let mut next = cursor.map(|cursor| cursor.as_bytes().to_vec());
      // Check terminal keys on the descriptor snapshot, without collecting
      // the entire departed population. Refill skipped slots before exposing
      // a page: even a limit-one reader must see the first eligible match.
      loop {
        let batch = scan_paged(
          snapshot,
          &namespace,
          &[],
          next.as_deref(),
          limit - items.len(),
          |_key, bytes| {
            Ok(
              decode_stored_row(bytes)
                .ok()
                .filter(|descriptor| selector.matches(descriptor.labels())),
            )
          },
        )
        .await?;
        for descriptor in batch.items {
          let node = descriptor.node();
          if snapshot
            .get(&leave, &leave_record_key(node))
            .await?
            .is_some()
          {
            continue;
          }
          items.push(member_view(&descriptor, ConnectivityStatus::Unknown)?);
        }
        next = batch.next;
        if items.len() == limit || next.is_none() {
          return finish_page(Paged { items, next }, MemberPage::new);
        }
      }
    })
  }
}

/// The sealed per-hop decision inputs handed to a registered
/// [`RouteNextHop`] policy: the packet's trace, the final destination,
/// this node, the hop budget left for the attempt, and the live session
/// peers available as next hops (canonical order).
#[derive(Debug)]
pub struct NextHopView<'a> {
  pub(crate) trace: &'a TraceId,
  pub(crate) destination: &'a NodeId,
  pub(crate) local: &'a NodeId,
  pub(crate) peers: &'a [NodeId],
  pub(crate) remaining_hops: u32,
}

impl NextHopView<'_> {
  /// The routed packet's trace id: stable across every hop of one
  /// delivery attempt and fresh per retry, so a policy can spread retry
  /// attempts across candidate relays while staying deterministic for a
  /// given attempt.
  pub fn trace(&self) -> &TraceId {
    self.trace
  }

  pub fn destination(&self) -> &NodeId {
    self.destination
  }

  pub fn local(&self) -> &NodeId {
    self.local
  }

  /// The live authenticated peers eligible as the first hop of the plan.
  pub fn peers(&self) -> &[NodeId] {
    self.peers
  }

  /// The hop budget left for this delivery attempt: the number of relays
  /// the plan may still traverse. The origin's dispatch is free, the
  /// local relay is already charged, and arrival is free, so a plan of
  /// `remaining_hops + 1` entries (the relays plus the destination) is
  /// exactly what the walk can carry, and a policy bounds its path by
  /// that.
  pub fn remaining_hops(&self) -> u32 {
    self.remaining_hops
  }
}

/// A registered stream or node-level route policy. For a remote target
/// without a caller-named path the stream policy decides first, even if
/// the destination is directly connected. A plan must be non-empty,
/// duplicate-free, no longer than `remaining_hops + 1` entries, and start
/// at one of [`NextHopView::peers`].
pub trait RouteNextHop: fmt::Debug + Send + Sync + 'static {
  /// The ordered path toward [`NextHopView::destination`], excluding
  /// [`NextHopView::local`]. A prefix leaves the remaining route to the
  /// node-level policy at its last hop.
  ///
  /// `Ok(None)` from a stream policy defers to direct delivery when
  /// connected and to the node-level policy otherwise. An error or an
  /// invalid plan is a refusal, not a defer signal.
  fn plan<'a>(&'a self, view: NextHopView<'a>) -> BoxFuture<'a, Result<Option<Vec<NodeId>>>>;
}

/// The built-in next-hop policy prefers a direct session, then a
/// minimum-cost path through recent link-state reports within the relay
/// budget. Reports are clues, not proof of connectivity. Only the next
/// hop is used: each relay can plan around a changed link.
///
/// Local outcomes affect only this destination's first-hop preference.
/// When the graph is incomplete, try a recent successful relay or rank
/// live peers by trace. A definite dead end before admission permits
/// bounded exploration; an ambiguous admission does not.
///
/// This is the default policy: the node builder registers it under
/// [`DefaultNextHop::TAG`], and a node
/// without a caller-selected route policy resolves to that tag, so
/// multi-hop relay works out of the box. [`crate::NodeConfig::
/// with_route_policy`] selects a different registered policy instead;
/// the builtin domain is insertion-once reserved, so a caller policy
/// can never claim or replace [`DefaultNextHop::TAG`].
///
/// A standalone [`DefaultNextHop::default`] instance carries no learned
/// topology: it is the fallback algorithm on its own, which is exactly
/// what a caller delegating to it from a wrapper policy wants.
#[derive(Debug, Default)]
pub struct DefaultNextHop {
  /// The node's learned topology, shared with the routing plane that
  /// records every observed outcome. `None` for a standalone instance.
  graph: Option<Arc<TopologyGraph>>,
}

impl DefaultNextHop {
  /// The well-known tag the built-in policy is registered under.
  pub const TAG: &str = "radiata.woooo.tech/route-policies/default";

  /// The built-in policy's canonical tag, parsed once. The literal is a
  /// fixed canonical constant; the impossible parse failure surfaces as
  /// an internal error.
  pub(crate) fn tag() -> Result<QualifiedTag> {
    static TAG: OnceLock<std::result::Result<QualifiedTag, ()>> = OnceLock::new();
    builtin_tag(&TAG, Self::TAG, "built-in next-hop policy tag")
  }

  /// The node-scoped instance: the same algorithm over the node's learned
  /// topology.
  pub(crate) fn with_graph(graph: Arc<TopologyGraph>) -> Self {
    Self { graph: Some(graph) }
  }

  /// The trace-keyed relay rank of one candidate peer. The hash is keyed
  /// by the current attempt's trace, so the same attempt ranks a peer
  /// identically at every evaluation and a retry attempt (fresh trace)
  /// ranks it independently.
  fn rank(trace: &TraceId, peer: &NodeId) -> u64 {
    let mut hasher = DefaultHasher::new();
    Hash::hash(&(trace.as_str(), peer.as_str()), &mut hasher);
    Hasher::finish(&hasher)
  }
}

impl RouteNextHop for DefaultNextHop {
  fn plan<'a>(&'a self, view: NextHopView<'a>) -> BoxFuture<'a, Result<Option<Vec<NodeId>>>> {
    Box::pin(async move {
      // A connected destination is delivered directly: the plan is one
      // hop and the routing plane sends the frame over that session.
      if view.peers().contains(view.destination()) {
        return Ok(Some(vec![view.destination().clone()]));
      }
      // The learned topology is the primary answer: the cheapest known
      // path, bounded by the budget left and starting at a live peer.
      if let Some(path) = self.graph.as_ref().and_then(|graph| {
        graph.path(
          view.local(),
          view.destination(),
          view.peers(),
          view.remaining_hops(),
        )
      }) {
        tracing::info!(target: crate::packet::observe::TARGET, trace_id = %view.trace(),
          node = %view.local(), destination = %view.destination(), stage = "planned",
          remaining_hops = view.remaining_hops(), ?path, "preferred route, not a pinned path");
        return Ok(Some(path));
      }
      // Nothing learned yet: relay one hop, ranked per attempt.
      view
        .peers()
        .iter()
        .min_by_key(|peer| Self::rank(view.trace(), peer))
        .cloned()
        .map(|peer| Some(vec![peer]))
        .ok_or_else(|| Error::route_unavailable("no live peer to relay through"))
    })
  }
}

/// The built-in direct routing policy: the stream-level policy registered
/// under [`crate::RoutingPolicy::DIRECT`]. Its [`RouteNextHop`]
/// implementation always defers (this lane is never its own), so a
/// stream carrying it keeps the node-level route policy's behavior
/// (direct delivery when the destination is connected, the configured
/// policy's plan otherwise).
#[derive(Debug)]
pub(crate) struct DirectRouting;

impl RouteNextHop for DirectRouting {
  fn plan<'a>(&'a self, _view: NextHopView<'a>) -> BoxFuture<'a, Result<Option<Vec<NodeId>>>> {
    Box::pin(async { Ok(None) })
  }
}

/// The node-local routing policy map: the next-hop policies, the
/// stream-level routing policies, and the learned topology the built-in
/// policy plans over.
///
/// The map is born empty. [`Self::register_default`] installs the core
/// policies explicitly (the direct stream policy and the default next-hop
/// policy). Caller registrations under the built-in domain are refused.
pub(crate) struct RoutingRegistry {
  next_hops: BTreeMap<QualifiedTag, Arc<dyn RouteNextHop>>,
  routing_policies: BTreeMap<QualifiedTag, Arc<dyn RouteNextHop>>,
  /// The node-local learned topology: the routing plane records every
  /// observed route outcome here and the built-in policy plans over it.
  graph: Arc<TopologyGraph>,
}

impl RoutingRegistry {
  /// The empty routing map: no policy resolves until it is registered
  /// (explicitly, or through [`Self::register_default`]).
  pub(crate) fn new() -> Self {
    Self {
      next_hops: BTreeMap::new(),
      routing_policies: BTreeMap::new(),
      graph: Arc::new(TopologyGraph::new()),
    }
  }

  /// Installs only missing core policies, preserving the learned topology.
  pub(crate) fn register_default(&mut self) -> Result<&mut Self> {
    self
      .routing_policies
      .entry(RoutingPolicy::DIRECT.tag().clone())
      .or_insert_with(|| Arc::new(DirectRouting));
    self
      .next_hops
      .entry(DefaultNextHop::tag()?)
      .or_insert_with(|| Arc::new(DefaultNextHop::with_graph(Arc::clone(&self.graph))));
    Ok(self)
  }

  /// The node's learned topology.
  pub(crate) fn graph(&self) -> &Arc<TopologyGraph> {
    &self.graph
  }

  /// Registers one next-hop policy under a canonical tag. A duplicate tag
  /// is a conflict; registration never replaces an existing entry.
  pub(crate) fn register_next_hop(
    &mut self, tag: QualifiedTag, value: Arc<dyn RouteNextHop>,
  ) -> Result<&mut Self> {
    insert_once(&mut self.next_hops, tag, value, "next-hop registration")?;
    Ok(self)
  }

  /// Registers one stream-level routing policy under its canonical tag.
  /// A caller policy lives under a caller-owned domain: the built-in
  /// domain is reserved for the core direct policy. A duplicate tag is a
  /// conflict.
  pub(crate) fn register_routing_policy(
    &mut self, tag: QualifiedTag, value: Arc<dyn RouteNextHop>,
  ) -> Result<&mut Self> {
    require_caller_domain(tag.domain(), "routing policy tag")?;
    insert_once(
      &mut self.routing_policies,
      tag,
      value,
      "routing policy registration",
    )?;
    Ok(self)
  }

  pub(crate) fn next_hop_policy(&self, tag: &QualifiedTag) -> Option<&Arc<dyn RouteNextHop>> {
    self.next_hops.get(tag)
  }

  pub(crate) fn routing_policy(&self, tag: &QualifiedTag) -> Option<&Arc<dyn RouteNextHop>> {
    self.routing_policies.get(tag)
  }

  pub(crate) fn next_hop_count(&self) -> usize {
    self.next_hops.len()
  }

  pub(crate) fn routing_policy_count(&self) -> usize {
    self.routing_policies.len()
  }
}

impl Default for RoutingRegistry {
  fn default() -> Self {
    Self::new()
  }
}

impl fmt::Debug for RoutingRegistry {
  fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
    formatter
      .debug_struct("RoutingRegistry")
      .field("next_hops", &self.next_hop_count())
      .field("routing_policies", &self.routing_policy_count())
      .field("graph", &self.graph)
      .finish()
  }
}

/// The shared route-planning seam of the routing plane: resolves the
/// registered [`RouteNextHop`] policy named by `tag` against the route
/// view built from `trace`, `destination`, `local`, the alive `peers`,
/// and the budget left. `Ok(None)` means this lane yields no path (the
/// tag names no registered policy, or the policy deferred), and the
/// callers apply their own observability and fallback; the policy's own
/// rejection propagates as `Err`.
pub(crate) async fn resolve_plan(
  registry: &RoutingRegistry, tag: &QualifiedTag, trace: &TraceId, destination: &NodeId,
  local: &NodeId, peers: &[NodeId], remaining_hops: u32,
) -> Result<Option<Vec<NodeId>>> {
  let Some(policy) = registry.next_hop_policy(tag) else {
    return Ok(None);
  };
  plan_of(
    policy.as_ref(),
    trace,
    destination,
    local,
    peers,
    remaining_hops,
  )
  .await
}

/// One already-resolved policy's route plan: the same view
/// [`resolve_plan`] builds, for callers that hold the policy itself
/// (a stream's routing policy) in place of a node-level tag. `Ok(None)`
/// is the policy's explicit defer signal.
pub(crate) async fn plan_of(
  policy: &dyn RouteNextHop, trace: &TraceId, destination: &NodeId, local: &NodeId,
  peers: &[NodeId], remaining_hops: u32,
) -> Result<Option<Vec<NodeId>>> {
  let plan = policy
    .plan(NextHopView {
      trace,
      destination,
      local,
      peers,
      remaining_hops,
    })
    .await?;
  if let Some(path) = &plan {
    validate_planned_path(path, remaining_hops)?;
    if path.contains(local) || (path.last() != Some(destination) && path.contains(destination)) {
      return Err(Error::invalid_input("route path"));
    }
  }
  Ok(plan)
}

/// The origin's decided route for one outbound pump: the planned path and
/// the topology graph that observes the attempt's outcome. `None` at the
/// pump means a direct delivery: no route envelope and no topology
/// observation.
pub(crate) struct PlannedRoute {
  /// The preferred path or relay prefix. Empty for a direct session
  /// with a fallback if the session dies before enqueue.
  pub(crate) path: Vec<NodeId>,
  /// Only the built-in policy can explore alternative first hops. Take
  /// one live-neighbour snapshot lazily, on the first definite miss.
  pub(crate) fallback: Option<crate::session::stream::SessionTable>,
  /// The node's learned topology, which records the attempt's outcome.
  pub(crate) graph: Arc<TopologyGraph>,
}

#[cfg(test)]
mod tests {
  use std::sync::Arc;

  use proptest::strategy::Strategy as _;

  use super::{CandidateNodeReader, DefaultLoadBalancer, Selector, StoreCandidateReader};
  use crate::{
    Endpoint, ErrorKind, LabelKey, LabelSet, LabelValue, NodeId, Result, TraceId,
    provider::StorageFactory,
  };

  fn node(value: u8) -> NodeId {
    NodeId::parse(&format!("node-{value:021}")).unwrap()
  }

  /// The built-in default policy without learned topology is the
  /// trace-keyed single relay: deterministic for a given trace
  /// (order-independent), varying across fresh traces so caller retries
  /// explore different relay paths. An isolated node has no route.
  #[tokio::test]
  async fn the_unlearned_default_policy_relays_one_trace_keyed_hop() {
    use super::{DefaultNextHop, NextHopView, RouteNextHop};

    let destination = node(9);
    let local = node(0);
    let policy = DefaultNextHop::default();
    let trace = TraceId::parse("trace-000000000000000000001").unwrap();
    let peers: Vec<NodeId> = [4, 2, 7].iter().map(|value| node(*value)).collect();
    let mut picks = std::collections::BTreeSet::new();
    for ordering in [[4, 2, 7], [7, 4, 2], [2, 7, 4]] {
      let shuffled: Vec<NodeId> = ordering.iter().map(|value| node(*value)).collect();
      let view = NextHopView {
        trace: &trace,
        destination: &destination,
        local: &local,
        peers: &shuffled,
        remaining_hops: 4,
      };
      let plan = policy.plan(view).await.unwrap().unwrap();
      assert_eq!(
        plan.len(),
        1,
        "the unlearned fallback relays exactly one hop"
      );
      picks.insert(plan[0].clone());
    }
    assert_eq!(
      picks.len(),
      1,
      "one trace must pick one relay regardless of peer order"
    );
    // Fresh traces (retry attempts) explore the candidate set: over 64
    // traces, several distinct relays win.
    let mut winners = std::collections::BTreeSet::new();
    for seed in 1..=64_u32 {
      let trace = TraceId::parse(&format!("trace-{seed:021}")).unwrap();
      let view = NextHopView {
        trace: &trace,
        destination: &destination,
        local: &local,
        peers: &peers,
        remaining_hops: 4,
      };
      winners.insert(policy.plan(view).await.unwrap().unwrap()[0].clone());
    }
    assert!(
      winners.len() >= 2,
      "retry attempts must not all repeat one relay: {winners:?}"
    );
    let view = NextHopView {
      trace: &trace,
      destination: &destination,
      local: &local,
      peers: &[],
      remaining_hops: 4,
    };
    let error = policy.plan(view).await.unwrap_err();
    assert_eq!(error.kind(), ErrorKind::RouteUnavailable);
  }

  /// A connected destination is planned directly, and a learned path is
  /// planned whole: the built-in dispatcher uses its first hop.
  #[tokio::test]
  async fn the_default_policy_plans_direct_and_learned_paths() {
    use super::{DefaultNextHop, NextHopView, RouteNextHop, TopologyGraph};

    let trace = TraceId::parse("trace-000000000000000000001").unwrap();
    let local = node(1);
    let destination = node(9);
    let graph = Arc::new(TopologyGraph::new());
    let policy = DefaultNextHop::with_graph(Arc::clone(&graph));

    // A connected destination: one hop, the destination itself.
    let peers = [node(9), node(2)];
    let plan = policy
      .plan(NextHopView {
        trace: &trace,
        destination: &destination,
        local: &local,
        peers: &peers,
        remaining_hops: 4,
      })
      .await
      .unwrap()
      .unwrap();
    assert_eq!(plan, vec![node(9)]);

    // A learned path: the whole path, not just its first hop.
    graph.report(&local, &node(2), &[(node(5), 10)]);
    graph.report(&local, &node(5), &[(destination.clone(), 10)]);
    let peers = [node(2), node(3)];
    let plan = policy
      .plan(NextHopView {
        trace: &trace,
        destination: &destination,
        local: &local,
        peers: &peers,
        remaining_hops: 4,
      })
      .await
      .unwrap()
      .unwrap();
    assert_eq!(plan, vec![node(2), node(5), node(9)]);
  }

  /// The policy view exposes the hop budget left for the attempt, so a
  /// policy can bound its plan by it, and the built-in policy's
  /// learned plan respects that bound.
  #[tokio::test]
  async fn the_policy_view_exposes_the_remaining_hop_budget() {
    use std::sync::atomic::{AtomicU32, Ordering};

    use super::{DefaultNextHop, NextHopView, RouteNextHop, TopologyGraph};

    #[derive(Debug)]
    struct BudgetProbe {
      seen: Arc<AtomicU32>,
    }

    impl RouteNextHop for BudgetProbe {
      fn plan<'a>(
        &'a self, view: NextHopView<'a>,
      ) -> crate::api::BoxFuture<'a, Result<Option<Vec<NodeId>>>> {
        self.seen.store(view.remaining_hops(), Ordering::SeqCst);
        Box::pin(async move { Ok(Some(vec![view.destination().clone()])) })
      }
    }

    let trace = TraceId::parse("trace-000000000000000000001").unwrap();
    let local = node(1);
    let destination = node(9);
    let peers = [node(2)];
    let seen = Arc::new(AtomicU32::new(0));
    let probe = BudgetProbe {
      seen: Arc::clone(&seen),
    };
    let plan = probe
      .plan(NextHopView {
        trace: &trace,
        destination: &destination,
        local: &local,
        peers: &peers,
        remaining_hops: 3,
      })
      .await
      .unwrap()
      .unwrap();
    assert_eq!(plan, vec![destination]);
    assert_eq!(seen.load(Ordering::SeqCst), 3);

    // The built-in policy bounds its learned plan by the same budget: a
    // learned two-relay path is planned with two relays left and refused
    // with one (the budget pays for the relays, and the destination is
    // reached before it is checked).
    let graph = Arc::new(TopologyGraph::new());
    graph.report(&local, &node(2), &[(node(5), 10)]);
    graph.report(&local, &node(5), &[(node(9), 10)]);
    let policy = DefaultNextHop::with_graph(graph);
    let plan = policy
      .plan(NextHopView {
        trace: &trace,
        destination: &node(9),
        local: &local,
        peers: &peers,
        remaining_hops: 2,
      })
      .await
      .unwrap()
      .unwrap();
    assert_eq!(plan, vec![node(2), node(5), node(9)]);
    let plan = policy
      .plan(NextHopView {
        trace: &trace,
        destination: &node(9),
        local: &local,
        peers: &peers,
        remaining_hops: 1,
      })
      .await
      .unwrap()
      .unwrap();
    assert_eq!(
      plan,
      vec![node(2)],
      "a plan that cannot fit the budget falls back to one relay hop"
    );
  }

  fn key(name: &str) -> LabelKey {
    LabelKey::parse(&format!("radiata.woooo.tech/labels/{name}")).unwrap()
  }

  fn labels(entries: &[(&str, &str)]) -> LabelSet {
    let mut set = LabelSet::new();
    for (name, value) in entries {
      set = set
        .insert(key(name), LabelValue::parse(value).unwrap())
        .unwrap();
    }
    set
  }

  // ---- route-context mutation fails before forwarding ----

  /// A frame whose claimed current holder differs from the
  /// session-authenticated peer is rejected before any progress decision.
  #[test]
  fn mutated_current_holder_fails_closed() {
    let context = crate::routing::RouteContext::new(
      TraceId::generate(&crate::api::SystemEntropy).unwrap(),
      node(1),
      node(3),
      vec![node(2), node(3)],
      4,
    );
    // The envelope claims node(1) is the holder, but the authenticated
    // session peer is node(9): an endpoint substitution.
    let error = context
      .receive(&node(2), &node(9), |_| Ok(vec![node(3)]))
      .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::NotTrusted);
  }

  /// A plan that the local node has to compute is validated at the route
  /// boundary: it must be non-empty, duplicate-free, and no longer than
  /// `remaining_hops + 1` entries (the budget pays for the relays, and the
  /// destination is reached before it is checked). The carried path is
  /// followed without per-hop re-validation (the origin planned it once),
  /// so only the peer check and the budget gate a followed path.
  #[test]
  fn a_planned_path_is_validated_at_the_route_boundary() {
    let trace = TraceId::generate(&crate::api::SystemEntropy).unwrap();
    // An exhausted path at a non-destination node: the plan decides.
    let context = crate::routing::RouteContext::new(trace.clone(), node(1), node(4), Vec::new(), 4);
    for (plan, expected) in [
      (Vec::new(), ErrorKind::InvalidInput),
      (vec![node(3), node(3)], ErrorKind::InvalidInput),
      (
        vec![node(3), node(5), node(6), node(7), node(4)],
        ErrorKind::ResourceExhausted,
      ),
    ] {
      let error = context
        .clone()
        .receive(&node(2), &node(1), |_| Ok(plan.clone()))
        .unwrap_err();
      assert_eq!(error.kind(), expected, "plan {plan:?}");
    }
    // A well-formed plan is followed from its head, and a plan that stops
    // short of the destination is a prefix the next holder continues.
    for (plan, head, tail) in [
      (
        vec![node(3), node(5), node(6), node(4)],
        node(3),
        vec![node(5), node(6), node(4)],
      ),
      (vec![node(3)], node(3), Vec::new()),
    ] {
      match context
        .clone()
        .receive(&node(2), &node(1), |view| {
          assert_eq!(view.remaining_hops(), 3);
          Ok(plan.clone())
        })
        .unwrap()
      {
        crate::routing::RouteProgress::Continue { next_hop, context } => {
          assert_eq!(next_hop, head);
          assert_eq!(context.path(), tail.as_slice());
        }
        crate::routing::RouteProgress::Arrive => panic!("mid-route arrival"),
      }
    }
  }

  #[tokio::test]
  async fn relay_policy_cannot_append_a_return_to_an_earlier_holder() {
    #[derive(Debug)]
    struct Detour(NodeId);

    impl super::RouteNextHop for Detour {
      fn plan<'a>(
        &'a self, _: super::NextHopView<'a>,
      ) -> crate::BoxFuture<'a, Result<Option<Vec<NodeId>>>> {
        Box::pin(async { Ok(Some(vec![node(5), self.0.clone(), node(9)])) })
      }
    }

    // 1 -> 2 -> 3 arrives at 4. Only 5 is a live candidate, but the
    // policy can still name an earlier holder after that first hop.
    let mut context = super::RouteContext::from_frame(
      TraceId::generate(&crate::api::SystemEntropy).unwrap(),
      node(1),
      node(9),
      Some(super::HopState {
        current: node(3),
        visited: vec![node(1), node(2)],
        remaining_hops: 3,
        path: Vec::new(),
      }),
    );
    assert!(context.begin_forwarding(&node(4), &node(3)).unwrap());
    for detour in [1, 2, 3, 6] {
      let plan = super::plan_of(
        &Detour(node(detour)),
        context.trace_id(),
        context.destination(),
        &node(4),
        &[node(5)],
        context.remaining_hops(),
      )
      .await
      .unwrap();
      let result = context.clone().forward(&node(4), plan);
      if detour == 6 {
        let (next, advanced) = result.unwrap();
        assert_eq!(next, node(5));
        assert_eq!(advanced.path(), [node(6), node(9)]);
      } else {
        assert_eq!(result.unwrap_err().kind(), ErrorKind::InvalidInput);
      }
    }
  }

  // ---- label-target selection without unauthorized routing ----

  /// The selector grammar parses within bounds, canonicalizes equivalent
  /// forms to one representation, and evaluates existence and equality.
  #[test]
  fn selectors_parse_canonicalize_and_match() {
    let selector =
      Selector::parse("radiata.woooo.tech/labels/zone=edge radiata.woooo.tech/labels/gpu").unwrap();
    // Canonical order sorts keys; the same predicates in another order or
    // with extra whitespace converge to one selector.
    let reordered =
      Selector::parse("  radiata.woooo.tech/labels/gpu   radiata.woooo.tech/labels/zone=edge ")
        .unwrap();
    assert_eq!(selector, reordered);
    assert_eq!(
      selector.as_str(),
      "radiata.woooo.tech/labels/gpu radiata.woooo.tech/labels/zone=edge"
    );

    let matching = labels(&[("gpu", "yes"), ("zone", "edge")]);
    assert!(selector.matches(&matching));
    // Equality is exact; existence only requires presence.
    assert!(!selector.matches(&labels(&[("gpu", "yes"), ("zone", "core")])));
    assert!(
      !selector.matches(&labels(&[("zone", "edge")])),
      "existence of gpu is unsatisfied"
    );
    assert!(!selector.matches(&LabelSet::new()));

    // Malformed input fails without panic.
    assert_eq!(
      Selector::parse("").unwrap_err().kind(),
      ErrorKind::InvalidInput
    );
    assert_eq!(
      Selector::parse("not-a-tag").unwrap_err().kind(),
      ErrorKind::InvalidInput
    );
    assert_eq!(
      Selector::parse("radiata.woooo.tech/features/not-a-label")
        .unwrap_err()
        .kind(),
      ErrorKind::InvalidInput
    );
  }

  fn descriptor_with_labels(
    node_index: u8, revision: u64, set: LabelSet,
  ) -> crate::membership::NodeDescriptor {
    let public_key = crate::identity::testing::scripted_public_key(u64::from(node_index));
    crate::membership::NodeDescriptor::new(
      node(node_index),
      public_key,
      vec![Endpoint::parse(&format!("wss://node-{node_index}:9000")).unwrap()],
      revision,
      1,
    )
    .with_labels(set)
  }

  async fn candidate_store() -> Arc<dyn StorageFactory> {
    let factory: Arc<dyn StorageFactory> =
      Arc::new(crate::storage::contract::ReferenceFactory::new(
        crate::storage::contract::required_capabilities(),
      ));
    let store = crate::storage::MetadataStore::open(&factory, std::time::Duration::from_secs(10))
      .await
      .unwrap();
    for index in 1..=5_u8 {
      let set = if index % 2 == 0 {
        labels(&[("gpu", "yes"), ("zone", "edge")])
      } else {
        labels(&[("zone", "core")])
      };
      crate::membership::store::store_descriptor(
        &store,
        &crate::api::SystemEntropy,
        &descriptor_with_labels(index, 1, set),
      )
      .await
      .unwrap();
    }
    factory
  }

  async fn candidate_reader() -> StoreCandidateReader {
    let factory = candidate_store().await;
    let store = crate::storage::MetadataStore::open(&factory, std::time::Duration::from_secs(10))
      .await
      .unwrap();
    StoreCandidateReader::new(store.snapshot().await.unwrap())
  }

  /// Candidates stream in bounded pages in canonical node order, exposing
  /// only live members whose owned labels match, never a whole-population
  /// allocation.
  #[tokio::test]
  async fn matching_candidates_stream_in_bounded_pages() {
    let reader = candidate_reader().await;
    let selector = Selector::parse("radiata.woooo.tech/labels/zone=edge").unwrap();

    // Nodes 2 and 4 carry zone=edge; page limit one forces two pages, and
    // the trailing non-matching member ends the stream on a third call.
    let page = reader
      .next_matching_nodes(&selector, None, 1)
      .await
      .unwrap();
    assert_eq!(page.items().len(), 1);
    assert_eq!(page.items()[0].node_id(), &node(2));
    assert!(page.items()[0].labels().get(&key("zone")).is_some());
    let cursor = page.next().unwrap().clone();
    let page = reader
      .next_matching_nodes(&selector, Some(cursor), 1)
      .await
      .unwrap();
    assert_eq!(page.items().len(), 1);
    assert_eq!(page.items()[0].node_id(), &node(4));
    let cursor = page.next().unwrap().clone();
    let page = reader
      .next_matching_nodes(&selector, Some(cursor), 1)
      .await
      .unwrap();
    assert!(page.items().is_empty());
    assert!(page.next().is_none());

    // A nonmatching selector yields an empty stream, not an error.
    let none = Selector::parse("radiata.woooo.tech/labels/gpu=nope").unwrap();
    let page = reader.next_matching_nodes(&none, None, 8).await.unwrap();
    assert!(page.items().is_empty());
    assert!(page.next().is_none());
  }

  #[derive(Debug)]
  struct FirstCandidate;

  impl crate::LoadBalancingPolicy for FirstCandidate {
    fn select<'a>(
      &'a self, selector: &'a Selector, candidates: &'a dyn crate::CandidateNodeReader,
    ) -> crate::api::BoxFuture<'a, Result<NodeId>> {
      Box::pin(async move {
        let page = candidates.next_matching_nodes(selector, None, 8).await?;
        page
          .items()
          .first()
          .map(|view| view.node_id().clone())
          .ok_or_else(|| crate::Error::route_unavailable("packet candidates"))
      })
    }
  }

  /// Registry registration resolves by tag and rejects duplicates; the
  /// registered policy selects exactly one eligible node among the matching
  /// candidates.
  #[tokio::test]
  async fn load_balancer_registration_and_selection() -> Result<()> {
    let mut registry = crate::ExtensionRegistry::new();
    let tag = crate::QualifiedTag::parse("example.com/policies/first")?;
    registry.register_load_balancer(tag.clone(), Arc::new(FirstCandidate))?;
    assert!(registry.load_balancer(&tag).is_some());
    // A duplicate tag registration conflicts.
    assert_eq!(
      registry
        .register_load_balancer(tag, Arc::new(FirstCandidate))
        .unwrap_err()
        .kind(),
      ErrorKind::Conflict
    );

    let reader = candidate_reader().await;
    let selector = Selector::parse("radiata.woooo.tech/labels/gpu=yes").unwrap();
    let policy = registry
      .load_balancer(&crate::QualifiedTag::parse("example.com/policies/first")?)
      .unwrap();
    let selected = policy.select(&selector, &reader).await?;
    assert_eq!(selected, node(2));
    Ok(())
  }

  /// The default path installs the built-in load balancer under its
  /// well-known tag, and that builtin policy selects the first matching
  /// candidate in canonical node order.
  #[tokio::test]
  async fn register_default_installs_the_first_match_load_balancer() -> Result<()> {
    let mut registry = crate::ExtensionRegistry::new();
    let tag = crate::QualifiedTag::parse(DefaultLoadBalancer::TAG)?;
    assert!(registry.load_balancer(&tag).is_none());
    registry.register_default()?;
    let policy = registry.load_balancer(&tag).unwrap().clone();
    registry.register_default()?;
    assert!(Arc::ptr_eq(&policy, registry.load_balancer(&tag).unwrap()));

    let reader = candidate_reader().await;
    let selector = Selector::parse("radiata.woooo.tech/labels/gpu=yes").unwrap();
    let selected = policy.select(&selector, &reader).await?;
    assert_eq!(selected, node(2), "the canonical first matching member");

    // No matching candidate fails closed with the typed route refusal.
    let none = Selector::parse("radiata.woooo.tech/labels/gpu=nope").unwrap();
    let error = policy.select(&none, &reader).await.unwrap_err();
    assert_eq!(error.kind(), ErrorKind::RouteUnavailable);
    Ok(())
  }

  // ---- checked route progress ----

  /// The carried path is followed exactly, hop by hop: each hop forwards
  /// to the next path entry (no policy runs), the previous holder joins
  /// the visited chain, and the destination ends the walk.
  #[test]
  fn the_carried_path_is_followed_hop_by_hop() {
    let trace = TraceId::generate(&crate::api::SystemEntropy).unwrap();
    // The envelope as node 2 receives it: the origin planned the whole
    // path, node 1 already handed the frame over, and the remaining path
    // is 3 -> 4 -> 5.
    let arriving = crate::routing::RouteContext::from_frame(
      trace.clone(),
      node(1),
      node(5),
      Some(super::HopState {
        current: node(1),
        visited: Vec::new(),
        remaining_hops: 4,
        path: vec![node(3), node(4), node(5)],
      }),
    );
    let mut context = arriving;
    for (local_index, next_index) in [(2_u8, 3_u8), (3, 4), (4, 5)] {
      let step = context
        .clone()
        // The plan closure must never run while the path has a head.
        .receive(&node(local_index), &node(local_index - 1), |_| {
          panic!("a carried path must not consult the policy")
        })
        .unwrap();
      context = match step {
        crate::routing::RouteProgress::Continue { next_hop, context } => {
          assert_eq!(next_hop, node(next_index));
          assert_eq!(context.current(), &node(local_index));
          assert_eq!(context.visited().len(), usize::from(local_index - 1));
          context
        }
        crate::routing::RouteProgress::Arrive => panic!("mid-route arrival"),
      };
    }
    assert_eq!(context.trace_id(), &trace);
    assert!(context.path().is_empty());
    // The destination ends the walk without needing budget or a plan.
    match context
      .receive(&node(5), &node(4), |_| panic!("arrival plans nothing"))
      .unwrap()
    {
      crate::routing::RouteProgress::Arrive => {}
      crate::routing::RouteProgress::Continue { .. } => panic!("expected arrival"),
    }
  }

  #[test]
  fn the_last_relay_cannot_follow_a_carried_path_to_another_relay() {
    let trace = TraceId::generate(&crate::api::SystemEntropy).unwrap();
    let context = super::RouteContext::new(trace, node(1), node(4), vec![node(3)], 1);
    let error = context
      .receive(&node(2), &node(1), |_| panic!("a carried path is binding"))
      .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::RouteUnavailable);
  }

  /// Arrival happens exactly at the selected destination; the budget bounds
  /// total route work independent of how many hops are attempted.
  #[test]
  fn budget_bounds_route_work_and_arrival_is_exact() {
    let origin = crate::routing::RouteContext::new(
      TraceId::generate(&crate::api::SystemEntropy).unwrap(),
      node(1),
      node(5),
      vec![node(2), node(3), node(4), node(5)],
      3,
    );
    // Walk the route 1 -> 2 -> 3 -> 4 under receiver validation: each hop
    // consumes exactly one unit of budget.
    let (first, mut context) = origin.dispatch().unwrap();
    assert_eq!(first, node(2));
    assert_eq!(context.remaining_hops(), 3);
    for local_index in [2_u8, 3, 4] {
      let step = context
        .receive(&node(local_index), &node(local_index - 1), |_| {
          panic!("a carried path must not consult the policy")
        })
        .unwrap();
      context = match step {
        crate::routing::RouteProgress::Continue { next_hop, context } => {
          assert_eq!(next_hop, node(local_index + 1));
          context
        }
        crate::routing::RouteProgress::Arrive => panic!("premature arrival"),
      };
    }
    assert_eq!(context.current(), &node(4));
    assert_eq!(context.remaining_hops(), 0);

    // Arrival at the selected destination never needs budget: the packet
    // ends here even with the budget exhausted.
    match context
      .clone()
      .receive(&node(5), &node(4), |_| Ok(vec![node(5)]))
      .unwrap()
    {
      crate::routing::RouteProgress::Arrive => {}
      crate::routing::RouteProgress::Continue { .. } => panic!("expected arrival"),
    }
    // But a detour through an exhausted budget is rejected explicitly.
    let error = context
      .receive(&node(6), &node(4), |_| Ok(vec![node(7)]))
      .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::ResourceExhausted);
  }

  // ---- bounded work independent of stream length ----

  /// The envelope's work bound is a pure function of the caller-selected
  /// budget: an unlearned hop-by-hop walk of arbitrary attempted length
  /// always stops within the budget, appending exactly once per successful
  /// hop with constant per-hop memory.
  #[test]
  fn envelope_work_is_bounded_by_the_selected_budget() {
    let max_hops = 7_u32;
    let destination = node(200);
    let mut context = crate::routing::RouteContext::new(
      TraceId::generate(&crate::api::SystemEntropy).unwrap(),
      node(1),
      destination.clone(),
      Vec::new(),
      max_hops,
    );
    // Attempt to walk an unbounded linear route 1 -> 2 -> 3 -> ...; the
    // envelope must stop forwarding after exactly `max_hops` advances.
    let mut successes = 0_u32;
    loop {
      let local_index = u8::try_from(successes + 2).unwrap();
      let peer = context.current().clone();
      let planned = destination.clone();
      match context
        .clone()
        .receive(&node(local_index), &peer, |_| Ok(vec![planned.clone()]))
      {
        Ok(crate::routing::RouteProgress::Continue {
          context: advanced, ..
        }) => {
          successes += 1;
          assert_eq!(advanced.visited().len(), successes as usize);
          context = advanced;
        }
        Ok(crate::routing::RouteProgress::Arrive) => panic!("unexpected arrival"),
        Err(error) => {
          assert_eq!(error.kind(), ErrorKind::ResourceExhausted);
          break;
        }
      }
    }
    assert_eq!(successes, max_hops);
    assert_eq!(context.visited().len(), usize::try_from(max_hops).unwrap());
  }

  // ---- the full selector grammar ----

  /// Every grammar operator parses and evaluates with the documented set
  /// semantics: equality and `in` require the key present; inequality and
  /// `notin` also match entries whose key is absent.
  #[test]
  fn all_operators_parse_and_evaluate() {
    let set = labels(&[("zone", "edge"), ("gpu", "yes")]);
    // Equality and existence.
    assert!(
      Selector::parse("radiata.woooo.tech/labels/zone=edge")
        .unwrap()
        .matches(&set)
    );
    assert!(
      !Selector::parse("radiata.woooo.tech/labels/zone=core")
        .unwrap()
        .matches(&set)
    );
    assert!(
      Selector::parse("radiata.woooo.tech/labels/gpu")
        .unwrap()
        .matches(&set)
    );
    // Inequality matches a different value and an absent key alike.
    assert!(
      Selector::parse("radiata.woooo.tech/labels/zone!=core")
        .unwrap()
        .matches(&set)
    );
    assert!(
      Selector::parse("radiata.woooo.tech/labels/ssd!=yes")
        .unwrap()
        .matches(&set)
    );
    assert!(
      !Selector::parse("radiata.woooo.tech/labels/zone!=edge")
        .unwrap()
        .matches(&set)
    );
    // Set membership requires presence; non-membership matches absence.
    assert!(
      Selector::parse("radiata.woooo.tech/labels/zone in (core,edge)")
        .unwrap()
        .matches(&set)
    );
    assert!(
      !Selector::parse("radiata.woooo.tech/labels/ssd in (yes)")
        .unwrap()
        .matches(&set)
    );
    assert!(
      Selector::parse("radiata.woooo.tech/labels/ssd notin (yes)")
        .unwrap()
        .matches(&set)
    );
    assert!(
      !Selector::parse("radiata.woooo.tech/labels/zone notin (core,edge)")
        .unwrap()
        .matches(&set)
    );
    // Non-existence.
    assert!(
      Selector::parse("!radiata.woooo.tech/labels/ssd")
        .unwrap()
        .matches(&set)
    );
    assert!(
      !Selector::parse("!radiata.woooo.tech/labels/gpu")
        .unwrap()
        .matches(&set)
    );
  }

  /// Equivalent whitespace and operand forms canonicalize to one text,
  /// while distinct operators and escaped values stay distinguishable and
  /// round-trip exactly through `as_str`.
  #[test]
  fn canonicalization_normalizes_and_round_trips() {
    let spaced =
      Selector::parse("  radiata.woooo.tech/labels/zone = edge   radiata.woooo.tech/labels/gpu  ")
        .unwrap();
    let compact =
      Selector::parse("radiata.woooo.tech/labels/gpu radiata.woooo.tech/labels/zone=edge").unwrap();
    assert_eq!(spaced, compact);
    assert_eq!(
      spaced.as_str(),
      "radiata.woooo.tech/labels/gpu radiata.woooo.tech/labels/zone=edge"
    );
    // Set member order and duplicates collapse into one canonical list.
    let set_a = Selector::parse("radiata.woooo.tech/labels/zone in ( edge, core ,edge )").unwrap();
    let set_b = Selector::parse("radiata.woooo.tech/labels/zone in (core,edge)").unwrap();
    assert_eq!(set_a, set_b);
    assert_eq!(
      set_a.as_str(),
      "radiata.woooo.tech/labels/zone in (core,edge)"
    );
    // Exact duplicate predicates deduplicate.
    let duplicated =
      Selector::parse("radiata.woooo.tech/labels/gpu radiata.woooo.tech/labels/gpu").unwrap();
    assert_eq!(duplicated.as_str(), "radiata.woooo.tech/labels/gpu");

    // Distinct operators stay distinct.
    let equality = Selector::parse("radiata.woooo.tech/labels/zone=edge").unwrap();
    let inequality = Selector::parse("radiata.woooo.tech/labels/zone!=edge").unwrap();
    let membership = Selector::parse("radiata.woooo.tech/labels/zone in (edge)").unwrap();
    assert_ne!(equality, inequality);
    assert_ne!(equality, membership);
    assert_ne!(inequality, membership);

    // Escaped values round-trip exactly and stay distinct from their
    // unescaped counterparts.
    let escaped = Selector::parse("example.org/labels/note=x\\ y\\\\z").unwrap();
    assert_eq!(escaped.as_str(), "example.org/labels/note=x\\ y\\\\z");
    assert_eq!(Selector::parse(escaped.as_str()).unwrap(), escaped);
    assert!(escaped.matches(&{
      let mut set = LabelSet::new();
      set = set
        .insert(
          LabelKey::parse("example.org/labels/note").unwrap(),
          LabelValue::parse("x y\\z").unwrap(),
        )
        .unwrap();
      set
    }));
    assert!(
      !escaped.matches(&labels(&[])),
      "the escaped value is absent from an empty label set"
    );
    let plain = Selector::parse("example.org/labels/note=xyz").unwrap();
    assert_ne!(escaped, plain);
  }

  #[test]
  fn selector_values_preserve_opaque_utf8_and_ordinary_escapes() {
    let key = "radiata.woooo.tech/labels/zone";
    let plain = labels(&[("zone", "edge")]);
    for (value, encoded) in [
      ("edge ", r"edge\ "),
      ("edge\t", r"edge\t"),
      ("edge\n", r"edge\n"),
      ("edge\r", r"edge\r"),
      (r"edge\,()=!", r"edge\\\,\(\)\=\!"),
      ("edge\u{a0}", "edge\u{a0}"),
      ("\u{a0}edge", "\u{a0}edge"),
      ("ed\u{2003}ge", "ed\u{2003}ge"),
      ("\u{2028}", "\u{2028}"),
      ("\u{b}界\u{c}\u{85}\u{3000}", "\u{b}界\u{c}\u{85}\u{3000}"),
    ] {
      let exact = labels(&[("zone", value)]);
      for (text, positive) in [
        (format!("{key}={encoded}"), true),
        (format!("{key}!={encoded}"), false),
        (format!("{key} in ({encoded})"), true),
        (format!("{key} notin ({encoded})"), false),
      ] {
        let selector = Selector::parse(&text).unwrap();
        assert_eq!(selector.matches(&exact), positive, "{text:?}");
        assert_eq!(selector.matches(&plain), !positive, "{text:?}");
        assert_eq!(selector.as_str(), text);
        assert_eq!(Selector::parse(selector.as_str()).unwrap(), selector);
      }
    }
    let set = Selector::parse(&format!("{key} in (edge\u{a0}, edge, edge\u{a0})")).unwrap();
    assert_eq!(set.as_str(), format!("{key} in (edge,edge\u{a0})"));
  }

  #[test]
  fn selector_syntax_uses_only_space_tab_lf_and_cr() {
    let key = "radiata.woooo.tech/labels/zone";
    for ws in [' ', '\t', '\n', '\r'] {
      let text =
        format!("{ws}{key}{ws}in{ws}({ws}edge{ws},{ws}core{ws}){ws}{key}{ws}={ws}edge{ws}");
      let selector = Selector::parse(&text).unwrap();
      assert_eq!(
        selector.as_str(),
        format!("{key} in (core,edge) {key}=edge")
      );
    }
    for ch in ['\u{b}', '\u{c}', '\u{85}', '\u{a0}', '\u{2003}', '\u{2028}'] {
      for text in [
        format!("{ch}{key}"),
        format!("{key}{ch}=edge"),
        format!("{key}{ch}in (edge)"),
        format!("{key} notin{ch}(edge)"),
        format!("{key}{ch}!{key}"),
      ] {
        assert!(Selector::parse(&text).is_err(), "{text:?}");
      }
    }
  }

  /// Grammar bounds hold: over-limit input, predicates, set members, and
  /// values are rejected with typed errors, and malformed shapes fail
  /// closed without panic.
  #[test]
  fn grammar_bounds_reject_overlimit_and_malformed_input() {
    // Input byte limit.
    let oversized = format!(
      "radiata.woooo.tech/labels/a in ({})",
      (0..300)
        .map(|index| format!("v{index}"))
        .collect::<Vec<_>>()
        .join(",")
    );
    assert!(oversized.len() > super::SELECTOR_INPUT_MAX_BYTES);
    assert_eq!(
      Selector::parse(&oversized).unwrap_err().kind(),
      ErrorKind::InvalidInput
    );
    // Canonical-form limit (selector fuzz finding): a set's
    // closing parenthesis may directly abut the next predicate with no
    // whitespace, and the canonical form inserts the separator space, so
    // an input within the raw byte bound can canonicalize past the same
    // bound. Such an input fails closed. Eight notin pairs sit one
    // byte under the raw bound and one over the canonical bound.
    let key = |index: usize| format!("radiata.woooo.tech/labels/{}{index:0>2}", "a".repeat(30));
    let expands = (0..8)
      .map(|index| format!("{} notin (ed){}", key(index), key(index + 16)))
      .collect::<Vec<_>>()
      .join(" ");
    assert!(expands.len() <= super::SELECTOR_INPUT_MAX_BYTES);
    assert_eq!(
      Selector::parse(&expands).unwrap_err().kind(),
      ErrorKind::InvalidInput
    );
    // With the whitespace present the same shape fits both bounds and
    // the canonical text stays a reparse fixed point.
    let fits = (0..7)
      .map(|index| format!("{} notin (ed) {}", key(index), key(index + 16)))
      .collect::<Vec<_>>()
      .join(" ");
    assert!(fits.len() <= super::SELECTOR_INPUT_MAX_BYTES);
    let selector = Selector::parse(&fits).unwrap();
    assert!(selector.as_str().len() <= super::SELECTOR_INPUT_MAX_BYTES);
    assert_eq!(
      Selector::parse(selector.as_str()).unwrap().as_str(),
      selector.as_str()
    );
    // Predicate count limit.
    let many = (0..super::SELECTOR_MAX_PREDICATES + 1)
      .map(|index| format!("radiata.woooo.tech/labels/p{index:02}"))
      .collect::<Vec<_>>()
      .join(" ");
    assert_eq!(
      Selector::parse(&many).unwrap_err().kind(),
      ErrorKind::ResourceExhausted
    );
    // Set member limit (within the input budget).
    let members = (0..super::SELECTOR_MAX_SET_VALUES + 1)
      .map(|index| format!("v{index}"))
      .collect::<Vec<_>>()
      .join(",");
    assert_eq!(
      Selector::parse(&format!("example.org/labels/s in ({members})"))
        .unwrap_err()
        .kind(),
      ErrorKind::ResourceExhausted
    );
    // Value length limit.
    let long = "x".repeat(crate::label::LABEL_VALUE_MAX_BYTES + 1);
    assert_eq!(
      Selector::parse(&format!("example.org/labels/v={long}"))
        .unwrap_err()
        .kind(),
      ErrorKind::InvalidInput
    );
    // Malformed shapes fail closed.
    for malformed in [
      "radiata.woooo.tech/labels/a=(",
      "radiata.woooo.tech/labels/a in (",
      "radiata.woooo.tech/labels/a in (1,",
      "radiata.woooo.tech/labels/a in ()",
      "radiata.woooo.tech/labels/a in (1 2)",
      "radiata.woooo.tech/labels/a in (,1)",
      "radiata.woooo.tech/labels/a in (1,)",
      "radiata.woooo.tech/labels/a in ((1))",
      "radiata.woooo.tech/labels/a=",
      "radiata.woooo.tech/labels/a!",
      "radiata.woooo.tech/labels/a! =1",
      "!",
      "radiata.woooo.tech/labels/a=b=c",
      "radiata.woooo.tech/labels/a=bad\\q",
      "radiata.woooo.tech/features/not-a-label",
      "radiata.woooo.tech/resources/other=x",
    ] {
      assert!(
        Selector::parse(malformed).is_err(),
        "malformed selector must fail closed: {malformed:?}"
      );
    }
  }

  // ---- evaluator semantics against a reference ----

  /// One generated predicate with its independently computed reference
  /// semantics.
  #[derive(Clone, Debug)]
  enum RefPredicate {
    Exists(String),
    NotExists(String),
    Equals(String, String),
    NotEquals(String, String),
    In(String, Vec<String>),
    NotIn(String, Vec<String>),
  }

  /// The reference escaping, written directly from the documented escape
  /// set (independent of the implementation's encoder).
  fn ref_escape(value: &str) -> String {
    let mut out = String::new();
    for character in value.chars() {
      match character {
        ' ' => out.push_str("\\ "),
        '\t' => out.push_str("\\t"),
        '\n' => out.push_str("\\n"),
        '\r' => out.push_str("\\r"),
        '\\' | ',' | '(' | ')' | '=' | '!' => {
          out.push('\\');
          out.push(character);
        }
        _ => out.push(character),
      }
    }
    out
  }

  impl RefPredicate {
    fn text(&self) -> String {
      match self {
        Self::Exists(key) => key.clone(),
        Self::NotExists(key) => format!("!{key}"),
        Self::Equals(key, value) => format!("{key}={}", ref_escape(value)),
        Self::NotEquals(key, value) => format!("{key}!={}", ref_escape(value)),
        Self::In(key, values) => format!(
          "{key} in ({})",
          values
            .iter()
            .map(|value| ref_escape(value))
            .collect::<Vec<_>>()
            .join(",")
        ),
        Self::NotIn(key, values) => format!(
          "{key} notin ({})",
          values
            .iter()
            .map(|value| ref_escape(value))
            .collect::<Vec<_>>()
            .join(",")
        ),
      }
    }

    /// The reference evaluator: direct boolean logic over the label map.
    fn expected(&self, map: &std::collections::BTreeMap<String, String>) -> bool {
      match self {
        Self::Exists(key) => map.contains_key(key),
        Self::NotExists(key) => !map.contains_key(key),
        Self::Equals(key, value) => map.get(key) == Some(value),
        Self::NotEquals(key, value) => map.get(key).is_none_or(|found| found != value),
        Self::In(key, values) => map.get(key).is_some_and(|found| values.contains(found)),
        Self::NotIn(key, values) => map.get(key).is_none_or(|found| !values.contains(found)),
      }
    }
  }

  /// The selector key space for the property: custom labels across two
  /// caller domains plus both reserved resource labels.
  fn arb_key() -> impl proptest::strategy::Strategy<Value = String> {
    proptest::sample::select(vec![
      "radiata.woooo.tech/labels/zone",
      "example.org/labels/owner",
      "radiata.woooo.tech/resources/type",
      "radiata.woooo.tech/resources/uri",
    ])
    .prop_map(str::to_owned)
  }

  /// Values include characters that require escaping, so the property
  /// exercises the escape round-trip on every operator.
  fn arb_value() -> impl proptest::strategy::Strategy<Value = String> {
    proptest::sample::select(vec![
      "edge",
      "core",
      "gold",
      "x y",
      "a,b",
      "eq=v",
      "bang!",
      "p(aren)",
      "tab\there",
    ])
    .prop_map(str::to_owned)
  }

  fn arb_predicate() -> impl proptest::strategy::Strategy<Value = RefPredicate> {
    use proptest::prelude::*;
    (arb_key(), arb_value(), 0..6_u8)
      .prop_flat_map(|(key, value, variant)| {
        let set = proptest::collection::vec(arb_value(), 1..=3);
        (Just((key, value, variant)), set)
      })
      .prop_map(|((key, value, variant), values)| match variant {
        0 => RefPredicate::Exists(key),
        1 => RefPredicate::NotExists(key),
        2 => RefPredicate::Equals(key, value),
        3 => RefPredicate::NotEquals(key, value),
        4 => RefPredicate::In(key, values),
        _ => RefPredicate::NotIn(key, values),
      })
  }

  proptest::proptest! {
    /// The implementation matches the reference evaluator over absent,
    /// present, and overwritten (duplicate-assignment) labels for every
    /// grammar operator, and the canonical text reparses to an equal
    /// selector.
    #[test]
    fn evaluator_matches_reference_over_generated_label_spaces(
      predicates in proptest::collection::vec(arb_predicate(), 1..=8),
      assignments in proptest::collection::vec((arb_key(), arb_value()), 0..=6),
    ) {
      // Duplicate assignments overwrite: the map reflects the final
      // converged state of the applied update sequence.
      let map: std::collections::BTreeMap<String, String> =
        assignments.into_iter().collect();
      let text = predicates.iter().map(RefPredicate::text).collect::<Vec<_>>().join(" ");
      let selector = Selector::parse(&text).unwrap();
      let expected = predicates.iter().all(|predicate| predicate.expected(&map));
      let actual = selector.matches_with(|tag| map.get(tag.as_str()).map(String::as_str));
      proptest::prop_assert_eq!(actual, expected);
      proptest::prop_assert_eq!(Selector::parse(selector.as_str()).unwrap(), selector);
    }

    /// Hostile and malformed inputs never panic and never exceed the
    /// documented bounds.
    #[test]
    fn hostile_selector_input_never_panics(input in ".{0,1100}") {
      let result = std::panic::catch_unwind(|| Selector::parse(&input));
      proptest::prop_assert!(result.is_ok());
      if let Ok(Ok(selector)) = result {
        proptest::prop_assert!(selector.as_str().len() <= super::SELECTOR_INPUT_MAX_BYTES);
        proptest::prop_assert_eq!(Selector::parse(selector.as_str()).unwrap(), selector);
      }
    }
  }
}
