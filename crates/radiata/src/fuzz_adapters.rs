//! The bounded fuzz adapters for the canonical decoder and selector fuzz
//! targets.
//!
//! The module exists only under `cfg(any(test, fuzzing))`: the corpus
//! replay suites reuse it for the out-of-libFuzzer ordered replay, the
//! libFuzzer targets drive it under `cargo fuzz`, and no production or
//! test-only surface outside this module changes. Malformed inputs use
//! the production rejection paths; invariant violations fail the run.

use crate::{
  Digest, Error, FeatureTag, Result, Selector, StoreValue,
  identity::{
    lifecycle::ensure_self_binding,
    records::{
      CredentialUse, IdentityBinding, KeyCreationIntent, KeyDeleted, KeyDeletionIntent,
      LocalIdentity, MergeGrant,
    },
  },
  membership::page::decode_descriptor,
  packet::wire,
  protocol::{CONTROL_CBOR_LIMITS, envelope, wire as protocol_wire},
  reconcile::wire as reconcile_wire,
  resource::ResourceRecord,
  routing::SELECTOR_INPUT_MAX_BYTES,
  storage::{RowEnvelope, migration::decode_schema_record, pending::PendingTransaction},
};

/// One packet frame decoded by the wire target.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WireFrame {
  Open,
  Chunk,
  End,
  Ack,
}

/// The wire target (`wire_decode`): prelude splitting, closed
/// kind lookups, and every packet frame body decoder. The prelude half
/// exercises the exact `split_message` boundary the transport uses; the
/// body half decodes the input as each packet frame shape directly.
pub fn wire_decode(input: &[u8]) -> Vec<WireFrame> {
  let mut decoded = Vec::new();
  // Prelude lane: any input carrying a valid 16-byte prelude with a
  // declared kind and a bounded body must split cleanly.
  let limit = u32::try_from(CONTROL_CBOR_LIMITS.max_body_len()).unwrap_or(u32::MAX);
  let _ = envelope::split_message(input, 0, limit, limit, protocol_wire::is_declared);
  // Closed-registry lane: schema/kind bytes never resolve outside the
  // frozen registries.
  if input.len() >= 4 {
    let schema = u16::from_be_bytes([input[0], input[1]]);
    let kind = u16::from_be_bytes([input[2], input[3]]);
    if let Some(handshake) = protocol_wire::lookup(schema, kind) {
      assert_eq!(schema, protocol_wire::BASE_SCHEMA_ID);
      assert_eq!(kind, handshake.kind_id());
    }
  }
  // Frame-body lane: the same caller-selected limits production uses.
  if wire::decode_open(input, CONTROL_CBOR_LIMITS).is_ok() {
    decoded.push(WireFrame::Open);
  }
  if wire::decode_chunk(input, CONTROL_CBOR_LIMITS).is_ok() {
    decoded.push(WireFrame::Chunk);
  }
  if wire::decode_end(input, CONTROL_CBOR_LIMITS).is_ok() {
    decoded.push(WireFrame::End);
  }
  if wire::decode_ack(input, CONTROL_CBOR_LIMITS).is_ok() {
    decoded.push(WireFrame::Ack);
  }
  decoded
}

/// The persisted target (`persisted_decode`): every frozen
/// metadata record decoder across the identity, node, resource,
/// transaction, and migration families. Each decoder is the exact
/// fail-closed production path; any outcome other than a clean
/// `Ok`/typed-`Err` is a fuzz finding.
pub fn persisted_decode(input: &[u8]) {
  let _ = LocalIdentity::decode(input);
  let _ = KeyCreationIntent::decode(input);
  let _ = KeyDeletionIntent::decode(input);
  let _ = KeyDeleted::decode(input);
  let _ = IdentityBinding::decode(input);
  let _ = CredentialUse::decode(input);
  let _ = MergeGrant::decode(input);
  let _ = decode_descriptor(input);
  let _ = ResourceRecord::decode(input);
  let _ = PendingTransaction::decode(input);
  // The row envelope wraps every migrated metadata family's persisted
  // row; its decoder is on the same frozen fail-closed contract.
  let _ = RowEnvelope::decode(input);
  // The migration schema-record grammar is byte-framed: kind byte, tag
  // length, tag text; every other shape fails closed.
  let _ = decode_schema_record(&StoreValue::new(std::sync::Arc::from(input)));
}

/// The reconcile-wire target (`reconcile_decode`): the six reconcile v1
/// message shapes under the frozen canonical contract. Every input runs
/// the exact fail-closed production decode; an input that decodes must
/// re-encode byte-exactly and re-decode to the identical message: the
/// canonical round-trip invariant, asserted here over arbitrary bytes.
/// Any panic is a finding; every
/// malformed shape (unknown kinds and lanes, over-bound lists, inverted
/// ranges, non-canonical integers, padding, truncation) stays a typed
/// rejection.
pub fn reconcile_decode(input: &[u8]) -> Option<u8> {
  let Ok(message) = reconcile_wire::decode(input) else {
    return None;
  };
  let encoded = reconcile_wire::encode(&message)
    .unwrap_or_else(|error| panic!("a decoded message must re-encode: {error:?}"));
  let round_tripped = reconcile_wire::decode(&encoded)
    .unwrap_or_else(|error| panic!("the re-encoded body must re-decode: {error:?}"));
  assert_eq!(
    round_tripped, message,
    "the canonical round trip is not a fixed point"
  );
  Some(message.lane().code())
}

/// The selector target (`selector`): the bounded parser plus the
/// canonical round-trip invariant. Two parses of one input converge, the
/// canonical text reparses to itself, and every outcome is a value.
pub fn selector_parse(input: &[u8]) -> Option<String> {
  let text = str::from_utf8(input).ok()?;
  let selector = Selector::parse(text).ok()?;
  let canonical = selector.as_str().to_owned();
  let reparsed = Selector::parse(&canonical)
    .unwrap_or_else(|_| panic!("selector canonical text must reparse: {canonical}"));
  assert_eq!(
    reparsed.as_str(),
    canonical,
    "selector canonical form is not a fixed point: {canonical}"
  );
  // The canonical form is bounded by the same parser limits, so it can
  // never grow without bound across round trips.
  assert!(
    canonical.len() <= SELECTOR_INPUT_MAX_BYTES,
    "selector canonical form exceeded the frozen limit"
  );
  Some(canonical)
}

// ---- state-machine targets ----

use std::{collections::BTreeSet, sync::Arc as SharedArc};

use crate::{
  ErrorKind, NodeId, TraceId,
  identity::{
    credential::GenerationId,
    merge::{MergeId, MergeProposal, MergeState, commit_merge, merge_state},
    testing::{ScriptedKeys, SequenceEntropy, fresh_reference, node, open_context},
  },
  protocol::{
    feature::{BUILTIN_FEATURE_LABELS, FeatureRegistry},
    offer::FeatureOffer,
    selection::select,
  },
  routing::{RouteContext, RouteProgress},
};

/// Derives one offer's supported and required sets from two bitmask bytes.
fn derive_offer(
  registry: &FeatureRegistry, support_bits: u8, required_bits: u8,
) -> Result<FeatureOffer> {
  let mut supported = Vec::new();
  let mut required = Vec::new();
  for (index, name) in BUILTIN_FEATURE_LABELS.iter().enumerate() {
    if support_bits & (1 << index) == 0 {
      continue;
    }
    let tag = FeatureTag::parse(name)?;
    let Some(definition) = registry.get(&tag) else {
      continue;
    };
    supported.push((tag.clone(), definition.definition_digest()?));
    if required_bits & (1 << index) != 0 {
      required.push(tag);
    }
  }
  FeatureOffer::new(supported, required)
}

/// The feature_selection target: derived offer
/// pairs exercise digest equality, dependency closure, conflict pairs,
/// and required-label rejection with no downgrade or
/// fallback. Any panic is a finding; an accepted selection must satisfy
/// every structural invariant again.
pub fn feature_selection(input: &[u8]) -> Option<()> {
  let registry = FeatureRegistry::builtin().ok()?;
  let bytes = |offset: usize| -> u8 { bytes_at(input, offset) };
  let local = derive_offer(&registry, bytes(0), bytes(1)).ok()?;
  let remote = derive_offer(&registry, bytes(2), bytes(3)).ok()?;
  // Mutation: flip one digest byte in the first local supported entry so
  // the pair disagrees and the digest check must fire.
  let local = match bytes(16) % 4 {
    1 => {
      let mut supported = local.supported().to_vec();
      if let Some((_, digest)) = supported.first_mut() {
        let mut flipped = *digest.as_bytes();
        flipped[0] ^= 0xFF;
        *digest = Digest::from_bytes(flipped);
      }
      FeatureOffer::new(supported, local.required().to_vec()).ok()?
    }
    _ => local,
  };
  let selection = select(
    &registry,
    &local,
    &remote,
    local.required(),
    remote.required(),
  );
  let Ok(selection) = selection else {
    return Some(());
  };
  // Structural invariants on every accepted selection.
  let reselected = select(
    &registry,
    &local,
    &remote,
    local.required(),
    remote.required(),
  );
  match reselected {
    Ok(again) if again.bytes() == selection.bytes() => {}
    _ => panic!("selection is not deterministic"),
  }
  let selected: BTreeSet<&FeatureTag> = selection.features().iter().collect();
  for feature in selection.features() {
    if let Some(definition) = registry.get(feature) {
      for dependency in definition.dependencies() {
        if !selected.contains(dependency) {
          panic!("selection accepted an open dependency");
        }
      }
      for conflict in definition.conflicts() {
        if selected.contains(conflict) {
          panic!("selection accepted a conflict pair");
        }
      }
    }
  }
  for tag in local.required().iter().chain(remote.required()) {
    if !selected.contains(tag) {
      panic!("selection accepted a missing required label");
    }
  }
  Some(())
}

/// One derived admission operation.
#[derive(Clone, Copy)]
enum AdmissionOp {
  /// Commit a fresh proposal for one subject.
  Propose,
  /// Replay the last successful proposal (idempotence).
  Replay,
  /// Admit a subject under the last generation and re-admit the original.
  ShareGeneration,
  /// Commit the last successful proposal with a different subject key.
  WrongKey,
}

fn admission_op(byte: u8) -> AdmissionOp {
  match byte % 4 {
    0 => AdmissionOp::Propose,
    1 => AdmissionOp::Replay,
    2 => AdmissionOp::ShareGeneration,
    _ => AdmissionOp::WrongKey,
  }
}

/// The admission target checks independent use of a generation by multiple
/// subjects, idempotent replay and rejection of conflicting subject keys.
/// Each input drives a fresh deterministic reference store.
pub fn admission(input: &[u8]) {
  let runtime = tokio::runtime::Builder::new_current_thread()
    .enable_all()
    .build()
    .unwrap_or_else(|error| panic!("admission runtime: {error:?}"));
  runtime.block_on(async move {
    let (_reference, factory) = fresh_reference();
    let keys = ScriptedKeys::full();
    let entropy = SharedArc::new(SequenceEntropy::default());
    let context = open_context(&factory, &keys, &entropy)
      .await
      .unwrap_or_else(|error| panic!("admission context: {error:?}"));
    ensure_self_binding(&context, entropy.as_ref())
      .await
      .unwrap_or_else(|error| panic!("issuer binding: {error:?}"));
    let next_merge =
      || MergeId::generate(entropy.as_ref()).unwrap_or_else(|error| panic!("merge id: {error:?}"));
    let mut last: Option<(MergeProposal, MergeGrant)> = None;
    for pair in input.chunks(2) {
      let op = admission_op(pair[0]);
      let subject_index = u64::from(pair.get(1).copied().unwrap_or(0)) % 4;
      match op {
        AdmissionOp::Propose => {
          let generation = GenerationId::generate(entropy.as_ref())
            .unwrap_or_else(|error| panic!("generation: {error:?}"));
          let proposal = MergeProposal::new(
            node(u128::from(subject_index) + 1_000),
            crate::identity::testing::scripted_public_key(subject_index),
            generation,
            next_merge(),
          );
          match commit_merge(&context, &keys.as_provider(), entropy.as_ref(), &proposal).await {
            Ok(grant) => {
              // The grant must verify against the issuer key and the
              // state machine reports the exact triple consumed.
              grant
                .verify(context.identity().public_key())
                .unwrap_or_else(|error| panic!("the committed grant must verify: {error:?}"));
              match merge_state(&context, &proposal).await {
                Ok(MergeState::Consumed(_, existing)) if *existing == grant => {}
                other => panic!("admission state diverged after commit: {other:?}"),
              }
              last = Some((proposal, grant));
            }
            Err(error) => panic!("fresh admission failed: {error:?}"),
          }
        }
        AdmissionOp::Replay => {
          if let Some((proposal, grant)) = &last {
            let replayed =
              commit_merge(&context, &keys.as_provider(), entropy.as_ref(), proposal).await;
            match replayed {
              Ok(existing) if existing == *grant => {}
              _ => panic!("replay of a consumed admission diverged"),
            }
          }
        }
        AdmissionOp::ShareGeneration => {
          if let Some((proposal, grant)) = &last {
            let shared = MergeProposal::new(
              node(u128::from(subject_index) + 1_000),
              crate::identity::testing::scripted_public_key(subject_index),
              proposal.generation().clone(),
              next_merge(),
            );
            // A repeated subject can return its earlier grant, but never
            // another subject's grant from the same generation.
            let admitted = commit_merge(&context, &keys.as_provider(), entropy.as_ref(), &shared)
              .await
              .unwrap_or_else(|error| panic!("shared generation admission: {error:?}"));
            assert_eq!(admitted.subject(), shared.subject());
            assert_eq!(admitted.subject_key(), shared.subject_key());
            assert_eq!(admitted.generation(), proposal.generation());
            if shared.subject() != proposal.subject() {
              assert_ne!(admitted.merge(), grant.merge());
            }
            let committed = MergeProposal::new(
              shared.subject().clone(),
              shared.subject_key().clone(),
              shared.generation().clone(),
              admitted.merge().clone(),
            );
            match merge_state(&context, &committed).await {
              Ok(MergeState::Consumed(_, existing)) if *existing == admitted => {}
              other => panic!("shared generation state diverged: {other:?}"),
            }
            // Re-admission: same (generation, subject) pair, fresh
            // merge id. The committed grant returns idempotently.
            let rejoin = MergeProposal::new(
              proposal.subject().clone(),
              proposal.subject_key().clone(),
              proposal.generation().clone(),
              next_merge(),
            );
            match commit_merge(&context, &keys.as_provider(), entropy.as_ref(), &rejoin).await {
              Ok(existing) if existing == *grant => {}
              other => panic!("re-admission of a committed pair diverged: {other:?}"),
            }
            // Conflicting reuse: the same subject with another key
            // fails closed and never disturbs the committed triple.
            let conflict = MergeProposal::new(
              proposal.subject().clone(),
              crate::identity::testing::scripted_public_key(subject_index + 4),
              proposal.generation().clone(),
              next_merge(),
            );
            match commit_merge(&context, &keys.as_provider(), entropy.as_ref(), &conflict).await {
              Err(error) => {
                if error.kind() != ErrorKind::Conflict {
                  panic!("conflicting key reuse must fail closed as Conflict: {error:?}");
                }
              }
              Ok(_) => panic!("a conflicting key reuse of an admitted subject succeeded"),
            }
            // The original admission survives the rejected attempt.
            match merge_state(&context, proposal).await {
              Ok(MergeState::Consumed(_, existing)) if *existing == *grant => {}
              _ => panic!("the rejected attempt must not disturb the committed triple"),
            }
          }
        }
        AdmissionOp::WrongKey => {
          if let Some((proposal, _)) = &last {
            let wrong = MergeProposal::new(
              proposal.subject().clone(),
              crate::identity::testing::scripted_public_key(subject_index + 8),
              proposal.generation().clone(),
              proposal.merge().clone(),
            );
            match commit_merge(&context, &keys.as_provider(), entropy.as_ref(), &wrong).await {
              Err(error) => {
                if error.kind() != ErrorKind::Conflict {
                  panic!("a wrong-key replay must fail closed as Conflict: {error:?}");
                }
              }
              Ok(_) => panic!("a wrong-key replay admitted a different subject key"),
            }
          }
        }
      }
    }
  });
}

/// The routing target: derived transition
/// sequences over the route envelope preserve authenticated holder
/// selection, one checked next hop per carried path entry, monotone budget
/// drain, and explicit termination; every rejection is a typed error,
/// never a panic.
pub fn routing(input: &[u8]) -> Option<()> {
  let pool: Vec<NodeId> = (1_u8..=8)
    .map(|index| NodeId::parse(&format!("node-{index:021}")))
    .collect::<Result<Vec<_>>>()
    .ok()?;
  let node = |byte: u8| pool[usize::from(byte) % pool.len()].clone();
  let trace = TraceId::parse("trace-000000000000000000001").ok()?;
  let max_hops = u32::from(bytes_at(input, 0) % 8) + 1;
  let destination = node(bytes_at(input, 2));
  // A generated path that ends at the destination, so the envelope is
  // well-formed; a path of length zero exercises the planning branch.
  let path: Vec<NodeId> = (0..usize::from(bytes_at(input, 3) % 4))
    .map(|offset| node(bytes_at(input, 4 + offset)))
    .collect();
  let mut context = RouteContext::new(
    trace,
    node(bytes_at(input, 1)),
    destination.clone(),
    path,
    max_hops,
  );
  // The envelope as the first hop receives it: the origin's dispatch takes
  // the plan's head as the first hop and carries the tail. An empty plan
  // stays as it is: the unlearned fallback envelope the next holder plans
  // from.
  if let Ok((_, dispatched)) = context.clone().dispatch() {
    context = dispatched;
  }
  let mut step = 8_usize;
  while step + 3 <= input.len() {
    let local = node(bytes_at(input, step));
    let peer = node(bytes_at(input, step + 1));
    let next_byte = bytes_at(input, step + 2);
    let planned = destination.clone();
    let plan = |_: &RouteContext| -> Result<Vec<NodeId>> {
      if next_byte == 0xFF {
        return Err(Error::invalid_input("no next hop"));
      }
      Ok(vec![planned.clone()])
    };
    // `receive` consumes the envelope; keep the pre-state for the oracle
    // assertions below.
    let before = context.clone();
    let remaining_before = before.remaining_hops();
    let visited_before = before.visited().len();
    let path_before = before.path().to_vec();
    match before.receive(&local, &peer, plan) {
      Ok(RouteProgress::Arrive) => {
        if context.destination() != &local {
          panic!("Arrive at a non-destination");
        }
        break;
      }
      Ok(RouteProgress::Continue {
        next_hop,
        context: advanced,
      }) => {
        // The forwarded envelope is a fresh route state: the previous
        // holder joins the visited chain once, the budget drains once, and
        // the remaining path loses exactly the head it followed.
        if advanced.remaining_hops() + 1 != remaining_before {
          panic!("route budget did not drain exactly once");
        }
        if advanced.visited().len() != visited_before + 1 {
          panic!("the visited chain did not grow by exactly one holder");
        }
        let expected: Vec<NodeId> = if path_before.is_empty() {
          Vec::new()
        } else {
          path_before[1..].to_vec()
        };
        if advanced.path() != expected.as_slice() {
          panic!("the remaining path does not follow the route it walked");
        }
        if path_before.is_empty() && next_hop != destination {
          panic!("a planned hop must be the plan's head");
        }
        if let Some(head) = path_before.first()
          && next_hop != *head
        {
          panic!("a carried path's hop must be its head");
        }
        context = advanced;
      }
      Err(error) => {
        // Every rejection is a typed error (InvalidInput/
        // NotTrusted/ResourceExhausted), never a panic.
        let _ = error.kind();
        break;
      }
    }
    step += 3;
  }
  Some(())
}

fn bytes_at(input: &[u8], offset: usize) -> u8 {
  input.get(offset).copied().unwrap_or(0)
}

#[cfg(test)]
mod replay_tests {
  //! Ordered corpus replay: every approved
  //! retained corpus input replays exactly once in filename order,
  //! outside libFuzzer scheduling. Malformed or over-bound inputs must
  //! fail closed with typed errors and never panic.

  use std::path::PathBuf;

  /// One retained corpus: the manifest digests and the directory listing
  /// must agree exactly, so an omitted fixture or an unscreened addition
  /// fails the suite.
  fn corpus_files(target: &str) -> Vec<(String, PathBuf, Vec<u8>)> {
    let directory = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
      .join("../../fuzz")
      .join("corpus")
      .join(target);
    let manifest = std::fs::read_to_string(directory.join("manifest.toml"))
      .unwrap_or_else(|error| panic!("missing retained manifest for {target}: {error}"));
    let mut listed: Vec<_> = manifest
      .lines()
      .filter_map(|line| line.trim().strip_prefix("digest = \""))
      .map(|line| line.trim_end_matches('"'))
      .collect();
    assert!(
      !listed.is_empty(),
      "the retained corpus for {target} has no manifest entries"
    );

    let mut files: Vec<(String, PathBuf, Vec<u8>)> = std::fs::read_dir(&directory)
      .unwrap_or_else(|error| panic!("missing retained corpus directory for {target}: {error}"))
      .filter_map(|entry| entry.ok())
      .map(|entry| entry.path())
      .filter(|path| path.extension().is_some_and(|extension| extension == "bin"))
      .map(|path| {
        let name = path
          .file_stem()
          .and_then(|stem| stem.to_str())
          .expect("corpus file name")
          .to_owned();
        let bytes = std::fs::read(&path).expect("corpus file bytes");
        (name, path, bytes)
      })
      .collect();
    // Filename order: the frozen replay order.
    files.sort_by(|left, right| left.0.cmp(&right.0));

    // Every manifest entry exists and every file is manifest-listed.
    listed.sort_unstable();
    let present: Vec<_> = files.iter().map(|(name, ..)| name.as_str()).collect();
    assert_eq!(listed, present, "the {target} manifest and corpus diverge");

    // Each file's bytes hash exactly to its frozen digest name.
    use sha2::Digest as _;
    for (name, path, bytes) in &files {
      let digest: [u8; 32] = sha2::Sha256::digest(bytes).into();
      assert_eq!(
        crate::hex::encode(&digest),
        *name,
        "corpus file {} does not match its frozen digest",
        path.display()
      );
    }
    files
  }

  #[test]
  fn wire_corpus_replays_in_filename_order() {
    // The frozen golden bodies use legacy trace_ identifiers. They exercise
    // rejection, not the current Open success path.
    for (name, _, bytes) in corpus_files("wire_decode") {
      assert!(
        super::wire_decode(&bytes).is_empty(),
        "unexpected frame: {name}"
      );
    }
  }

  #[test]
  fn wire_decode_reports_open_only_for_a_decoded_body() {
    use super::{CONTROL_CBOR_LIMITS, WireFrame, protocol_wire, wire, wire_decode};
    use crate::{NodeId, ProtocolTag, StreamMetadata, TraceId};

    assert!(protocol_wire::lookup(1, 1).is_some());
    assert!(wire_decode(&[0, 1, 0, 1]).is_empty());

    let frame = wire::OpenFrame {
      replyable: false,
      trace_id: TraceId::parse("trace-000000000000000000001").unwrap(),
      source: NodeId::parse("node-000000000000000000001").unwrap(),
      destination: NodeId::parse("node-000000000000000000002").unwrap(),
      protocol: ProtocolTag::parse("radiata.woooo.tech/protocols/test-packets").unwrap(),
      metadata: StreamMetadata::new(),
      route: None,
    };
    let body = wire::encode_open(&frame).unwrap();
    assert_eq!(wire_decode(&body), [WireFrame::Open]);
    let decoded = wire::decode_open(&body, CONTROL_CBOR_LIMITS).unwrap();
    assert_eq!(decoded.trace_id, frame.trace_id);
    assert_eq!(decoded.source, frame.source);
    assert_eq!(decoded.destination, frame.destination);
    assert_eq!(decoded.protocol, frame.protocol);
    assert_eq!(decoded.metadata, frame.metadata);
    assert!(decoded.route.is_none());
    assert!(wire_decode(&body[..body.len() - 1]).is_empty());
  }

  /// Replays one input exactly once through the persisted target.
  #[test]
  fn persisted_corpus_replays_in_filename_order() {
    for (_, _, bytes) in corpus_files("persisted_decode") {
      super::persisted_decode(&bytes);
    }
  }

  /// Replays one input exactly once through the reconcile-wire target;
  /// valid entries must satisfy the canonical round-trip invariant
  /// inside the adapter, malformed entries stay typed rejections.
  #[test]
  fn reconcile_corpus_replays_in_filename_order() {
    for (_, _, bytes) in corpus_files("reconcile_decode") {
      let _ = super::reconcile_decode(&bytes);
    }
  }

  /// Replays one input exactly once through the selector target; valid
  /// entries must satisfy the canonical fixed-point invariant.
  #[test]
  fn selector_corpus_replays_in_filename_order() {
    for (name, path, bytes) in corpus_files("selector") {
      if let Some(canonical) = super::selector_parse(&bytes) {
        assert!(
          !canonical.is_empty(),
          "selector corpus entry {name} ({}) parsed to an empty canonical form",
          path.display()
        );
      }
    }
  }

  /// Replays one input exactly once through the admission state-machine
  /// target.
  #[test]
  fn admission_corpus_replays_in_filename_order() {
    for (_, _, bytes) in corpus_files("admission") {
      super::admission(&bytes);
    }
  }

  /// Replays one input exactly once through the feature-selection
  /// state-machine target.
  #[test]
  fn feature_selection_corpus_replays_in_filename_order() {
    for (_, _, bytes) in corpus_files("feature_selection") {
      let _ = super::feature_selection(&bytes);
    }
  }

  /// Replays one input exactly once through the routing state-machine
  /// target.
  #[test]
  fn routing_corpus_replays_in_filename_order() {
    for (_, _, bytes) in corpus_files("routing") {
      let _ = super::routing(&bytes);
    }
  }
}
