//! The backend-neutral catalog of core metadata families.
//!
//! Each concrete family declaration (namespace, owning domain, declared
//! policy) lives in the module that owns the record encodings; this module
//! provides the family/policy abstractions and composes the domain slices
//! into one catalog for the storage contract, the write admission seam,
//! the leave wipe, and the sweeps.

use crate::{Error, QualifiedTag, Result, StoreNamespace, protocol::tag::CATEGORY_METADATA};

/// Parses one catalog family tag into its provider namespace: the single
/// constant-to-namespace conversion for the catalog. The tag grammar
/// validates the text and the metadata-category check keeps foreign
/// namespaces out of the store, so every family resolves through this one
/// place and domain-local helpers only delegate here.
pub(crate) fn namespace(tag: &str) -> Result<StoreNamespace> {
  let tag = QualifiedTag::parse(tag)?;
  if tag.category() != CATEGORY_METADATA {
    return Err(Error::invalid_input("metadata family namespace"));
  }
  Ok(StoreNamespace::new(tag))
}

/// The reserved row label key carrying one row's cleanup policy. The
/// value is a [`FamilyCleanup`] vocabulary spelling, validated against
/// the typed vocabulary at seal and fail-closed on unknown values. The
/// label is core-verb-writable only: on the swept families the admission
/// declaration already refuses external writes, so users never set it:
/// core verbs mutate it through encapsulated semantic operations. The
/// key lives in the closed `labels` category, so it is an ordinary label
/// key to the selector grammar: a row that does not carry it simply
/// never matches a selector term naming it, and no reserved-key
/// special-casing enters the selector evaluation.
pub(crate) const CLEANUP_POLICY_LABEL_KEY: &str = "radiata.woooo.tech/labels/cleanup-policy";

/// Validates one caller-supplied cleanup-policy label value against the
/// typed vocabulary: seal fails closed on an unknown value, so a policy
/// spelling this binary does not know can never persist through it.
pub(crate) fn validate_cleanup_policy_label(value: &str) -> Result<()> {
  catalog::FamilyCleanup::from_label_value(value)
    .map(|_| ())
    .ok_or_else(|| Error::invalid_input("cleanup policy label"))
}

/// The owning domain of every catalog family; consumers classify families
/// through the catalog itself (iterate [`metadata_families`]).
pub(crate) use catalog::{
  FamilyAdmission, FamilyCleanup, FamilyContest, FamilyPin, FamilyPolicy, FamilyRetirement,
  FamilyVisibility, MetadataDomain, MetadataFamily,
};

/// Shorthand for the core-verb-gated, core-only policy every
/// non-register family shares; each domain declaration names its contest
/// and cleanup class explicitly.
pub(crate) const fn default_policy(contest: FamilyContest, cleanup: FamilyCleanup) -> FamilyPolicy {
  FamilyPolicy::new(
    contest,
    FamilyAdmission::CoreVerbGated,
    FamilyVisibility::CoreOnly,
    cleanup,
  )
}

/// Every core metadata family, composed from the domain-owned declarations
/// in domain order and then declaration order.
pub(crate) fn families() -> impl Iterator<Item = &'static MetadataFamily> {
  [
    crate::identity::records::FAMILIES,
    crate::identity::revocation::FAMILIES,
    crate::identity::leave::FAMILIES,
    crate::identity::cleanup::FAMILIES,
    crate::keys::metadata::FAMILIES,
    crate::membership::FAMILIES,
    crate::resource::store::FAMILIES,
    crate::resource::feed::FAMILIES,
    crate::routing::trace::FAMILIES,
    crate::trigger::FAMILIES,
    crate::storage::pending::FAMILIES,
    crate::storage::receipt::FAMILIES,
    crate::storage::migration::FAMILIES,
  ]
  .into_iter()
  .flatten()
}

pub(crate) fn metadata_families() -> Vec<MetadataFamily> {
  families().copied().collect()
}

/// The declared policy of one catalog family, resolved by namespace: the
/// single policy lookup for the catalog. An unknown namespace fails
/// closed: only catalog families carry rows.
pub(crate) fn family_policy(namespace: &StoreNamespace) -> Result<FamilyPolicy> {
  families()
    .find(|family| family.namespace_tag() == namespace.as_str())
    .map(MetadataFamily::policy)
    .ok_or_else(|| Error::invalid_input("metadata family policy"))
}

/// Whether one namespace admits a write that does not originate from a
/// core verb context: only the multiwriter and node-local families do.
/// A core-verb-gated family refuses such writes (the store's plain
/// prepare entry maps this to the typed denial), and an unknown
/// namespace refuses with it: only catalog families carry rows.
pub(crate) fn external_write_admitted(namespace: &StoreNamespace) -> Result<bool> {
  Ok(!matches!(
    family_policy(namespace)?.admission(),
    FamilyAdmission::CoreVerbGated
  ))
}

mod catalog {
  /// The domain that owns one metadata family's record encodings.
  #[derive(Clone, Copy, Debug, Eq, PartialEq)]
  pub(crate) enum MetadataDomain {
    /// Local identity, identity bindings, cluster genesis, cluster pointer,
    /// credential use, and admission grants.
    Identity,
    /// Key custody intents and their committed outcomes.
    KeyIntent,
    /// Key custody seed material (the default key store's durable
    /// artifact), removable only through the provider deletion flow.
    Custody,
    /// Owner-revision-marked node descriptors.
    Node,
    /// Generic named resource registers.
    Resource,
    /// Bounded route-trace metadata.
    Route,
    /// Storage-internal pending transactions and receipts.
    Receipt,
    /// The store's logical schema version.
    Schema,
  }

  /// The contest policy of one family's slot: what happens when two
  /// writers compete for the same row.
  #[derive(Clone, Copy, Debug, Eq, PartialEq)]
  pub(crate) enum FamilyContest {
    /// One legitimate record per slot: a fresh record installs through a
    /// conditional absent put, a snapshot-identical replay is a no-op,
    /// and any divergence conflicts (the terminal-record install).
    GuardedSingleRecord,
    /// Divergent valid evidence for one slot competes through the
    /// family's canonical winner decision (the `decides` function
    /// precedent): the loser is replaced through an exact-digest
    /// conditional put, so partitioned writers converge (the convergent
    /// terminal-record install).
    CanonicalWinner,
    /// A monotone maximum wins: a stale value never rolls the slot back
    /// (the cleanup checkpoint watermark).
    MonotoneMax,
  }

  /// Who may write one family's rows.
  #[derive(Clone, Copy, Debug, Eq, PartialEq)]
  pub(crate) enum FamilyAdmission {
    /// Writes flow only through the crate's core verbs under the store's
    /// writer permit; peers never carry the family's rows.
    CoreVerbGated,
    /// Any member may write through the public register API, and the
    /// reconcile plane carries the rows between nodes.
    Multiwriter,
    /// Only this node writes the family: its rows follow this store's own
    /// commit order and the reconcile plane never carries them.
    NodeLocalOnly,
  }

  /// The read scope of one family's rows.
  #[derive(Clone, Copy, Debug, Eq, PartialEq)]
  pub(crate) enum FamilyVisibility {
    /// Read only by core flows inside the crate; nothing in the family
    /// reaches a public read API.
    CoreOnly,
    /// Readable through the crate's public read APIs (the resource
    /// register).
    PublicRead,
  }

  /// The cleanup vocabulary of one family: the sweep class its rows
  /// belong to. The generic sweep engine (identity `sweep`) consumes the
  /// declared class per row: rows of the checkpoint-collected families
  /// carry the class as their reserved [`CLEANUP_POLICY_LABEL_KEY`]
  /// label, and every family's class is declared here at registration.
  /// One class per family; per-row refinement is the retirement
  /// declaration on [`FamilyPolicy`].
  #[derive(Clone, Copy, Debug, Eq, PartialEq)]
  pub(crate) enum FamilyCleanup {
    /// Wiped whole by a leave's domain wipe (the member-visible families
    /// of the old identity, node descriptors, resources, and traces).
    LeaveWipe,
    /// Collected by the checkpoint GC watermark sweep once the record's
    /// signed removal stamp passes the watermark (the leave and cleanup
    /// tombstones; the collection retires the pinned subject binding).
    CheckpointCollected,
    /// A hygiene record of the store itself: replaced or swapped by its
    /// own flow, never wiped by a leave and never GC-collected (the
    /// local-identity singleton, the leave intent, the checkpoint).
    StoreHygiene,
    /// Removed only through the key provider's own deletion flow; never
    /// swept by a domain wipe or GC (the key custody families).
    ProviderDeletionFlow,
    /// Storage-internal bookkeeping; never swept by identity cleanup
    /// (the pending journal, receipts, and schema record).
    StorageInternal,
  }

  impl FamilyCleanup {
    /// The durable label value spelling of the class: the one text a
    /// [`CLEANUP_POLICY_LABEL_KEY`] label may carry for it, and the one
    /// text the sweep engine maps back to the class.
    pub(crate) const fn label_value(self) -> &'static str {
      match self {
        Self::LeaveWipe => "leave-wipe",
        Self::CheckpointCollected => "checkpoint-collected",
        Self::StoreHygiene => "store-hygiene",
        Self::ProviderDeletionFlow => "provider-deletion-flow",
        Self::StorageInternal => "storage-internal",
      }
    }

    /// Parses one policy-label value back to its class. `None` is an
    /// unknown vocabulary value: a node whose binary does not know the
    /// value never sweeps the row carrying it (bounded-degrading, fail-closed
    /// on the retention side: the row is retained, never dropped).
    pub(crate) fn from_label_value(value: &str) -> Option<Self> {
      let class = match value {
        "leave-wipe" => Self::LeaveWipe,
        "checkpoint-collected" => Self::CheckpointCollected,
        "store-hygiene" => Self::StoreHygiene,
        "provider-deletion-flow" => Self::ProviderDeletionFlow,
        "storage-internal" => Self::StorageInternal,
        _ => return None,
      };
      debug_assert_eq!(class.label_value(), value);
      Some(class)
    }
  }

  /// Whether the family's rows permanently pin their subject node while
  /// they live: the sweep engine keeps such a subject's identity binding
  /// even when a collected tombstone pins it too. This declared
  /// cross-family rule (revocation's permanent exclusion) lives at the
  /// catalog row.
  #[derive(Clone, Copy, Debug, Eq, PartialEq)]
  pub(crate) enum FamilyPin {
    /// A live row of this family permanently pins its subject.
    PermanentSubject,
    /// The family's rows pin no subject (the default).
    Unpinned,
  }

  /// Whether collecting a checkpoint-collected row of this family
  /// retires the subject binding the row pins, in the collection's own
  /// transaction. The per-family declaration parameter of the
  /// checkpoint-watermark class: the retirement semantics are a
  /// refinement one boolean wide, so they ride the class.
  #[derive(Clone, Copy, Debug, Eq, PartialEq)]
  pub(crate) enum FamilyRetirement {
    /// Collection retires the pinned subject binding.
    RetirePinnedBinding,
    /// Collection leaves bindings alone (the default).
    KeepPinnedBinding,
  }

  /// The declared policy of one metadata family: the aspects the storage
  /// contract, the enforcement seams, and the sweep engine consume.
  /// Declared per family at the catalog rows, so a new family is correct
  /// by declaration. The admission aspect gates the store's write seam
  /// (the plain prepare entry refuses
  /// core-verb-gated families), the visibility aspect gates the public
  /// read helpers, the cleanup aspect names the family's sweep class,
  /// and the pin and retirement aspects declare the sweep engine's
  /// cross-family and per-family refinement semantics.
  #[derive(Clone, Copy, Debug, Eq, PartialEq)]
  pub(crate) struct FamilyPolicy {
    contest: FamilyContest,
    admission: FamilyAdmission,
    visibility: FamilyVisibility,
    cleanup: FamilyCleanup,
    pin: FamilyPin,
    retirement: FamilyRetirement,
  }

  impl FamilyPolicy {
    /// Declares the family's aspects; the pin and retirement defaults
    /// (unpinned, keep-pinned-binding) cover every family whose sweep
    /// class needs no refinement; the catalog rows that need one
    /// specialize through [`Self::with_pin`] and [`Self::with_retirement`].
    pub(crate) const fn new(
      contest: FamilyContest, admission: FamilyAdmission, visibility: FamilyVisibility,
      cleanup: FamilyCleanup,
    ) -> Self {
      Self {
        contest,
        admission,
        visibility,
        cleanup,
        pin: FamilyPin::Unpinned,
        retirement: FamilyRetirement::KeepPinnedBinding,
      }
    }

    /// Specializes the pin declaration (a const builder, so catalog
    /// rows stay `const` expressions).
    pub(crate) const fn with_pin(self, pin: FamilyPin) -> Self {
      Self { pin, ..self }
    }

    /// Specializes the retirement declaration (a const builder, so
    /// catalog rows stay `const` expressions).
    pub(crate) const fn with_retirement(self, retirement: FamilyRetirement) -> Self {
      Self { retirement, ..self }
    }

    pub(crate) const fn contest(&self) -> FamilyContest {
      self.contest
    }

    pub(crate) const fn admission(&self) -> FamilyAdmission {
      self.admission
    }

    pub(crate) const fn visibility(&self) -> FamilyVisibility {
      self.visibility
    }

    pub(crate) const fn cleanup(&self) -> FamilyCleanup {
      self.cleanup
    }

    pub(crate) const fn pin(&self) -> FamilyPin {
      self.pin
    }

    pub(crate) const fn retirement(&self) -> FamilyRetirement {
      self.retirement
    }
  }

  /// One persisted metadata family: the owning domain, its namespace tag,
  /// and its declared policy. The admission declaration carries
  /// replication: a node-local family is one no other node
  /// may write, so the reconcile plane never carries its rows.
  #[derive(Clone, Copy, Debug, Eq, PartialEq)]
  pub(crate) struct MetadataFamily {
    domain: MetadataDomain,
    namespace_tag: &'static str,
    policy: FamilyPolicy,
  }

  impl MetadataFamily {
    /// One catalog row: the owning domain, the namespace tag, and the
    /// family's declared policy.
    pub(crate) const fn new(
      domain: MetadataDomain, namespace_tag: &'static str, policy: FamilyPolicy,
    ) -> Self {
      Self {
        domain,
        namespace_tag,
        policy,
      }
    }

    #[cfg(test)]
    pub(crate) const fn domain(&self) -> MetadataDomain {
      self.domain
    }

    pub(crate) const fn namespace_tag(&self) -> &'static str {
      self.namespace_tag
    }

    pub(crate) const fn policy(&self) -> FamilyPolicy {
      self.policy
    }

    /// Whether the reconcile plane replicates this family between nodes:
    /// derived from the admission declaration (a family no other node may
    /// write is never carried between nodes). Test-only: the
    /// cross-store comparisons are the consumers, and production already
    /// excludes node-local families by construction (no lane owns their
    /// namespaces).
    #[cfg(test)]
    pub(crate) fn replicated(&self) -> bool {
      self.policy.admission != FamilyAdmission::NodeLocalOnly
    }

    /// The namespace parsed for provider use (test-only: the storage
    /// contract lane drives every family through it).
    #[cfg(test)]
    pub(crate) fn namespace(&self) -> crate::Result<crate::StoreNamespace> {
      Ok(crate::StoreNamespace::new(crate::QualifiedTag::parse(
        self.namespace_tag,
      )?))
    }
  }

  #[cfg(test)]
  mod tests {
    use crate::{
      ErrorKind, QualifiedTag, StoreNamespace,
      identity::{
        cleanup::{CHECKPOINT_NAMESPACE, CLEANUP_NAMESPACE},
        leave::LEAVE_NAMESPACE,
        records::{
          CREDENTIAL_USE_NAMESPACE, IDENTITY_BINDING_NAMESPACE, KEY_CREATION_INTENT_NAMESPACE,
          KEY_DELETED_NAMESPACE, KEY_DELETION_INTENT_NAMESPACE, LOCAL_IDENTITY_NAMESPACE,
          MERGE_GRANT_NAMESPACE,
        },
        revocation::REVOCATION_NAMESPACE,
      },
      keys::metadata::KEY_SEED_NAMESPACE,
      membership::NODE_DESCRIPTOR_NAMESPACE,
      protocol::tag::CATEGORY_METADATA,
      resource::{feed::RESOURCE_CHANGE_FEED_NAMESPACE, store::RESOURCE_RECORD_NAMESPACE},
      routing::trace::TRACE_NAMESPACE,
      storage::{
        families::*, migration::SCHEMA_NAMESPACE, pending::PENDING_NAMESPACE,
        receipt::INTERNAL_NAMESPACE,
      },
      trigger::TRIGGER_NAMESPACE,
    };

    #[test]
    fn storage_contract_family_catalog_covers_every_domain_with_distinct_namespaces() {
      let families = metadata_families();
      let mut tags: Vec<&str> = families.iter().map(MetadataFamily::namespace_tag).collect();
      tags.sort_unstable();
      let distinct = tags.len();
      tags.dedup();
      assert_eq!(tags.len(), distinct, "duplicate family namespace tags");

      for family in &families {
        let namespace = family.namespace().unwrap();
        assert_eq!(
          namespace.as_str(),
          family.namespace_tag(),
          "family namespace roundtrip failed"
        );
        let tag = QualifiedTag::parse(family.namespace_tag()).unwrap();
        assert_eq!(tag.category(), CATEGORY_METADATA);
      }

      for domain in [
        MetadataDomain::Identity,
        MetadataDomain::KeyIntent,
        MetadataDomain::Custody,
        MetadataDomain::Node,
        MetadataDomain::Resource,
        MetadataDomain::Route,
        MetadataDomain::Receipt,
        MetadataDomain::Schema,
      ] {
        assert!(
          families.iter().any(|family| family.domain() == domain),
          "metadata family catalog lacks domain {domain:?}"
        );
      }
    }

    /// Every catalog family is classified: each family resolves to its
    /// declared domain through a registry lookup, and unknown tags stay
    /// unclassified. A family added to the catalog is domain-classified
    /// by construction, and every derived consumer (the leave wipe
    /// scope) sees it automatically.
    #[test]
    fn family_registry_resolves_a_domain_for_every_family() {
      for family in metadata_families() {
        assert_eq!(
          domain_lookup(family.namespace_tag()),
          Some(family.domain()),
          "family {} must resolve to its declared domain",
          family.namespace_tag()
        );
      }
      // A well-formed sibling of a registered tag stays unclassified.
      let absent = format!("{}-not-a-family", LOCAL_IDENTITY_NAMESPACE);
      assert_eq!(domain_lookup(&absent), None);
    }

    /// The leave wipe scope consumes only registered families: every
    /// namespace leave wipes resolves through the registry, so a wiped
    /// family is always a classified member of the catalog.
    #[test]
    fn leave_wipe_scope_consumes_only_registry_families() {
      for tag in crate::identity::leave::wipe_namespaces() {
        assert!(
          domain_lookup(tag).is_some(),
          "leave wipes unregistered family {tag}"
        );
      }
    }

    /// The replication property is derived from the admission
    /// declarations: the resource change feed is the one node-local
    /// family (only this node writes it), and every other family
    /// converges through the reconcile plane.
    #[test]
    fn only_the_resource_change_feed_is_node_local() {
      let node_local: Vec<&str> = metadata_families()
        .iter()
        .filter(|family| !family.replicated())
        .map(MetadataFamily::namespace_tag)
        .collect();
      assert_eq!(node_local, vec![RESOURCE_CHANGE_FEED_NAMESPACE]);
    }

    /// The leave wipe scope derives the Identity-domain families it wipes
    /// from the cleanup declarations: exactly the four families that
    /// carry the old identity's credentials. The rest of the Identity
    /// domain stays: the local identity singleton is swapped, never
    /// wiped, and the leave intent, cleanup tombstones, and checkpoint
    /// are hygiene records of the store, not credentials of the old
    /// identity. The declaration set is pinned here so a cleanup-class
    /// edit cannot silently move a family in or out of the wipe scope.
    #[test]
    fn the_identity_leave_wipe_scope_is_the_leave_wipe_cleanup_class() {
      let wiped: Vec<&str> = metadata_families()
        .into_iter()
        .filter(|family| {
          family.domain() == MetadataDomain::Identity
            && family.policy().cleanup() == FamilyCleanup::LeaveWipe
        })
        .map(|family| family.namespace_tag())
        .collect();
      assert_eq!(
        wiped,
        vec![
          IDENTITY_BINDING_NAMESPACE,
          CREDENTIAL_USE_NAMESPACE,
          MERGE_GRANT_NAMESPACE,
          REVOCATION_NAMESPACE,
        ]
      );
    }

    /// The label vocabulary is a bijection: every class's spelling
    /// parses back to exactly that class, and no other text parses at
    /// all: an unknown value is the fail-closed `None` the sweep engine
    /// and the seal validation consume.
    #[test]
    fn the_cleanup_policy_label_vocabulary_is_a_bijection() {
      for class in [
        FamilyCleanup::LeaveWipe,
        FamilyCleanup::CheckpointCollected,
        FamilyCleanup::StoreHygiene,
        FamilyCleanup::ProviderDeletionFlow,
        FamilyCleanup::StorageInternal,
      ] {
        assert_eq!(
          FamilyCleanup::from_label_value(class.label_value()),
          Some(class),
          "class spelling does not roundtrip: {}",
          class.label_value()
        );
      }
      assert_eq!(FamilyCleanup::from_label_value(""), None);
      assert_eq!(FamilyCleanup::from_label_value("checkpoint"), None);
      assert_eq!(
        FamilyCleanup::from_label_value("CHECKPOINT-COLLECTED"),
        None
      );
      assert_eq!(FamilyCleanup::from_label_value("leave-wipe "), None);
      assert_eq!(FamilyCleanup::from_label_value("permanent"), None);
    }

    /// The registry lookup behind the classification guards.
    fn domain_lookup(namespace_tag: &str) -> Option<MetadataDomain> {
      metadata_families()
        .into_iter()
        .find(|family| family.namespace_tag() == namespace_tag)
        .map(|family| family.domain())
    }

    /// Every family's policy resolves through the namespace lookup, and
    /// the persist helpers' contest prerequisites hold by declaration:
    /// the terminal tombstone families that merge divergent evidence
    /// declare the canonical-winner contest, the guarded single-record
    /// families declare it, and the checkpoint declares its monotone-max
    /// watermark contest. A family added to the catalog must declare a
    /// contest the helpers can enforce.
    #[test]
    fn family_policies_resolve_and_declare_the_enforced_contests() {
      for tag in [
        LOCAL_IDENTITY_NAMESPACE,
        IDENTITY_BINDING_NAMESPACE,
        CREDENTIAL_USE_NAMESPACE,
        MERGE_GRANT_NAMESPACE,
        REVOCATION_NAMESPACE,
        LEAVE_NAMESPACE,
        CLEANUP_NAMESPACE,
        CHECKPOINT_NAMESPACE,
        KEY_CREATION_INTENT_NAMESPACE,
        KEY_DELETION_INTENT_NAMESPACE,
        KEY_DELETED_NAMESPACE,
        KEY_SEED_NAMESPACE,
        NODE_DESCRIPTOR_NAMESPACE,
        RESOURCE_RECORD_NAMESPACE,
        RESOURCE_CHANGE_FEED_NAMESPACE,
        TRACE_NAMESPACE,
        TRIGGER_NAMESPACE,
        PENDING_NAMESPACE,
        INTERNAL_NAMESPACE,
        SCHEMA_NAMESPACE,
      ] {
        let namespace = StoreNamespace::new(QualifiedTag::parse(tag).unwrap());
        let policy = family_policy(&namespace).unwrap();
        assert_eq!(policy, family_policy(&namespace).unwrap(), "{tag}");
        // The canonical-winner contest is exactly the convergent
        // terminal-record families; the guarded contest covers every
        // single-record install; everything else is the checkpoint's and
        // the registers' monotone maxima.
        match policy.contest() {
          FamilyContest::CanonicalWinner => {
            assert!(
              tag == CLEANUP_NAMESPACE || tag == REVOCATION_NAMESPACE,
              "unexpected canonical-winner family {tag}"
            );
          }
          FamilyContest::MonotoneMax => {
            assert!(
              tag == CHECKPOINT_NAMESPACE
                || tag == NODE_DESCRIPTOR_NAMESPACE
                || tag == RESOURCE_RECORD_NAMESPACE
                || tag == RESOURCE_CHANGE_FEED_NAMESPACE,
              "unexpected monotone-max family {tag}"
            );
          }
          FamilyContest::GuardedSingleRecord => {}
        }
      }
      let absent = format!("{}-not-a-family", LOCAL_IDENTITY_NAMESPACE);
      let absent_namespace = StoreNamespace::new(QualifiedTag::parse(&absent).unwrap());
      assert_eq!(
        family_policy(&absent_namespace).unwrap_err().kind(),
        ErrorKind::InvalidInput
      );
    }
  }
}
