//! The WISY social verifier: **where the product's words live, and the only place they do.**
//!
//! ⚡⚡ **The Engine holds mechanism; this crate holds meaning.** [`wisy_protocol::authz`] can say
//! whether a signed statement is intact, in force and lawfully delegated. It cannot say whether that
//! statement makes somebody a member, a supporter or a moderator, and it must not be able to — the
//! moment one product word gets a branch down there, every other product has to be expressed as *not
//! that word*.
//!
//! ⇒ the dependency arrow points **one way**: this crate reads `wisy-protocol`, and nothing in
//! `wisy-protocol` has ever heard of this one. That is stated in `Cargo.toml` and asserted in
//! [`tests`].
//!
//! ## ⛔⛔ Eight primitives, kept apart on purpose
//!
//! [`Primitive`] enumerates them: Audience, Capability, Role, Attestation, Entitlement,
//! Classification, Report and Moderation Action. They are separate types with **no conversion between
//! them**, and that is the design rather than an accident of layout:
//!
//! - an **Audience** says who may see something;
//! - a **Capability** says who may do something;
//! - a **Classification** says what something *is*;
//! - a **Moderation Action** says what somebody *decided* about it.
//!
//! ⚠⚠ Classification and Moderation Action read alike and are not alike. *This is explicit content*
//! and *this was removed for being explicit content* are a fact and a decision, and a system that
//! stores one as the other cannot later say who decided, or let the decision be appealed without
//! rewriting the fact.
//!
//! ## ⛔⛔ Supporter is not Member, and no code path may make it one
//!
//! [`ObservedStanding`] is the settled invariant with a type behind it. Financial support, membership, paid
//! access and governing authority are four different relationships to a Space, and **none of them
//! implies another by default**. A policy may explicitly map active support into an audience; that is
//! a statement somebody signs, not an inference this crate makes. ⓘ There is deliberately no
//! `From<Support> for Membership` and there never may be — see [`tests`], which asserts the absence.
//!
//! ## ⚠⚠ What is deliberately not here yet
//!
//! No NSID, no wire schema, no serialisation, and no role or label **vocabulary**. A role's name is a
//! string governed by the Space's own authority, not a variant in an enum here: an engine that ships
//! a fixed list of roles has decided the product's vocabulary on the owner's behalf. ⇒ this crate
//! carries the *shape* of a role and never a role.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

// ⓘ So the shared integration fixtures — which speak of this crate by its published name — compile
// unchanged when a **crate-internal** test module includes them. See [`envelope_tests`], which had to
// move in-crate the day [`audience_snapshot`] started requiring a [`ClaimFamily`] nobody outside can
// build.
extern crate self as wisy_social;

mod artefact;
mod authority;
mod coverage;
#[cfg(test)]
mod envelope_tests;
mod family;
mod head;
mod kinds;
mod mutation;
mod object;
mod policy;
mod standing;
#[cfg(test)]
mod tests;
mod verdict;

pub use artefact::{
    historically_signed, verified_claim, verified_grant, verified_revocation, Evidence,
    HistoricalStatement, VerifiedClaim, VerifiedGrant, VerifiedRevocation,
};
pub use authority::VerifiedAuthority;
pub use coverage::{
    carried_forward, verified_coverage, CarriedForward, ClaimFamily, VerifiedCoverage,
};
pub use family::{verified_family_head, VerifiedFamilyHead};
pub use head::{
    current_collection_head, CollectionHeadFloor, HeadObservation, VerifiedCollectionHead,
};
pub use kinds::{Primitive, ScopedName};
pub use mutation::{mutation_plan, MutationPlan, Write};
pub use object::{
    audience_snapshot, begin_evidence, begin_object, content_key_for_device, distribution,
    envelope_standing, open_envelope, open_object, published_bytes, recipient_standing,
    seal_evidence, seal_object, verified_devices, wrap_for_recipient, AdmittedRecipient,
    AudienceSnapshot, Distribution, EnvelopeStanding, EvidenceRef, ObjectDraft, ObjectRef,
    RecipientRefusal, RecipientStanding, SealedObject, VerifiedDevices,
};
pub use policy::{
    current_audience_policy, CurrentAudiencePolicy, HistoricallyVerifiedPolicy, PolicyRevisionFloor,
};
pub use standing::{ObservedStanding, StandingKind};
pub use verdict::{audience_verdict, inherit, AudienceQuestion, EffectiveAudience, Verdict};
