//! Generic authorisation primitives: signed claims, scoped capability grants, delegation, revocation
//! and a bounded predicate evaluator — **with no product word anywhere inside them.**
//!
//! ⚡⚡ **This module is a mechanism, and the whole discipline is that it never learns a meaning.** A
//! Role, a Label, a Supporter, an Article and a Community are all the same three shapes underneath: a
//! signed statement about somebody, a scoped permission that can be passed on and taken back, and a
//! bounded expression that decides whether a set of such statements is enough. What differs between
//! them is **what the words mean**, and that is the WISY social verifier's, not this crate's.
//!
//! ⛔⛔ **The rule that makes it stay true: nothing here may be readable as a product noun.** No
//! `Role`, no `Label`, no `Supporter`, no `Member`, no `Article`, no `Community` — not as a type, not
//! as a variant, not as a constant. A `kind` is an opaque caller-chosen string this module compares
//! and never interprets. ⓘ The moment one product word gets a branch in here, every other product has
//! to be represented as *not that word*, and the reusable layer becomes one product's layer with
//! extension points.
//!
//! ## ⚡⚡ Three shapes, because they answer three questions
//!
//! | | asks | signed by | this module decides |
//! |---|---|---|---|
//! | [`Claim`] | *is this true of this subject?* | the issuer | whether the statement is intact, live and not withdrawn |
//! | [`Grant`] | *may this subject do this here?* | the issuer, who must hold it themselves | whether a delegation chain narrows all the way down |
//! | [`Predicate`] | *is this evidence enough?* | nobody — it is policy, carried inside something already signed | satisfied, not satisfied, or **cannot say** |
//!
//! ⚠ A claim is not a weak grant and a grant is not a claim with an action list. One says *this is so*
//! and the other says *you may* — [`crate::capability`]'s two documents make the same split for one
//! product path, and this is that split generalised.
//!
//! ## ⛔⛔ What a verifier here never does
//!
//! - **No network.** Nothing in this module fetches, resolves or looks anything up. Every fact it acts
//!   on is passed in already verified, which is the split the rest of this crate keeps between
//!   *establishing* a fact and *acting* on one ([`crate::delegation::may_act`]).
//! - **No clock.** `now_ms` is an argument at every call site that needs it. ⚡ A hidden wall-clock read
//!   is what makes a verifier answer differently on two machines about identical bytes, and this whole
//!   layer exists to be reproducible.
//! - **No untyped payload.** A claim binds its payload by **hash**. There is no `serde_json::Value`
//!   here and there must not be: a protocol authority that accepts any shape has no shape, and the
//!   engine would be parsing meanings it is defined not to know.
//! - **No trust in a server's answer.** Nothing accepts *where something was read* as an input —
//!   [[D64.1]], which this module inherits rather than re-argues.
//!
//! ## ⚠⚠ What revocation is not
//!
//! Revoking a grant ends **future** admissibility and reaches nothing already learned. A person who
//! lawfully read a plaintext under a grant has read it; a key handed over stays handed over. ⇒
//! [`Revocation`] is a statement about what may be *accepted from now on*, and any surface that
//! renders it as *unshared* is lying on this module's behalf. ⓘ Same sentence as
//! [`crate::channel`]'s leave semantics, for the same reason: forward secrecy is a property of the key
//! schedule, never of an authorisation record.

mod claim;
mod grant;
mod head;
mod policy;
mod predicate;
mod revocation;
mod scope;
mod succession;
#[cfg(test)]
mod tests;

pub use claim::{
    check_claim, check_claim_artefact, check_claim_signature, check_claim_signature_only, claim_id,
    claim_signing_transcript, sign_claim, Claim, SignatureCheckedClaim,
};
pub use grant::{
    check_delegation_chain, check_grant, check_grant_signature, grant_id, grant_signing_transcript,
    sign_grant, ChainLink, Grant, LinkIssuer, SignatureCheckedGrant,
};
pub use head::{
    check_head, check_head_artefact, check_head_signature, coverage_unit, head_id,
    head_signing_transcript, live_set_commitment, sign_head, CollectionHead, HeadRepresentation,
    SignatureCheckedHead, MAX_LIVE_SET,
};
pub use policy::{
    check_policy_artefact, check_policy_signature, policy_id, policy_signing_transcript,
    sign_policy, PolicyStatement, SignatureCheckedPolicy,
};
pub use predicate::{
    evaluate, CoverageDomain, CoverageUnit, Evidence, EvidenceClaim, Outcome, Predicate,
};
pub use revocation::{
    check_revocation, check_revocation_artefact, check_revocation_signature,
    revocation_signing_transcript, sign_revocation, Revocation, SignatureCheckedRevocation,
};
pub use scope::Scope;
pub use succession::{
    accept_succession, check_succession, check_succession_artefact, sign_succession,
    succession_accept_transcript, succession_signing_transcript, AcceptedHead,
    SignatureCheckedCheckpoint, SuccessionCheckpoint, MAX_ACCEPTED_HEADS,
};

// ⛔⛔ `RootAuthority: private::Sealed` stood here and is **gone**, and its removal is a correction
// rather than a loosening. It made the *root* of a delegation chain unforgeable and left every link
// below it bound to nothing at all — `ChainLink::issuer_public` was still a caller's argument and
// `Grant::issuer` still a caller's string. So a chain the founder delegated to Bob was extended by
// writing Bob's DID on a second link and signing it yourself, and the seal had no opinion.
//
// ⚡ The seal was also unimplementable by `wisy-engine`, which is where identity records are actually
// verified: `pub(crate)` in this crate shuts that crate out exactly as it shuts out a stranger. ⇒ the
// authority question moved to where both facts exist — `wisy_social::verified_grant`, over a chain
// this crate walks and does not vouch for.

/// The only authorisation-primitive format this build reads.
///
/// ⚡ Its **own** number, deliberately not [`crate::PROTOCOL_VERSION`]. That one says which bytes a
/// *Channel epoch* signature covers, and folding this into it would mean every change to either moved
/// the other — the exact fault Q32.4 corrected one axis over. ⓘ These records are not epochs, they are
/// not in an epoch transcript, and adding one changes no channel's version.
pub const AUTHZ_VERSION: u16 = 1;

/// Every authorisation format this build can judge.
///
/// ⓘ A list rather than a ceiling, for [`crate::delegation::SUPPORTED_AUTHORITY_VERSIONS`]'s reason:
/// *newer* and *understood* are different relations, and a `>=` test is how a build ends up claiming
/// to implement a rule written after it.
pub const SUPPORTED_AUTHZ_VERSIONS: &[u16] = &[AUTHZ_VERSION];

/// The deepest a scope path may be.
///
/// ⚠ A bound rather than a convention. Scope narrowing walks the path, and an unbounded path is an
/// unbounded walk performed on input somebody else wrote.
pub const MAX_SCOPE_DEPTH: usize = 8;

/// The most actions one scope may name.
pub const MAX_SCOPE_ACTIONS: usize = 32;

/// The longest any single text this module hashes may be.
///
/// ⚡ One bound for every string rather than one per field: a limit that differs by field is a limit
/// each new field has to remember, and the reason is identical everywhere — these are hashed, compared
/// and carried across a wire by parties who did not write them.
pub const MAX_TEXT_LEN: usize = 512;

/// The most delegations a grant chain may contain, root included.
///
/// ⛔⛔ **A hard stop, and it is not the same thing as [`Grant::max_depth`].** That field is what an
/// issuer permits; this is what a verifier will walk however permissive the record is. A limit that
/// only the issuer states is a limit the attacker sets.
pub const MAX_DELEGATION_DEPTH: usize = 6;

/// The deepest a predicate tree may nest.
pub const MAX_PREDICATE_DEPTH: usize = 4;

/// The most nodes a predicate tree may contain, leaves included.
pub const MAX_PREDICATE_NODES: usize = 64;

/// The most pieces of evidence one evaluation may consider.
pub const MAX_EVIDENCE: usize = 256;

/// Why an authorisation artefact cannot be accepted — **and each variant is a different sentence.**
///
/// ⚡⚡ **The separation is the feature.** *I do not implement this rule*, *this proof is malformed*,
/// *this expired*, *this was withdrawn*, *something newer replaced it* and *I was not given the
/// evidence to decide* are five different facts about the world, and collapsing any two of them is how
/// a person gets told their record is forged when the reader is simply out of date — the failure
/// Q32.4 measured against a published artefact.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AuthzRefusal {
    /// Declared as `0`, which is the rule that absence already spells.
    RedundantVersion,
    /// A format version this build does not implement.
    UnsupportedVersion(u16),
    /// A field is absent, empty, over [`MAX_TEXT_LEN`], or otherwise not a document this build reads.
    ///
    /// ⓘ Deliberately **not** a signature verdict: it means the bytes never got as far as being
    /// checked, which is a claim about the shape and not about the author.
    Malformed(&'static str),
    /// The bytes parsed, and the signature over them does not verify under the key that was supposed
    /// to have made it.
    ///
    /// ⛔⛔ **A separate fact from [`AuthzRefusal::Malformed`], and folding the two was a real defect
    /// in the first cut of this module.** *I could not read this* is a statement about the document;
    /// *this is not who it says it is from* is an accusation about its author. A reader that reports
    /// the second as the first hides a forgery inside a parse error, and one that reports the first as
    /// the second accuses somebody because its own version is out of date — the exact failure Q32.4
    /// measured against a published artefact.
    SignatureInvalid,
    /// The key that signed this is not the key the named issuer signs with.
    ///
    /// ⛔⛔ **Three sentences, and this is the third.** *I could not read this* is
    /// [`AuthzRefusal::Malformed`]; *these bytes were not written by the key I checked them against* is
    /// [`AuthzRefusal::SignatureInvalid`]; this one is **the signature is perfectly good and belongs to
    /// somebody else**. Every one of the four bypasses this refusal now closes looked like a valid
    /// record right up to the point where a DID string was compared instead of a key.
    WrongIssuer,
    /// A statement about one party was offered as evidence about another.
    ///
    /// ⛔⛔ **Found while writing the positive control for this round, not by an audit.**
    /// [`EvidenceClaim`] carries a kind, an issuer and a scope, and *not* the subject — so
    /// `Evidence::about(reader).with(claim_about_somebody_else)` satisfied a policy that names the
    /// issuer whose word counts, and the reader was admitted on a stranger's membership. ⓘ The
    /// evaluator was right not to know: an evidence set is about one subject by construction, and the
    /// place to enforce that is where a claim is put into one.
    WrongSubject,
    /// The key that signed this was one its account had already retired at the instant asked about.
    ///
    /// ⚡ Not [`AuthzRefusal::Expired`], which is about the record's own window. A retired key's past
    /// signatures stay readable as history; what it cannot do is make a **new** statement, and a reader
    /// that folded the two would either accept a rotated-away key or lose an account's whole history.
    SignerRetired,
    /// An instant this protocol cannot carry — see [`crate::instant::MAX_INSTANT`].
    UnrepresentableInstant,
    /// The window closes before it opens.
    WindowInverted,
    /// Not yet in force at the instant asked about.
    NotYetValid {
        /// When it begins.
        not_before: u64,
    },
    /// No longer in force at the instant asked about.
    Expired {
        /// When it ended.
        not_after: u64,
    },
    /// Withdrawn by an authority entitled to withdraw it.
    Revoked,
    /// A later statement by the same issuer replaced it.
    Superseded {
        /// The id of what replaced it.
        by: String,
    },
    /// A scope bound that this build will not walk.
    ScopeTooLarge,
    /// A child names a resource that is not inside its parent's.
    ScopeNotNarrowed,
    /// A child names an action its parent does not hold.
    ActionNotHeld(String),
    /// A child's validity window reaches outside its parent's.
    WindowNotNarrowed,
    /// A chain longer than [`MAX_DELEGATION_DEPTH`], or one whose issuer permitted less depth than it
    /// uses.
    DelegationTooDeep,
    /// A link names a parent that is not the link before it.
    ChainBroken,
    /// A link is issued by somebody other than the party the link above it granted to.
    IssuerIsNotTheParentSubject,
    /// The same grant id appears twice in one chain.
    ///
    /// ⚡ This **is** the cycle case, and naming it as duplication rather than as a graph walk is what
    /// makes it cheap: a chain is verified in one pass, a repeat is a repeat, and there is no
    /// traversal to get wrong.
    ChainRepeatsAGrant(String),
    /// Two admissible authorities answer the same question differently, and nothing here picks one.
    ///
    /// ⛔⛔ **Never resolved by ranking.** The identity resolver ranked rivals before verifying them
    /// and a forged low key won permanently (`b70d30a`); the rule taken from that is that a verifier
    /// counts and reports, and a contest is closed by the party with standing, never by an ordering.
    AmbiguousAuthority,
    /// The evaluation needed a fact that was not supplied.
    ///
    /// ⚠⚠ **Not the same as *not satisfied*, and that is the whole reason this variant exists.** A
    /// reader that has not been given a claim knows nothing about whether it exists; answering *no*
    /// would make an incomplete view indistinguishable from a refusal, which is [`Outcome`]'s third
    /// value and the same rule as *absence can never mean removal*.
    MissingEvidence(&'static str),
    /// A predicate deeper than [`MAX_PREDICATE_DEPTH`] or wider than [`MAX_PREDICATE_NODES`].
    PredicateTooLarge,
    /// The expression admits anybody, so there is no recipient set for the question being asked.
    ///
    /// ⛔⛔ **Its own sentence, and both alternatives are lies.** Reading it as
    /// [`AuthzRefusal::MissingEvidence`] says *fetch more* about something no amount of fetching
    /// changes — the policy is complete and it says *everyone*. Answering with an empty set says
    /// *nobody*, which is the opposite of what it says. ⇒ a public audience is a fact about the
    /// policy, and the only honest thing a key-distribution question can do with one is decline to
    /// invent an enumeration of everybody.
    ///
    /// ⓘ Not reached by admission itself, which answers [`Outcome::Admitted`] and is right to.
    PublicAudience,
    /// The account rotated its key and no verified checkpoint carries this collection forward.
    ///
    /// ⛔⛔ **Its own sentence, and the alternatives are both wrong.** Reading it as
    /// [`AuthzRefusal::MissingEvidence`] says *fetch more* about a state no amount of fetching mends —
    /// there is nothing left to find. Reading it as an empty result says *this collection is empty*,
    /// which is the downstream half of *absence means removal* and would silently discard an account's
    /// whole authority at a rotation. ⇒ *the old state does not automatically continue, and somebody
    /// has to re-issue or recover it.*
    ///
    /// ⚠⚠ **Not reached by DID equality or by a timestamp.** [[Q39]]'s ruling is explicit: continuity
    /// is a checkpoint the successor signed, or it is nothing. A rotated account whose predecessor is
    /// unreachable lands here rather than being waved through on the strength of having the same DID.
    RecoveryRequired,
}

impl AuthzRefusal {
    /// The same objection as a fixed, secret-free sentence a binding can hand a host.
    ///
    /// ⚠ Fixed text, and never the artefact's own strings. A refusal crosses to a screen; interpolating
    /// a caller's field into it is how somebody else's chosen text ends up rendered as this engine's
    /// verdict.
    pub fn reason(&self) -> &'static str {
        match self {
            AuthzRefusal::RedundantVersion => {
                "this record declares version 0, which is the same rule as declaring none"
            }
            AuthzRefusal::UnsupportedVersion(_) => {
                "this record is written to a rule this build does not implement"
            }
            AuthzRefusal::Malformed(_) => "this record is not a shape this build reads",
            AuthzRefusal::SignatureInvalid => {
                "this record's signature does not verify under the key it was checked against"
            }
            AuthzRefusal::WrongIssuer => {
                "this record's signature is not from the account it names as its author"
            }
            AuthzRefusal::WrongSubject => {
                "this record is about somebody other than the person being asked about"
            }
            AuthzRefusal::SignerRetired => {
                "this record was signed by a key its account had already retired"
            }
            AuthzRefusal::UnrepresentableInstant => {
                "this record names an instant this protocol cannot carry"
            }
            AuthzRefusal::WindowInverted => "this record stops being valid before it starts",
            AuthzRefusal::NotYetValid { .. } => "this record is not in force yet",
            AuthzRefusal::Expired { .. } => "this record is no longer in force",
            AuthzRefusal::Revoked => "this record was withdrawn by its issuer",
            AuthzRefusal::Superseded { .. } => {
                "a later record by the same issuer replaced this one"
            }
            AuthzRefusal::ScopeTooLarge => "this record names a scope larger than this build walks",
            AuthzRefusal::ScopeNotNarrowed => {
                "this delegation names a resource outside the one it was delegated"
            }
            AuthzRefusal::ActionNotHeld(_) => {
                "this delegation passes on an action its issuer does not hold"
            }
            AuthzRefusal::WindowNotNarrowed => {
                "this delegation is valid outside the window it was delegated"
            }
            AuthzRefusal::DelegationTooDeep => "this delegation chain is longer than is permitted",
            AuthzRefusal::ChainBroken => {
                "this delegation names a parent that is not the one above it"
            }
            AuthzRefusal::IssuerIsNotTheParentSubject => {
                "this delegation was issued by somebody who was not granted it"
            }
            AuthzRefusal::ChainRepeatsAGrant(_) => "this delegation chain returns to itself",
            AuthzRefusal::AmbiguousAuthority => {
                "two authorities answer this differently, and nothing here picks between them"
            }
            AuthzRefusal::MissingEvidence(_) => {
                "this cannot be decided without evidence that was not supplied"
            }
            AuthzRefusal::PredicateTooLarge => {
                "this policy expression is larger than this build evaluates"
            }
            AuthzRefusal::PublicAudience => {
                "this audience admits anybody, so it has no recipient set to answer about"
            }
            AuthzRefusal::RecoveryRequired => {
                "this account changed its key and nothing carries this collection forward, so it \
                 has to be re-issued or recovered"
            }
        }
    }
}

impl core::fmt::Display for AuthzRefusal {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.reason())
    }
}

/// Which rule a record declaring `declared` is judged under, before any signature is checked.
///
/// ⚠ The caller passes what the record **says**. Deciding the version from what happened to verify is
/// [`crate::delegation::rule_for`]'s stated defect, and it is the same defect here.
pub(crate) fn check_version(declared: u16) -> Result<(), AuthzRefusal> {
    match declared {
        0 => Err(AuthzRefusal::RedundantVersion),
        v if SUPPORTED_AUTHZ_VERSIONS.contains(&v) => Ok(()),
        v => Err(AuthzRefusal::UnsupportedVersion(v)),
    }
}

/// A text this module is willing to hash and compare.
pub(crate) fn check_text(field: &'static str, s: &str) -> Result<(), AuthzRefusal> {
    if s.is_empty() || s.len() > MAX_TEXT_LEN {
        return Err(AuthzRefusal::Malformed(field));
    }
    Ok(())
}

/// A window this protocol can carry, in the order a window goes.
pub(crate) fn check_window(not_before: u64, not_after: u64) -> Result<(), AuthzRefusal> {
    if !crate::instant::representable(not_before) || !crate::instant::representable(not_after) {
        return Err(AuthzRefusal::UnrepresentableInstant);
    }
    if not_after < not_before {
        return Err(AuthzRefusal::WindowInverted);
    }
    Ok(())
}

/// Whether `now_ms` falls inside `[not_before, not_after)`, as the matching refusal when it does not.
///
/// ⚡⚡ **Half-open, and every window in this module is.** `not_after` is the instant it *stops*, which
/// is what makes a chain of adjacent windows tile without one instant belonging to two of them —
/// [`crate::device::DeviceKeyPackage::is_live_at`] already reads its expiry that way, and two spellings
/// of *expired* in one crate is the kind of difference that only ever shows up in an argument between
/// two implementations.
pub(crate) fn check_live(not_before: u64, not_after: u64, now_ms: u64) -> Result<(), AuthzRefusal> {
    if now_ms < not_before {
        return Err(AuthzRefusal::NotYetValid { not_before });
    }
    if now_ms >= not_after {
        return Err(AuthzRefusal::Expired { not_after });
    }
    Ok(())
}
