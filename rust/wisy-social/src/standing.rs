//! The four relationships somebody can have to a Space, and the fact that **none of them implies
//! another**.
//!
//! ⛔⛔ **This is a settled invariant with a type behind it rather than a rule in a document.**
//! Financial support, membership, paid access and governing authority are four different things:
//!
//! | | means | never means |
//! |---|---|---|
//! | support | somebody gave money | that they may read, post, or decide anything |
//! | membership | somebody belongs | that they paid, or that they may decide |
//! | subscription | somebody bought access to a thing | that they belong, or that they may decide |
//! | authority | somebody may decide | any of the three above |
//!
//! ⚡⚡ **Likes, posts, replies, work and participation grant none of them.** Support is money and only
//! money.
//!
//! ## ⛔⛔ Why this is an *observation* and not a verified standing
//!
//! The type used to be called `Standing`, its fields were public, and its doc called it *one verified
//! relationship*. Both halves of that were false: a caller could write one from nothing, and even a
//! caller who did not could not have proved the interesting half.
//!
//! The interesting half is the **mapping**. A verified claim carries an opaque kind token — the Engine
//! compares it and never reads it. Which token means *this person supports this Space* is a meaning,
//! and the settled direction is that a mapping between primitives must be **explicit in signed
//! policy**. No such statement has a shape yet: the signed policy envelope this crate consumes carries
//! an audience expression and nothing else, and giving it a standing table would be inventing the
//! owner-gated vocabulary this whole wave is forbidden to invent ([[Q34]], [[Q37]]).
//!
//! ⇒ two things follow and both are enforced rather than written down:
//!
//! - the evidence half is closed — [`ObservedStanding::from_verified_claim`] is the only constructor,
//!   so there is no standing here that no issuer signed;
//! - the meaning half is **named as unproved** — `means` is the caller's reading of the kind token,
//!   the type says so in its name, and nothing in this crate takes an `ObservedStanding` as an input
//!   to a [`crate::Verdict`]. ⓘ That last is a fact about the types, not a convention:
//!   [`crate::AudienceQuestion`] has no field of this type and could not be given one without
//!   changing a signature somebody would have to review.
//!
//! ⚡ When the signed mapping is ruled on, the constructor takes it from the policy instead of from the
//! caller, the word *observed* comes off, and the type becomes usable in a decision. Not before.
//!
//! ## ⚠⚠ Why there is no conversion, in either direction
//!
//! There is no `From<ObservedStanding> for ObservedStanding`, no `as_membership()`, no
//! `is_at_least()`. An ordering would be the collapse arriving through the back door: *at least a
//! supporter* only means something if the four are ranked, and they are not — they are four axes, and
//! somebody can be any subset of them at once. ⓘ [`crate::tests`] asserts the absence, because an
//! absence is the one property a reader cannot see by looking at what is there.

use wisy_protocol::authz::VerifiedClaim;

/// Which of the four relationships a standing is.
///
/// ⓘ Deliberately not `PartialOrd`. Deriving it would put the four in a line, and the line is the
/// error — one is not *more* than another, they are different.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StandingKind {
    /// Verified financial support: a donation or a qualifying recurring payment.
    ///
    /// ⛔ The amount and the history are **private**, and no field here carries either. A public badge
    /// is the subject's to display, so whether anybody sees this at all is not this crate's decision.
    Support,
    /// Belonging to the Space.
    Membership,
    /// A bought entitlement to some named thing.
    Subscription,
    /// Standing to decide, inside a scope.
    ///
    /// ⚠ Carried here as a *statement about a relationship*. The decision about whether an act is
    /// permitted is still a [`wisy_protocol::authz::Grant`] walk — this is the noun, that is the proof.
    Authority,
}

/// One relationship a reader **read off a verified claim**, under a mapping nobody has signed.
///
/// ⛔ Private fields and one constructor. See the module header for what is proved here and what is
/// not.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObservedStanding {
    kind: StandingKind,
    subject: String,
    issuer: String,
    claim_kind: String,
    scope_path: Vec<String>,
    not_before: u64,
    not_after: u64,
}

impl ObservedStanding {
    /// Read a standing off a claim that was verified, under the caller's reading of its kind token.
    ///
    /// ⚠⚠ **`means` is the unproved half and the whole reason this type is called *observed*.** The
    /// claim is real — signed, in force, not withdrawn. That it means *support* rather than
    /// *membership* is the caller's, until a Space signs the mapping.
    pub fn from_verified_claim(claim: &VerifiedClaim, means: StandingKind) -> Self {
        ObservedStanding {
            kind: means,
            subject: claim.subject().to_string(),
            issuer: claim.issuer().to_string(),
            claim_kind: claim.kind().to_string(),
            scope_path: claim.scope().path.clone(),
            not_before: claim.not_before(),
            not_after: claim.not_after(),
        }
    }

    /// Which relationship the caller read this as.
    pub fn kind(&self) -> StandingKind {
        self.kind
    }
    /// Who holds it.
    pub fn subject(&self) -> &str {
        &self.subject
    }
    /// Who asserted the claim behind it.
    pub fn issuer(&self) -> &str {
        &self.issuer
    }
    /// The opaque claim kind it was read from. ⓘ Kept so a later signed mapping can be checked against
    /// what was actually there, rather than against somebody's summary of it.
    pub fn claim_kind(&self) -> &str {
        &self.claim_kind
    }
    /// Which Space, as a scope path.
    pub fn scope_path(&self) -> &[String] {
        &self.scope_path
    }
    /// When it began.
    pub fn not_before(&self) -> u64 {
        self.not_before
    }
    /// When it ends, exclusive.
    ///
    /// ⚠⚠ **A one-time donation still has an end, and the duration is the owner's to set.** Recording
    /// it as *for ever* would be this crate deciding a product question; recording it as *now only*
    /// would make a donation unrecognisable a millisecond later. ⇒ it comes from the claim's own
    /// window, which the issuer signed.
    pub fn not_after(&self) -> u64 {
        self.not_after
    }

    /// Whether this relationship is in force at `now_ms`.
    ///
    /// ⓘ Half-open, the one spelling this workspace uses.
    pub fn is_live_at(&self, now_ms: u64) -> bool {
        now_ms >= self.not_before && now_ms < self.not_after
    }

    /// Whether this is a live relationship **of exactly this kind** in this scope.
    ///
    /// ⚡⚡ **Exactly, and the word is doing work.** There is no *or better*: asking whether somebody
    /// may read because they are at least a supporter is a question with no answer, since supporting
    /// is not a rank. A caller that wants two of the four asks twice.
    ///
    /// ⛔ For display and for a caller's own bookkeeping. **Not an authorisation** — see the module
    /// header.
    pub fn describes(&self, kind: StandingKind, scope_path: &[String], now_ms: u64) -> bool {
        self.kind == kind
            && self.is_live_at(now_ms)
            && self.scope_path.len() <= scope_path.len()
            && self.scope_path.iter().zip(scope_path).all(|(a, b)| a == b)
    }
}
