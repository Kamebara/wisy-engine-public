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
//! money; a policy may explicitly map *active support* into an audience, and that mapping is a
//! statement the Space signs — not an inference this crate makes on anybody's behalf.
//!
//! ## ⚠⚠ Why there is no conversion, in either direction
//!
//! There is no `From<Standing> for Standing`, no `as_membership()`, no `is_at_least()`. An ordering
//! would be the collapse arriving through the back door: *at least a supporter* only means something
//! if the four are ranked, and they are not — they are four axes, and somebody can be any subset of
//! them at once. ⓘ [`crate::tests`] asserts the absence, because an absence is the one property a
//! reader cannot see by looking at what is there.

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

/// One verified relationship, in force between two instants.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Standing {
    /// Which relationship.
    pub kind: StandingKind,
    /// Who holds it.
    pub subject: String,
    /// Which Space, as a scope path.
    pub scope_path: Vec<String>,
    /// When it began.
    pub not_before: u64,
    /// When it ends, exclusive.
    ///
    /// ⚠⚠ **A one-time donation still has an end, and the duration is the owner's to set.** Recording
    /// it as *for ever* would be this crate deciding a product question; recording it as *now only*
    /// would make a donation unrecognisable a millisecond later. ⇒ the field is required and its value
    /// comes from the policy that issued it.
    pub not_after: u64,
}

impl Standing {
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
    pub fn satisfies(&self, kind: StandingKind, scope_path: &[String], now_ms: u64) -> bool {
        self.kind == kind
            && self.is_live_at(now_ms)
            && self.scope_path.len() <= scope_path.len()
            && self.scope_path.iter().zip(scope_path).all(|(a, b)| a == b)
    }
}
