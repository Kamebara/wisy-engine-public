//! D42: a channel's policy, as a **field of the epoch bundle** rather than a record of its own.
//!
//! A policy has to be signed, ordered, attributable, authorised by whoever the channel already trusts,
//! and readable *at a pinned point in the past* by every client that verifies a transition. ⚡⚡ **That
//! is the epoch bundle's property list, exactly.** A separate `policy` record would need its own
//! signature, its own ordering, its own conflict rule between two writers, and its own *which policy
//! was in force at height N* lookup — every one of which the chain has already solved. ⇒ *a second
//! list of the same things is a second directory.*
//!
//! **⚠⚠ A verifier reads the *predecessor's* policy, never the record's own and never local
//! configuration.** A bundle that authorised itself would be a bundle that could unlock itself, which
//! is the rule the chain already applies to membership. ⇒ [`crate::transition`] takes the policy from
//! `previous` and the *claim* from `next`.
//!
//! **⚡ What `rulesVersion` is for.** Not a feature flag — it is how *"I cannot check this"* becomes
//! expressible. A verifier that does not implement the named arithmetic **refuses** the epoch instead
//! of approximating it. Per-channel, the shape of a minimum TLS version: a channel carries its own
//! arithmetic forward on its own chain, and the supported range is what stops that becoming a downgrade
//! surface.
//!
//! ⚠⚠ **A floor without a ceiling is a floor that lets everything through.** *"I do not implement the
//! named arithmetic"* is as true above the range as below it, so both ends refuse — an engine that
//! accepted an unknown-higher version would be applying version-1 rules to a channel that asked for
//! something else, which is the approximation this field exists to make impossible.
//!
//! **⚡⚡ A policy field is changed under the authority that field grants.** A rule and the power to
//! rewrite it are one power, exercised at two different times: a `mayAdmit` a minter can widen next
//! height is a `mayAdmit` that delays somebody by one epoch. ⇒ [`Policy::admission_rules_differ`]
//! names the fields governed by `mayAdmit`, and `mayMint` governs the rest by governing the mint
//! itself. ⓘ D42 said *"a policy may be changed only by whoever the previous policy authorises"* and
//! also *"a policy change **is** a mint, so no new authorisation rule is written anywhere"* — the
//! second sentence is what made the first one only about `mayMint`.
//!
//! **⚡⚡ Of the four `join` values, exactly one is a verifier rule.** `closed` refuses an addition, and
//! that is checkable from two member sets. `open`, `invite` and `gated` differ only in *how the epoch
//! key reaches a joiner* — a gate is a shortcut, never a wall — and the chain cannot see a shortcut
//! being taken. Saying so here is better than a check that pretends to look.

/// The lowest `rulesVersion` this build implements. Below it, an epoch is refused outright rather
/// than approximated — the channel would be asking for arithmetic this engine no longer has.
pub const RULES_VERSION_FLOOR: u16 = 1;

/// The highest `rulesVersion` this build implements. Above it the channel is asking for arithmetic
/// this engine does not have **yet**, which is the same answer as not having it any more.
///
/// ⓘ Equal to the floor today, and that is the honest state of a protocol with one version: the pair
/// is a *range*, and a range whose ends coincide is not a special case.
pub const RULES_VERSION_CEILING: u16 = 1;

/// Who may be added to a channel, and how the key reaches them.
///
/// ⚠ Only [`Join::Closed`] is enforced by a verifier; see the module docs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Join {
    /// Anybody may be added.
    Open,
    /// Additions are expected to follow an invite. ⓘ Not visible to the chain.
    Invite,
    /// Additions are expected to come through the channel's [`Gate`]. ⓘ Not visible to the chain.
    Gated,
    /// Nobody new may be added at all. **The one `join` value a verifier can enforce.**
    Closed,
}

/// Which members an authority is granted to.
///
/// ⓘ Every use of this runs *after* membership has been established, so [`Authority::AnyMember`] is
/// simply true — it does not re-ask a question the caller has already answered.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Authority {
    /// Any member of the previous epoch.
    AnyMember,
    /// Only members the previous epoch marked as operators.
    Operators,
    /// Only the channel's creator.
    Creator,
}

/// A channel's admission gate, as D21 built it.
///
/// ⚡ D42 writes this as `{ kind, publicKey }`; here the kind **is** the shape. An epoch-code gate has
/// no public key — the code is never on the record — so a common `publicKey` field would be one that
/// half the variants cannot fill, and a field that cannot be filled is a field that will be filled
/// with something. The signing transcript still writes a kind and an optional key, so the record shape
/// is unchanged.
///
/// ⓘ Nothing here is *checked* by a verifier, and it still earns its place: this is the only statement
/// of the gate's public key anywhere, and an unsigned one could be swapped by whoever hosts the record
/// to harvest join attempts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Gate {
    /// A one-time epoch code, passphrase-wrapping the epoch key (`crate::admission`).
    EpochCode,
    /// A question gate: the channel's stable ECDH pseudo-member, Base64 SEC1.
    Question {
        /// The gate's public key.
        public_key: String,
    },
}

/// The channel's rules, as the previous epoch signed them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Policy {
    /// Which admission arithmetic a verifier must apply. ⚠ Below [`RULES_VERSION_FLOOR`], refuse.
    pub rules_version: u16,
    /// Whether and how newcomers may arrive.
    pub join: Join,
    /// The channel's admission gate, when it has one.
    pub gate: Option<Gate>,
    /// Who may mint an epoch at all.
    pub may_mint: Authority,
    /// Who may mint an epoch that adds somebody.
    pub may_admit: Authority,
    /// Whether a newcomer may mint their **own** admission.
    ///
    /// ⚡⚡ **The one field here that loosens a refusal rather than tightening one**, which is why D42
    /// had to ship before D31: without it, *"self-admission is permitted here"* is a constant compiled
    /// into four clients.
    pub self_admit: bool,
}

impl Policy {
    /// The rules protocol 4 enforced, written down.
    ///
    /// ⚡ Not a default — a **statement**. Every one of these values was already being applied by a
    /// verifier that had no policy field to read it from, and the point of writing it out is that an
    /// unstated rule is still a rule, enforced by whoever last remembered it. A protocol-4 bundle is
    /// read under this policy and behaves exactly as it did before D42.
    pub const fn unrestricted() -> Self {
        Self {
            rules_version: RULES_VERSION_FLOOR,
            join: Join::Open,
            gate: None,
            may_mint: Authority::AnyMember,
            may_admit: Authority::AnyMember,
            self_admit: false,
        }
    }

    /// Whether `next` states different **admission** rules from these — the fields a channel's
    /// [`Policy::may_admit`] governs.
    ///
    /// ⚡⚡ `join`, `gate`, `self_admit` and `may_admit` itself are four statements about *who arrives
    /// and how*, and the authority over a rule is the authority the rule grants: whoever may decide
    /// who arrives may decide who decides. Without this, `mayAdmit` narrower than `mayMint` costs an
    /// attacker one epoch — mint an unchanged member set with a widened policy, then use it.
    ///
    /// ⓘ [`Policy::rules_version`] and [`Policy::may_mint`] are deliberately not here: both are
    /// governed by `mayMint`, which a minter has already satisfied by minting at all.
    ///
    /// ⚠ Written as a destructuring pattern rather than a chain of field accesses, so a field added
    /// to [`Policy`] **fails to compile** here instead of quietly landing on the ungoverned side.
    pub fn admission_rules_differ(&self, next: &Policy) -> bool {
        let Policy {
            rules_version: _,
            join,
            gate,
            may_mint: _,
            may_admit,
            self_admit,
        } = self;
        *join != next.join
            || *gate != next.gate
            || *may_admit != next.may_admit
            || *self_admit != next.self_admit
    }
}

impl Join {
    /// The token this value is written as, in a signing transcript and on a record.
    pub fn as_wire(&self) -> &'static str {
        match self {
            Join::Open => "open",
            Join::Invite => "invite",
            Join::Gated => "gated",
            Join::Closed => "closed",
        }
    }
}

impl Gate {
    /// The token this gate's *kind* is written as.
    pub fn kind_as_wire(&self) -> &'static str {
        match self {
            Gate::EpochCode => "epoch-code",
            Gate::Question { .. } => "question",
        }
    }

    /// This gate's public key, for the kinds that have one.
    pub fn public_key(&self) -> Option<&str> {
        match self {
            Gate::EpochCode => None,
            Gate::Question { public_key } => Some(public_key),
        }
    }
}

impl Authority {
    /// The token this value is written as, in a signing transcript and on a record.
    pub fn as_wire(&self) -> &'static str {
        match self {
            Authority::AnyMember => "any-member",
            Authority::Operators => "operators",
            Authority::Creator => "creator",
        }
    }

    /// Whether a member holding `role` in the previous epoch satisfies this authority.
    ///
    /// ⓘ `did`/`creator_did` are compared as strings because a DID *is* the identity here — there is
    /// nothing to resolve and nothing that could disagree.
    pub fn permits(&self, did: &str, role: crate::member_set::Role, creator_did: &str) -> bool {
        match self {
            Authority::AnyMember => true,
            Authority::Operators => role == crate::member_set::Role::Operator,
            Authority::Creator => did == creator_did,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::member_set::Role;

    #[test]
    fn an_authority_is_a_predicate_over_a_role_and_a_name() {
        let creator = "did:plc:alice";
        assert!(Authority::AnyMember.permits("did:plc:bob", Role::Member, creator));
        assert!(!Authority::Operators.permits("did:plc:bob", Role::Member, creator));
        assert!(Authority::Operators.permits("did:plc:bob", Role::Operator, creator));
        // ⓘ An operator who is not the creator does not satisfy `Creator`: the two are different
        // grants, and an operator set can grow while a creator cannot.
        assert!(!Authority::Creator.permits("did:plc:bob", Role::Operator, creator));
        assert!(Authority::Creator.permits(creator, Role::Member, creator));
    }

    #[test]
    fn the_admission_group_is_the_four_fields_may_admit_governs() {
        let base = Policy::unrestricted();
        assert!(!base.admission_rules_differ(&Policy::unrestricted()));

        for changed in [
            Policy {
                join: Join::Closed,
                ..Policy::unrestricted()
            },
            Policy {
                gate: Some(Gate::EpochCode),
                ..Policy::unrestricted()
            },
            Policy {
                may_admit: Authority::Creator,
                ..Policy::unrestricted()
            },
            Policy {
                self_admit: true,
                ..Policy::unrestricted()
            },
        ] {
            assert!(base.admission_rules_differ(&changed));
        }

        // ⓘ The two `mayMint` governs are outside the group — a minter has already satisfied it.
        for outside in [
            Policy {
                rules_version: RULES_VERSION_CEILING + 6,
                ..Policy::unrestricted()
            },
            Policy {
                may_mint: Authority::Creator,
                ..Policy::unrestricted()
            },
        ] {
            assert!(!base.admission_rules_differ(&outside));
        }
    }

    #[test]
    fn protocol_fours_rules_are_a_policy_that_refuses_nothing_new() {
        let p = Policy::unrestricted();
        assert_eq!(p.rules_version, RULES_VERSION_FLOOR);
        assert!(!p.self_admit);
        assert_ne!(p.join, Join::Closed);
        assert_eq!(p.may_mint, Authority::AnyMember);
        assert_eq!(p.may_admit, Authority::AnyMember);
    }
}
