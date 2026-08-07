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
//! **⚡⚡ Minting an epoch and rewriting the channel's rules are different authorities** (D42.3, the
//! owner's ruling). [`Policy::may_change_policy`] governs **every** field here, and it governs itself
//! the same way the policy does: the change is authorised by the **predecessor's** value, so a policy
//! can no more widen its own governance than it can authorise its own admission.
//!
//! ⇒ **`mayMint: any-member` is safe to use for liveness**, which is the whole point. Without the
//! split, a member permitted to mint could write `mayMint: creator` and an unreachable `rulesVersion`
//! into an otherwise ordinary rotation — no key leaks and the channel is dead, which is exactly the
//! graveyard D31's self-admission exists to prevent.
//!
//! ⓘ D42 said *"a policy may be changed only by whoever the previous policy authorises"* and also
//! *"a policy change **is** a mint, so no new authorisation rule is written anywhere"*. The second
//! sentence is what made the first one mean `mayMint`, and it is the one that was wrong: **a policy
//! change is carried by a mint, which is not the same as being authorised by one.**
//!
//! **⚡⚡ All four `join` values are verifier rules, and until D32.1a exactly one was.** This paragraph
//! used to say the opposite — that `open`, `invite` and `gated` differ only in *how the epoch key
//! reaches a joiner*, that a gate is a shortcut and never a wall, and that a chain cannot see a
//! shortcut being taken. ⛔ **It was true of the design it described and the design was refused.** A
//! gate was a way of *delivering a key*; it is now an **admission authority** whose Ed25519 verify key
//! is a field of this policy, which the predecessor's signature already covers. ⇒ a newcomer shows a
//! capability signed by that key, and the chain can see the door perfectly well.
//!
//! ⚠⚠ **The cost of the old reading was not theoretical.** It shipped as a green test named
//! `a_gate_is_carried_and_never_consulted`, which is [[D32]] — settled 2026-08-04 — being contradicted
//! by a passing assertion, and it let a member holding `mayAdmit` add anybody at all to a `gated`
//! channel. *A settled decision can be contradicted in code by a comment and a test, and neither
//! review nor CI will say a word.*
//!
//! ⓘ And `selfAdmit` is gone, because it was never a mode: `join: open` with `selfAdmit: false` **is
//! `invite` with the signature left off** — the absence of a proof, promoted to a policy value. Four
//! modes answer one question (*what must a newcomer show*), [`Policy::may_admit`] answers a different
//! one (*who may carry it*), and they are **ANDed**: neither may bypass the other.

/// The lowest `rulesVersion` this build implements. Below it, an epoch is refused outright rather
/// than approximated — the channel would be asking for arithmetic this engine no longer has.
pub const RULES_VERSION_FLOOR: u16 = 1;

/// The highest `rulesVersion` this build implements. Above it the channel is asking for arithmetic
/// this engine does not have **yet**, which is the same answer as not having it any more.
///
/// ⓘ Equal to the floor today, and that is the honest state of a protocol with one version: the pair
/// is a *range*, and a range whose ends coincide is not a special case.
pub const RULES_VERSION_CEILING: u16 = 1;

/// What a newcomer must show to be added to a channel.
///
/// ⚡ **Every value here is enforced** (D32.1a) — see the module docs for what this used to say.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Join {
    /// **Anybody may be added, and no proof is required** — the door is not locked, so there is
    /// nothing to have passed.
    ///
    /// ⛔ This used to say *"and still shows who authorised them"*, which the code has never done and
    /// the approved authority matrix does not ask for: `open` needs nothing. ⚡ What is true, and is
    /// the sentence that was reaching for it: a proof **carried** under `open` is still checked in
    /// full, because an exhibit nobody validates is one anybody can write, and a badge reading
    /// *authorised by X* is something a reader gets shown.
    Open,
    /// The capability must be signed by a member the policy's [`Policy::may_admit`] permits.
    Invite,
    /// The capability must be signed by the channel's [`Gate`], whose verify key this policy carries.
    Gated,
    /// Nobody new may be added at all.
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

/// A channel's admission gate: **an authority that signs, and holds no key of the channel's**
/// (D32.1a).
///
/// ⚡⚡ **One shape, where there were two variants that could not fill one field.** An epoch-code gate
/// and a question gate differ only in the **entropy of the secret and its intended lifetime** — a
/// generated code meant to be short-lived, a human answer meant to persist. Neither difference is a
/// verifier's business, so neither is a variant: what a verifier needs is the verify key, and both
/// have one now. ⓘ Which is why [`Gate::verify_key`] is not an `Option`: the field half the variants
/// could not fill is the field that gets filled with something.
///
/// ⚠⚠ **The gate is never a recipient.** No epoch key is wrapped for it, past, present or future —
/// that fusion is what let a ground answer buy silent, permanent read access to a channel's history.
/// Passing the gate now means unsealing its **signing** seed and signing an admission for one named
/// joiner, who then mints the next epoch with a fresh root: a visible membership starting at the next
/// height, and not one message of what came before.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Gate {
    /// What kind of secret opens it — product copy and expiry advice, never a verifier rule.
    pub kind: GateKind,
    /// Base64 Ed25519 **verify** key. The seed that matches it is sealed under the code or answer and
    /// lives nowhere on the record.
    ///
    /// ⓘ It earns its place in a signed policy for the reason the old public key did: this is the only
    /// statement of it anywhere, and an unsigned one could be swapped by whoever hosts the record to
    /// harvest join attempts.
    pub verify_key: String,
}

/// Which kind of secret opens a gate. ⚠ Advisory, and deliberately not a verifier rule — the two
/// differ in entropy and expected lifetime, which is a product decision and not arithmetic.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GateKind {
    /// A generated code, meant to be short-lived. ⚠ **"One-time" is enforceable by nobody** — knowing
    /// whether a code has been redeemed needs agreement about the set of redemptions, which is the
    /// consensus this protocol refuses to build. ⇒ a short window plus dropping the gate at the next
    /// mint is the control, and product copy must not promise more.
    EpochCode,
    /// A human answer, meant to persist. ⚠ **It is a password**, grindable offline at the cost of
    /// PBKDF2 — which is a cost and not a wall — and should be described as one.
    Question,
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
    /// Who may rewrite this policy — **any** field of it, including this one.
    ///
    /// ⚡⚡ **Operating a channel and governing it are different authorities** (D42.3). A channel that
    /// wants `mayMint: any-member` for liveness is not a channel that wants every member to be a
    /// constitutional convention, and without this field it is: `mayMint: creator` plus an
    /// unreachable `rulesVersion`, written into an ordinary rotation, ends the chain for everybody.
    ///
    /// ⚡ **It governs itself without recursing**, because the authorising value is the
    /// **predecessor's** — the same shape as the policy as a whole. A creator delegates by writing
    /// `operators` or `any-member` here, and the delegation takes effect from the next height, under
    /// the rules that authorised it.
    ///
    /// ⓘ The default is [`Authority::Creator`]: a channel's creator is the authority for genesis and
    /// the initial rules, and for nothing else. If they vanish, members keep minting, self-admission
    /// keeps working, and only the rules stop moving.
    pub may_change_policy: Authority,
}

impl Policy {
    /// The rules protocol 4 enforced, written down.
    ///
    /// ⚡ Not a default — a **statement**. Every one of these values was already being applied by a
    /// verifier that had no policy field to read it from, and the point of writing it out is that an
    /// unstated rule is still a rule, enforced by whoever last remembered it. A protocol-4 bundle is
    /// read under this policy and behaves exactly as it did before D42.
    ///
    /// ⓘ [`Policy::may_change_policy`] is the one field with nothing to state: protocol 4's rules
    /// could not be changed **at all**, having nowhere to be written. `Creator` is both the closest
    /// expressible thing and unobservable here — every protocol-4 bundle carries this identical
    /// policy, so a change never occurs for it to govern.
    pub const fn unrestricted() -> Self {
        Self {
            rules_version: RULES_VERSION_FLOOR,
            join: Join::Open,
            gate: None,
            may_mint: Authority::AnyMember,
            may_admit: Authority::AnyMember,
            may_change_policy: Authority::Creator,
        }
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

impl GateKind {
    /// The token this kind is written as.
    pub fn as_wire(&self) -> &'static str {
        match self {
            GateKind::EpochCode => "epoch-code",
            GateKind::Question => "question",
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
    use crate::policy::GateKind;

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
    fn every_field_counts_as_a_policy_change() {
        // ⚡ `mayChangePolicy` governs the **whole** policy, so the comparison is plain equality and a
        // field added later is covered the day it is added — no classification to keep in step, which
        // is the shape of guard a derived per-field rule would have needed.
        let base = Policy::unrestricted();
        for changed in [
            Policy {
                rules_version: RULES_VERSION_CEILING + 6,
                ..Policy::unrestricted()
            },
            Policy {
                join: Join::Closed,
                ..Policy::unrestricted()
            },
            Policy {
                gate: Some(Gate {
                    kind: GateKind::EpochCode,
                    verify_key: "a-verify-key".into(),
                }),
                ..Policy::unrestricted()
            },
            // ⚡ And a gate's **key** is a policy change, which is what makes rotating one an act the
            // chain records rather than a side channel: the whole policy is compared, so this needs no
            // rule of its own the day it matters.
            Policy {
                gate: Some(Gate {
                    kind: GateKind::EpochCode,
                    verify_key: "a-rotated-key".into(),
                }),
                ..Policy::unrestricted()
            },
            Policy {
                may_mint: Authority::Operators,
                ..Policy::unrestricted()
            },
            Policy {
                may_admit: Authority::Creator,
                ..Policy::unrestricted()
            },
            Policy {
                may_change_policy: Authority::AnyMember,
                ..Policy::unrestricted()
            },
        ] {
            assert_ne!(base, changed);
        }
        assert_eq!(base, Policy::unrestricted());
    }

    #[test]
    fn protocol_fours_rules_are_a_policy_that_refuses_nothing_new() {
        let p = Policy::unrestricted();
        assert_eq!(p.rules_version, RULES_VERSION_FLOOR);
        assert_ne!(p.join, Join::Closed);
        // ⓘ And `open`, which is the only value that needs no proof — protocol 4 had no proof to ask
        // for, so any other value here would be this policy claiming a check that never ran.
        assert_eq!(p.join, Join::Open);
        assert_eq!(p.may_mint, Authority::AnyMember);
        assert_eq!(p.may_admit, Authority::AnyMember);
        // ⓘ Unobservable for protocol 4 — every bundle carries this same policy, so there is never a
        // change for it to govern. It is `Creator` because that is what "these rules cannot be
        // changed" is closest to, and because it is the default a new channel is created with.
        assert_eq!(p.may_change_policy, Authority::Creator);
    }
}
