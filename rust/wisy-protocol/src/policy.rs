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
pub const RULES_VERSION_CEILING: u16 = 3;

/// The `rulesVersion` at which an `epoch-code` gate **rotates at every epoch** (D32.1j).
///
/// ⚡⚡ **A version and not a flag, because the two arithmetics are genuinely different.** Under 1 a
/// gate is carried forward and its secret lives on the channel record; under 2 the gate's whole
/// lifecycle is on the signed chain — a fresh verify key, a fresh code and a signed expiry at every
/// height — and a verifier applying one to a channel that meant the other is the approximation
/// [`Policy::rules_version`] exists to make impossible.
///
/// ⚠⚠ **A version-1 `epoch-code` channel is refused at redemption rather than read under these
/// rules**, which is the honest unsupported state: its door predates the rule and its creator has to
/// re-found it. See [`crate::transition::Refusal::GatePredatesTheRotation`].
pub const RULES_VERSION_ROTATING_GATE: u16 = 2;

/// The `rulesVersion` at which a channel's **exclusion set is a field of this policy** (Q32/D3.1).
///
/// ⚡⚡ **A registered successor and not a silent widening, for the reason [`RULES_VERSION_ROTATING_GATE`]
/// was one.** The excluded set is covered by the signature, so writing it unconditionally would change
/// the bytes under every signature already published. ⇒ the version that names the arithmetic decides
/// the shape, [`Policy::excluded`] is outside the transcript below this version, and a channel that has
/// never adopted it emits and verifies exactly the bytes it always did.
///
/// ⚠⚠ **A build that does not implement this refuses such a channel as unsupported, not as corrupt** —
/// [`RULES_VERSION_CEILING`] is what makes *I do not have this arithmetic* an answer rather than an
/// approximation, and it is why the whole change needs no dual read anywhere.
///
/// ⛔⛔ **Why the set had to move here at all.** D3 put it on the creator's channel record and left the
/// *boundary* — which heights it governs — to the reader, which made **arrival order durable state**:
/// two honest readers of the same signed records ended on different canonical heads because one
/// refreshed a record a second before the other. A policy field has no boundary question: a candidate
/// is judged by the set **it itself publishes**, which every reader reads off the same bytes.
pub const RULES_VERSION_EXCLUSION: u16 = 3;

/// How long a rotating gate stands: seven days from the instant of the epoch that minted it.
///
/// ⚡⚡ **Derived, never chosen, and that is the whole of the fix.** `notAfter` was named as a control
/// on a gate and was never one — on a gate the issuer *is* the holder, so whoever had the code wrote
/// themselves a fresh window at every attempt. A window computed from the epoch's own signed instant
/// is one no redeemer can extend, because extending it means moving `createdAt`, which moves the
/// transcript, which the predecessor's members will not accept.
pub const GATE_WINDOW_MS: u64 = 7 * 24 * 60 * 60 * 1000;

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
    /// Base64 Ed25519 **verify** key. The seed that matches it is sealed under the code or answer.
    ///
    /// ⓘ It earns its place in a signed policy for the reason the old public key did: this is the only
    /// statement of it anywhere, and an unsigned one could be swapped by whoever hosts the record to
    /// harvest join attempts.
    pub verify_key: String,
    /// The two envelopes and the window that make a code single-use — present exactly for a
    /// [`GateKind::EpochCode`] gate at [`RULES_VERSION_ROTATING_GATE`] or above.
    ///
    /// ⚠ Absent for a [`GateKind::Question`] gate at every version: an answer is meant to persist,
    /// its lifecycle is its owner's, and rotating it at every height would mean re-telling everybody
    /// the question. That door is unchanged.
    pub secrets: Option<GateSecrets>,
}

/// Everything a rotating code gate publishes beyond its verify key (D32.1j).
///
/// ⚡⚡ **One field, not three, because the three are one statement.** A gate with a sealed seed and no
/// code is a door nobody can be given; a code with no window is the unbounded door this replaces. ⇒
/// they arrive together or the gate is not a rotating one, and there is no partial shape for a
/// verifier to have an opinion about.
///
/// ⛔⛔ **Both envelopes are world-readable and neither carries a key of the channel's.** The seed
/// signs admissions and opens nothing; the code opens the seed. What the code buys its holder is one
/// admission at the next height, under a fresh root — never a message that came before.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GateSecrets {
    /// The gate's Ed25519 signing seed, sealed under the **code**.
    ///
    /// ⚠⚠ **PBKDF2 over a drawn code, and the entropy is what makes that sound.** The envelope is
    /// published, so it is worth exactly what opens it — which is why a rotating gate is
    /// [`GateKind::EpochCode`] only. A question gate's answer would be ground offline at leisure, and
    /// it is not offered this shape.
    pub sealed_seed: crate::passphrase::PassphraseEnvelope,
    /// The code itself, sealed under **this epoch's own key** so that every member of this epoch —
    /// including the newcomer it just admitted — can read it and pass it on.
    ///
    /// ⚡⚡ **This is what takes the creator out of the loop, and it is not a widening.** Any member may
    /// already vouch somebody in; handing them the next code grants nothing they did not have. What it
    /// removes is the arrangement where one person had to be awake for anybody else to arrive.
    ///
    /// ⚠⚠ **And it is what binds a code to its branch.** Two rivals at one height draw two roots, so
    /// the losing branch's code is sealed under a key the surviving members never hold — it does not
    /// merely go unshown, it does not open.
    pub code: SealedCode,
    /// The last instant a capability signed by this gate may be spent at.
    ///
    /// ⚠ Signed here and derived from the epoch's own `createdAt` ([`GATE_WINDOW_MS`]), so a redeemer
    /// cannot widen it — see [`crate::transition::Refusal::AdmissionOutlivesItsGate`].
    pub not_after: u64,
}

/// A code sealed under an epoch key: AES-256-GCM, both halves Base64, as it sits on the record.
///
/// ⓘ No salt, unlike [`crate::passphrase::PassphraseEnvelope`] — the key is derived from 32 drawn
/// bytes through a domain-bound HKDF, not stretched from something a person typed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealedCode {
    /// Base64 AES-GCM nonce (12 bytes).
    pub iv: String,
    /// Base64 AES-GCM `ciphertext || tag`.
    pub ciphertext: String,
}

/// Which kind of secret opens a gate. ⚠ Advisory, and deliberately not a verifier rule — the two
/// differ in entropy and expected lifetime, which is a product decision and not arithmetic.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GateKind {
    /// A generated code, and at [`RULES_VERSION_ROTATING_GATE`] a genuinely single-use one.
    ///
    /// ⚡⚡ **One code, one entry — as arithmetic, not as a promise.** *Was this code redeemed
    /// somewhere else* needs agreement about the set of redemptions, which is the consensus this
    /// protocol refuses to build. *Does this code open the door the canonical epoch publishes* needs
    /// no agreement at all — so the rule is that **every** epoch of a code-gated channel carries a
    /// freshly drawn gate, and the code that opened height N verifies against nothing at height N+1.
    ///
    /// ⓘ The paragraph here used to say the opposite, and said it while the rule was live in July.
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
    /// The DIDs this epoch's rules refuse: **sorted, unique, and signed with the rest of the policy**
    /// (Q32/D3.1). Empty below [`RULES_VERSION_EXCLUSION`], where it is outside the transcript.
    ///
    /// ⚡⚡ **It governs the member set of the epoch that carries it, not of the next one.** A candidate
    /// is the one artefact both readers hold in full, so *is this list satisfied* is a question about
    /// bytes that are already in front of them — no boundary, no lookup, no dependence on the creator's
    /// server being up, and no way for two honest readers to answer it differently.
    ///
    /// ⚡ **Which is not a bundle authorising itself.** *May this list be what it is* is still the
    /// predecessor's question, answered by [`Policy::may_change_policy`] like every other field. This
    /// field only adds an **internal coherence** rule: a candidate may not publish rules its own
    /// membership breaks. ⇒ one signed successor removes somebody and rekeys, and there is no owed
    /// second step for anybody to forget.
    ///
    /// ⚠⚠ **Removing a DID from here admits nobody.** It lifts a refusal and does nothing else — no
    /// membership is restored, no key is delivered, and the door is still whatever [`Policy::join`]
    /// says it is.
    pub excluded: Vec<String>,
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
            excluded: Vec::new(),
        }
    }

    /// Whether [`Policy::excluded`] is written the one way it may be written: **strictly ascending**,
    /// which is sorted and duplicate-free in a single comparison.
    ///
    /// ⚡⚡ **Canonical because it is signed.** Two orderings of one set are two transcripts, two branch
    /// ids and two answers to *did the rules move* — so the shape is pinned rather than tolerated, and
    /// a re-sorting reader would be a second implementation of the one thing this field decides.
    pub fn exclusion_is_canonical(&self) -> bool {
        self.excluded.windows(2).all(|pair| pair[0] < pair[1])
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
                    secrets: None,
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
                    secrets: None,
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
