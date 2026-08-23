//! The epoch **acceptance rule**: what makes one epoch the chain's next height, and who it may name.
//!
//! A signature proves that whoever holds a key produced these bytes. It says nothing about whether
//! they were allowed to — an ECDH wrap is addressed to a *published* public key, so a stranger can
//! build a perfectly well-formed epoch for a channel they have never been in. What refuses it is the
//! chain: an epoch's author must appear in the member set of the epoch before it.
//!
//! That rule lived in one predicate per client, which is four implementations of one sentence and
//! exactly the divergence this protocol exists to prevent. It lives here now, and the clients call it.
//!
//! **What is checked, and one thing that deliberately is not.**
//!
//! - **Height.** The next epoch follows the previous one by number *and* names it, in the same
//!   channel. A record claiming a predecessor it does not follow is not a link in this chain. ⚠ An
//!   epoch id is the channel and the number, so *that* part is a consistency check and not a fork
//!   discriminator. What discriminates is [`EpochView::previous_member_set_hash`], which names the
//!   member set the successor was actually built on.
//! - **Rules.** The channel's own [`crate::policy::Policy`], as the **predecessor** signed it (D42):
//!   who may mint, who may admit, whether the channel is closed, whether a newcomer may admit
//!   themselves, and which arithmetic a verifier must implement to answer any of it at all.
//! - **The rules about the rules.** ⚡⚡ *Operating a channel and governing it are different
//!   authorities* (D42.3). Every field of the policy is rewritten under the predecessor's
//!   `mayChangePolicy`, and a newcomer admitting themselves rewrites nothing at all. ⇒ `mayMint:
//!   any-member` is safe to use for liveness without handing every member the constitution.
//! - **Entitlement.** The minter is named by the previous signed member set — or is a newcomer the
//!   previous policy lets admit themselves, and nobody else. ⚠ Whether the signing key belongs to
//!   that DID is [`crate::coverage::verify_minter_key`]'s.
//! - **Roles.** A continuing member keeps the role the previous set gave them, and a newcomer arrives
//!   as an ordinary member. Without this a member can promote themselves in the act of minting, and
//!   nothing anywhere would refuse it — the writing side carries roles forward correctly today, but
//!   that is the minter being polite rather than a rule a reader enforces.
//! - **Not removals.** A departure comes off the set (D16) and a verifier cannot tell a confirmed
//!   departure from a member whose server was down for one second. Refusing removals would break
//!   every real leave; asserting they are legitimate would be a claim nothing here can support. ⇒
//!   they are **reported in the delta** and judged by the caller, which is the only party that can
//!   have read the leaver's own repository.
//!
//! Separately, [`verify_recipients`] answers the question no layer was asking: **does an epoch's wrap
//! list match the members it names?** The signature covers two *digests*, so a bundle can wrap a key
//! for somebody its own signed member set never mentions and still verify perfectly. Every roster in
//! the system is drawn from the member set, so without this the list on the screen is not the list
//! that can read.

use crate::capability::{
    capability_id, AdmitCapability, AdmitMode, Redemption, CAPABILITY_VERSION, REDEMPTION_VERSION,
};
use crate::exclusion;
use crate::instant::representable;
use crate::member_set::{MemberSetEntry, Role};
use crate::policy::{
    GateKind, Join, Policy, GATE_WINDOW_MS, RULES_VERSION_CEILING, RULES_VERSION_FLOOR,
    RULES_VERSION_ROTATING_GATE,
};
use std::collections::BTreeMap;
use wisy_crypto::encoding::b64_decode;
use wisy_crypto::sign;

/// The parts of a signed epoch bundle the acceptance rule reads. Everything here is already covered
/// by the bundle signature, so a caller must verify the bundle before asking these questions of it.
pub struct EpochView<'a> {
    /// The protocol version this epoch's own header declares — **which bytes its signature covers**.
    ///
    /// ⚡⚡ **A checked field, not a label.** It decides whether [`Policy::excluded`] is inside the
    /// transcript at all, so a record claiming 5 while carrying an exclusion is claiming a list nobody
    /// signed. ⚠ And it may not go backwards along a chain
    /// ([`Refusal::ProtocolVersionWentBackwards`]), for exactly `rulesVersion`'s reason: a channel
    /// walked back to an older shape is a channel talked out of checks its readers have.
    pub protocol_version: u16,
    /// Channel identifier.
    pub channel_id: &'a str,
    /// This epoch's identifier.
    pub epoch_id: &'a str,
    /// Monotonic epoch number.
    pub epoch_number: u64,
    /// The identifier of the epoch this one claims to follow, or `None` for the genesis epoch.
    pub previous_epoch_id: Option<&'a str>,
    /// DID of whoever minted it.
    pub created_by: &'a str,
    /// The signed instant it was minted at (milliseconds since the Unix epoch).
    ///
    /// ⚠⚠ **This is the instant a device-liveness verdict is relative to** (D43), which is what turns
    /// it from a display field into a checked one: a minter who can choose it can make a recipient
    /// `pending` or `expired` and leave them out while looking honest. The chain check below bounds it
    /// downwards; bounding it upwards is the reader's, who is the only party here with a clock.
    pub created_at: u64,
    /// The signed member-set snapshot.
    pub member_set: &'a [MemberSetEntry],
    /// This bundle's own signed member-set hash.
    pub member_set_hash: &'a str,
    /// The member-set hash of the epoch this one says it was **built on** (D31), `None` when the
    /// record does not state one.
    ///
    /// ⚡⚡ **This turns the caller's choice of predecessor from an assumption into a check.** An epoch
    /// id is the channel and the height, so at a contested height two rival predecessors carry the
    /// *same* id and the rule below would silently compare against whichever one it was handed. Now
    /// the successor says which. ⓘ `None` is protocol 4, which has no such field; in protocol 5 the
    /// record type refuses to omit it except at genesis — **the rule checks a claim, and the record
    /// decides whether the claim is omissible.**
    pub previous_member_set_hash: Option<&'a str>,
    /// The channel's rules as **this** bundle states them (D42).
    ///
    /// ⚠ A verifier judges a transition by the *predecessor's* policy; this one is only ever read as
    /// a claim about what the rules become next.
    pub policy: &'a Policy,
    /// One admission exhibit per DID this epoch adds (D32.1a).
    ///
    /// ⚡⚡ **The field that makes a `join` mode a verifier rule instead of a description.** Every mode
    /// but `open` used to be *"expected to follow an invite"* — a sentence in a doc comment, checkable
    /// by nobody, which is what let a member with `mayAdmit` add anyone to a `gated` channel with no
    /// proof at all. A gate is an **authority** now, its verify key is inside the predecessor's signed
    /// policy, and so the chain can see the door being used.
    ///
    /// ⓘ Empty for a transition that adds nobody, which is most of them.
    pub admissions: &'a [Admission<'a>],
}

/// One newcomer's proof of entry: the capability that authorised them and the redemption that spends
/// it at exactly this transition.
///
/// ⚠⚠ **Two documents, and neither is sufficient.** A capability alone is a bearer token good at every
/// height for ever; a redemption alone is somebody asserting their own admission. ⓘ Which is also what
/// makes the replay rule and the rebase rule compatible — see [`crate::capability`].
pub struct Admission<'a> {
    /// Who may enter, through which door, inside which window.
    pub capability: AdmitCapability<'a>,
    /// The issuer's signature over it — the gate's key, or the inviting member's.
    pub capability_signature: &'a [u8; 64],
    /// This one spending of it.
    pub redemption: Redemption<'a>,
    /// The **joiner's own** signature over it, and nobody else's.
    pub redemption_signature: &'a [u8; 64],
}

/// What one accepted transition changed, oldest set to newest.
///
/// ⚡ Returned rather than a bare `Ok(())` because *who arrived and who left at this height* is
/// precisely what a caller does next with it — a roster, a join card, a decision about whether a
/// removal was confirmed at source. Computing it a second time in the caller is how two answers to
/// one question start to disagree.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TransitionDelta {
    /// DIDs the new epoch names that the previous one did not, sorted.
    pub added: Vec<String>,
    /// DIDs the previous epoch named that the new one does not, sorted.
    ///
    /// ⚠ **Reported, never validated.** See the module docs: this layer cannot tell a departure from
    /// an outage, and pretending otherwise in either direction is worse than saying so.
    pub removed: Vec<String>,
}

/// Why an epoch is not the chain's next height, or why its recipients do not match its member set.
///
/// Every variant names the specific thing that failed, because "refused" with no reason is how a
/// client ends up showing somebody `NO KEY` for a week with nothing to act on.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Refusal {
    /// The two epochs are not about the same channel.
    NotThisChannel,
    /// The epoch number is not one above the predecessor's.
    NotTheNextNumber {
        /// The number this epoch would have to carry to follow the predecessor.
        expected: u64,
        /// The number it carries.
        claimed: u64,
    },
    /// It does not name the predecessor it is being checked against (or names none at all).
    DoesNotFollowThePredecessor,
    /// The minter is not named by the previous epoch's signed member set.
    MinterNotNamed,
    /// The genesis epoch was not minted by the channel's creator.
    GenesisNotByTheCreator,
    /// The genesis epoch does not name its own creator as a member.
    CreatorNotInGenesis,
    /// The genesis epoch carries admission exhibits, which it may not.
    ///
    /// ⚡⚡ **A proof of admission is a statement about a transition, and genesis is not one.** It names
    /// the predecessor it is spent on and genesis has none, so there is no branch id to compare it
    /// against, no previous policy to say which door was open, and no newcomer — the founding
    /// membership is the record's own first statement. Every obligation the door imposes is vacuous
    /// here, which makes a carried exhibit a document nothing reads.
    GenesisCarriesAdmissions,
    /// The epoch is dated at an instant this protocol will not carry.
    ///
    /// ⛔⛔ **The same objection as [`Refusal::AdmissionWindowUnrepresentable`], on the field a clock
    /// actually writes.** An epoch's `createdAt` is signed, it is the instant every device-liveness
    /// verdict is relative to (D43), and it crosses to a client as a **number** — so past
    /// [`crate::instant::MAX_INSTANT`] the bundle a reader holds is dated differently from the one its
    /// minter signed, and `pending` / `expired` become verdicts at an instant nobody chose.
    ///
    /// ⚠ [`Refusal::MintedBeforeItsPredecessor`] bounds it downwards and bounds nothing upwards; at
    /// genesis there is no predecessor, so this is the only thing said about the date at all.
    MintedAtAnUnrepresentableInstant {
        /// The instant the epoch claims.
        claimed: u64,
    },
    /// The epoch claims to have been minted before the one it follows.
    MintedBeforeItsPredecessor {
        /// The predecessor's signed instant.
        predecessor: u64,
        /// The instant this epoch claims.
        claimed: u64,
    },
    /// The epoch says it was built on a member set the predecessor in hand does not have.
    BuiltOnADifferentPredecessor {
        /// The member-set hash this epoch names.
        cited: String,
        /// The member-set hash of the predecessor it is being checked against.
        held: String,
    },
    /// The rules being applied name arithmetic outside the range this build implements.
    RulesVersionUnsupported {
        /// The lowest version this build has.
        floor: u16,
        /// The highest version this build has.
        ceiling: u16,
        /// The version the policy names.
        claimed: u16,
    },
    /// The epoch moves the channel's rules **backwards**, which is a downgrade.
    RulesVersionWentBackwards {
        /// The version the predecessor had reached.
        previous: u16,
        /// The version this epoch names.
        claimed: u16,
    },
    /// The minter is a member, and the previous policy does not let them mint.
    NotPermittedToMint(String),
    /// The epoch rewrites the channel's rules, and the previous policy does not let its minter do so.
    NotPermittedToChangeTheRules(String),
    /// The epoch admits somebody through a gate and does not retire that gate (D32.1h).
    ///
    /// ⚡⚡ Not an authority failure — **no authority would help**. A code-gated channel redraws its
    /// door at every height, which is what makes its code single-use; carrying the old key forward is
    /// a fact about what this transition did rather than something anybody is allowed to decide.
    GateWasNotRedrawn,
    /// The successor names a fresh gate and publishes neither the seed that opens it nor the code
    /// this epoch's members read. ⓘ A door nobody can be given is a channel that admits nobody, and
    /// there is no repair for it once the epoch is signed.
    GateIsNotPublished,
    /// The successor gate's window is not the epoch's own instant plus the fixed span.
    ///
    /// ⚠⚠ **An expiry a minter could choose is the expiry this door already failed to have.** On a
    /// gate the issuer *is* the holder, so a chosen window is one the code-holder writes for
    /// themselves — which is why this value is arithmetic over a signed instant.
    GateWindowNotDerived {
        /// What the successor policy claims.
        claimed: u64,
        /// What the epoch's own `createdAt` makes it.
        expected: u64,
    },
    /// The capability's window runs past the one its gate publishes.
    AdmissionOutlivesItsGate(String),
    /// A code gate on a channel still at rules version 1, where the code has no lifecycle.
    ///
    /// ⚠⚠ **The honest unsupported state, and deliberately not a silent read.** Under version 1 a
    /// gate is carried forward for ever and its secret lives on the channel record; nothing in a
    /// version-2 build can make that code single-use retrospectively. ⇒ the door is refused and its
    /// channel has to be re-founded, rather than being read under rules it never signed.
    GatePredatesTheRotation,
    /// The minter is a member, and the previous policy does not let them admit anybody.
    NotPermittedToAdmit(String),
    /// The channel is closed and this epoch adds somebody.
    ChannelIsClosed,
    /// A newcomer's own admission does something besides admitting exactly them.
    SelfAdmissionIsNotJustThemselves(String),
    /// A DID appears more than once in a member set.
    DuplicateMember(String),
    /// A continuing member's role changed across the transition.
    RoleChanged(String),
    /// A member the previous epoch did not name arrived as an operator.
    NewcomerIsOperator(String),
    /// A key is wrapped for a DID this epoch's own member set does not name.
    RecipientNotNamed(String),
    /// A member this epoch names has no key wrapped for them.
    MemberNotWrappedFor(String),
    /// The same DID is wrapped for twice.
    DuplicateRecipient(String),
    /// A DID is being added and this epoch carries no admission proof for them.
    ///
    /// ⚡⚡ **The refusal `join` never had.** Three of the four modes were documentation until D32.1a
    /// made a gate an authority whose key the predecessor's policy signs.
    AdmissionProofMissing(String),
    /// The policy says newcomers arrive through a gate and names no gate.
    ///
    /// ⚠ Not merely a useless state: under D32.1a it is a policy no capability can satisfy, announcing
    /// that newcomers are expected. ⓘ Refused wherever it appears, not only where somebody is added,
    /// because a door with no lock reads as locked for as long as nobody tries it.
    GatedWithoutAGate,
    /// The policy's gate key is not the length of an Ed25519 verify key — carrying the length found,
    /// or `None` when the field is not Base64 at all.
    ///
    /// ⛔⛔ **A v4-shaped gate smuggled into a v5 policy.** ⚠⚠ *Not a version check* — a record that
    /// says `protocolVersion: 4` never reaches here, it is refused as `UnsupportedVersion(4)` in
    /// `wisy_engine`'s acceptance step, before its policy is read at all. What this catches is a
    /// record that claims to be **one of ours** and
    /// carries the old arrangement in the field: in v4 a gate was an ECDH P-256 pseudo-member whose
    /// key was a 65-byte uncompressed point, because passing the gate *delivered the epoch key*. Under
    /// D32.1a a gate signs and holds nothing, so the field is a 32-byte Ed25519 **verify** key.
    ///
    /// ⚡⚡ **65 is not a near-miss, it is the other arrangement** — so the length answers it, and it
    /// answers before any exhibit is opened. Falling through to the signature check would be right for
    /// the wrong reason twice: the objection would name a **forged capability** where the truth is a
    /// gate this build cannot operate, and it would arrive only when somebody first tried the door — so
    /// a channel nobody can join would look healthy until its first joiner. ⓘ The same shape as D55's
    /// archive rule: *cannot read* is a number's answer, and is not a verdict on anybody's bytes.
    GateKeyNotEd25519(Option<usize>),
    /// The policy's gate key is 32 bytes that no signature can ever be checked against.
    ///
    /// ⚠⚠ **The right length is not a key**, and the two ways it fails are one finding. A value that
    /// decompresses to no point means **nobody** can ever redeem a capability here; a **low-order**
    /// value means anybody can forge one, because such a key verifies almost any message (see
    /// [`wisy_crypto::sign::validate_public`]). Both end in the same sentence — *a signature under this
    /// key proves nothing* — which is why they share one refusal rather than being told apart for the
    /// benefit of whoever wrote it.
    ///
    /// ⚡ Refused where the policy is read, like the length above: a gate key nothing parses is a
    /// channel that looks joinable and is not, and the low-order case is worse than useless — it is a
    /// door that opens for everybody, published in a signed policy and discovered by the first forged
    /// admission. ⓘ No seed-derived key is ever one, so an honest author pays nothing for this.
    GateKeyUnusable,
    /// An admission proof does not match the door the predecessor's policy opens.
    AdmissionModeMismatch(String),
    /// An admission proof was issued under different admission arithmetic than it is redeemed under.
    AdmissionRulesVersionMismatch(String),
    /// The bundle's own signed instant falls outside the capability's window.
    AdmissionOutsideItsWindow(String),
    /// A capability's window names an instant this protocol will not carry.
    ///
    /// ⛔⛔ **`notAfter: u64::MAX` — *this never expires*, written the obvious way.** It is a capability
    /// that cannot cross a browser boundary at all: above 2⁵³ a JavaScript number stops being exact, so
    /// the sentinel fails while the document is being **serialised**, before a single rule reads it. ⇒ a
    /// value one runtime can write and another cannot read back is refused **here**, where the refusal
    /// has a name, rather than in a serialiser's error at the far end of somebody's join.
    ///
    /// ⚡ Checked before the window itself, because comparing an instant against a bound that cannot be
    /// carried is arithmetic on a number that was never going to arrive. ⓘ See
    /// [`crate::instant::MAX_INSTANT`] for why the answer is a bound and not a wider wire.
    AdmissionWindowUnrepresentable {
        /// The DID being admitted by it.
        did: String,
        /// The instant the capability names.
        claimed: u64,
    },
    /// A redemption names a predecessor, a height or a resulting membership that is not this one.
    ///
    /// ⚡ Which is the replay rule and the bundled-removal rule at once: a redemption good at one
    /// height cannot be re-presented at the next, and a valid one cannot be carried inside a mint that
    /// also removes somebody.
    AdmissionNotForThisTransition(String),
    /// An admission proof authorises somebody other than the DID being added, or was signed by
    /// somebody other than the joiner.
    AdmissionNamesSomebodyElse(String),
    /// The capability names an issuer the predecessor's policy does not authorise.
    AdmissionIssuerNotAuthorised(String),
    /// The capability names a signing key the issuer's identity no longer publishes.
    ///
    /// ⚡⚡ **A rotation ends an authority; nothing else does.** The named fingerprint is the signing
    /// key's own, so an issuer who adds or revokes a *device* keeps every invitation they have
    /// outstanding — a record id would have ended them all, which is an authority question answered
    /// with an inventory fact. ⓘ And this covers both directions of the same fault: a capability
    /// written **before** a rotation is no longer redeemable, and one written **after** it with the
    /// retired key never was. This layer cannot tell them apart and does not need to.
    AdmissionIssuerKeyIsNotCurrent {
        /// The DID being admitted by it.
        did: String,
        /// The signing-key fingerprint the capability names.
        named: String,
    },
    /// The capability's issuer is removed by the very transition their invitation is spent on.
    ///
    /// ⚡⚡ **An authority that is gone by the end of the epoch it authorised never authorised it.**
    /// The issuer is checked against the **predecessor's** set, which is right — that is the set the
    /// policy's `mayAdmit` is a predicate over — but nothing said they had to still be there
    /// afterwards, so one mint could remove the inviter and admit their invitee in a single record.
    ///
    /// ⚠⚠ **And this is deliberately not left to the fingerprint lookup**, which would have refused it
    /// anyway: a reader resolves identities for the members the epoch *names*, so a removed issuer has
    /// no entry and the answer would come back
    /// [`Refusal::AdmissionIssuerIdentityUnresolved`] — *the reader could not reach them*, when the
    /// truth is *this record threw them out*. A refusal that is right by accident is one a later change
    /// to where the reader looks turns into an acceptance without a word.
    AdmissionIssuerRemovedInThisTransition {
        /// The DID being admitted by it.
        did: String,
        /// The issuer this transition removes.
        issuer: String,
    },
    /// The reader resolved no current identity for the capability's issuer.
    ///
    /// ⚠⚠ **Refused, and this is where [`crate::coverage::ResolvedIdentity::Unverifiable`]'s doctrine
    /// stops applying.** There an unresolvable record means *checks about this member are skipped* —
    /// coverage is an audit of completeness, and a missing answer is honestly a missing answer. Here
    /// the question is an **authorisation**, so skipping it admits somebody on a key nobody looked at.
    AdmissionIssuerIdentityUnresolved(String),
    /// An admission proof is about a different channel than the one it is being redeemed in.
    ///
    /// ⚡⚡ **A channel's identity is both halves** (D10), and the founder half is the one an attacker
    /// does not choose: an rkey is picked by whoever creates the channel, so anybody may create a
    /// channel carrying the same `channelId` as somebody else's. ⇒ both documents are compared against
    /// the **creator** the chain walker established at genesis, never merely against each other.
    AdmissionForADifferentChannel(String),
    /// The epoch carries an admission proof for a DID it does not add.
    ///
    /// ⚠ The `verify_recipients` shape, for the same reason: an exhibit nobody is admitted by is one a
    /// reader has to decide what to do with, and *ignore it* is how a proof for the wrong person ends
    /// up being the one somebody checks.
    AdmissionForANonNewcomer(String),
    /// One newcomer is carried in with more than one admission proof.
    ///
    /// ⚡⚡ **Refused rather than resolved, because every resolution is a choice.** Taking the first
    /// leaves the second unchecked, taking the last leaves the first unchecked, and either way a
    /// forger who can also get one *valid* proof carried gets a second document into the record that
    /// nothing ever looked at. ⓘ Which is the shape of `indexed`'s duplicate-member rule: a set with
    /// two answers is refused, never quietly narrowed to one.
    DuplicateAdmission(String),
    /// An admission document names a format version this build does not implement.
    AdmissionVersionUnsupported {
        /// The DID being admitted by it.
        did: String,
        /// The version the document claims.
        claimed: u16,
    },
    /// The epoch's own signed policy refuses somebody its own member set contains (Q32/D3.1).
    ///
    /// ⚡⚡ **Nothing the caller supplied is in this answer.** The list and the membership are both
    /// fields of the one record being judged, which is what makes two readers with different histories
    /// agree about it. It replaces a pair of refusals — *admits an excluded member*, judged against a
    /// boundary each reader chose, and *rules unreadable*, which existed only because the list used to
    /// live on somebody else's server. See [`crate::exclusion`].
    ExcludedMemberIsInTheSet(String),
    /// The epoch's excluded list is not written in the one canonical way: strictly ascending.
    ///
    /// ⚠ Refused rather than sorted. A signed field with two orderings is two transcripts and two
    /// branch ids, and a reader that tidied it would be deciding what the minter signed.
    ExclusionNotCanonical,
    /// The epoch names an excluded list below [`crate::PROTOCOL_VERSION_EXCLUSION`], where the field
    /// is outside the signing transcript.
    ///
    /// ⛔ An unsigned denial is one whoever hosts the record could have written. Refused rather than
    /// ignored, because ignoring it would let a creator believe a kick had taken effect.
    ExclusionPredatesItsVersion,
    /// A successor declares an older protocol version than the epoch it follows.
    ///
    /// ⚠⚠ **The forward crossing is lawful and this is its other half.** A channel may move from 5 to
    /// 6 at the height that first refuses somebody; it may never move back, because the older shape
    /// cannot express the list the newer one signed — so a downgrade is either a rule being dropped
    /// silently or a record being replayed into a chain that had moved past it.
    ProtocolVersionWentBackwards {
        /// The predecessor's version.
        previous: u16,
        /// The version the successor declares.
        claimed: u16,
    },
    /// The epoch declares a protocol version this build does not implement.
    ///
    /// ⛔⛔ **The one refusal that must arrive *before* the signature is checked.** A verifier that has
    /// not been told a shape cannot reproduce the bytes, so falling through would report a valid record
    /// as a forgery — an accusation about the author, made because of a gap in the reader. See
    /// [`crate::SUPPORTED_EPOCH_VERSIONS`].
    ProtocolVersionUnsupported {
        /// The version the record declares.
        claimed: u16,
    },
}

impl Refusal {
    /// The same objection with **no data in it** — the sentence a binding hands a host.
    ///
    /// ⚡⚡ **It lives here, beside the variant, because that is the only place a new variant can be
    /// added.** A binding that mapped these in its own crate had to end in a wildcard: [`Refusal`] is
    /// `#[non_exhaustive]`, so nothing downstream can match it completely, and the wildcard turned
    /// *this rule refused you* into the same sentence as *this build has no idea what happened*. The
    /// match below has no wildcard, so a variant added without a sentence is a compile error in the
    /// commit that adds it, rather than a generic refusal discovered by somebody reading a log.
    ///
    /// ⓘ Not [`core::fmt::Display`], and the difference is the point. Display interpolates the DID,
    /// the height and the hash a refusal names, which is what a person debugging their own chain
    /// wants; this is what crosses a binding, where the error type is `&'static str` **by design** so
    /// that nothing a refusal returns can be a channel for data.
    pub fn reason(&self) -> &'static str {
        match self {
            Refusal::NotThisChannel => "the two epochs are not about the same channel",
            Refusal::NotTheNextNumber { .. } => "it is not the next epoch number",
            Refusal::DoesNotFollowThePredecessor => "it does not name the epoch before it",
            Refusal::MinterNotNamed => "it was minted by somebody the previous epoch did not name",
            Refusal::GenesisNotByTheCreator => {
                "the first epoch was not minted by the channel's creator"
            }
            Refusal::CreatorNotInGenesis => "the first epoch does not name its own creator",
            Refusal::GenesisCarriesAdmissions => {
                "the first epoch carries proofs of admission, which it cannot have"
            }
            Refusal::MintedBeforeItsPredecessor { .. } => "it is dated before the epoch it follows",
            // ⚠ Kept apart from the line above, because *dated too early* and *dated at an instant
            // nobody can read back* send a caller to different places: one is a chain to re-walk, the
            // other is a record that has to be minted again.
            Refusal::MintedAtAnUnrepresentableInstant { .. } => {
                "it is dated past the last instant this protocol carries"
            }
            Refusal::BuiltOnADifferentPredecessor { .. } => {
                "it was built on a different member set from the epoch before it"
            }
            Refusal::RulesVersionUnsupported { .. } => {
                "it is judged by a rules version this build does not implement"
            }
            Refusal::RulesVersionWentBackwards { .. } => "it moves the channel's rules backwards",
            Refusal::NotPermittedToMint(_) => "its minter is not allowed to mint in this channel",
            Refusal::NotPermittedToChangeTheRules(_) => {
                "its minter is not allowed to change this channel's rules"
            }
            Refusal::GateWasNotRedrawn => "it carries a spent code gate forward",
            Refusal::GateIsNotPublished => "it names a gate nobody can be given",
            Refusal::GateWindowNotDerived { .. } => "its gate names a window nobody derived",
            Refusal::AdmissionOutlivesItsGate(_) => "an admission outlives the gate that signed it",
            Refusal::GatePredatesTheRotation => {
                "its door predates the rule that makes a code single-use"
            }
            Refusal::NotPermittedToAdmit(_) => "its minter is not allowed to admit anybody here",
            Refusal::ChannelIsClosed => "the channel is closed and this epoch adds someone",
            Refusal::SelfAdmissionIsNotJustThemselves(_) => {
                "a newcomer's own admission changed something besides admitting them"
            }
            Refusal::DuplicateMember(_) => "a member set names somebody twice",
            Refusal::RoleChanged(_) => "a member's role changed in a mint",
            Refusal::NewcomerIsOperator(_) => "a newcomer arrived as an operator",
            Refusal::RecipientNotNamed(_) => {
                "a key is wrapped for somebody the member set does not name"
            }
            Refusal::MemberNotWrappedFor(_) => "a named member has no wrapped key",
            Refusal::DuplicateRecipient(_) => "somebody is wrapped for more than once",
            // ⚡ Named one by one rather than sharing a sentence, because these are the refusals a
            // caller acts on: *reissue the invitation*, *ask the issuer to re-sign*, *this door is
            // shut*. ⓘ One sentence for all of them is how a rule that stopped running becomes
            // indistinguishable from one that refused.
            Refusal::GatedWithoutAGate => "the channel is gated and its rules name no gate",
            // ⛔ Its own sentence, because it is not an objection to anybody's bytes: the channel's
            // gate is the previous protocol's, and this build cannot operate one. A caller acts on it
            // by saying so, not by asking for another signature.
            Refusal::GateKeyNotEd25519(_) => {
                "the channel's gate is not a gate this version can operate"
            }
            // ⛔⛔ **A different sentence, because it is a different fault.** The key is the right
            // shape and is not a key: either nothing can verify under it or **anything** can. ⓘ Kept
            // apart from the line above so a caller cannot read *published a door that opens for
            // everybody* as *wrote this channel with an older client*.
            Refusal::GateKeyUnusable => "the channel's gate key is not a usable verify key",
            Refusal::AdmissionProofMissing(_) => "a newcomer arrives with no proof of admission",
            Refusal::AdmissionForANonNewcomer(_) => {
                "an admission proof is for somebody this epoch does not add"
            }
            Refusal::DuplicateAdmission(_) => "a newcomer carries more than one proof",
            Refusal::AdmissionVersionUnsupported { .. } => {
                "an admission proof is written in a format this build does not read"
            }
            Refusal::ExcludedMemberIsInTheSet(_) => {
                "its own rules exclude somebody its own member set contains"
            }
            Refusal::ExclusionNotCanonical => {
                "its excluded list is not written in ascending order without repeats"
            }
            Refusal::ExclusionPredatesItsVersion => {
                "it names an excluded list under a protocol version that does not sign one"
            }
            Refusal::ProtocolVersionWentBackwards { .. } => {
                "it moves the channel to an older protocol version than the one it follows"
            }
            Refusal::ProtocolVersionUnsupported { .. } => {
                "it is written in a protocol version this build does not implement"
            }
            Refusal::AdmissionModeMismatch(_) => {
                "an admission proof is for a different kind of door"
            }
            Refusal::AdmissionRulesVersionMismatch(_) => {
                "an admission proof was issued under different rules than it is redeemed under"
            }
            Refusal::AdmissionOutsideItsWindow(_) => {
                "an admission proof has expired or is not yet valid"
            }
            // ⚠ Its own sentence, and kept apart from the one above. *Expired* is a fact about a clock
            // and a person can act on it; this is a document that cannot be carried at all, and
            // telling a caller their invitation ran out when the truth is that it can never be read
            // back is a refusal that sends them to reissue the same thing.
            Refusal::AdmissionWindowUnrepresentable { .. } => {
                "an admission proof names an instant this protocol cannot carry"
            }
            Refusal::AdmissionForADifferentChannel(_) => {
                "an admission proof is about a different channel"
            }
            Refusal::AdmissionNamesSomebodyElse(_) => {
                "an admission proof authorises or was signed by somebody else"
            }
            Refusal::AdmissionNotForThisTransition(_) => {
                "an admission proof was not spent on this transition"
            }
            Refusal::AdmissionIssuerNotAuthorised(_) => {
                "an admission proof names an issuer this channel's rules do not authorise"
            }
            Refusal::AdmissionIssuerRemovedInThisTransition { .. } => {
                "an admission proof was issued by somebody this same epoch removes"
            }
            Refusal::AdmissionIssuerKeyIsNotCurrent { .. } => {
                "an admission proof was signed under a key its issuer no longer publishes"
            }
            Refusal::AdmissionIssuerIdentityUnresolved(_) => {
                "the issuer of an admission proof has no identity this reader could resolve"
            }
        }
    }
}

impl core::fmt::Display for Refusal {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Refusal::NotThisChannel => write!(f, "it belongs to a different channel"),
            Refusal::NotTheNextNumber { expected, claimed } => {
                write!(f, "it is epoch {claimed}, not {expected}")
            }
            Refusal::DoesNotFollowThePredecessor => {
                write!(f, "it does not name the epoch it is being checked against")
            }
            Refusal::MinterNotNamed => {
                write!(
                    f,
                    "it was minted by somebody the previous epoch did not name"
                )
            }
            Refusal::GenesisNotByTheCreator => {
                write!(f, "the first epoch was not minted by the channel's creator")
            }
            Refusal::CreatorNotInGenesis => {
                write!(f, "the first epoch does not name its own creator")
            }
            Refusal::GenesisCarriesAdmissions => write!(
                f,
                "the first epoch carries proofs of admission, which it cannot have"
            ),
            Refusal::MintedAtAnUnrepresentableInstant { claimed } => write!(
                f,
                "it is dated {claimed}, past the last instant this protocol carries"
            ),
            Refusal::MintedBeforeItsPredecessor {
                predecessor,
                claimed,
            } => write!(
                f,
                "it is dated {claimed}, before the epoch it follows at {predecessor}"
            ),
            Refusal::BuiltOnADifferentPredecessor { cited, held } => write!(
                f,
                "it was built on member set {cited}, and the epoch before it has {held}"
            ),
            Refusal::RulesVersionUnsupported {
                floor,
                ceiling,
                claimed,
            } => write!(
                f,
                "it is judged by rules version {claimed}, and this build implements {floor} to {ceiling}"
            ),
            Refusal::RulesVersionWentBackwards { previous, claimed } => write!(
                f,
                "it moves the channel's rules back to version {claimed} from {previous}"
            ),
            Refusal::NotPermittedToMint(did) => {
                write!(f, "{did} is not allowed to mint in this channel")
            }
            Refusal::NotPermittedToChangeTheRules(did) => {
                write!(f, "{did} is not allowed to change this channel's rules")
            }
            Refusal::NotPermittedToAdmit(did) => {
                write!(f, "{did} is not allowed to admit anybody to this channel")
            }
            Refusal::GateWasNotRedrawn => write!(
                f,
                "a code gate is redrawn at every height: this epoch has to publish a gate key that is \
                 not the one it was reached through",
            ),
            Refusal::GateIsNotPublished => write!(
                f,
                "this epoch names a gate without the sealed seed that opens it and the code its own \
                 members read, so nobody could be given the door",
            ),
            Refusal::GateWindowNotDerived { claimed, expected } => write!(
                f,
                "a gate's window is its epoch's instant plus the fixed span: {expected}, not {claimed}",
            ),
            Refusal::AdmissionOutlivesItsGate(did) => write!(
                f,
                "{did}'s capability runs past the window this channel's gate publishes, and on a gate \
                 the issuer is the holder — so the channel's span is the only one that bounds it",
            ),
            Refusal::GatePredatesTheRotation => write!(
                f,
                "this channel's code gate was signed under rules that never retired it, and no later \
                 build can make that code single-use — the channel has to be founded again",
            ),
            Refusal::ChannelIsClosed => {
                write!(f, "the channel is closed and this epoch adds someone")
            }
            Refusal::SelfAdmissionIsNotJustThemselves(did) => write!(
                f,
                "{did} admitted themselves and changed the membership of others in the same epoch"
            ),
            Refusal::DuplicateMember(did) => write!(f, "{did} is named twice in one member set"),
            Refusal::RoleChanged(did) => write!(f, "{did}'s role changed in a mint"),
            Refusal::NewcomerIsOperator(did) => write!(f, "{did} arrived as an operator"),
            Refusal::RecipientNotNamed(did) => {
                write!(
                    f,
                    "a key is wrapped for {did}, whom the member set does not name"
                )
            }
            Refusal::MemberNotWrappedFor(did) => write!(f, "{did} is named but has no wrapped key"),
            Refusal::DuplicateRecipient(did) => write!(f, "{did} is wrapped for more than once"),
            Refusal::AdmissionProofMissing(did) => {
                write!(f, "{did} is being added with no proof of admission")
            }
            Refusal::GatedWithoutAGate => write!(
                f,
                "the rules say newcomers arrive through a gate and name no gate"
            ),
            Refusal::GateKeyNotEd25519(Some(len)) => write!(
                f,
                "the rules carry a {len}-byte gate key, and a gate key is 32 bytes"
            ),
            Refusal::GateKeyNotEd25519(None) => {
                write!(f, "the rules carry a gate key that is not Base64 at all")
            }
            Refusal::GateKeyUnusable => write!(
                f,
                "the rules carry a gate key no signature can be checked against"
            ),
            Refusal::AdmissionModeMismatch(did) => write!(
                f,
                "{did}'s proof opens a different door than this channel's rules"
            ),
            Refusal::AdmissionRulesVersionMismatch(did) => write!(
                f,
                "{did}'s proof was issued under different admission arithmetic"
            ),
            Refusal::AdmissionOutsideItsWindow(did) => {
                write!(f, "{did}'s proof is not valid at the instant this was minted")
            }
            Refusal::AdmissionWindowUnrepresentable { did, claimed } => write!(
                f,
                "{did}'s proof names instant {claimed}, which is past the last one this protocol carries"
            ),
            Refusal::AdmissionNotForThisTransition(did) => {
                write!(f, "{did}'s proof was not spent on this transition")
            }
            Refusal::AdmissionNamesSomebodyElse(did) => {
                write!(f, "{did}'s proof authorises or was signed by somebody else")
            }
            Refusal::AdmissionIssuerNotAuthorised(did) => write!(
                f,
                "{did}'s proof names an issuer this channel's rules do not authorise"
            ),
            Refusal::AdmissionIssuerKeyIsNotCurrent { did, named } => write!(
                f,
                "{did}'s proof was signed under key {named}, which its issuer no longer publishes"
            ),
            Refusal::AdmissionIssuerRemovedInThisTransition { did, issuer } => write!(
                f,
                "{did}'s proof was issued by {issuer}, whom this same transition removes"
            ),
            Refusal::AdmissionIssuerIdentityUnresolved(did) => write!(
                f,
                "the issuer of {did}'s proof has no identity this reader could resolve"
            ),
            Refusal::AdmissionForADifferentChannel(did) => write!(
                f,
                "{did}'s proof is about a different channel than the one it was redeemed in"
            ),
            Refusal::AdmissionForANonNewcomer(did) => {
                write!(f, "a proof was carried for {did}, whom this epoch does not add")
            }
            Refusal::DuplicateAdmission(did) => {
                write!(f, "{did} is admitted by more than one proof")
            }
            Refusal::AdmissionVersionUnsupported { did, claimed } => write!(
                f,
                "{did}'s proof is version {claimed}, which this build does not implement"
            ),
            Refusal::ExcludedMemberIsInTheSet(did) => {
                write!(f, "it holds {did}, whom its own signed rules exclude")
            }
            Refusal::ExclusionNotCanonical => write!(
                f,
                "its excluded list is not ascending and free of repeats, which is the only form it is signed in"
            ),
            Refusal::ExclusionPredatesItsVersion => write!(
                f,
                "it names an excluded list at a protocol version that leaves the list unsigned"
            ),
            Refusal::ProtocolVersionWentBackwards { previous, claimed } => write!(
                f,
                "it declares protocol {claimed} after protocol {previous}, and a chain does not go back"
            ),
            Refusal::ProtocolVersionUnsupported { claimed } => write!(
                f,
                "it is written in protocol {claimed}, which this build does not implement"
            ),
        }
    }
}

/// Whether `next` is the chain's height after `previous`, and what it changed.
///
/// Both bundles must already have passed signature and digest verification — this reads the member
/// sets, and a member set nobody checked is a list its epoch's author chose.
///
/// `creator_did` is the channel creator, which a chain walker already holds: it is the genesis
/// epoch's `createdBy`, established by [`verify_epoch_genesis`] and anchored in an rkey no index can
/// move. ⚡ It is a parameter rather than a field of either view because it belongs to the *channel*,
/// and a value that appears in two views is a value two views can disagree about.
///
/// ⚠⚠ **The policy applied is `previous.policy`** (D42) — never `next`'s and never local
/// configuration. A bundle that authorised itself could unlock itself, which is the same rule the
/// chain already applies to membership.
/// ⚡⚡ **`previous_branch_id` is computed by the caller from the predecessor it holds, and is never a
/// value the record under test supplied.** A redemption names the one transition it may be spent on,
/// and naming it by the predecessor's derived branch id ([`crate::wire::branch_id`]) means the
/// comparison is against something nobody else had a hand in — where an address would have been the
/// caller's account of where it looked (D64.1).
///
/// `issuer_acting_fps` is what the **reader** found: for each DID it resolved, the fingerprints of
/// every key that member may currently act with — their identity signing key and each live device key
/// ([`crate::delegation`]). ⚡⚡ **It is a separate argument because it is a separate kind of fact** —
/// everything else here comes off two signed records, and this comes off a fetch nothing in the
/// records can influence. ⓘ An issuer absent from it is refused rather than skipped; see
/// [`Refusal::AdmissionIssuerIdentityUnresolved`].
///
/// ⚡ It was a single fingerprint until delegation existed. A set rather than a key is what lets a
/// second browser issue an invitation at all — and it is not a loosening: every member of the set is
/// named by a package the identity signed, and a revoked one is not in it.
pub fn verify_epoch_transition(
    previous: &EpochView,
    next: &EpochView,
    creator_did: &str,
    previous_branch_id: &str,
    issuer_acting_fps: &BTreeMap<&str, Vec<String>>,
) -> Result<TransitionDelta, Refusal> {
    if previous.channel_id != next.channel_id {
        return Err(Refusal::NotThisChannel);
    }
    let expected = previous.epoch_number.saturating_add(1);
    if next.epoch_number != expected {
        return Err(Refusal::NotTheNextNumber {
            expected,
            claimed: next.epoch_number,
        });
    }
    // ⚠⚠ **This does not pick a side in a fork, and an earlier comment here claimed it did.** An
    // epoch identifier is derived from the channel and the height and nothing else, so two competing
    // bundles at one height carry the *same* id and name the same predecessor. What this catches is a
    // record that contradicts itself — no predecessor named, or one belonging to another channel or
    // another height. Binding a successor to the particular bundle it was built on needs a signed
    // hash of that bundle, which no record carries; it is D31's, and a protocol version with it.
    if next.previous_epoch_id != Some(previous.epoch_id) {
        return Err(Refusal::DoesNotFollowThePredecessor);
    }

    dated_readably(next)?;

    // ⚠⚠ Time only moves one way along a chain. Under D43 the signed instant decides which device keys
    // were live, so backdating an epoch is how a minter excludes a recipient whose key had not begun
    // yet — and calls the exclusion honest. ⓘ Equal instants pass: two epochs minted inside one
    // millisecond is a clock's resolution, not a claim.
    if next.created_at < previous.created_at {
        return Err(Refusal::MintedBeforeItsPredecessor {
            predecessor: previous.created_at,
            claimed: next.created_at,
        });
    }

    // ⚡⚡ Which predecessor this was built on, not merely which height. An epoch id is the channel and
    // the number, so at a contested height the rule below would compare `next` against whichever rival
    // predecessor the caller happened to hand it and answer confidently either way.
    if let Some(cited) = next.previous_member_set_hash {
        if cited != previous.member_set_hash {
            return Err(Refusal::BuiltOnADifferentPredecessor {
                cited: cited.to_string(),
                held: previous.member_set_hash.to_string(),
            });
        }
    }

    // The rules this transition is judged by, and they are the *previous* epoch's (D42).
    let policy = previous.policy;

    // ⚠⚠ **The version checked here is the predecessor's, for the same reason the policy is.** The
    // arithmetic this transition is judged by is the arithmetic of the rules being applied, so it is
    // `previous` that must be inside the range this build implements. ⇒ a channel that adopts version
    // 7 is refused **at the height version 7 governs**, not at the height that announces it: the
    // announcing epoch is perfectly valid under the rules that did govern it, and stopping there
    // would be refusing an epoch for what the *next* one says.
    if !(RULES_VERSION_FLOOR..=RULES_VERSION_CEILING).contains(&policy.rules_version) {
        return Err(Refusal::RulesVersionUnsupported {
            floor: RULES_VERSION_FLOOR,
            ceiling: RULES_VERSION_CEILING,
            claimed: policy.rules_version,
        });
    }
    // ⚠ And it may not go backwards. Not subsumed by the range: inside it every version is one this
    // build fully implements, so moving from 2 to 1 is a channel being talked out of exactly whatever
    // version 2 added — a downgrade of checks this verifier *has*.
    if next.policy.rules_version < policy.rules_version {
        return Err(Refusal::RulesVersionWentBackwards {
            previous: policy.rules_version,
            claimed: next.policy.rules_version,
        });
    }

    // ⚡⚡ **The same rule on the other axis, and it is a separate one.** `rulesVersion` says which
    // admission arithmetic runs; the protocol version says which bytes a signature covers. A channel
    // crosses 5 → 6 at the height that first refuses somebody — lawful, and the only way the feature
    // ever becomes available to an existing channel — and never crosses back, because the older
    // transcript cannot express the list the newer one signed.
    if next.protocol_version < previous.protocol_version {
        return Err(Refusal::ProtocolVersionWentBackwards {
            previous: previous.protocol_version,
            claimed: next.protocol_version,
        });
    }

    let before = indexed(previous.member_set)?;
    let after = indexed(next.member_set)?;

    // ⚡⚡ `mayMint` and `mayAdmit` are predicates over the **previous** set's roles, so for somebody
    // the previous set does not name they have no value — not false, undefined. ⇒ the two branches
    // below are disjoint and there is no precedence question to get wrong.
    //
    // ⚠⚠ **And there is no `selfAdmit` here any more.** It was never a mode: `join: open` with
    // `selfAdmit: false` **is `invite` with the signature left off** — *the absence of a proof,
    // promoted to a policy value* — which is exactly why it was a bypass. What authorises a newcomer
    // to carry their own mint is now the proof itself, for exactly one transition.
    let minters_role = before.get(next.created_by).copied();

    let mut added = Vec::new();
    for (did, role) in &after {
        match before.get(did.as_str()) {
            // ⚡ Carried forward, not recomputed. Operator status was decided when the channel began
            // and is part of what a previous author signed; letting each successive minter restate it
            // is the same thing as letting them grant it.
            Some(was) if was != role => return Err(Refusal::RoleChanged(did.clone())),
            Some(_) => {}
            None if *role == Role::Operator => {
                return Err(Refusal::NewcomerIsOperator(did.clone()))
            }
            None => added.push(did.clone()),
        }
    }

    let removed: Vec<String> = before
        .keys()
        .filter(|did| !after.contains_key(*did))
        .cloned()
        .collect();

    // ⚡⚡ **A code-gated channel redraws its door at every height** (D32.1j). The gate field therefore
    // *must* differ, so comparing whole policies would report a rule change on every ordinary rekey —
    // the two branches below ask their question about everything **except** the gate, and the gate's
    // own shape is pinned afterwards, for everybody.
    //
    // ⚡ **Which is not a waiver of `mayChangePolicy`, and the difference is the whole design.** A
    // minter is not being permitted to choose this field; they are *required* to produce a value of
    // one shape, drawn fresh, that every reader checks. ⓘ Pinned *after* [`check_admissions`], so a
    // transition faulty in some other way is refused in its own words rather than in this one's.
    //
    // ⓘ The shorter policy transcript below [`RULES_VERSION_ROTATING_GATE`] is not a way out of this:
    // `rulesVersion` may not go backwards, which the range check above has already established.
    let rotates = rotates_its_gate(policy);

    match minters_role {
        Some(role) => {
            if !policy.may_mint.permits(next.created_by, role, creator_did) {
                return Err(Refusal::NotPermittedToMint(next.created_by.to_string()));
            }
            // ⚡⚡ **Operating a channel and governing it are different authorities** (D42.3). A mint
            // *carries* a policy change, which is not the same as authorising one: without this,
            // `mayMint: any-member` hands every member the constitution, and one of them can write
            // `mayMint: creator` with an unreachable `rulesVersion` into an ordinary rotation and end
            // the chain for everybody — no key leaked and the channel dead. ⇒ every field, one
            // authority, and it is the **predecessor's**, which is how it governs itself without
            // recursing.
            // ⓘ The gate is excluded, because the one field a rotating door *compels* is not a change
            // anybody chose and no authority would help — it is pinned below, for everybody.
            if rules_moved(policy, next.policy, rotates)
                && !policy
                    .may_change_policy
                    .permits(next.created_by, role, creator_did)
            {
                return Err(Refusal::NotPermittedToChangeTheRules(
                    next.created_by.to_string(),
                ));
            }
            if !added.is_empty() {
                // ⚠⚠ **`mayAdmit` is ANDed with the door, never substituted for it.** They answer
                // different questions — *who may carry an admission* and *what a newcomer must show*
                // — and letting either stand in for the other is the bypass this phase exists to
                // close: a member with `mayAdmit: any-member` adding anyone to a `gated` channel.
                if !policy.may_admit.permits(next.created_by, role, creator_did) {
                    return Err(Refusal::NotPermittedToAdmit(next.created_by.to_string()));
                }
            }
        }
        // ⚡⚡ A newcomer carrying their own mint (D31), and **the proof is the mint authority** — for
        // exactly one transition. `mayMint` and `mayAdmit` are not waived for them, they are
        // *undefined*: both are predicates over the predecessor's member set, and a newcomer is
        // outside its domain.
        None => {
            // ⚡ Unconditional, and not a second reading of `mayChangePolicy`: every authority in a
            // policy is a predicate over a set this minter is not in, so for them **none of it has a
            // value** — the same sentence that made `selfAdmit` this branch's rule rather than an
            // exception to the others. A newcomer arrives under the rules that admitted them.
            //
            // ⚡⚡ **And redrawing the door they just came through is not an exception to that.** They
            // are not permitted to change the rules; they are *required* to publish one field, of one
            // shape, drawn fresh — which every reader checks and none of them has to trust. ⇒ **the
            // exemption is exactly the gate and no wider**: the join mode, the three authorities and
            // the rules version are compared byte for byte here, so a newcomer who tried to open the
            // channel, keep the old door or take the constitution is refused in this line.
            if rules_moved(policy, next.policy, rotates) {
                return Err(Refusal::NotPermittedToChangeTheRules(
                    next.created_by.to_string(),
                ));
            }
            // ⚠⚠ **A self-admission adds exactly its own minter and does nothing else.** An empty
            // `added` means a stranger minted something that is not an admission at all, and a
            // non-empty `removed` is a stranger reporting other people's departures — the "removals
            // are reported, never validated" rule above rests on a verifier being unable to tell a
            // departure from an outage, and a stranger has no standing to report either.
            if added.len() != 1 || added[0] != next.created_by || !removed.is_empty() {
                return Err(Refusal::SelfAdmissionIsNotJustThemselves(
                    next.created_by.to_string(),
                ));
            }
        }
    }

    // ⚡⚡ **The door, checked last and checked for everybody.** It runs whoever minted: a member
    // carrying somebody in and a newcomer carrying themselves face the same question, because *what a
    // newcomer must show* is a fact about the channel's rules and not about who is holding the pen.
    check_admissions(
        policy,
        next,
        previous_branch_id,
        &Membership {
            before: &before,
            after: &after,
            added: &added,
        },
        creator_did,
        issuer_acting_fps,
    )?;

    // ⛔⛔ **Last, and no authority excuses it** (D32.1j). A creator holding `mayChangePolicy` may not
    // carry the old door forward either — *this channel's code is single-use* is a fact about the
    // chain, not a permission somebody holds. ⓘ Placed after the door so that a transition with no
    // proof at all is refused for having no proof, which is the fault worth reporting.
    if rotates {
        the_gate_was_redrawn(policy, next.policy, next.created_at)?;
    }

    // ⚡⚡ **Durable denial, and it reads one record** (Q32/D3.1). The candidate's own signed rules
    // against the candidate's own signed membership — so a fresh device replaying from genesis, a
    // device catching up after a week offline and a reader that never left all answer identically,
    // and nothing about *when* any of them learned anything is an input. ⓘ Authority for the list
    // itself was settled above, by `mayChangePolicy` on the predecessor, like every other field.
    exclusion::policy_and_membership_agree(
        next.policy,
        next.protocol_version,
        &after.keys().cloned().collect::<Vec<_>>(),
    )?;

    // `BTreeMap` iterates in key order, so both lists are already DID-sorted and two clients that
    // agree on the sets agree on the delta byte for byte.
    Ok(TransitionDelta { added, removed })
}

/// Whether this policy's door is the kind that is redrawn at every height (D32.1j).
///
/// ⚡⚡ **Every epoch, not only the ones that admit somebody.** *Was this code redeemed elsewhere*
/// needs agreement about the set of redemptions, which is the consensus [`Q22.2`] refuses to build.
/// *Does this code open the door the canonical epoch publishes* needs none — so single-use is made a
/// property of the **chain**: height N+1 draws a new key, and N's code verifies against nothing.
/// ⓘ Rotating only on admission would leave a code alive across every ordinary rekey, which is a
/// window nobody chose and no reader can see.
pub fn rotates_its_gate(policy: &Policy) -> bool {
    policy.rules_version >= RULES_VERSION_ROTATING_GATE
        && policy.join == Join::Gated
        && policy
            .gate
            .as_ref()
            .is_some_and(|g| g.kind == GateKind::EpochCode)
}

/// Whether the rules moved in a way somebody had to be authorised for — the gate excluded where the
/// channel's door rotates by rule.
///
/// ⓘ One function rather than the comparison written twice, because the two minter branches ask the
/// identical question and a copy is where two answers come from.
fn rules_moved(policy: &Policy, next: &Policy, rotates: bool) -> bool {
    if !rotates {
        return next != policy;
    }
    Policy {
        gate: None,
        ..next.clone()
    } != Policy {
        gate: None,
        ..policy.clone()
    }
}

/// The successor door of a code-gated channel: freshly drawn, fully published, and dated by the
/// epoch that minted it.
///
/// ⚠⚠ **The shape is checkable and the entropy is not, which is the honest boundary.** No verifier can
/// confirm that a key was drawn rather than reused from somewhere — what it can confirm is that the
/// key is **not the one just spent**, that both envelopes are present, and that the window is exactly
/// the epoch's own instant plus [`GATE_WINDOW_MS`]. ⇒ a minter's remaining freedom is to hand the next
/// code to whoever they like, which is what a member could always do.
fn the_gate_was_redrawn(policy: &Policy, next: &Policy, created_at: u64) -> Result<(), Refusal> {
    let old = match policy.gate.as_ref() {
        Some(gate) => gate,
        // ⓘ Unreachable through `rotates_its_gate`, and answered rather than unwrapped: a panic here
        // would be a denial anybody could post.
        None => return Err(Refusal::GatedWithoutAGate),
    };
    let new = match next.gate.as_ref() {
        Some(gate) if next.join == Join::Gated && gate.kind == GateKind::EpochCode => gate,
        _ => return Err(Refusal::GateWasNotRedrawn),
    };
    if new.verify_key == old.verify_key {
        return Err(Refusal::GateWasNotRedrawn);
    }
    let secrets = new.secrets.as_ref().ok_or(Refusal::GateIsNotPublished)?;
    // ⛔⛔ **The expiry is arithmetic, not a claim.** `notAfter` was named as this door's second control
    // and was never one — on a gate the issuer *is* the holder, so whoever had the code wrote
    // themselves a fresh window at every attempt. A window computed from the epoch's own signed
    // instant cannot be widened without moving the instant, which moves the transcript.
    if secrets.not_after != created_at.saturating_add(GATE_WINDOW_MS) {
        return Err(Refusal::GateWindowNotDerived {
            claimed: secrets.not_after,
            expected: created_at.saturating_add(GATE_WINDOW_MS),
        });
    }
    Ok(())
}

/// The membership this transition starts from, arrives at, and the newcomers between them.
///
/// ⓘ One value rather than three arguments because it is one fact read three ways, and `added` is
/// derived from the other two — recomputing it inside the door would be the same formula written
/// twice, with the role rules that produced it left behind.
struct Membership<'a> {
    /// The predecessor's signed set, which every authority in a policy is a predicate over.
    before: &'a BTreeMap<String, Role>,
    /// The set this transition results in. ⚠ An invite's issuer has to still be in it.
    after: &'a BTreeMap<String, Role>,
    /// Exactly who this transition adds, each of whom owes a proof.
    added: &'a [String],
}

/// Every newcomer shows a proof the predecessor's own signed rules authorise — D32.1a's half of the
/// transition, and the half `join` never had.
///
/// ⚠⚠ **Signatures are deliberately not verified here.** This establishes that a proof exists, says
/// what it must say, names a key the issuer still publishes, and is spent on **this** transition;
/// [`crate::capability::verify_capability`] and [`crate::capability::verify_redemption`] establish that
/// the right parties made the bytes. ⓘ The same three-way split `verify_device_bundle` /
/// `verify_minter_key` / [`verify_epoch_transition`] already uses — all of them, or none of them means
/// anything.
///
/// ⚡ For an invite that is **five obligations, and this function owns the first four**: the issuer is
/// in the predecessor's signed set; the predecessor's `mayAdmit` permits them; they are still in the
/// set this transition results in; the fingerprint the capability names is the one their current
/// resolved identity publishes. The fifth — the signature, under that same key — is the caller's, and
/// every one of them is needed.
///
/// ⓘ Three of those four are [`capability_stands`]'s, which this calls rather than restates: they are
/// facts about the **capability**, and a client deciding which of several invitations to spend asks
/// exactly them. The one that stays here — *still in the resulting set* — is a fact about a
/// **transition**, and there is no transition in that client's question yet.
fn check_admissions(
    policy: &Policy,
    next: &EpochView,
    previous_branch_id: &str,
    membership: &Membership,
    creator_did: &str,
    issuer_acting_fps: &BTreeMap<&str, Vec<String>>,
) -> Result<(), Refusal> {
    let &Membership {
        before,
        after,
        added,
    } = membership;
    the_door_is_a_door(policy)?;

    // ⚠ An exhibit for somebody this epoch does not add. The `verify_recipients` shape and the same
    // reason: ignoring it is how a proof for the wrong person becomes the one somebody checks.
    //
    // ⚡⚡ **And exactly one each**, which is the other half of the same sentence. The lookup below is a
    // `find`, so a second proof for one newcomer would ride along unread beside a first that passed —
    // *an exhibit nobody validates is one anybody can write*, and here it would be one anybody can
    // write **next to a valid one**. ⓘ Refused rather than resolved: first-wins and last-wins each
    // leave a document in the record that nothing looked at.
    let mut proven: BTreeMap<&str, ()> = BTreeMap::new();
    for a in next.admissions {
        if !added.iter().any(|did| did == a.capability.joiner_did) {
            return Err(Refusal::AdmissionForANonNewcomer(
                a.capability.joiner_did.to_string(),
            ));
        }
        if proven.insert(a.capability.joiner_did, ()).is_some() {
            return Err(Refusal::DuplicateAdmission(
                a.capability.joiner_did.to_string(),
            ));
        }
    }

    if added.is_empty() {
        return Ok(());
    }
    // ⓘ Reached only when somebody is being added, which is what makes `closed` a rule about admission
    // rather than about minting.
    if policy.join == Join::Closed {
        return Err(Refusal::ChannelIsClosed);
    }

    for did in added {
        let found = next
            .admissions
            .iter()
            .find(|a| a.capability.joiner_did == did);
        let a = match (found, policy.join) {
            // ⚡ **`open` needs nothing**, per the authority matrix: the door is not locked, so there
            // is nothing to have passed.
            (None, Join::Open) => continue,
            (None, _) => return Err(Refusal::AdmissionProofMissing(did.clone())),
            // ⓘ A proof carried under `open` is still checked. Not required and not ignored either —
            // a badge saying *authorised by X* is something a reader will be shown, and an exhibit
            // nobody validates is one anybody can write.
            (Some(a), _) => a,
        };
        let (cap, redeem) = (&a.capability, &a.redemption);

        // ⚡⚡ **Everything the capability alone has to say, asked through the one function that says
        // it.** A client choosing which of the capabilities in hand is worth spending asks exactly
        // this, and a second copy of it would be two clients disagreeing about which document a
        // channel accepts — see [`capability_stands`].
        capability_stands(
            &Standing {
                policy,
                creator_did,
                channel_id: next.channel_id,
                before,
                at: next.created_at,
                issuer_acting_fps: issuer_acting_fps.get(cap.issuer).map(Vec::as_slice),
            },
            cap,
        )?;

        // 0b · The **redemption's** format. ⓘ Separately revisable from the capability's, so the two
        // are separately compared — and this half has no meaning to a caller holding no redemption.
        if redeem.v != REDEMPTION_VERSION {
            return Err(Refusal::AdmissionVersionUnsupported {
                did: did.clone(),
                claimed: redeem.v,
            });
        }

        // 4 · ⚡⚡ **Which channel, by both halves** (D10) — the redemption's half. The capability's is
        // [`capability_stands`]'s, and both are compared to `creator_did` rather than to each other:
        // one party wrote both documents, so their agreeing establishes nothing.
        if redeem.founded_by != creator_did || redeem.channel_id != next.channel_id {
            return Err(Refusal::AdmissionForADifferentChannel(did.clone()));
        }

        // 4b · Who it authorises, and who spent it. ⚠ The joiner signs their own redemption and nobody
        // signs it for them, which is what makes `gated`/`invite` mean *nobody enters who has not
        // themselves signed*.
        if redeem.joiner_did != cap.joiner_did {
            return Err(Refusal::AdmissionNamesSomebodyElse(did.clone()));
        }

        // 5 · ⚡⚡ **The redemption is spent here and nowhere else.** The predecessor is named by the
        // branch id **this verifier computed** from the record it holds — not by an address anybody
        // reported (D64.1) — and the height and the exact resulting membership come with it. ⇒ the
        // replay rule and the bundled-removal rule are one comparison: a redemption good at height N
        // cannot be re-presented at N+1, and a valid one cannot ride inside a mint that also removes
        // somebody.
        if redeem.capability_id != capability_id(cap)
            || redeem.previous_branch_id != previous_branch_id
            || redeem.epoch_number != next.epoch_number
            || redeem.next_member_set_hash != next.member_set_hash
        {
            return Err(Refusal::AdmissionNotForThisTransition(did.clone()));
        }

        // 6b · ⚡⚡ **And the inviter is still there when it is over.** [`capability_stands`] asks
        // whether `mayAdmit` permitted them, which is a predicate over the *predecessor's* set — and
        // that alone left one record able to remove the inviter and admit their invitee at once. ⓘ A
        // fact about a transition rather than about a capability, so it stays here: a client weighing
        // an invitation it has not spent yet is minting `before ∪ {itself}`, where an issuer in the
        // predecessor's set is in the successor's by construction.
        if cap.mode == AdmitMode::Invite && !after.contains_key(cap.issuer) {
            return Err(Refusal::AdmissionIssuerRemovedInThisTransition {
                did: did.clone(),
                issuer: cap.issuer.to_string(),
            });
        }
    }
    Ok(())
}

/// What a channel a capability is being weighed against has to be, before any capability is read.
///
/// ⛔ Checked before anybody is admitted **and before anybody is not**, because a door with no lock
/// reads as locked for exactly as long as nobody tries it. An epoch carrying this policy is refused
/// whether or not it adds a soul.
///
/// ⛔⛔ **A gate key is parsed here, not measured.** Three things can be wrong with it and all three
/// are answered where the policy is read:
///
/// - **Not Base64.** No length to report, and it says so rather than inventing one.
/// - **65 bytes.** ⚠⚠ *Not a version check* — `protocolVersion: 4` is refused long before this. This
///   is the **v4 arrangement smuggled into a v5 policy**: there a gate was an ECDH pseudo-member and
///   passing it *delivered the epoch key*, so the field held a 65-byte uncompressed point. Under
///   D32.1a a gate signs and holds nothing ⇒ 65 is not a near-miss, it is the other arrangement.
/// - **32 bytes that are not a key.** A value that decompresses to no point can never be redeemed
///   against; a **low-order** one verifies almost any message, so a gate published with one opens
///   for everybody. ⓘ `validate_public` refuses both, and no seed-derived key is ever either.
///
/// ⚡ Checked whenever a gate is *present*, and not only under [`Join::Gated`], for the reason the
/// rule above is: a field nothing reads until somebody tries the door is a channel that looks healthy
/// until its first joiner. ⓘ Flipping an `open` policy to `gated` must not be what discovers it.
pub fn the_door_is_a_door(policy: &Policy) -> Result<(), Refusal> {
    if policy.join == Join::Gated && policy.gate.is_none() {
        return Err(Refusal::GatedWithoutAGate);
    }
    if let Some(gate) = policy.gate.as_ref() {
        let raw = b64_decode(&gate.verify_key).map_err(|_| Refusal::GateKeyNotEd25519(None))?;
        let key: [u8; sign::KEY_LEN] = raw
            .as_slice()
            .try_into()
            .map_err(|_| Refusal::GateKeyNotEd25519(Some(raw.len())))?;
        sign::validate_public(&key).map_err(|_| Refusal::GateKeyUnusable)?;
    }
    Ok(())
}

/// The channel a capability is weighed against, as the party weighing it already holds it.
///
/// ⓘ One value rather than six arguments for the reason [`Membership`] is one: they are read
/// together, and a caller assembling them separately is a caller who can pair one channel's policy
/// with another's member set.
pub struct Standing<'a> {
    /// The **predecessor's** signed rules. Every authority in a policy is a predicate over the set
    /// that signed it, which is why this is never the successor's.
    pub policy: &'a Policy,
    /// The founder half of the channel identity, anchored at genesis in an rkey in the creator's own
    /// repository — never taken from a record under test.
    pub creator_did: &'a str,
    /// The channel half.
    pub channel_id: &'a str,
    /// The predecessor's signed member set.
    pub before: &'a BTreeMap<String, Role>,
    /// The instant the epoch carrying this capability bears, which is the only clock in the rule.
    pub at: u64,
    /// The fingerprints of every key the issuer's **current, verified** identity may act with — the
    /// identity signing key and each live device key ([`crate::delegation`]).
    ///
    /// ⚠ `None` is *unresolved*, which is a refusal and never a pass. ⓘ An empty slice is a different
    /// statement — resolved, and acting with nothing — and is refused by the same comparison.
    pub issuer_acting_fps: Option<&'a [String]>,
}

/// Everything a capability has to say for itself, with no redemption in the question.
///
/// ⚡⚡ **Two callers, one copy.** [`verify_epoch_transition`] asks it of an epoch somebody minted;
/// a client holding several invitations asks it of each to find the one worth spending. Written twice
/// it would be two answers to *which document does this channel accept* — the divergence this crate
/// exists to prevent, in the structure whose whole job is to be checked against somebody else's copy.
///
/// ⚠⚠ **This is not an acceptance verdict and must never be named as one.** It says nothing about a
/// redemption, a predecessor's branch id, a height, a resulting membership or a signature — all of
/// which [`verify_epoch_transition`] and its caller establish, and every one of which is needed. What
/// it answers completely is the narrower question it is asked: *does this capability stand against
/// these rules and this member set, at this instant?*
pub fn capability_stands(s: &Standing, cap: &AdmitCapability) -> Result<(), Refusal> {
    let did = || cap.joiner_did.to_string();

    // 0 · ⚡ **The format, before anything is read out of it.** Not a formality and not `rulesVersion`
    // over again: that one says which admission *arithmetic* the channel is judged by, this one says
    // which document this is. A version field nothing compares is a field a reader eventually
    // mistakes for a checked one (D64.1), and reading version 2 under version 1's rules is exactly
    // the approximation `rulesVersion` exists to refuse elsewhere.
    if cap.v != CAPABILITY_VERSION {
        return Err(Refusal::AdmissionVersionUnsupported {
            did: did(),
            claimed: cap.v,
        });
    }

    // 1 · The door.
    let expected = match s.policy.join {
        Join::Gated => AdmitMode::Gate,
        Join::Invite => AdmitMode::Invite,
        // ⓘ Under `open` either kind is honest: a capability issued while the channel was gated
        // still says something true about the person, and refusing it would make opening a
        // channel invalidate every invitation outstanding.
        Join::Open => cap.mode,
        // ⓘ A closed channel admits nobody, so a capability weighed against one stands for nothing.
        // ⚠ Reached here rather than left unreachable: this function is also asked by a client that
        // has not first established there is anybody to add.
        Join::Closed => return Err(Refusal::ChannelIsClosed),
    };
    if cap.mode != expected {
        return Err(Refusal::AdmissionModeMismatch(did()));
    }

    // 2 · The arithmetic it was issued under. ⇒ a capability issued under one `rulesVersion` is
    // never redeemed under another.
    if cap.rules_version != s.policy.rules_version {
        return Err(Refusal::AdmissionRulesVersionMismatch(did()));
    }

    // 2b · ⛔⛔ **An instant this protocol can carry, before it is compared to anything.** `notAfter:
    // u64::MAX` is how *never expires* gets written, and it is a capability that cannot be
    // serialised to a browser: above 2⁵³ a JavaScript number is no longer exact, so the document
    // dies at the boundary rather than at a rule. ⇒ refused by name here, where there is something
    // to say about it. ⓘ Both ends, because the objection is that an **instant** is unrepresentable
    // and not that a window ends late — see [`crate::instant::MAX_INSTANT`].
    for claimed in [cap.not_before, cap.not_after] {
        if !representable(claimed) {
            return Err(Refusal::AdmissionWindowUnrepresentable {
                did: did(),
                claimed,
            });
        }
    }

    // 3 · The window, judged against the **bundle's signed instant** — the clock D43 already uses,
    // so a verifier needs none of its own.
    if s.at < cap.not_before || s.at > cap.not_after {
        return Err(Refusal::AdmissionOutsideItsWindow(did()));
    }

    // 3b · ⛔⛔ **And a code gate's window is the channel's, not the issuer's** (D32.1j). On this door
    // the issuer *is* the holder — whoever has the code signs their own capability — so `cap.notAfter`
    // is a number the redeemer picked and bounds nothing at all. What bounds it is the span the
    // **predecessor's signed policy** carries, derived from that epoch's own instant.
    if let Some(gate) = s.policy.gate.as_ref() {
        match gate.secrets.as_ref() {
            Some(secrets) => {
                if cap.not_after > secrets.not_after || s.at > secrets.not_after {
                    return Err(Refusal::AdmissionOutlivesItsGate(did()));
                }
            }
            // ⚠⚠ **A code gate with nothing published is one from before the rule**, and it is refused
            // rather than read leniently: nothing a later build does can make that code single-use,
            // and treating it as unbounded is the silent misreading this refusal exists to replace.
            None if gate.kind == GateKind::EpochCode && s.policy.join == Join::Gated => {
                return Err(Refusal::GatePredatesTheRotation);
            }
            None => {}
        }
    }

    // 4 · ⚡⚡ **Which channel, by both halves** (D10) — and against the **chain**, not against the
    // redemption beside it. What an rkey cannot carry is uniqueness: anybody may found a channel
    // under the `channelId` somebody else chose, so a capability for Alice's `chan` was a capability
    // for Mallory's `chan`, and `mayAdmit` in Mallory's channel was all it took to spend it there.
    if cap.founded_by != s.creator_did || cap.channel_id != s.channel_id {
        return Err(Refusal::AdmissionForADifferentChannel(did()));
    }

    // 6 · The issuer, which is **mandatory and never inferred**. ⓘ An optional issuer would mean
    // *if absent, assume the gate* — a verifier reading an authority off a missing field, which is
    // the shape of every downgrade in this protocol. It can be mandatory because a gate has an
    // issuer: the gate.
    match cap.mode {
        AdmitMode::Gate => {
            let gate_fp = s
                .policy
                .gate
                .as_ref()
                .map(|g| g.verify_key.as_str())
                .ok_or_else(|| Refusal::AdmissionIssuerNotAuthorised(did()))?;
            // ⓘ And a gate carries no identity record, because a gate **is** a key: the policy
            // states it and the predecessor's signature covers it, so naming a record to look it
            // up in would be a second, weaker statement of the same thing. ⚠ Required empty rather
            // than ignored — a field a verifier skips for one mode is a field a forger fills.
            if cap.issuer != gate_fp || !cap.issuer_signing_fp.is_empty() {
                return Err(Refusal::AdmissionIssuerNotAuthorised(did()));
            }
        }
        // ⚡⚡ **An invite names a member, and a member is not a key.** The issuer has to be **in the
        // predecessor's set** and the predecessor's `mayAdmit` has to permit them — the same
        // authority the *minter* is held to, because otherwise an invite is a way of admitting
        // somebody that routes around the grant on admitting somebody.
        AdmitMode::Invite => {
            let role = s
                .before
                .get(cap.issuer)
                .ok_or_else(|| Refusal::AdmissionIssuerNotAuthorised(did()))?;
            if !s.policy.may_admit.permits(cap.issuer, *role, s.creator_did)
                || cap.issuer_signing_fp.is_empty()
            {
                return Err(Refusal::AdmissionIssuerNotAuthorised(did()));
            }
            // ⚡⚡ **And then which of that member's keys**, so a verifier is never left choosing
            // between *the current key* — a rotation kills every invitation outstanding — and *any
            // key the DID ever held*, where a stolen retired one writes fresh invitations for ever.
            // ⓘ A **signing-key** fingerprint, not a record id: a device added or revoked mints a
            // new identity record under an unchanged key, and an invitation that died of that would
            // be answering an authority question with an inventory fact.
            //
            // ⚡⚡ **A set, since delegation.** The two readings this field exists to close are still
            // closed: it is not *the current key* (a rotation would kill outstanding invitations) and
            // not *any key the DID ever held* (a stolen retired key would write fresh ones for ever).
            // What it is now is *any key the account may act with **at this epoch's instant***, which
            // is a list the identity signed and a revoke removes from.
            let current = s
                .issuer_acting_fps
                .ok_or_else(|| Refusal::AdmissionIssuerIdentityUnresolved(did()))?;
            if !current.iter().any(|fp| fp == cap.issuer_signing_fp) {
                return Err(Refusal::AdmissionIssuerKeyIsNotCurrent {
                    did: did(),
                    named: cap.issuer_signing_fp.to_string(),
                });
            }
        }
    }
    Ok(())
}

/// Whether an epoch's own date is an instant a client can read back.
///
/// ⚡ One function called from both entry points rather than the comparison written twice — the
/// predecessor rule applies only to a transition and this one applies to *every* epoch, so genesis is
/// exactly where a second copy would have been forgotten.
fn dated_readably(epoch: &EpochView) -> Result<(), Refusal> {
    if !representable(epoch.created_at) {
        return Err(Refusal::MintedAtAnUnrepresentableInstant {
            claimed: epoch.created_at,
        });
    }
    Ok(())
}

/// Whether a channel's first epoch is one this chain may start from.
///
/// A channel's identifier is the rkey of a record in its creator's own repository, so *who the
/// creator is* is anchored in something no index can move. That is the whole of the genesis rule,
/// plus the one thing it implies and nothing checked: a creator who does not name themselves has
/// minted a channel they cannot mint the next epoch of.
///
/// ⓘ **Not checked: that the genesis epoch names no predecessor.** It would be the tighter rule and
/// it is deliberately absent — a client whose sweep cannot reach epoch 1 walks the chain from the
/// lowest epoch it *found*, and refusing that turns one unreachable repository into a channel
/// nobody can open. The gap is bounded: the record is still the creator's own.
pub fn verify_epoch_genesis(first: &EpochView, creator_did: &str) -> Result<(), Refusal> {
    dated_readably(first)?;
    // ⚡ The genesis policy has no predecessor to be authorised by and nothing to be compared with —
    // it is the creator's, anchored in the same rkey the channel is. The one question left is whether
    // this build implements the arithmetic it names. ⓘ Here that is the record's *own* version rather
    // than a predecessor's, and for the same reason: at genesis the policy governing the check and the
    // policy being checked are one policy.
    if !(RULES_VERSION_FLOOR..=RULES_VERSION_CEILING).contains(&first.policy.rules_version) {
        return Err(Refusal::RulesVersionUnsupported {
            floor: RULES_VERSION_FLOOR,
            ceiling: RULES_VERSION_CEILING,
            claimed: first.policy.rules_version,
        });
    }
    if first.created_by != creator_did {
        return Err(Refusal::GenesisNotByTheCreator);
    }
    // ⚡⚡ **An exhibit genesis never checks is one genesis may not carry.** A redemption names the
    // predecessor it is spent on, and genesis has no predecessor: there is no branch id to compare
    // against, no previous policy to say which door was open, and nobody was *added* — the founding
    // membership is the record's own first statement. ⇒ every obligation `check_admissions` enforces is
    // vacuous here, so a forged capability could ride in a valid founding record and be read by whoever
    // displays what a channel carries.
    //
    // ⚠⚠ **And this is the refusal, rather than digesting the list and moving on.** The header commits
    // to whatever is there, so a minter who recomputes `admissionsDigest` over their forgery signs a
    // bundle that verifies perfectly — a signature is a statement about *bytes*, never about whether
    // anything read them. The only thing that makes a document unforgeable is a rule that reads it, and
    // the honest rule at genesis is *there is nothing here to read*.
    if !first.admissions.is_empty() {
        return Err(Refusal::GenesisCarriesAdmissions);
    }
    let members = indexed(first.member_set)?;
    if !members.contains_key(creator_did) {
        return Err(Refusal::CreatorNotInGenesis);
    }
    // ⚡ The same coherence rule as every successor's, and it belongs here for the reason the version
    // check does: at genesis the policy governing the check *is* the policy being checked. ⓘ A channel
    // founded refusing its own founder is the one case this catches in practice, and it is a record
    // nobody should be able to start a chain from.
    exclusion::policy_and_membership_agree(
        first.policy,
        first.protocol_version,
        &members.keys().cloned().collect::<Vec<_>>(),
    )?;
    Ok(())
}

/// Whether an epoch's wrap list is exactly the members it names — every one of them once, and nobody
/// else at all.
///
/// ⚡⚡ **The signature does not answer this and cannot.** It covers the member-set hash and the
/// wrapped-keys digest, so a bundle wrapping a key for a stranger hashes and verifies perfectly well;
/// what makes it wrong is that the two lists disagree, and until now nothing compared them. A
/// passenger admitted this way reads everything sealed under the epoch while appearing in no roster,
/// because every roster in the system is drawn from the member set.
///
/// ⚡⚡ **And it is exhaustive now, which it could not be while a gate received a key.** This carried a
/// caveat — *a gate's wrap rides beside the bundle and is not a recipient here* — because under v4 one
/// legitimate wrap was addressed to no member and therefore looked exactly like the passenger this
/// refuses. Deleting the v4 gate deletes the exception: **every wrap an epoch carries is for a device
/// of a member it names, with no second list anywhere for the one that is not.**
pub fn verify_recipients(recipients: &[&str], members: &[MemberSetEntry]) -> Result<(), Refusal> {
    let named = indexed(members)?;
    let mut seen: BTreeMap<&str, ()> = BTreeMap::new();

    for did in recipients {
        if !named.contains_key(*did) {
            return Err(Refusal::RecipientNotNamed((*did).to_string()));
        }
        if seen.insert(*did, ()).is_some() {
            return Err(Refusal::DuplicateRecipient((*did).to_string()));
        }
    }
    for did in named.keys() {
        if !seen.contains_key(did.as_str()) {
            return Err(Refusal::MemberNotWrappedFor(did.clone()));
        }
    }
    Ok(())
}

/// A member set as a DID → role map, refusing a set that names anybody twice.
///
/// A duplicate is refused rather than collapsed: two entries for one DID carrying two roles is a set
/// with two answers, and picking one of them here would make the answer depend on iteration order.
fn indexed(entries: &[MemberSetEntry]) -> Result<BTreeMap<String, Role>, Refusal> {
    let mut map = BTreeMap::new();
    for entry in entries {
        if map.insert(entry.did.clone(), entry.role).is_some() {
            return Err(Refusal::DuplicateMember(entry.did.clone()));
        }
    }
    Ok(map)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::instant::MAX_INSTANT;
    use crate::policy::{Authority, Gate, GateKind, GateSecrets, SealedCode};
    use wisy_crypto::encoding::b64;

    /// The channel's creator in every test below, and the DID `Authority::Creator` names.
    const CREATOR: &str = "did:plc:aaa";

    fn entry(did: &str, role: Role) -> MemberSetEntry {
        MemberSetEntry {
            did: did.to_string(),
            role,
        }
    }

    /// Protocol 4's rules, which every test that is not about the policy runs under.
    fn open() -> Policy {
        Policy::unrestricted()
    }

    fn view<'a>(
        number: u64,
        previous: Option<&'a str>,
        created_by: &'a str,
        members: &'a [MemberSetEntry],
        policy: &'a Policy,
    ) -> EpochView<'a> {
        EpochView {
            // ⓘ Protocol 5, which is what a channel that excludes nobody stays on — so every test in
            // this module that is not about the version runs on the shape that was always there. A
            // test that means protocol 6 says so, and only the exclusion tests do.
            protocol_version: 5,
            channel_id: "chan",
            epoch_id: match number {
                1 => "chan_epoch_1",
                2 => "chan_epoch_2",
                3 => "chan_epoch_3",
                _ => "chan_epoch_n",
            },
            epoch_number: number,
            previous_epoch_id: previous,
            created_by,
            // Every epoch a millisecond after the one before it, so a test that cares about time says
            // so by overriding this and no other test has to think about it.
            created_at: 1_721_800_000_000 + number,
            member_set: members,
            // Distinct per height, so a test that cares which predecessor was used says so by
            // overriding `previous_member_set_hash` and no other test has to think about it.
            member_set_hash: match number {
                1 => "hash-of-1",
                2 => "hash-of-2",
                _ => "hash-of-n",
            },
            previous_member_set_hash: None,
            policy,
            admissions: &[],
        }
    }

    /// The predecessor's branch id in every test here. ⓘ A fixed string rather than a derived one:
    /// these tests are about the transition rules, and what a redemption must match is *the value the
    /// verifier computed*, whatever it happens to be.
    const PARENT: &str = "branch-of-the-predecessor";

    /// A transition under protocol 4's rules — the shape almost every test here wants.
    fn step(previous: &EpochView, next: &EpochView) -> Result<TransitionDelta, Refusal> {
        verify_epoch_transition(previous, next, CREATOR, PARENT, &resolved())
    }

    #[test]
    fn an_epoch_dated_before_the_one_it_follows_is_refused() {
        let policy = open();
        let members = [entry(CREATOR, Role::Operator)];
        let previous = view(1, None, CREATOR, &members, &policy);
        let mut next = view(2, Some("chan_epoch_1"), CREATOR, &members, &policy);
        // The positive control is the same pair untouched, which every other test here relies on.
        assert!(step(&previous, &next).is_ok());

        next.created_at = previous.created_at - 1;
        assert_eq!(
            step(&previous, &next),
            Err(Refusal::MintedBeforeItsPredecessor {
                predecessor: previous.created_at,
                claimed: previous.created_at - 1,
            })
        );

        // ⓘ Equal is fine: two epochs inside one millisecond is a clock's resolution, not a claim.
        next.created_at = previous.created_at;
        assert!(step(&previous, &next).is_ok());
    }

    #[test]
    fn an_epoch_is_dated_at_an_instant_this_protocol_can_carry() {
        // ⛔⛔ **The same objection as a capability's window, on the field a clock actually writes.** An
        // epoch's `createdAt` is signed, is the instant every device-liveness verdict is relative to,
        // and crosses to a client as a **number** — so past 2⁵³ the bundle comes back dated differently
        // than it was signed, and every recipient's liveness is judged at an instant nobody chose.
        //
        // ⚠ The chain rule below bounds it *downwards* against the predecessor and nothing bounded it
        // upwards. At genesis nothing bounded it at all.
        let policy = open();
        let members = [entry(CREATOR, Role::Operator)];
        let previous = view(1, None, CREATOR, &members, &policy);
        let mut next = view(2, Some("chan_epoch_1"), CREATOR, &members, &policy);

        // ⚡ The positive control is the bound itself, so what is refused below is being **past** it.
        next.created_at = MAX_INSTANT;
        assert!(step(&previous, &next).is_ok());

        for claimed in [MAX_INSTANT + 1, u64::MAX] {
            next.created_at = claimed;
            assert_eq!(
                step(&previous, &next),
                Err(Refusal::MintedAtAnUnrepresentableInstant { claimed })
            );
        }

        // ⚡⚡ And at genesis, which is where it matters most: a founding record has no predecessor, so
        // the downward rule has nothing to compare against and this is the *only* thing said about its
        // date.
        let mut first = view(1, None, CREATOR, &members, &policy);
        assert!(verify_epoch_genesis(&first, CREATOR).is_ok());
        first.created_at = u64::MAX;
        assert_eq!(
            verify_epoch_genesis(&first, CREATOR),
            Err(Refusal::MintedAtAnUnrepresentableInstant { claimed: u64::MAX })
        );
    }

    #[test]
    fn an_epoch_names_the_member_set_it_was_built_on() {
        // ⚡⚡ The contested-height case. Both rivals at height 1 carry epoch id `chan_epoch_1`, so
        // without this the rule compares against whichever one the caller happened to hold.
        let policy = open();
        let members = [entry(CREATOR, Role::Operator)];
        let previous = view(1, None, CREATOR, &members, &policy);
        let mut next = view(2, Some("chan_epoch_1"), CREATOR, &members, &policy);

        next.previous_member_set_hash = Some("hash-of-1");
        assert!(step(&previous, &next).is_ok());

        next.previous_member_set_hash = Some("hash-of-the-other-fork");
        assert_eq!(
            step(&previous, &next),
            Err(Refusal::BuiltOnADifferentPredecessor {
                cited: "hash-of-the-other-fork".into(),
                held: "hash-of-1".into(),
            })
        );

        // ⓘ Stating nothing is protocol 4, and is accepted here. What makes it unproducible in
        // protocol 5 is the record type, not this rule.
        next.previous_member_set_hash = None;
        assert!(step(&previous, &next).is_ok());
    }

    #[test]
    fn arithmetic_this_build_does_not_have_is_refused_rather_than_approximated() {
        // ⚡⚡ The version checked is the **predecessor's**, because that is the policy being applied.
        let members = [entry(CREATOR, Role::Operator)];
        let policy = open();
        let previous = view(1, None, CREATOR, &members, &policy);

        // Both ends of the range refuse. ⓘ Below and above are the same statement — *this build does
        // not implement the arithmetic this channel is judged by* — which is why one refusal names
        // both ends rather than a floor pretending to be the only edge.
        for out_of_range in [RULES_VERSION_FLOOR - 1, RULES_VERSION_CEILING + 1] {
            let mut unknown = open();
            unknown.rules_version = out_of_range;
            let stranded = view(1, None, CREATOR, &members, &unknown);
            assert_eq!(
                step(
                    &stranded,
                    &view(2, Some("chan_epoch_1"), CREATOR, &members, &unknown)
                ),
                Err(Refusal::RulesVersionUnsupported {
                    floor: RULES_VERSION_FLOOR,
                    ceiling: RULES_VERSION_CEILING,
                    claimed: out_of_range,
                })
            );
        }

        // ⚡ A channel *announcing* a version this build does not have is accepted at the height that
        // announces it: that height was governed by rules this build does implement, and refusing it
        // would be refusing an epoch for what the next one says. The stop happens one height later,
        // which is the case above.
        let mut ahead = open();
        ahead.rules_version = RULES_VERSION_CEILING + 1;
        assert!(step(
            &previous,
            &view(2, Some("chan_epoch_1"), CREATOR, &members, &ahead)
        )
        .is_ok());

        // Backwards is a downgrade of checks this verifier *has*, so it is refused before the range
        // is consulted about the successor at all.
        let mut back = open();
        back.rules_version = RULES_VERSION_FLOOR - 1;
        assert_eq!(
            step(
                &previous,
                &view(2, Some("chan_epoch_1"), CREATOR, &members, &back)
            ),
            Err(Refusal::RulesVersionWentBackwards {
                previous: RULES_VERSION_FLOOR,
                claimed: RULES_VERSION_FLOOR - 1,
            })
        );
    }

    #[test]
    fn minting_a_channel_is_not_governing_it() {
        // ⚠⚠ `mayMint: any-member` is what keeps a channel alive without its creator, and under one
        // authority it also hands every member the constitution: Bob mints an ordinary rotation that
        // changes no members and writes `mayMint: creator` with an unreachable `rulesVersion`. No key
        // leaks and the chain is over — the graveyard self-admission exists to prevent.
        let members = [
            entry(CREATOR, Role::Operator),
            entry("did:plc:bbb", Role::Member),
        ];
        let policy = open();
        let previous = view(1, None, CREATOR, &members, &policy);

        // The positive control: Bob may still mint, exactly as `mayMint` says.
        assert!(step(
            &previous,
            &view(2, Some("chan_epoch_1"), "did:plc:bbb", &members, &policy)
        )
        .is_ok());

        let mut kill = open();
        kill.may_mint = Authority::Creator;
        kill.rules_version = u16::MAX;
        assert_eq!(
            step(
                &previous,
                &view(2, Some("chan_epoch_1"), "did:plc:bbb", &members, &kill)
            ),
            Err(Refusal::NotPermittedToChangeTheRules("did:plc:bbb".into()))
        );
        // ⓘ And the creator may, because `mayChangePolicy` defaults to naming them. Whether that is
        // wise is theirs; whether it is authorised is this rule's.
        assert!(step(
            &previous,
            &view(2, Some("chan_epoch_1"), CREATOR, &members, &kill)
        )
        .is_ok());
    }

    #[test]
    fn a_delegated_governance_takes_effect_from_the_next_height() {
        // ⚡ `mayChangePolicy` governs **itself**, and does it without recursing because the value
        // consulted is the predecessor's. So a delegation is authorised by whoever held the authority
        // *before* it — exactly the rule the policy as a whole already follows.
        let members = [
            entry(CREATOR, Role::Operator),
            entry("did:plc:bbb", Role::Member),
        ];

        // Bob cannot hand himself the rules.
        let mut grab = open();
        grab.may_change_policy = Authority::AnyMember;
        assert_eq!(
            step(
                &view(1, None, CREATOR, &members, &open()),
                &view(2, Some("chan_epoch_1"), "did:plc:bbb", &members, &grab)
            ),
            Err(Refusal::NotPermittedToChangeTheRules("did:plc:bbb".into()))
        );

        // The creator delegates; from the height *after* it, Bob governs.
        let delegated = view(1, None, CREATOR, &members, &grab);
        let mut opened_up = grab.clone();
        opened_up.join = Join::Closed;
        assert!(step(
            &delegated,
            &view(2, Some("chan_epoch_1"), "did:plc:bbb", &members, &opened_up)
        )
        .is_ok());
    }

    #[test]
    fn a_channel_outlives_its_creator() {
        // ⚡⚡ The point of the split, stated as the behaviour it buys. With the creator gone, members
        // keep minting under `mayMint`, a newcomer still carries their own admission through the
        // channel's open door, and the only thing that stops is the rules moving.
        let policy = open();
        let members = [entry("did:plc:bbb", Role::Member)];
        let with_newcomer = [
            entry("did:plc:bbb", Role::Member),
            entry("did:plc:zzz", Role::Member),
        ];
        // ⓘ The creator is not in this member set at all — they are gone, not merely quiet.
        let previous = view(1, None, "did:plc:bbb", &members, &policy);

        assert!(step(
            &previous,
            &view(2, Some("chan_epoch_1"), "did:plc:bbb", &members, &policy)
        )
        .is_ok());
        assert!(step(
            &previous,
            &view(
                2,
                Some("chan_epoch_1"),
                "did:plc:zzz",
                &with_newcomer,
                &policy
            )
        )
        .is_ok());

        // And the rules are frozen, which is the price and is the creator's own earlier choice.
        let mut changed = policy.clone();
        changed.join = Join::Closed;
        assert_eq!(
            step(
                &previous,
                &view(2, Some("chan_epoch_1"), "did:plc:bbb", &members, &changed)
            ),
            Err(Refusal::NotPermittedToChangeTheRules("did:plc:bbb".into()))
        );
    }

    #[test]
    fn a_newcomer_arrives_under_the_rules_that_admitted_them() {
        // ⚡ For somebody the previous set does not name, no authority in the policy has a value —
        // the same sentence that makes the proof their mint authority. So they change none of it.
        let allowed = open();
        let before = [entry(CREATOR, Role::Operator)];
        let with_them = [
            entry(CREATOR, Role::Operator),
            entry("did:plc:zzz", Role::Member),
        ];
        let previous = view(1, None, CREATOR, &before, &allowed);

        // ⓘ And the field changed here is one *outside* the admission group — a member could have
        // changed it freely. Whole-policy equality is the point: the stranger is refused by the fact
        // that they are a stranger, not by which dial they touched.
        let mut rewritten = allowed.clone();
        rewritten.may_mint = Authority::Operators;
        assert_eq!(
            step(
                &previous,
                &view(
                    2,
                    Some("chan_epoch_1"),
                    "did:plc:zzz",
                    &with_them,
                    &rewritten
                )
            ),
            Err(Refusal::NotPermittedToChangeTheRules("did:plc:zzz".into()))
        );
    }

    #[test]
    fn a_narrowed_minter_set_is_enforced_against_the_previous_policy() {
        let mut narrow = open();
        narrow.may_mint = Authority::Operators;
        let before = [
            entry(CREATOR, Role::Operator),
            entry("did:plc:bbb", Role::Member),
        ];
        let previous = view(1, None, CREATOR, &before, &narrow);

        // The operator may.
        assert!(step(
            &previous,
            &view(2, Some("chan_epoch_1"), CREATOR, &before, &narrow)
        )
        .is_ok());

        // The ordinary member may not — and note the refusal comes from `previous.policy`, so a
        // bundle cannot widen its own authority on the way in.
        let mut wide_on_the_way_in = open();
        wide_on_the_way_in.may_mint = Authority::AnyMember;
        assert_eq!(
            step(
                &previous,
                &view(
                    2,
                    Some("chan_epoch_1"),
                    "did:plc:bbb",
                    &before,
                    &wide_on_the_way_in
                )
            ),
            Err(Refusal::NotPermittedToMint("did:plc:bbb".into()))
        );
    }

    #[test]
    fn admitting_is_a_separate_grant_from_minting() {
        let mut policy = open();
        policy.may_admit = Authority::Creator;
        let before = [
            entry(CREATOR, Role::Operator),
            entry("did:plc:bbb", Role::Member),
        ];
        let with_newcomer = [
            entry(CREATOR, Role::Operator),
            entry("did:plc:bbb", Role::Member),
            entry("did:plc:ccc", Role::Member),
        ];
        let previous = view(1, None, CREATOR, &before, &policy);

        // ⓘ The positive control is the same minter changing nothing: `mayAdmit` is only consulted
        // when somebody arrives, so an ordinary rotation by an ordinary member still passes.
        assert!(step(
            &previous,
            &view(2, Some("chan_epoch_1"), "did:plc:bbb", &before, &policy)
        )
        .is_ok());

        assert_eq!(
            step(
                &previous,
                &view(
                    2,
                    Some("chan_epoch_1"),
                    "did:plc:bbb",
                    &with_newcomer,
                    &policy
                )
            ),
            Err(Refusal::NotPermittedToAdmit("did:plc:bbb".into()))
        );
        // The creator may.
        assert!(step(
            &previous,
            &view(2, Some("chan_epoch_1"), CREATOR, &with_newcomer, &policy)
        )
        .is_ok());
    }

    #[test]
    fn a_closed_channel_refuses_an_arrival_and_nothing_else() {
        let mut closed = open();
        closed.join = Join::Closed;
        let before = [
            entry(CREATOR, Role::Operator),
            entry("did:plc:bbb", Role::Member),
        ];
        let after = [entry(CREATOR, Role::Operator)];
        let with_newcomer = [
            entry(CREATOR, Role::Operator),
            entry("did:plc:bbb", Role::Member),
            entry("did:plc:ccc", Role::Member),
        ];
        let previous = view(1, None, CREATOR, &before, &closed);

        // A departure and a plain rotation are untouched — `closed` is about arrivals.
        assert!(step(
            &previous,
            &view(2, Some("chan_epoch_1"), CREATOR, &after, &closed)
        )
        .is_ok());
        assert_eq!(
            step(
                &previous,
                &view(2, Some("chan_epoch_1"), CREATOR, &with_newcomer, &closed)
            ),
            Err(Refusal::ChannelIsClosed)
        );
    }

    #[test]
    fn a_newcomer_carries_their_own_admission_through_whichever_door_the_channel_opened() {
        // ⚡⚡ **`selfAdmit` is gone and this test is what it becomes.** It used to be its own switch,
        // and `join: open` with `selfAdmit: false` was **`invite` with the signature left off** — the
        // absence of a proof promoted to a policy value, and the reason a bypass existed at all. ⇒ one
        // question, asked of the door: `open` needs nothing, `gated`/`invite` need the proof, `closed`
        // refuses. ⓘ A channel that wants a signature from its newcomers now says `invite`, which is
        // the sentence it always meant.
        let before = [entry(CREATOR, Role::Operator)];
        let with_them = [
            entry(CREATOR, Role::Operator),
            entry("did:plc:zzz", Role::Member),
        ];

        let policy = open();
        let delta = step(
            &view(1, None, CREATOR, &before, &policy),
            &view(2, Some("chan_epoch_1"), "did:plc:zzz", &with_them, &policy),
        )
        .unwrap();
        assert_eq!(delta.added, vec!["did:plc:zzz".to_string()]);

        // ⛔ And through a door that asks for one, the same mint with no proof is refused — which is
        // the whole of what `selfAdmit: false` was reaching for, said where it is checkable.
        let mut invite = open();
        invite.join = Join::Invite;
        assert_eq!(
            step(
                &view(1, None, CREATOR, &before, &invite),
                &view(2, Some("chan_epoch_1"), "did:plc:zzz", &with_them, &invite)
            ),
            Err(Refusal::AdmissionProofMissing("did:plc:zzz".into()))
        );
    }

    #[test]
    fn a_self_admission_admits_exactly_its_own_minter() {
        // ⚠⚠ The three ways a stranger's mint stops being an admission of themselves.
        let allowed = open();
        let before = [
            entry(CREATOR, Role::Operator),
            entry("did:plc:bbb", Role::Member),
        ];
        let previous = view(1, None, CREATOR, &before, &allowed);

        // Bringing a friend.
        let with_friends = [
            entry(CREATOR, Role::Operator),
            entry("did:plc:bbb", Role::Member),
            entry("did:plc:zzz", Role::Member),
            entry("did:plc:yyy", Role::Member),
        ];
        assert_eq!(
            step(
                &previous,
                &view(
                    2,
                    Some("chan_epoch_1"),
                    "did:plc:zzz",
                    &with_friends,
                    &allowed
                )
            ),
            Err(Refusal::SelfAdmissionIsNotJustThemselves(
                "did:plc:zzz".into()
            ))
        );

        // Joining and kicking somebody in the same epoch. ⚡ A member's removal is reported and not
        // judged because a verifier cannot tell a departure from an outage — a stranger has no
        // standing to report either one.
        let joined_and_kicked = [
            entry(CREATOR, Role::Operator),
            entry("did:plc:zzz", Role::Member),
        ];
        assert_eq!(
            step(
                &previous,
                &view(
                    2,
                    Some("chan_epoch_1"),
                    "did:plc:zzz",
                    &joined_and_kicked,
                    &allowed
                )
            ),
            Err(Refusal::SelfAdmissionIsNotJustThemselves(
                "did:plc:zzz".into()
            ))
        );

        // Minting without joining at all — a stranger rotating somebody else's channel.
        assert_eq!(
            step(
                &previous,
                &view(2, Some("chan_epoch_1"), "did:plc:zzz", &before, &allowed)
            ),
            Err(Refusal::SelfAdmissionIsNotJustThemselves(
                "did:plc:zzz".into()
            ))
        );
    }

    #[test]
    fn a_closed_channel_refuses_a_self_admission_too() {
        let mut closed = open();
        closed.join = Join::Closed;
        let before = [entry(CREATOR, Role::Operator)];
        let with_them = [
            entry(CREATOR, Role::Operator),
            entry("did:plc:zzz", Role::Member),
        ];
        assert_eq!(
            step(
                &view(1, None, CREATOR, &before, &closed),
                &view(2, Some("chan_epoch_1"), "did:plc:zzz", &with_them, &closed)
            ),
            Err(Refusal::ChannelIsClosed)
        );
    }

    #[test]
    fn a_member_may_not_add_a_stranger_to_a_gated_channel_with_no_proof() {
        // ⛔ **Attack test, phase 5.2 · the bypass — and it passes today.** This is the test the one
        // directly above asserts the *inverse* of. `a_gate_is_carried_and_never_consulted` is not a
        // description of a limitation, it is [[D32]] being contradicted by a green test: D32 was
        // settled 2026-08-04 and never built, and what shipped instead was a paragraph in `policy.rs`
        // explaining why the check that was ruled for is impossible.
        //
        // ⚡⚡ **A gate is not a shortcut for delivering a key. It is an admission authority** (D32.1a).
        // Under that reading the chain can see everything it needs to: the newcomer must show a
        // capability signed by the gate's key, and the gate's verify key is inside the predecessor's
        // *signed* policy. ⇒ a member with `mayAdmit` adding a stranger to a `gated` channel with no
        // proof is `gated` meaning nothing at all.
        let mut gated = open();
        gated.join = Join::Gated;
        gated.gate = Some(Gate {
            kind: GateKind::Question,
            verify_key: gate_key(),
            secrets: None,
        });
        let before = [entry(CREATOR, Role::Operator)];
        let after = [
            entry(CREATOR, Role::Operator),
            entry("did:plc:ccc", Role::Member),
        ];
        assert_eq!(
            step(
                &view(1, None, CREATOR, &before, &gated),
                &view(2, Some("chan_epoch_1"), CREATOR, &after, &gated)
            ),
            Err(Refusal::AdmissionProofMissing("did:plc:ccc".into()))
        );

        // ⚡ The positive control, and it is the whole reason the refusal above has to be about the
        // *proof* rather than about the mode: an ordinary rotation that adds nobody is untouched by
        // the door being locked.
        assert!(step(
            &view(1, None, CREATOR, &before, &gated),
            &view(2, Some("chan_epoch_1"), CREATOR, &before, &gated)
        )
        .is_ok());
    }

    /// A signature these tests never look at. ⓘ [`check_admissions`] deliberately verifies no
    /// signatures — it establishes that a proof exists, says what it must say and is spent here — so
    /// every test in this module is about the **documents**, and a real signature would be decoration.
    const UNREAD: [u8; 64] = [0u8; 64];

    /// A gate verify key derived from a seed, the way an honest gate's is.
    ///
    /// ⚠⚠ **It cannot be an arbitrary 32 bytes, and the correction is the point of the rule.** This
    /// was `[7u8; 32]` — the right length, and a value that decompresses to no Ed25519 point at all.
    /// Now that the policy is *parsed* rather than measured, a fixture like that would make every
    /// gated test in this module refuse for the wrong reason. ⓘ No signature of the gate's is checked
    /// here; what the tests need is a key a verifier accepts as one.
    fn gate_key() -> String {
        b64(&sign::Ed25519KeyPair::from_seed(&[7u8; sign::KEY_LEN]).public_bytes())
    }

    /// The fingerprint of the signing key Bob's identity currently publishes.
    const BOBS_KEY: &str = "fp-of-bobs-signing-key";

    /// The fingerprint of a device key of Bob's — a key he may act with and did not derive from his
    /// DNA. ⓘ Named separately from [`BOBS_KEY`] so a test can tell *which* of his keys signed.
    const BOBS_LAPTOP: &str = "fp-of-a-device-key-of-bobs";

    /// What the reader resolved: every key Bob may act with, and nobody else's.
    fn resolved() -> BTreeMap<&'static str, Vec<String>> {
        BTreeMap::from([(
            "did:plc:bbb",
            vec![BOBS_KEY.to_string(), BOBS_LAPTOP.to_string()],
        )])
    }

    /// The same reader, before Bob had a second device — the shape every rule met until delegation.
    fn resolved_identity_only() -> BTreeMap<&'static str, Vec<String>> {
        BTreeMap::from([("did:plc:bbb", vec![BOBS_KEY.to_string()])])
    }

    /// An invite capability naming its channel by **both halves**.
    fn invite_cap(founded_by: &'static str, joiner: &'static str) -> AdmitCapability<'static> {
        AdmitCapability {
            v: 1,
            founded_by,
            channel_id: "chan",
            joiner_did: joiner,
            mode: AdmitMode::Invite,
            issuer: "did:plc:bbb",
            issuer_signing_fp: BOBS_KEY,
            rules_version: RULES_VERSION_FLOOR,
            not_before: 0,
            not_after: FAR_FUTURE,
            authority_version: None,
        }
    }

    /// An instant far past anything these tests mint at, and one this protocol carries.
    ///
    /// ⚠⚠ **This was `u64::MAX`, in every capability the suite built.** *Never expires* written the
    /// obvious way — and a document that cannot be serialised to a browser at all, so the whole fixture
    /// was a shape no client could have produced. ⓘ The year 2100, which is what a window meant to be
    /// short looks like when a test wants it not to matter.
    const FAR_FUTURE: u64 = 4_102_444_800_000;

    /// The redemption that spends `cap` at height 2 of the chain `view` builds.
    fn spend_at_two<'a>(cap: &AdmitCapability<'a>, cap_id: &'a str) -> Redemption<'a> {
        Redemption {
            v: 1,
            founded_by: cap.founded_by,
            channel_id: cap.channel_id,
            joiner_did: cap.joiner_did,
            capability_id: cap_id,
            previous_branch_id: PARENT,
            epoch_number: 2,
            next_member_set_hash: "hash-of-2",
            authority_version: None,
        }
    }

    /// The predecessor, the successor and the transition an admission test runs against: the creator
    /// and Bob, then the two of them plus `did:plc:zzz`, minted by Bob who holds `mayAdmit`.
    fn admitting(policy: &Policy, admissions: &[Admission]) -> Result<TransitionDelta, Refusal> {
        admitting_as("did:plc:bbb", policy, admissions, &resolved())
    }

    /// The same transition minted by somebody named, and judged against a stated set of resolved
    /// issuer keys. ⓘ Both are parameters because the two questions *may this minter admit* and *may
    /// this issuer invite* have to be separable, or a test of the second keeps failing on the first.
    fn admitting_as(
        minter: &str,
        policy: &Policy,
        admissions: &[Admission],
        issuer_acting_fps: &BTreeMap<&str, Vec<String>>,
    ) -> Result<TransitionDelta, Refusal> {
        let before = [
            entry(CREATOR, Role::Operator),
            entry("did:plc:bbb", Role::Member),
        ];
        let after = [
            entry(CREATOR, Role::Operator),
            entry("did:plc:bbb", Role::Member),
            entry("did:plc:zzz", Role::Member),
        ];
        // ⓘ The policy is carried forward unchanged, which is lawful for every fixture here: they are
        // all at rules version 1, where a gate does not rotate. D32.1j's rule is asserted directly in
        // `a_code_gate_is_redrawn_at_every_height` against a version-2 policy — a helper that computed
        // the rule under test would otherwise be the only thing checking it.
        let carried = redrawn(policy, 1_721_800_000_002);
        let mut next = view(2, Some("chan_epoch_1"), minter, &after, &carried);
        next.admissions = admissions;
        verify_epoch_transition(
            &view(1, None, CREATOR, &before, policy),
            &next,
            CREATOR,
            PARENT,
            issuer_acting_fps,
        )
    }

    /// An invite capability from Bob for `did:plc:zzz`, in the creator's channel.
    fn bobs_invite() -> AdmitCapability<'static> {
        invite_cap(CREATOR, "did:plc:zzz")
    }

    #[test]
    fn a_capability_from_another_founders_channel_is_not_a_proof_here() {
        // ⛔ **Attack test, P0 · one rkey, two founders.** A channel's identity is **both halves**
        // (D10), and this check only ever compared the *channel* half against the record and the
        // *founder* half against itself. ⇒ two documents agreeing with each other, about a channel
        // neither of them is being redeemed in.
        //
        // ⚠⚠ **A different `channelId` would not have tested this.** An rkey is chosen by whoever
        // creates the channel, so Mallory picks Alice's — that is the whole attack, and a test that
        // varies the half nobody controls asserts nothing.
        let mut invite = open();
        invite.join = Join::Invite;
        // ⓘ Bob is a member of both channels, so the issuer is authorised in each and the only thing
        // left between the capability and acceptance is the founder.
        let before = [
            entry("did:plc:mallory", Role::Operator),
            entry("did:plc:bbb", Role::Member),
        ];
        let after = [
            entry("did:plc:mallory", Role::Operator),
            entry("did:plc:bbb", Role::Member),
            entry("did:plc:zzz", Role::Member),
        ];

        let cap = invite_cap("did:plc:alice", "did:plc:zzz");
        let cap_id = capability_id(&cap);
        let redemption = spend_at_two(&cap, &cap_id);
        let admissions = [Admission {
            capability: cap,
            capability_signature: &UNREAD,
            redemption,
            redemption_signature: &UNREAD,
        }];
        let mut next = view(2, Some("chan_epoch_1"), "did:plc:bbb", &after, &invite);
        next.admissions = &admissions;

        assert_eq!(
            verify_epoch_transition(
                &view(1, None, "did:plc:mallory", &before, &invite),
                &next,
                "did:plc:mallory",
                PARENT,
                &resolved(),
            ),
            Err(Refusal::AdmissionForADifferentChannel("did:plc:zzz".into()))
        );

        // ⚡ The positive control, and it is the same bytes: in the channel the capability was written
        // for, it is exactly a proof. What refuses it above is the founder and nothing else.
        let alices = [
            entry("did:plc:alice", Role::Operator),
            entry("did:plc:bbb", Role::Member),
        ];
        let alices_after = [
            entry("did:plc:alice", Role::Operator),
            entry("did:plc:bbb", Role::Member),
            entry("did:plc:zzz", Role::Member),
        ];
        let cap = invite_cap("did:plc:alice", "did:plc:zzz");
        let cap_id = capability_id(&cap);
        let redemption = spend_at_two(&cap, &cap_id);
        let admissions = [Admission {
            capability: cap,
            capability_signature: &UNREAD,
            redemption,
            redemption_signature: &UNREAD,
        }];
        let mut next = view(
            2,
            Some("chan_epoch_1"),
            "did:plc:bbb",
            &alices_after,
            &invite,
        );
        next.admissions = &admissions;
        assert!(verify_epoch_transition(
            &view(1, None, "did:plc:alice", &alices, &invite),
            &next,
            "did:plc:alice",
            PARENT,
            &resolved(),
        )
        .is_ok());
    }

    #[test]
    fn an_invite_names_an_authorised_issuer_and_the_key_that_signed_it() {
        // ⚡⚡ **An invite names a member, and a member is not a key.** Both are checked here, and the
        // second is the one with two wrong answers behind it: *the issuer's current key* kills every
        // invitation outstanding the moment somebody rotates, and *any key the DID ever held* lets a
        // stolen retired key issue fresh invitations for as long as the window is open. ⇒ the
        // capability says **which signing key**, and a verifier is never choosing.
        let mut invite = open();
        invite.join = Join::Invite;

        // The positive control: an authorised issuer, naming the key.
        let cap = bobs_invite();
        let cap_id = capability_id(&cap);
        let redemption = spend_at_two(&cap, &cap_id);
        assert!(admitting(
            &invite,
            &[Admission {
                capability: cap,
                capability_signature: &UNREAD,
                redemption,
                redemption_signature: &UNREAD,
            }]
        )
        .is_ok());

        // ⛔ An issuer the predecessor's set does not name at all.
        let cap = AdmitCapability {
            issuer: "did:plc:nobody",
            ..bobs_invite()
        };
        let cap_id = capability_id(&cap);
        let redemption = spend_at_two(&cap, &cap_id);
        assert_eq!(
            admitting(
                &invite,
                &[Admission {
                    capability: cap,
                    capability_signature: &UNREAD,
                    redemption,
                    redemption_signature: &UNREAD,
                }]
            ),
            Err(Refusal::AdmissionIssuerNotAuthorised("did:plc:zzz".into()))
        );

        // ⛔ And an issuer the set **does** name whom `mayAdmit` does not permit — the case that
        // matters, because without it an invite is a way of admitting somebody that routes around the
        // grant on admitting somebody.
        //
        // ⚠⚠ **Minted by the creator, and that is the whole design of this case.** Under `mayAdmit:
        // creator` Bob cannot mint an admission either, so a version of this test that let him mint was
        // answered by `NotPermittedToAdmit` before the issuer was ever read — and an `A | B` assertion
        // over the two would still pass with the issuer check deleted outright. ⇒ the minter is
        // authorised and the issuer is not, so exactly one rule can speak.
        let mut only_the_creator_admits = invite.clone();
        only_the_creator_admits.may_admit = Authority::Creator;
        let cap = bobs_invite();
        let cap_id = capability_id(&cap);
        let redemption = spend_at_two(&cap, &cap_id);
        assert_eq!(
            admitting_as(
                CREATOR,
                &only_the_creator_admits,
                &[Admission {
                    capability: cap,
                    capability_signature: &UNREAD,
                    redemption,
                    redemption_signature: &UNREAD,
                }],
                &resolved(),
            ),
            Err(Refusal::AdmissionIssuerNotAuthorised("did:plc:zzz".into()))
        );

        // ⛔ And an invite that will not say which key signed it — the shape that leaves the choice to
        // the verifier, which is the whole point of the field.
        let cap = AdmitCapability {
            issuer_signing_fp: "",
            ..bobs_invite()
        };
        let cap_id = capability_id(&cap);
        let redemption = spend_at_two(&cap, &cap_id);
        assert_eq!(
            admitting(
                &invite,
                &[Admission {
                    capability: cap,
                    capability_signature: &UNREAD,
                    redemption,
                    redemption_signature: &UNREAD,
                }]
            ),
            Err(Refusal::AdmissionIssuerNotAuthorised("did:plc:zzz".into()))
        );
    }

    /// The invite, its redemption and the transition they are spent on, judged against `resolved`.
    fn spend(
        cap: AdmitCapability,
        policy: &Policy,
        resolved: &BTreeMap<&str, Vec<String>>,
    ) -> Result<TransitionDelta, Refusal> {
        let cap_id = capability_id(&cap);
        let redemption = spend_at_two(&cap, &cap_id);
        admitting_as(
            "did:plc:bbb",
            policy,
            &[Admission {
                capability: cap,
                capability_signature: &UNREAD,
                redemption,
                redemption_signature: &UNREAD,
            }],
            resolved,
        )
    }

    #[test]
    fn adding_a_device_leaves_an_outstanding_invitation_alone() {
        // ⚡⚡ **The over-binding this field was corrected for.** The first draft named the issuer's key
        // by their `identityRecordId`, which is a hash of the whole identity record — device list and
        // `identitySeq` included. An issuer who adds a phone therefore publishes a **new record id
        // under an unchanged signing key**, and every invitation they had outstanding would have
        // stopped verifying: an authority question answered with an inventory fact, and the exact
        // opposite of the rule written one commit earlier.
        //
        // ⓘ That the record id really does move on a device change is asserted where the two values
        // exist side by side — `capability::tests::adding_a_device_does_not_touch_an_outstanding_
        // invitation`. What this one asserts is the consequence: nothing here can see the change at
        // all, because the fingerprint is over the key.
        let mut invite = open();
        invite.join = Join::Invite;
        assert!(spend(bobs_invite(), &invite, &resolved()).is_ok());
    }

    #[test]
    fn a_device_of_the_issuers_may_write_an_invitation_until_it_is_revoked() {
        // ⚡⚡ **Delegated admission, and the refusal beside it is what makes it mean anything.** The
        // same capability, signed by a device key of Bob's, is a proof while the reader finds that key
        // among the ones he may act with — and is refused the moment it is not there, which is exactly
        // what a revoke leaves behind.
        let mut invite = open();
        invite.join = Join::Invite;
        let from_the_laptop = || AdmitCapability {
            issuer_signing_fp: BOBS_LAPTOP,
            ..bobs_invite()
        };

        assert!(spend(from_the_laptop(), &invite, &resolved()).is_ok());
        assert_eq!(
            spend(from_the_laptop(), &invite, &resolved_identity_only()),
            Err(Refusal::AdmissionIssuerKeyIsNotCurrent {
                did: "did:plc:zzz".into(),
                named: BOBS_LAPTOP.into(),
            })
        );
    }

    #[test]
    fn an_identity_rotation_ends_an_outstanding_invitation() {
        // ⛔ **Attack test · the retired key, from both directions.** A capability naming a key the
        // issuer no longer publishes is refused whether it was written **before** the rotation and left
        // outstanding, or written **after** it by whoever kept the retired key — and this layer cannot
        // tell those apart, which is right: *when* a dead key signed something is a fact nothing here
        // can establish, and neither document is redeemable either way.
        //
        // ⚡ The cost is stated rather than hidden: outstanding invitations are **reissued** after a
        // rotation. The alternative is accepting any key the DID ever held, which is a stolen retired
        // key writing fresh invitations for as long as a window stays open.
        let mut invite = open();
        invite.join = Join::Invite;
        let rotated = BTreeMap::from([(
            "did:plc:bbb",
            vec!["fp-of-bobs-new-signing-key".to_string()],
        )]);

        // Written before the rotation, under the key that was current then.
        assert_eq!(
            spend(bobs_invite(), &invite, &rotated),
            Err(Refusal::AdmissionIssuerKeyIsNotCurrent {
                did: "did:plc:zzz".into(),
                named: BOBS_KEY.into(),
            })
        );

        // ⚡ The positive control, and it is the same bytes: under the key Bob actually publishes, this
        // capability is a proof. What refuses it above is the rotation and nothing else.
        assert!(spend(bobs_invite(), &invite, &resolved()).is_ok());

        // ⛔ And a capability minted *after* the rotation with the retired key — the forgery the
        // "any key ever held" reading would have accepted for ever.
        assert_eq!(
            spend(
                AdmitCapability {
                    issuer_signing_fp: "fp-of-a-key-bob-retired-years-ago",
                    ..bobs_invite()
                },
                &invite,
                &resolved()
            ),
            Err(Refusal::AdmissionIssuerKeyIsNotCurrent {
                did: "did:plc:zzz".into(),
                named: "fp-of-a-key-bob-retired-years-ago".into(),
            })
        );
    }

    #[test]
    fn an_issuer_this_transition_removes_never_authorised_it() {
        // ⛔ **Attack test · the inviter thrown out by the record their invitation is spent on.** The
        // issuer is checked against the **predecessor's** set, which is correct — `mayAdmit` is a
        // predicate over that set — and correct was not sufficient: one mint could remove Bob and
        // admit Bob's invitee in the same record, so the authority the acceptance rests on is gone by
        // the time the epoch it produced exists.
        //
        // ⚠⚠ **And the reader here resolved Bob's key**, on purpose. In the engine it would not have:
        // identities are resolved for the members an epoch *names*, so a removed issuer has no entry
        // and the answer comes back `AdmissionIssuerIdentityUnresolved` — a refusal that is right
        // about the outcome and wrong about the reason, and one relocation of that fetch away from
        // being an acceptance. ⇒ this test hands the rule the answer that would have let it through.
        let mut invite = open();
        invite.join = Join::Invite;

        let before = [
            entry(CREATOR, Role::Operator),
            entry("did:plc:bbb", Role::Member),
        ];
        // Bob is gone and his invitee is in, in one transition. ⓘ Minted by the creator, who holds
        // every authority here, so nothing but the issuer rule can be what speaks.
        let after = [
            entry(CREATOR, Role::Operator),
            entry("did:plc:zzz", Role::Member),
        ];

        let cap = bobs_invite();
        let cap_id = capability_id(&cap);
        let mut redemption = spend_at_two(&cap, &cap_id);
        // ⓘ The resulting set is a different one, and a redemption names it (D64) — so the test says
        // which, rather than failing on `AdmissionNotForThisTransition` before reaching the rule.
        redemption.next_member_set_hash = "hash-of-2";
        let admissions = [Admission {
            capability: cap,
            capability_signature: &UNREAD,
            redemption,
            redemption_signature: &UNREAD,
        }];
        let mut next = view(2, Some("chan_epoch_1"), CREATOR, &after, &invite);
        next.admissions = &admissions;

        assert_eq!(
            verify_epoch_transition(
                &view(1, None, CREATOR, &before, &invite),
                &next,
                CREATOR,
                PARENT,
                &resolved(),
            ),
            Err(Refusal::AdmissionIssuerRemovedInThisTransition {
                did: "did:plc:zzz".into(),
                issuer: "did:plc:bbb".into(),
            })
        );

        // ⚡ The positive control: the same proof, the same minter, the same everything — and Bob left
        // where he was. A member may still be carried in by somebody who stays.
        let kept = [
            entry(CREATOR, Role::Operator),
            entry("did:plc:bbb", Role::Member),
            entry("did:plc:zzz", Role::Member),
        ];
        let cap = bobs_invite();
        let cap_id = capability_id(&cap);
        let admissions = [Admission {
            capability: cap,
            capability_signature: &UNREAD,
            redemption: spend_at_two(&bobs_invite(), &cap_id),
            redemption_signature: &UNREAD,
        }];
        let mut next = view(2, Some("chan_epoch_1"), CREATOR, &kept, &invite);
        next.admissions = &admissions;
        assert!(verify_epoch_transition(
            &view(1, None, CREATOR, &before, &invite),
            &next,
            CREATOR,
            PARENT,
            &resolved(),
        )
        .is_ok());
    }

    #[test]
    fn an_issuer_whose_identity_the_reader_never_resolved_is_refused_rather_than_skipped() {
        // ⚠⚠ **Where `ResolvedIdentity::Unverifiable`'s doctrine stops.** In coverage an unresolvable
        // record means the checks about that member are skipped, and honestly so: that rule audits
        // **completeness**, and a missing answer is a missing answer. This one is an **authorisation**,
        // so skipping it admits somebody on a key nobody ever looked at — the fail-open every other
        // rule in this module is written to avoid.
        let mut invite = open();
        invite.join = Join::Invite;
        assert_eq!(
            spend(bobs_invite(), &invite, &BTreeMap::new()),
            Err(Refusal::AdmissionIssuerIdentityUnresolved(
                "did:plc:zzz".into()
            ))
        );
    }

    #[test]
    fn two_proofs_for_one_newcomer_are_refused_in_either_order() {
        // ⛔ **Attack test · the unread second document.** The lookup is a `find`, so one valid proof
        // and one forgery for the same newcomer meant whichever came first decided and the other was
        // never looked at — and *never looked at* is a document in the record that a reader can be
        // shown. ⚡ Refused rather than resolved: first-wins and last-wins both leave one unchecked.
        let mut invite = open();
        invite.join = Join::Invite;

        // ⓘ The forgery is a capability from somebody with no standing at all, which is exactly what a
        // first-wins rule would have carried in beside a good one.
        let good = bobs_invite();
        let good_id = capability_id(&good);
        let forged = AdmitCapability {
            issuer: "did:plc:nobody",
            ..bobs_invite()
        };
        let forged_id = capability_id(&forged);

        for reversed in [false, true] {
            let good = bobs_invite();
            let forged = AdmitCapability {
                issuer: "did:plc:nobody",
                ..bobs_invite()
            };
            let mut pair = vec![
                Admission {
                    redemption: spend_at_two(&good, &good_id),
                    capability: good,
                    capability_signature: &UNREAD,
                    redemption_signature: &UNREAD,
                },
                Admission {
                    redemption: spend_at_two(&forged, &forged_id),
                    capability: forged,
                    capability_signature: &UNREAD,
                    redemption_signature: &UNREAD,
                },
            ];
            if reversed {
                pair.reverse();
            }
            assert_eq!(
                admitting(&invite, &pair),
                Err(Refusal::DuplicateAdmission("did:plc:zzz".into()))
            );
        }
    }

    #[test]
    fn an_admission_document_of_an_unknown_version_is_refused_by_name() {
        // ⚡ Not `rulesVersion` over again: that says which admission **arithmetic** the channel is
        // judged by, this says **which document this is**. ⛔ Both were in the transcript and read by
        // nothing, which is the fault an unread field always is — a reader eventually treats it as
        // checked, and reading a version 2 document under version 1's rules is the approximation
        // `rulesVersion` refuses everywhere else.
        let mut invite = open();
        invite.join = Join::Invite;

        for (cap_v, redeem_v, claimed) in [(2, 1, 2), (1, 7, 7)] {
            let cap = AdmitCapability {
                v: cap_v,
                ..bobs_invite()
            };
            let cap_id = capability_id(&cap);
            let redemption = Redemption {
                v: redeem_v,
                ..spend_at_two(&cap, &cap_id)
            };
            assert_eq!(
                admitting(
                    &invite,
                    &[Admission {
                        capability: cap,
                        capability_signature: &UNREAD,
                        redemption,
                        redemption_signature: &UNREAD,
                    }]
                ),
                Err(Refusal::AdmissionVersionUnsupported {
                    did: "did:plc:zzz".into(),
                    claimed,
                })
            );
        }
    }

    #[test]
    fn a_gated_channel_with_no_gate_is_refused_rather_than_left_meaning_nothing() {
        // ⛔ **Attack test, phase 5.2 · the unfillable field.** `Join::Gated` with `gate: None` is
        // representable and enforced nowhere, so today it is a door with no lock that reads as locked
        // — which is worse than `open`, because `open` is honest. ⚠ Once a gate is an authority the
        // state is not merely useless: it is a policy under which **no** capability can verify and no
        // newcomer can ever arrive, announced as though newcomers were expected.
        let mut hollow = open();
        hollow.join = Join::Gated;
        hollow.gate = None;
        let before = [entry(CREATOR, Role::Operator)];
        assert_eq!(
            step(
                &view(1, None, CREATOR, &before, &hollow),
                &view(2, Some("chan_epoch_1"), CREATOR, &before, &hollow)
            ),
            Err(Refusal::GatedWithoutAGate)
        );
    }

    #[test]
    fn a_v4_gate_is_refused_by_its_shape_and_not_by_a_signature() {
        // ⛔⛔ **Attack test, phase 5.2 · the previous arrangement, smuggled into this one.** ⚠⚠ *This
        // is not a version check.* A record that says `protocolVersion: 4` never gets this far — the
        // engine refuses it as `UnsupportedVersion(4)` before a policy is read. What is built here is a
        // record claiming to be **one of ours**, carrying the old field: in v4 a gate was an ECDH P-256
        // pseudo-member, 65 bytes uncompressed, and passing it *delivered the epoch key* — which is
        // what bought a grinder the whole history. Under D32.1a a gate signs and holds nothing.
        //
        // ⚡⚡ **65 is not a near-miss, it is the other arrangement**, so the length answers it. Falling
        // through to a signature check would have been right for the wrong reason twice: the objection
        // would name a forged capability where the truth is a gate this build cannot operate, and it
        // would arrive only when somebody first tried the door.
        let mut v4 = open();
        v4.join = Join::Gated;
        v4.gate = Some(Gate {
            kind: GateKind::Question,
            verify_key: "BBERERERERERERERERERERERERERERERERERERERERERERERERERERERERERERERERERERERERERERERERERERE="
                .into(),
            secrets: None,
        });
        let before = [entry(CREATOR, Role::Operator)];

        // ⚡ Refused on a rotation that adds nobody — the point of checking a gate that is *present*
        // rather than a gate that is being *used*. A channel no current client can admit through must
        // not look healthy until its first joiner arrives.
        assert_eq!(
            step(
                &view(1, None, CREATOR, &before, &v4),
                &view(2, Some("chan_epoch_1"), CREATOR, &before, &v4)
            ),
            Err(Refusal::GateKeyNotEd25519(Some(65)))
        );

        // A field that is not Base64 at all has no length to report, and says so rather than
        // reporting one.
        let mut garbled = v4.clone();
        garbled.gate.as_mut().unwrap().verify_key = "not a key".into();
        assert_eq!(
            step(
                &view(1, None, CREATOR, &before, &garbled),
                &view(2, Some("chan_epoch_1"), CREATOR, &before, &garbled)
            ),
            Err(Refusal::GateKeyNotEd25519(None))
        );

        // ⚡ The positive control: the same policy with an ordinary seed-derived gate key passes this
        // rule, so the refusals above are about the key and not about carrying a gate.
        let mut ok = v4.clone();
        ok.gate.as_mut().unwrap().verify_key = gate_key();
        assert!(step(
            &view(1, None, CREATOR, &before, &ok),
            &view(2, Some("chan_epoch_1"), CREATOR, &before, &ok)
        )
        .is_ok());
    }

    #[test]
    fn thirty_two_bytes_that_are_not_a_key_are_refused_where_the_policy_is_read() {
        // ⛔⛔ **Attack test, phase 5.2 · the right length, and not a key.** The length rule above is
        // necessary and is not sufficient — a gate key is *parsed*, and there are two ways 32 bytes
        // fail that a measurement cannot see. ⚠ Both are refused **when the policy is read**, on a
        // rotation that adds nobody, because a gate is a standing statement about who may enter and not
        // a field that starts existing when somebody knocks.
        let before = [entry(CREATOR, Role::Operator)];
        let gated_with = |key: String| {
            let mut p = open();
            p.join = Join::Gated;
            p.gate = Some(Gate {
                kind: GateKind::Question,
                verify_key: key,
                secrets: None,
            });
            p
        };
        let refusal = |p: &Policy| {
            step(
                &view(1, None, CREATOR, &before, p),
                &view(2, Some("chan_epoch_1"), CREATOR, &before, p),
            )
        };

        // ⓘ **Not a point.** 32 bytes of `0x02` decompress to nothing on Curve25519 — the y-coordinate
        // has no matching x. Nobody could ever redeem a capability against this, so a channel published
        // with it announces a door that opens for **no one**, and does it in a signed policy.
        assert_eq!(
            refusal(&gated_with(b64(&[2u8; sign::KEY_LEN]))),
            Err(Refusal::GateKeyUnusable)
        );

        // ⛔⛔ **Low-order, and this is the one that matters.** The Ed25519 identity point decodes
        // perfectly and then verifies almost any message under it, so a gate published with this one
        // opens for **everybody** — an admission signature that proves nothing, indistinguishable from
        // one that does, in the field a verifier is told to trust. ⓘ No seed-derived key is ever one:
        // it takes a hostile author, on purpose.
        let identity_point = {
            let mut b = [0u8; sign::KEY_LEN];
            b[0] = 1;
            b
        };
        assert_eq!(
            refusal(&gated_with(b64(&identity_point))),
            Err(Refusal::GateKeyUnusable)
        );

        // ⚡ The positive control, and the reason the two above have to be about the *key*: the same
        // policy carrying an ordinary seed-derived gate key passes.
        assert!(refusal(&gated_with(gate_key())).is_ok());
    }

    /// A channel whose door is the gate `key` opens.
    /// The instant [`view`] dates height 1 at — the epoch every gated fixture's door is drawn by.
    const EPOCH_1_AT: u64 = 1_721_800_000_001;

    /// Envelopes with nothing in them: these tests never open a gate, they check the rules around one.
    fn gate_secrets(not_after: u64) -> GateSecrets {
        GateSecrets {
            sealed_seed: crate::passphrase::PassphraseEnvelope {
                salt: "c2FsdA==".into(),
                iv: "aXYtdHdlbHZlLQ==".into(),
                ciphertext: "c2VhbGVkLXNlZWQ=".into(),
            },
            code: SealedCode {
                iv: "aXYtdHdlbHZlLQ==".into(),
                ciphertext: "c2VhbGVkLWNvZGU=".into(),
            },
            not_after,
        }
    }

    /// A code-gated channel at the rules version where its door rotates — the live shape.
    fn gated(key: String) -> Policy {
        let mut p = open();
        p.rules_version = RULES_VERSION_ROTATING_GATE;
        p.join = Join::Gated;
        p.gate = Some(Gate {
            kind: GateKind::EpochCode,
            verify_key: key,
            secrets: Some(gate_secrets(EPOCH_1_AT + GATE_WINDOW_MS)),
        });
        p
    }

    /// A second gate key, distinct from [`gate_key`] — what a lawfully redrawn door names.
    fn next_gate_key() -> String {
        b64(&sign::Ed25519KeyPair::from_seed(&[9u8; sign::KEY_LEN]).public_bytes())
    }

    /// A lawful successor to a rotating door, **stated** rather than computed from the rule under
    /// test: a different key, both envelopes present, and the window this epoch's instant implies.
    ///
    /// ⓘ It consults [`rotates_its_gate`] only to know *whether* this fixture's channel has a door of
    /// that kind. What a successor must look like — the thing every assertion here is about — is
    /// written out below and nowhere else.
    fn redrawn(policy: &Policy, at: u64) -> Policy {
        if !rotates_its_gate(policy) {
            return policy.clone();
        }
        Policy {
            gate: Some(Gate {
                kind: GateKind::EpochCode,
                verify_key: next_gate_key(),
                secrets: Some(gate_secrets(at + GATE_WINDOW_MS)),
            }),
            ..policy.clone()
        }
    }

    /// A capability the channel's gate issued — the door that needs no identity resolved, which is
    /// what makes it the right one for a test about an authority rather than about an issuer.
    fn gate_cap<'a>(joiner: &'a str, key: &'a str) -> AdmitCapability<'a> {
        AdmitCapability {
            v: 1,
            founded_by: CREATOR,
            channel_id: "chan",
            joiner_did: joiner,
            mode: AdmitMode::Gate,
            issuer: key,
            issuer_signing_fp: "",
            rules_version: RULES_VERSION_ROTATING_GATE,
            not_before: 0,
            // ⓘ Not `FAR_FUTURE` any more, and it could not be: a code gate's window is the
            // channel's, so a capability claiming more than the door publishes is refused for
            // outliving it — asserted in `a_code_gates_window_is_the_channels_and_not_the_holders`.
            not_after: EPOCH_1_AT + GATE_WINDOW_MS,
            authority_version: None,
        }
    }

    #[test]
    fn a_window_names_instants_this_protocol_can_carry() {
        // ⛔⛔ **Attack test, phase 5.2 · the sentinel that cannot be read back.** `notAfter: u64::MAX`
        // is how *this never expires* gets written, and it is a capability no browser can receive: a
        // JavaScript number stops being exact above 2⁵³, so the document fails while it is being
        // **serialised** — before one rule in this module looks at it. ⇒ a value one runtime writes and
        // another cannot read is refused where the refusal has a name.
        //
        // ⚡ The alternative was carrying every `u64` as a `BigInt`, which widens the wire for a value
        // nothing wants: a window is meant to be short, and 2⁵³ ms is the year 287396.
        let mut invite = open();
        invite.join = Join::Invite;

        // ⚡ The positive control first, and it is the bound itself: the largest instant this protocol
        // carries is carried, so the refusals below are about being **past** it and not about being big.
        assert!(spend(
            AdmitCapability {
                not_after: MAX_INSTANT,
                ..bobs_invite()
            },
            &invite,
            &resolved()
        )
        .is_ok());

        for claimed in [MAX_INSTANT + 1, u64::MAX] {
            assert_eq!(
                spend(
                    AdmitCapability {
                        not_after: claimed,
                        ..bobs_invite()
                    },
                    &invite,
                    &resolved()
                ),
                Err(Refusal::AdmissionWindowUnrepresentable {
                    did: "did:plc:zzz".into(),
                    claimed,
                })
            );
        }

        // ⚠⚠ **And the other end, which the ruling did not name.** The objection is that an *instant*
        // is unrepresentable, not that a window ends late — so a `notBefore` past the bound is the same
        // document that cannot be read back, and a rule catching one of two identical cases is one
        // somebody discovers later. ⓘ Refused **before** the window comparison, so what is reported is
        // the unrepresentable value and not *outside its window*, which would be true and useless.
        assert_eq!(
            spend(
                AdmitCapability {
                    not_before: u64::MAX,
                    ..bobs_invite()
                },
                &invite,
                &resolved()
            ),
            Err(Refusal::AdmissionWindowUnrepresentable {
                did: "did:plc:zzz".into(),
                claimed: u64::MAX,
            })
        );
    }

    #[test]
    fn a_newcomer_carrying_a_real_proof_still_admits_only_themselves() {
        // ⛔⛔ **Attack test, phase 5.2 · the removal that rides in on a genuine admission.** Every
        // earlier version of this case had the stranger carry **no** proof, so the refusal could have
        // been about the missing document. Here the door is real, the capability is exactly what the
        // policy asks for, and the only thing wrong with the record is that admitting one person is not
        // the only thing it does.
        //
        // ⚡⚡ A removal is *reported and never validated*, because this layer cannot tell a departure
        // from an outage — which is precisely why a stranger may not carry one: they have no standing to
        // report either, and the rule that lets honest removals through is the one that would have let
        // this through with them.
        let key = gate_key();
        let policy = gated(key.clone());
        let before = [
            entry(CREATOR, Role::Operator),
            entry("did:plc:bbb", Role::Member),
        ];

        // ⚡ D32.1j: a code-gated channel redraws its door at every height, so the epoch the arrival
        // signs carries a fresh gate. ⓘ Not an authority this newcomer has — it is one field, of one
        // shape, that every reader checks.
        let retired = redrawn(&policy, 1_721_800_000_002);

        let arrive = |after: &[MemberSetEntry]| {
            let cap = gate_cap("did:plc:zzz", &key);
            let cap_id = capability_id(&cap);
            let redemption = spend_at_two(&cap, &cap_id);
            let admissions = [Admission {
                capability: cap,
                capability_signature: &UNREAD,
                redemption,
                redemption_signature: &UNREAD,
            }];
            let mut next = view(2, Some("chan_epoch_1"), "did:plc:zzz", after, &retired);
            next.admissions = &admissions;
            verify_epoch_transition(
                &view(1, None, CREATOR, &before, &policy),
                &next,
                CREATOR,
                PARENT,
                &resolved(),
            )
        };

        // ⚡ The positive control, and it is the same proof: arriving is exactly what this capability
        // authorises, so everything refused below is refused for what the mint did *besides* arriving.
        let honest = [
            entry(CREATOR, Role::Operator),
            entry("did:plc:bbb", Role::Member),
            entry("did:plc:zzz", Role::Member),
        ];
        assert_eq!(arrive(&honest).unwrap().added, vec!["did:plc:zzz"]);

        // ⛔ Joining and throwing Bob out in the one record.
        let kicked = [
            entry(CREATOR, Role::Operator),
            entry("did:plc:zzz", Role::Member),
        ];
        assert_eq!(
            arrive(&kicked),
            Err(Refusal::SelfAdmissionIsNotJustThemselves(
                "did:plc:zzz".into()
            ))
        );

        // ⛔ And bringing a friend who has no proof of their own — one capability admitting two people
        // is the same fault counted the other way.
        let plus_one = [
            entry(CREATOR, Role::Operator),
            entry("did:plc:bbb", Role::Member),
            entry("did:plc:yyy", Role::Member),
            entry("did:plc:zzz", Role::Member),
        ];
        assert_eq!(
            arrive(&plus_one),
            Err(Refusal::SelfAdmissionIsNotJustThemselves(
                "did:plc:zzz".into()
            ))
        );
    }

    #[test]
    fn minting_and_admitting_are_two_grants_and_a_valid_proof_buys_neither() {
        // ⛔⛔ **Attack test, phase 5.2 · both directions, and the proof is genuine in each.** `mayMint`
        // and `mayAdmit` are separate authorities, so a channel can grant either without the other and
        // a verifier must refuse for the one that is missing — by its **own** name.
        //
        // ⚠⚠ **The door is `gated` on purpose.** Under `invite` the capability's issuer is a member and
        // is itself measured against `mayAdmit`, so a refusal would have two possible sources and an
        // `A | B` assertion over them would still pass with one of the rules deleted. A gate is a key:
        // it satisfies the door outright, which leaves exactly one question about the **minter**.
        let key = gate_key();
        let carry = |policy: &Policy, minter: &str| {
            let cap = gate_cap("did:plc:zzz", &key);
            let cap_id = capability_id(&cap);
            let redemption = spend_at_two(&cap, &cap_id);
            admitting_as(
                minter,
                policy,
                &[Admission {
                    capability: cap,
                    capability_signature: &UNREAD,
                    redemption,
                    redemption_signature: &UNREAD,
                }],
                &resolved(),
            )
        };

        // 1 · May mint, may not admit. ⇒ a member with a perfect capability in hand still cannot be the
        // one who carries somebody in.
        let mut mints_only = gated(key.clone());
        mints_only.may_admit = Authority::Creator;
        assert_eq!(
            carry(&mints_only, "did:plc:bbb"),
            Err(Refusal::NotPermittedToAdmit("did:plc:bbb".into()))
        );
        assert!(carry(&mints_only, CREATOR).is_ok());

        // 2 · **The mirror**, and it is the direction nothing asserted. May admit, may not mint: the
        // grant on carrying somebody in is not a grant on minting, so the refusal is about the mint and
        // arrives before the door is consulted at all.
        let mut admits_only = gated(key.clone());
        admits_only.may_mint = Authority::Creator;
        assert_eq!(
            carry(&admits_only, "did:plc:bbb"),
            Err(Refusal::NotPermittedToMint("did:plc:bbb".into()))
        );
        assert!(carry(&admits_only, CREATOR).is_ok());

        // ⚡ And the control that makes both refusals mean something: with both grants wide, the same
        // minter and the same proof are accepted.
        assert_eq!(
            carry(&gated(key.clone()), "did:plc:bbb").unwrap().added,
            vec!["did:plc:zzz"]
        );
    }

    #[test]
    fn a_code_gate_is_redrawn_at_every_height() {
        // ⛔⛔ **D32.1j, and the whole of what `one code, one entry` means.** Single-use cannot be a
        // property the artefact carries — knowing whether a code was redeemed *elsewhere* needs the
        // consensus Q22.2 refuses to build. What every reader *can* check is that height N+1 publishes
        // a door that is not height N's, which makes N's code open nothing without anybody agreeing
        // about anything.
        //
        // ⓘ Asserted against `verify_epoch_transition` directly rather than through `admitting_as`,
        // whose fixture states a lawful successor — otherwise the helper would be the only thing
        // asserting the rule it satisfies.
        let key = gate_key();
        let policy = gated(key.clone());
        let at = 1_721_800_000_002;
        let fresh = redrawn(&policy, at);
        let before = [
            entry(CREATOR, Role::Operator),
            entry("did:plc:bbb", Role::Member),
        ];
        let after = [
            entry(CREATOR, Role::Operator),
            entry("did:plc:bbb", Role::Member),
            entry("did:plc:zzz", Role::Member),
        ];

        let enter = |minter: &str, leaves: &Policy| {
            let cap = gate_cap("did:plc:zzz", &key);
            let cap_id = capability_id(&cap);
            let redemption = spend_at_two(&cap, &cap_id);
            let admissions = [Admission {
                capability: cap,
                capability_signature: &UNREAD,
                redemption,
                redemption_signature: &UNREAD,
            }];
            let mut next = view(2, Some("chan_epoch_1"), minter, &after, leaves);
            next.admissions = &admissions;
            verify_epoch_transition(
                &view(1, None, CREATOR, &before, &policy),
                &next,
                CREATOR,
                PARENT,
                &resolved(),
            )
        };

        // ⚡ The positive control: the same proof, the same minter, a freshly drawn door ⇒ accepted.
        assert_eq!(
            enter("did:plc:bbb", &fresh).unwrap().added,
            vec!["did:plc:zzz"]
        );

        // ⛔ Carrying the gate forward is what every build did until now, and it is the fault.
        assert_eq!(
            enter("did:plc:bbb", &policy),
            Err(Refusal::GateWasNotRedrawn)
        );

        // ⛔⛔ **The creator holds `mayChangePolicy` and it does not help**, which is the difference
        // between a permission and a consequence: this channel's code is single-use, and that is a
        // fact about the chain rather than something anybody is allowed to decide.
        assert_eq!(enter(CREATOR, &policy), Err(Refusal::GateWasNotRedrawn));

        // ⛔ Retiring the door instead of redrawing it — the shape that shipped on 2026-08-20 and was
        // refused for leaving the channel waiting on its creator. ⓘ Asserted through the **creator**,
        // who holds `mayChangePolicy`: leaving the gate behind changes `join` as well, so a member
        // without that authority is stopped one rule earlier and would prove the weaker thing.
        let retired = Policy {
            join: Join::Invite,
            gate: None,
            ..policy.clone()
        };
        assert_eq!(
            enter("did:plc:bbb", &retired),
            Err(Refusal::NotPermittedToChangeTheRules("did:plc:bbb".into()))
        );
        assert_eq!(enter(CREATOR, &retired), Err(Refusal::GateWasNotRedrawn));

        // ⛔ Nor `open`, which would turn a spent lock into no lock at all.
        let unlocked = Policy {
            join: Join::Open,
            gate: None,
            ..policy.clone()
        };
        assert_eq!(enter(CREATOR, &unlocked), Err(Refusal::GateWasNotRedrawn));

        // ⛔⛔ **A door nobody can be given.** A fresh key with no envelopes beside it is a channel
        // that admits nobody ever again, and it is unrepairable once signed — so it is refused for
        // what it is rather than discovered by the first person who tries to knock.
        let unpublished = Policy {
            gate: Some(Gate {
                kind: GateKind::EpochCode,
                verify_key: next_gate_key(),
                secrets: None,
            }),
            ..policy.clone()
        };
        assert_eq!(
            enter("did:plc:bbb", &unpublished),
            Err(Refusal::GateIsNotPublished)
        );

        // ⛔⛔ **The window is arithmetic, and a minter may not widen it.** This is where `notAfter`
        // stops being a number the code-holder writes for themselves.
        let mut stretched = fresh.clone();
        stretched
            .gate
            .as_mut()
            .unwrap()
            .secrets
            .as_mut()
            .unwrap()
            .not_after += 1;
        assert_eq!(
            enter("did:plc:bbb", &stretched),
            Err(Refusal::GateWindowNotDerived {
                claimed: at + GATE_WINDOW_MS + 1,
                expected: at + GATE_WINDOW_MS,
            })
        );

        // ⛔ And nothing else rides along with the redraw. One field of governance moved under cover of
        // a change nobody had to authorise is exactly what the narrow exemption exists to stop.
        let widened = Policy {
            may_change_policy: Authority::AnyMember,
            ..fresh.clone()
        };
        assert_eq!(
            enter("did:plc:bbb", &widened),
            Err(Refusal::NotPermittedToChangeTheRules("did:plc:bbb".into()))
        );
    }

    #[test]
    fn a_code_gate_is_redrawn_even_by_a_mint_that_admits_nobody() {
        // ⚡⚡ **The half that makes the rule a rule.** If a door only moved when somebody arrived, a
        // code would survive every ordinary re-key — a window nobody chose and no reader can see. So an
        // unchanged member set redraws the gate too, and carrying it forward is the same refusal.
        let key = gate_key();
        let policy = gated(key);
        let members = [
            entry(CREATOR, Role::Operator),
            entry("did:plc:bbb", Role::Member),
        ];
        let rekey = |leaves: &Policy| {
            step(
                &view(1, None, CREATOR, &members, &policy),
                &view(2, Some("chan_epoch_1"), "did:plc:bbb", &members, leaves),
            )
        };
        assert_eq!(
            rekey(&redrawn(&policy, 1_721_800_000_002)).unwrap().added,
            Vec::<String>::new()
        );
        assert_eq!(rekey(&policy), Err(Refusal::GateWasNotRedrawn));
    }

    #[test]
    fn a_question_gate_is_carried_forward_untouched() {
        // ⛔ **The door that is deliberately not in this rule.** An answer is meant to persist and its
        // lifecycle belongs to whoever chose it; redrawing it at every height would mean re-telling
        // everybody the question. ⓘ Asserted, because *unchanged* is exactly the kind of claim that
        // stops being true without anybody noticing.
        let mut policy = open();
        policy.rules_version = RULES_VERSION_ROTATING_GATE;
        policy.join = Join::Gated;
        policy.gate = Some(Gate {
            kind: GateKind::Question,
            verify_key: gate_key(),
            secrets: None,
        });
        let members = [entry(CREATOR, Role::Operator)];
        assert!(step(
            &view(1, None, CREATOR, &members, &policy),
            &view(2, Some("chan_epoch_1"), CREATOR, &members, &policy),
        )
        .is_ok());
    }

    #[test]
    fn a_code_gates_window_is_the_channels_and_not_the_holders() {
        // ⛔⛔ **The second control that was never one.** On a gate the issuer *is* the holder — whoever
        // has the code signs their own capability — so `notAfter` was a number the redeemer picked.
        // What bounds it is the span the predecessor's **signed policy** carries.
        let key = gate_key();
        let policy = gated(key.clone());
        let before = [
            entry(CREATOR, Role::Operator),
            entry("did:plc:bbb", Role::Member),
        ];
        let after = [
            entry(CREATOR, Role::Operator),
            entry("did:plc:bbb", Role::Member),
            entry("did:plc:zzz", Role::Member),
        ];
        let enter = |cap: AdmitCapability<'_>| {
            let cap_id = capability_id(&cap);
            let redemption = spend_at_two(&cap, &cap_id);
            let admissions = [Admission {
                capability: cap,
                capability_signature: &UNREAD,
                redemption,
                redemption_signature: &UNREAD,
            }];
            let fresh = redrawn(&policy, 1_721_800_000_002);
            let mut next = view(2, Some("chan_epoch_1"), "did:plc:bbb", &after, &fresh);
            next.admissions = &admissions;
            verify_epoch_transition(
                &view(1, None, CREATOR, &before, &policy),
                &next,
                CREATOR,
                PARENT,
                &resolved(),
            )
        };

        // ⚡ The control: a capability inside the door's own window is accepted.
        assert!(enter(gate_cap("did:plc:zzz", &key)).is_ok());

        // ⛔ One millisecond past it is not, and the refusal names the gate rather than the window —
        // *this document outlived the door*, which is a different fault from *this document expired*.
        let mut greedy = gate_cap("did:plc:zzz", &key);
        greedy.not_after += 1;
        assert_eq!(
            enter(greedy),
            Err(Refusal::AdmissionOutlivesItsGate("did:plc:zzz".into()))
        );
    }

    #[test]
    fn a_code_gate_from_before_the_rule_is_refused_rather_than_read() {
        // ⛔⛔ **The compatibility decision, and it is deliberately not lenient.** A version-1 code gate
        // was carried forward for ever and its secret lived on the channel record; nothing a
        // version-2 build does can make that code single-use retrospectively. ⇒ the door is refused by
        // name and its channel has to be founded again — reading it as an unbounded gate would be the
        // silent misreading this refusal replaces.
        let key = gate_key();
        let mut old = gated(key.clone());
        old.rules_version = RULES_VERSION_FLOOR;
        old.gate.as_mut().unwrap().secrets = None;

        let mut cap = gate_cap("did:plc:zzz", &key);
        cap.rules_version = RULES_VERSION_FLOOR;
        assert_eq!(
            capability_stands(
                &Standing {
                    policy: &old,
                    creator_did: CREATOR,
                    channel_id: "chan",
                    before: &BTreeMap::new(),
                    at: EPOCH_1_AT,
                    issuer_acting_fps: None,
                },
                &cap,
            ),
            Err(Refusal::GatePredatesTheRotation)
        );
    }

    #[test]
    fn an_ordinary_admission_is_accepted_and_reports_the_newcomer() {
        let policy = open();
        let before = [
            entry("did:plc:aaa", Role::Operator),
            entry("did:plc:bbb", Role::Member),
        ];
        let after = [
            entry("did:plc:aaa", Role::Operator),
            entry("did:plc:bbb", Role::Member),
            entry("did:plc:ccc", Role::Member),
        ];
        let delta = step(
            &view(1, None, "did:plc:aaa", &before, &policy),
            &view(2, Some("chan_epoch_1"), "did:plc:bbb", &after, &policy),
        )
        .unwrap();
        assert_eq!(delta.added, vec!["did:plc:ccc".to_string()]);
        assert!(delta.removed.is_empty());
    }

    #[test]
    fn a_stranger_mints_only_their_own_arrival_and_only_where_the_door_allows_it() {
        // ⚠⚠ **A deliberate loosening, and it is the ruling rather than a side effect.** This used to
        // be `MinterNotNamed` under protocol 4's rules, because a stranger needed `selfAdmit: true`
        // to carry their own mint. That switch is gone: `open` with `selfAdmit: false` **was `invite`
        // with the signature left off**, so a channel that wants a signature from its newcomers now
        // says `invite` — where the requirement is a proof somebody checks instead of a boolean four
        // clients each remember to send.
        let before = [entry("did:plc:aaa", Role::Member)];
        let after = [
            entry("did:plc:aaa", Role::Member),
            entry("did:plc:zzz", Role::Member),
        ];
        let policy = open();
        assert!(step(
            &view(1, None, "did:plc:aaa", &before, &policy),
            &view(2, Some("chan_epoch_1"), "did:plc:zzz", &after, &policy),
        )
        .is_ok());

        // ⛔ And a stranger minting something that is not their own arrival is refused whatever the
        // door says — they have no standing to report anybody else's anything.
        let with_a_friend = [
            entry("did:plc:aaa", Role::Member),
            entry("did:plc:yyy", Role::Member),
            entry("did:plc:zzz", Role::Member),
        ];
        assert_eq!(
            step(
                &view(1, None, "did:plc:aaa", &before, &policy),
                &view(
                    2,
                    Some("chan_epoch_1"),
                    "did:plc:zzz",
                    &with_a_friend,
                    &policy
                ),
            ),
            Err(Refusal::SelfAdmissionIsNotJustThemselves(
                "did:plc:zzz".into()
            ))
        );
    }

    #[test]
    fn a_member_may_not_promote_themselves_in_a_mint() {
        let policy = open();
        let before = [
            entry("did:plc:aaa", Role::Operator),
            entry("did:plc:bbb", Role::Member),
        ];
        let after = [
            entry("did:plc:aaa", Role::Operator),
            entry("did:plc:bbb", Role::Operator),
        ];
        assert_eq!(
            step(
                &view(1, None, "did:plc:aaa", &before, &policy),
                &view(2, Some("chan_epoch_1"), "did:plc:bbb", &after, &policy),
            ),
            Err(Refusal::RoleChanged("did:plc:bbb".into()))
        );
    }

    #[test]
    fn an_operator_may_not_be_demoted_in_a_mint_either() {
        let policy = open();
        let before = [
            entry("did:plc:aaa", Role::Operator),
            entry("did:plc:bbb", Role::Member),
        ];
        let after = [
            entry("did:plc:aaa", Role::Member),
            entry("did:plc:bbb", Role::Member),
        ];
        assert_eq!(
            step(
                &view(1, None, "did:plc:aaa", &before, &policy),
                &view(2, Some("chan_epoch_1"), "did:plc:bbb", &after, &policy),
            ),
            Err(Refusal::RoleChanged("did:plc:aaa".into()))
        );
    }

    #[test]
    fn a_newcomer_never_arrives_as_an_operator() {
        let policy = open();
        let before = [entry("did:plc:aaa", Role::Operator)];
        let after = [
            entry("did:plc:aaa", Role::Operator),
            entry("did:plc:ccc", Role::Operator),
        ];
        assert_eq!(
            step(
                &view(1, None, "did:plc:aaa", &before, &policy),
                &view(2, Some("chan_epoch_1"), "did:plc:aaa", &after, &policy),
            ),
            Err(Refusal::NewcomerIsOperator("did:plc:ccc".into()))
        );
    }

    #[test]
    fn a_departure_is_reported_and_not_refused() {
        let policy = open();
        let before = [
            entry("did:plc:aaa", Role::Member),
            entry("did:plc:bbb", Role::Member),
        ];
        let after = [entry("did:plc:aaa", Role::Member)];
        let delta = step(
            &view(1, None, "did:plc:aaa", &before, &policy),
            &view(2, Some("chan_epoch_1"), "did:plc:aaa", &after, &policy),
        )
        .unwrap();
        assert_eq!(delta.removed, vec!["did:plc:bbb".to_string()]);
        assert!(delta.added.is_empty());
    }

    #[test]
    fn a_height_must_follow_the_predecessor_by_number_and_by_name() {
        let policy = open();
        let members = [entry("did:plc:aaa", Role::Member)];
        assert_eq!(
            step(
                &view(1, None, "did:plc:aaa", &members, &policy),
                &view(3, Some("chan_epoch_1"), "did:plc:aaa", &members, &policy),
            ),
            Err(Refusal::NotTheNextNumber {
                expected: 2,
                claimed: 3
            })
        );
        // Right number, wrong predecessor: the fork case a number alone cannot see.
        assert_eq!(
            step(
                &view(1, None, "did:plc:aaa", &members, &policy),
                &view(2, Some("other_epoch_1"), "did:plc:aaa", &members, &policy),
            ),
            Err(Refusal::DoesNotFollowThePredecessor)
        );
    }

    #[test]
    fn another_channels_epoch_is_never_this_chains_next_height() {
        let policy = open();
        let members = [entry("did:plc:aaa", Role::Member)];
        let mut elsewhere = view(2, Some("chan_epoch_1"), "did:plc:aaa", &members, &policy);
        elsewhere.channel_id = "other";
        assert_eq!(
            step(&view(1, None, "did:plc:aaa", &members, &policy), &elsewhere),
            Err(Refusal::NotThisChannel)
        );
    }

    #[test]
    fn a_member_set_naming_somebody_twice_is_refused() {
        let policy = open();
        let before = [entry("did:plc:aaa", Role::Member)];
        let after = [
            entry("did:plc:aaa", Role::Member),
            entry("did:plc:aaa", Role::Operator),
        ];
        assert_eq!(
            step(
                &view(1, None, "did:plc:aaa", &before, &policy),
                &view(2, Some("chan_epoch_1"), "did:plc:aaa", &after, &policy),
            ),
            Err(Refusal::DuplicateMember("did:plc:aaa".into()))
        );
    }

    #[test]
    fn genesis_is_the_creators_and_names_them() {
        let policy = open();
        let members = [entry("did:plc:aaa", Role::Operator)];
        assert!(verify_epoch_genesis(
            &view(1, None, "did:plc:aaa", &members, &policy),
            "did:plc:aaa"
        )
        .is_ok());
        assert_eq!(
            verify_epoch_genesis(
                &view(1, None, "did:plc:bbb", &members, &policy),
                "did:plc:aaa"
            ),
            Err(Refusal::GenesisNotByTheCreator)
        );
        let without = [entry("did:plc:bbb", Role::Member)];
        assert_eq!(
            verify_epoch_genesis(
                &view(1, None, "did:plc:aaa", &without, &policy),
                "did:plc:aaa"
            ),
            Err(Refusal::CreatorNotInGenesis)
        );
    }

    #[test]
    fn a_founding_epoch_carries_no_proofs_because_it_could_check_none() {
        // ⛔ **A document nothing reads.** Every obligation `check_admissions` imposes needs a
        // predecessor: a branch id to compare the redemption against, a previous policy to say which
        // door was open, a set to have been added to. Genesis has none of them, so a capability here
        // would sit in a valid founding record with no rule able to say a word about it.
        let policy = open();
        let members = [entry("did:plc:aaa", Role::Operator)];
        let cap = invite_cap("did:plc:aaa", "did:plc:zzz");
        let id = capability_id(&cap);
        let stowaway = [Admission {
            capability: invite_cap("did:plc:aaa", "did:plc:zzz"),
            capability_signature: &[0u8; 64],
            redemption: spend_at_two(&cap, &id),
            redemption_signature: &[0u8; 64],
        }];
        let mut first = view(1, None, "did:plc:aaa", &members, &policy);
        first.admissions = &stowaway;
        assert_eq!(
            verify_epoch_genesis(&first, "did:plc:aaa"),
            Err(Refusal::GenesisCarriesAdmissions)
        );

        // ⓘ The control: the same record without the exhibit is a perfectly good genesis, so what the
        // rule refuses is the document and not the channel.
        first.admissions = &[];
        assert!(verify_epoch_genesis(&first, "did:plc:aaa").is_ok());
    }

    #[test]
    fn a_genesis_policy_is_checked_against_the_range_and_nothing_else() {
        // ⚡ There is nothing for a genesis policy to be *compared* to — it is the creator's, anchored
        // in an rkey in their own repository, so the only question a verifier can ask is whether this
        // build implements the arithmetic it names. ⓘ And here that is the record's own version: at
        // genesis the policy governing the check and the policy being checked are one policy.
        let members = [entry("did:plc:aaa", Role::Operator)];
        for out_of_range in [RULES_VERSION_FLOOR - 1, RULES_VERSION_CEILING + 1] {
            let mut unknown = open();
            unknown.rules_version = out_of_range;
            assert_eq!(
                verify_epoch_genesis(
                    &view(1, None, "did:plc:aaa", &members, &unknown),
                    "did:plc:aaa"
                ),
                Err(Refusal::RulesVersionUnsupported {
                    floor: RULES_VERSION_FLOOR,
                    ceiling: RULES_VERSION_CEILING,
                    claimed: out_of_range,
                })
            );
        }
    }

    #[test]
    fn recipients_are_exactly_the_members() {
        let members = [
            entry("did:plc:aaa", Role::Member),
            entry("did:plc:bbb", Role::Member),
        ];
        assert!(verify_recipients(&["did:plc:bbb", "did:plc:aaa"], &members).is_ok());
    }

    #[test]
    fn a_passenger_the_member_set_does_not_name_is_refused() {
        let members = [entry("did:plc:aaa", Role::Member)];
        assert_eq!(
            verify_recipients(&["did:plc:aaa", "did:plc:zzz"], &members),
            Err(Refusal::RecipientNotNamed("did:plc:zzz".into()))
        );
    }

    #[test]
    fn a_gate_is_never_a_recipient_of_an_epoch_root() {
        // ⛔⛔ **Attack test, phase 5.2 · the v4 arrangement, tried as a wrap.** Under v4 a gate *was* a
        // recipient: the epoch key was wrapped for its public key, which is exactly what made grinding
        // the answer buy the channel's history. D32.5 deleted the machinery; this is the rule that makes
        // the deletion enforceable rather than merely done.
        //
        // ⚡⚡ **And the deletion is what makes this list exhaustive.** While one legitimate wrap was
        // addressed to no member, this check had to carry an exception — *a gate's wrap rides beside
        // the bundle* — and an exception is indistinguishable from the passenger it excuses. ⇒ every
        // wrap an epoch carries is for a member it names, and there is no second list anywhere.
        //
        // ⓘ A gate has no DID and never could have one, so the closest a hostile minter gets is
        // addressing a wrap to the gate's own verify key. That is a stranger, by this rule's own
        // reckoning, and is refused as one.
        let members = [
            entry(CREATOR, Role::Operator),
            entry("did:plc:bbb", Role::Member),
        ];
        let key = gate_key();
        assert_eq!(
            verify_recipients(&[CREATOR, "did:plc:bbb", &key], &members),
            Err(Refusal::RecipientNotNamed(key.clone()))
        );

        // ⛔ And the gate cannot be smuggled in as a member either — not because this rule refuses it,
        // but because a member set entry is a **DID**, and a channel whose roster names a gate is a
        // channel that shows the gate to everybody as a person. ⇒ the honest statement is that the wrap
        // list and the member set are one list, asserted rather than described.
        assert!(verify_recipients(&[CREATOR, "did:plc:bbb"], &members).is_ok());

        // ⚡ The positive control that the refusal above is about the *extra* recipient: dropping it
        // leaves a list that passes, with the gate present in the policy and absent from the wraps.
        assert!(gated(key).gate.is_some());
    }

    #[test]
    fn a_named_member_with_no_wrapped_key_is_refused() {
        let members = [
            entry("did:plc:aaa", Role::Member),
            entry("did:plc:bbb", Role::Member),
        ];
        assert_eq!(
            verify_recipients(&["did:plc:aaa"], &members),
            Err(Refusal::MemberNotWrappedFor("did:plc:bbb".into()))
        );
    }

    #[test]
    fn the_same_recipient_twice_is_refused() {
        let members = [entry("did:plc:aaa", Role::Member)];
        assert_eq!(
            verify_recipients(&["did:plc:aaa", "did:plc:aaa"], &members),
            Err(Refusal::DuplicateRecipient("did:plc:aaa".into()))
        );
    }
}
