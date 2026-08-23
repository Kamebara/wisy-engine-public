//! Moving a Space's founding authority to another key, without leaving the old one authorised.
//!
//! ## ⚡⚡ Why this record exists at all
//!
//! [`crate::space`] roots a Space's authority in the key that signed its genesis, and puts that key in
//! [`crate::space::space_authority`] **unconditionally** — so that a manager the founder added can
//! never publish a policy that takes the Space away from the person who made it. That rule is right,
//! and it named its own residual in as many words: *a founder cannot resign, and a compromised
//! founding key cannot be rotated out.*
//!
//! ⛔⛔ **A third case turned up that was not on that list: the founder moves their identity.** An
//! account can hand its identity to a successor key ([`crate::identity`]), and channels follow it
//! because channel authority is addressed by DID. A Space's is addressed by *key* — so the account
//! arrives on the new machine still owning its channels and unable to touch a single Space it
//! founded, from any device, for ever. The two halves of the same act had two different answers, and
//! only one of them was written down.
//!
//! ## ⚡⚡ What a transition is, and the one thing it deliberately is not
//!
//! It is a **narrow, signed statement by the founder authority in force** that from here on a named
//! successor key holds it instead. It is not a policy, it names no managers, and no manager can sign
//! one:
//!
//! - ⛔ **Managers cannot cause a succession.** [`verify_space_founder_transition`] compares the
//!   signer against the founder key *alone*, never against
//!   [`crate::space::space_authority`]. A manager who could sign one would be able to hand the Space
//!   to themselves, which is the exact attack the unconditional genesis key exists to prevent — and
//!   restoring it through a side door would be worse than never closing it.
//! - ⛔ **The successor is not added as a manager.** Naming the new key in a policy would be the easy
//!   version of this, and it leaves *both* keys authorised for ever — the precise opposite of what a
//!   transfer after a compromise is for. Here the retired key stops being authority the moment the
//!   transition is held.
//!
//! ## ⚡⚡ How a retired key keeps its past without keeping its future
//!
//! Nothing here is decided by a clock, because a signed timestamp is a claim by the signer.
//! Everything is decided by a **position** the network can check, and both positions already existed:
//!
//! - [`SpaceFounderTransition::from_profile_seq`] — the first display revision the retired key may no
//!   longer sign. A profile below it is still admissible under the old key, so a Space does not lose
//!   its name at the instant its founder moves; one at or above it needs the successor.
//! - [`SpaceFounderTransition::at_policy`] — the authority chain's head at the moment of transition,
//!   named by [`crate::space::space_policy_id`]. Because a policy id covers the parent it names, and
//!   that parent's id covers *its* parent, naming one link **pins the entire chain beneath it**.
//!
//! ⛔⛔ **The pin is not decoration, and without it the whole record would be theatre.** A policy head
//! is a walk that takes the lowest id at each step, so anybody ever authorised at a node can publish a
//! rival successor to that node at any later date. A retired founder key was authority at every node
//! below the transition — so it could fork the chain there, name itself a manager on the new branch,
//! and be back inside [`crate::space::space_authority`] with every rule satisfied. Pinning the prefix
//! makes those nodes unreachable to a rival: the walk is *required* to pass through the link the
//! transition names.
//!
//! ⚠ **The honest residual, stated rather than hidden: a pinned link that is not held makes the head
//! unknown.** [`crate::space::space_policy_head`] answers `None` rather than falling back to a
//! shorter chain, because a shorter chain is exactly the forgery the pin exists to refuse — and
//! *unavailable* has to stay a different sentence from *there is no policy*.
//!
//! ## ⛔⛔ Both keys sign, because *which successor* was never the whole of the question
//!
//! A transition carries an **effect** as well as a name: [`SpaceFounderTransition::at_policy`],
//! [`SpaceFounderTransition::at_profile`] and [`SpaceFounderTransition::from_profile_seq`] decide
//! which policy chain the walk must pass through and which display revision the retired key may still
//! have written. ⇒ two records naming the *same* handover, `K0 → K1`, can pin **different positions**
//! — and the retired key can mint those by the thousand, grinding the stamp until an id lands below
//! the real one. Agreeing on the successor is not agreeing on anything that matters.
//!
//! ⇒ the effect-bearing transcript is signed **by both keys**: the predecessor
//! ([`SpaceFounderTransition::signature`], *I hand this on*) and the verified successor
//! ([`SpaceFounderTransition::next_signature`], *I accept exactly this*), each over the whole of
//! [`space_founder_transcript`] rather than over a summary of it. A position the successor never
//! accepted is not a transition, so a rival the retired key made alone is an off-line claim like any
//! other: it moves nothing and freezes nothing.
//!
//! ⓘ Ed25519 signing is deterministic, so two records with the same effect are the same **bytes** and
//! therefore one [`space_founder_transition_id`] — the dedupe is arithmetic and needs no rule. ⚠ Two
//! records with *different* effects that both carry the successor's acceptance are something else
//! entirely: an account that decided twice, with two live keys, which is not this attack and is not
//! settled by pretending it is. Lowest id settles it deterministically and every reader agrees; if it
//! ever needs a different answer, that is its own decision and not a patch to this one.
//!
//! ⛔ Neither signature may be a manager's. The predecessor is compared against the founder key alone
//! ([`verify_space_founder_transition`]), and the successor against the key on the identity record the
//! handover names — read off the record, never off a field.
//!
//! ## ⛔⛔ Two successors are settled by the identity, and by nothing this crate can compute
//!
//! A fork here is not the fork the policy chain has. There, two *different* keys the parent
//! authorised answer one node, neither can produce a third, and taking the lowest
//! [`space_founder_transition_id`] is fair arithmetic. Here every rival at a step is signed by the
//! **same** key — the founder in force — and [`SpaceFounderTransition::rotated_at`] is free-form text
//! *inside* the transcript. ⇒ that key can re-sign until an id lands below any target, in about two
//! tries on average, and **whoever holds it wins whatever the arithmetic is**. That key is precisely
//! the one the record exists to retire.
//!
//! ⇒ **the deciding authority is outside these records, and it already exists**: the founder DID's own
//! identity line, read from the DID's server and proved step by step by [`crate::identity`]. A
//! transition is a step of a Space *following* an identity handover, so it is on the chain only if the
//! pair it names — [`SpaceFounderTransition::prev_identity_fp`] to
//! [`SpaceFounderTransition::next_identity_fp`] — is an **adjacent pair on that line**.
//!
//! - A rival naming a key the identity never handed over to is an off-line claim. It moves the
//!   founder authority nowhere and it freezes nothing — it is simply not a step this account took.
//! - Two rivals naming the same step are one intention on two machines, and lowest id settles them,
//!   as everywhere else.
//! - A line that cannot be read or cannot be proved is [`SpaceRefusal::SuccessionUnresolved`], never
//!   a quiet fall back to the key in force before the transition — which is the retired one.
//!
//! ⚠ **The line must be complete, genesis first.** A partial one cannot tell *not on this account's
//! line* from *further back than I can see*, and the second read as the first is how a genuine old
//! succession would be dropped and a retired key left holding the Space.
//!
//! ⓘ A Space may lag its identity by any number of steps: the walk follows what it holds and reports
//! [`SpaceFounderStanding::Incomplete`] when the account has moved past it. Lagging is not a licence —
//! the key in force is still a key the identity has retired, and what it may write is what it already
//! wrote.

use crate::framing::transcript;
use crate::info::{space_founder_accept_domain, space_founder_domain, space_founder_id_domain};
use crate::space::{Result, SpaceRefusal};
use wisy_crypto::encoding::base32_crockford;
use wisy_crypto::hash::sha256;
use wisy_crypto::sign::{verify, Ed25519KeyPair};

/// Founder-transition record schema version.
pub const SPACE_FOUNDER_VERSION: u16 = 1;

/// One step of a Space's founding authority from one key to the next.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpaceFounderTransition {
    /// Schema version.
    pub version: u16,
    /// Which Space this is about.
    pub space_id: String,
    /// The [`space_founder_transition_id`] of the transition this one succeeds, or `None` for the
    /// first. The chain, for the same reason the policy record carries one rather than a `seq`.
    pub prev: Option<String>,
    /// The authority chain's head when this was signed, or `None` if the Space had no policy yet.
    ///
    /// ⛔⛔ **A waypoint the head walk must pass through**, which is what stops the retired key from
    /// forking the chain below this point. See the module note.
    pub at_policy: Option<String>,
    /// The display revision current when this was signed, by [`crate::space::space_profile_id`], or
    /// `None` if the Space had no profile yet.
    ///
    /// ⛔⛔ **The same waypoint for the other chain, and it is not optional reasoning.**
    /// [`Self::from_profile_seq`] protects every revision *above* the transition and nothing *at* it
    /// — the current revision sits one below, which is still the retired key's own seq to sign. So
    /// the retired key publishes a rival at that seq and the display tiebreak decides what the Space
    /// is called, for ever, with every other rule satisfied.
    pub at_profile: Option<String>,
    /// The first display revision the retired key may no longer sign.
    ///
    /// ⚡ Set by the signer to one past [`Self::at_profile`]'s `seq`, so nothing already published
    /// stops being admissible and nothing new can be signed by the key being retired.
    ///
    /// ⚠ Never decreases along the chain — a later transition that reached backwards would hand the
    /// newest key authority over revisions its predecessors had already settled.
    pub from_profile_seq: u64,
    /// When the signer says they signed it (ISO-8601, opaque here).
    ///
    /// ⚠ Display only, exactly like every other timestamp in this crate. No rule reads it; a
    /// signed clock is a claim by the signer, and both positions above are checkable instead.
    pub rotated_at: String,
    /// The account this moves **within**.
    ///
    /// ⛔⛔ **One DID, not a giver and a receiver.** This record is the Space half of an identity
    /// handover ([`crate::identity`]) and nothing else: the account keeps its DID and changes its
    /// key, and the Space has to follow. A second DID here would be a Space *sale* — a different
    /// feature, with a different consent question, that nobody has asked for and that this record
    /// must not quietly become.
    pub did: String,
    /// The identity fingerprint being retired — the `prevIdentityFp` of the very rotation this
    /// continues.
    pub prev_identity_fp: String,
    /// The identity fingerprint taking over.
    ///
    /// ⚡ Together with [`Self::prev_identity_fp`] this names the exact handover, so a reader holding
    /// the two identity records can check that this transition is the Space half of *that* rotation
    /// rather than a key the signer simply typed in.
    pub next_identity_fp: String,
    /// The key that becomes the founder authority. **Read off the successor's identity record**, and
    /// never a free choice — see the module note.
    pub next_signing_public: [u8; 32],
    /// The key that signed. **Must be the founder authority in force**, and nothing else.
    pub signer_signing_public: [u8; 32],
    /// The signature over [`space_founder_transcript`].
    pub signature: [u8; 64],
    /// The successor's signature over [`space_founder_accept_transcript`] — the same effect, accepted
    /// by the key it is handed to.
    ///
    /// ⛔⛔ **Not a countersignature of the successor's name, but of the whole position.** Everything
    /// the retired key could vary and grind — the pinned policy link, the pinned revision, the seq
    /// floor, the stamp — is inside the transcript this covers. See the module note.
    pub next_signature: [u8; 64],
}

/// The canonical bytes a founder transition's signature covers.
pub fn space_founder_transcript(t: &SpaceFounderTransition) -> Vec<u8> {
    transcript(space_founder_domain())
        .u64(t.version as u64)
        .text(&t.space_id)
        .opt_text(t.prev.as_deref())
        .opt_text(t.at_policy.as_deref())
        .opt_text(t.at_profile.as_deref())
        .u64(t.from_profile_seq)
        .text(&t.rotated_at)
        .text(&t.did)
        .text(&t.prev_identity_fp)
        .text(&t.next_identity_fp)
        .field(&t.next_signing_public)
        .field(&t.signer_signing_public)
        .into_bytes()
}

/// The canonical bytes the **successor's** acceptance covers — the predecessor's whole transcript,
/// under a head of its own.
///
/// ⛔⛔ **The whole transcript, not a digest of the interesting fields.** A summary is a list somebody
/// has to keep in step with the record, and the day a field is added and not listed the successor is
/// accepting something narrower than what was signed. ⓘ A separate head keeps the two signatures from
/// being interchangeable: identical bytes signed in two roles is one signature replayable as either.
pub fn space_founder_accept_transcript(t: &SpaceFounderTransition) -> Vec<u8> {
    transcript(space_founder_accept_domain())
        .field(&space_founder_transcript(t))
        .into_bytes()
}

/// Sign a founder transition. The signer's own key goes into the transcript, so the record cannot be
/// re-attributed by editing the field beside the signature.
///
/// ⚠ **Not a complete record on its own.** Until the successor has run
/// [`accept_space_founder_transition`] over the same fields, this is a position one key proposed, and
/// [`verify_space_founder_transition_record`] refuses it.
pub fn sign_space_founder_transition(
    signing: &Ed25519KeyPair,
    t: &SpaceFounderTransition,
) -> [u8; 64] {
    let mut with_key = t.clone();
    with_key.signer_signing_public = signing.public_bytes();
    signing.sign(&space_founder_transcript(&with_key))
}

/// Accept a founder transition under the key it hands authority to.
///
/// ⛔ The key is not taken on trust: what [`verify_space_founder_transition_record`] checks is that
/// this signature verifies under [`SpaceFounderTransition::next_signing_public`], which the engine in
/// turn reads off the successor's own identity record.
pub fn accept_space_founder_transition(
    next_signing: &Ed25519KeyPair,
    t: &SpaceFounderTransition,
) -> [u8; 64] {
    next_signing.sign(&space_founder_accept_transcript(t))
}

/// A transition's own name — what its successor names as [`SpaceFounderTransition::prev`], and the
/// rkey it is published at.
///
/// ⓘ Crockford Base32, like [`crate::space::space_id`] and [`crate::space::space_policy_id`]: it is an
/// address as well as a value, and one value gets one encoding.
///
/// ⓘ **Both signatures are inside it**, so the id names the whole record. Ed25519 is deterministic,
/// so two devices producing the same effect produce the same bytes and therefore one id — which is
/// why agreeing records need no dedupe rule beyond the arithmetic that is already here.
pub fn space_founder_transition_id(t: &SpaceFounderTransition) -> String {
    base32_crockford(&sha256(
        &transcript(space_founder_id_domain())
            .field(&space_founder_transcript(t))
            .field(&t.signature)
            .field(&t.next_signature)
            .into_bytes(),
    ))
}

/// Whether a record is a well-formed transition signed by the key it itself carries — with no Space,
/// no genesis and no parent consulted, and returning the Space it names.
///
/// ⚡ The same separation the policy chain has, for the same reason: a successor routinely reaches a
/// reader before the transition it names, and a reader that refuses what it cannot yet place loses it
/// for good. Holding is not honouring — [`space_founder_chain`] decides what is on the chain, every
/// time it is asked.
pub fn verify_space_founder_transition_record(t: &SpaceFounderTransition) -> Result<String> {
    if t.version != SPACE_FOUNDER_VERSION {
        return Err(SpaceRefusal::UnsupportedVersion { claimed: t.version });
    }
    // ⚠ Refused before the signature, because a key handing authority to itself is a well-formed
    // signature over a statement that says nothing — and admitting it would put a no-op link on the
    // chain that a rival could then be measured against.
    if t.next_signing_public == t.signer_signing_public {
        return Err(SpaceRefusal::SucceedsItself);
    }
    verify(
        &t.signer_signing_public,
        &space_founder_transcript(t),
        &t.signature,
    )
    .map_err(|_| SpaceRefusal::NotSignedByItsOwnKey)?;
    // ⛔⛔ The half that makes a position a decision rather than a proposal. Without it a retired key
    // mints as many `K0 → K1` records as it likes, each pinning a different policy link and revision,
    // and grinds the stamp until one of them wins whatever tiebreak the walk applies.
    verify(
        &t.next_signing_public,
        &space_founder_accept_transcript(t),
        &t.next_signature,
    )
    .map_err(|_| SpaceRefusal::NotAcceptedBySuccessor)?;
    Ok(t.space_id.clone())
}

/// Verify a transition as the successor of the parent it names, signed by the founder in force.
///
/// ⛔⛔ **`founder_in_force` is the founder key alone and never an authority set.** Passing
/// [`crate::space::space_authority`] here would let any manager hand the Space to themselves.
pub fn verify_space_founder_transition(
    t: &SpaceFounderTransition,
    space_id: &str,
    founder_in_force: &[u8; 32],
    parent: Option<&SpaceFounderTransition>,
) -> Result<()> {
    let claimed = verify_space_founder_transition_record(t)?;
    if claimed != space_id {
        return Err(SpaceRefusal::WrongSpace {
            claimed,
            expected: space_id.to_string(),
        });
    }

    let expected = parent.map(space_founder_transition_id);
    if t.prev != expected {
        return Err(SpaceRefusal::SuccessionDidNotFollow {
            claimed: t.prev.clone(),
            expected,
        });
    }
    if &t.signer_signing_public != founder_in_force {
        return Err(SpaceRefusal::NotTheFounder);
    }
    let floor = parent.map(|p| p.from_profile_seq).unwrap_or(0);
    if t.from_profile_seq < floor {
        return Err(SpaceRefusal::SuccessionWentBackwards {
            claimed: t.from_profile_seq,
            at_least: floor,
        });
    }
    Ok(())
}

/// One identity a DID has been, as the succession walk needs it.
///
/// ⓘ The signing key is here as well as the fingerprint because a fingerprint hashes two keys: a
/// reader holding only the hash can say *this identity* but not *this key*, and the Space's authority
/// is a key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FounderIdentityStep {
    /// This identity's fingerprint.
    pub identity_fp: String,
    /// This identity's Ed25519 signing public key.
    pub signing_public: [u8; 32],
}

/// The founder DID's own identity line — the authority that decides which signed statement the
/// account meant.
#[derive(Clone, Copy, Debug)]
pub enum FounderLineage<'a> {
    /// It could not be read from the DID's server, or could not be proved from the records held.
    Unresolved,
    /// Every identity this DID has been, **genesis first and current last**, each step proved.
    ///
    /// ⚠ Complete or it is [`FounderLineage::Unresolved`]. A partial line cannot tell *off this
    /// account's line* from *further back than I can see*.
    Resolved(&'a [FounderIdentityStep]),
}

/// Whether the Space's founding authority has caught up with the identity that holds it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SpaceFounderStanding {
    /// The key in force is the identity's current one.
    Current,
    /// The account has moved on past what this Space's transitions carry.
    ///
    /// ⚠ **Not a licence for the key in force.** It is a key the identity has retired; what it may
    /// write is what it already wrote, and the missing step is a step somebody has to publish.
    Incomplete,
    /// There was nothing to weigh and no line to weigh it against, so this says nothing.
    ///
    /// ⓘ A separate word rather than [`SpaceFounderStanding::Current`], because *the key in force is
    /// the account's* and *I did not look* are two different sentences and only one of them is a
    /// claim.
    Unknown,
}

/// The succession in force, and whether it has caught up.
#[derive(Clone, Debug)]
pub struct SpaceSuccession<'a> {
    /// The settled transitions, oldest first.
    pub chain: Vec<&'a SpaceFounderTransition>,
    /// Where the chain's end stands against the identity line.
    pub standing: SpaceFounderStanding,
}

/// Whether `(prev, next)` is a step this account actually took, on a line given genesis first.
fn adjacent_on(line: &[FounderIdentityStep], t: &SpaceFounderTransition) -> Option<usize> {
    line.windows(2).position(|pair| {
        pair[0].identity_fp == t.prev_identity_fp && pair[1].identity_fp == t.next_identity_fp
    })
}

/// The succession in force, computed from every transition held for the Space and settled against
/// the founder DID's identity line.
///
/// ⚡⚡ **A walk over the set, never a memory of arrival order** — the same shape as
/// [`crate::space::space_policy_head`], and the same reason. Start at the root and take the
/// admissible successor at each step. Returned oldest first, so a caller can apply the positions in
/// order.
///
/// ## ⛔⛔ Where this stops being the policy walk
///
/// See the module note for why lowest id cannot settle a step here: every rival at one is signed by
/// the same key, and that key can grind ids. ⇒ a rival is on the chain only if the identity pair it
/// names is an **adjacent pair on `lineage`**, so the deciding fact is one the founder's key cannot
/// manufacture — the account's own published, proved succession.
///
/// - No admissible rival stands on the line ⇒ the walk stops, and the authority is what it was. An
///   off-line claim moves nothing and **freezes nothing**.
/// - Several rivals name one step ⇒ one intention, two machines; lowest id.
/// - Several rivals name *different* steps of the same line ⇒ the earliest one, because a Space
///   follows the identity step by step and cannot skip one it has not been handed.
/// - [`FounderLineage::Unresolved`] with anything to weigh ⇒ [`SpaceRefusal::SuccessionUnresolved`].
///   ⛔ Never the key in force before the transition, which is the retired one.
pub fn space_founder_chain<'a>(
    space_id: &str,
    genesis_key: &[u8; 32],
    held: &'a [SpaceFounderTransition],
    lineage: FounderLineage<'_>,
) -> Result<SpaceSuccession<'a>> {
    let mut chain: Vec<&'a SpaceFounderTransition> = Vec::new();
    let mut founder = *genesis_key;
    // Bounded by the records held, and each step consumes at least one. A cycle is impossible anyway:
    // a transition's id covers the parent it names.
    for _ in 0..held.len() {
        let admissible: Vec<&'a SpaceFounderTransition> = held
            .iter()
            .filter(|c| {
                verify_space_founder_transition(c, space_id, &founder, chain.last().copied())
                    .is_ok()
            })
            .collect();
        if admissible.is_empty() {
            break;
        }
        // ⚠ Asked only once there is something to weigh: a Space whose founder never moved needs no
        // identity line at all, and demanding one would make every ordinary read depend on a network
        // call that can fail.
        let FounderLineage::Resolved(line) = lineage else {
            return Err(SpaceRefusal::SuccessionUnresolved);
        };
        // ⓘ The step's position on the line is the sort key, then the id — so a Space that holds two
        // steps at once takes them in the order the account took them, and two records of one step
        // settle by arithmetic because they are the same answer.
        let step = admissible
            .into_iter()
            .filter_map(|c| adjacent_on(line, c).map(|at| (at, c)))
            .min_by_key(|(at, c)| (*at, space_founder_transition_id(c)));
        let Some((_, step)) = step else {
            break;
        };
        founder = step.next_signing_public;
        chain.push(step);
    }
    let standing = match lineage {
        FounderLineage::Resolved(line) => match (line.last(), chain.last()) {
            // ⓘ Compared by fingerprint once the Space has moved at all: two identities of one
            // account can share a signing key, and *the same key* would then read as *the same
            // identity*. Before the first step there is only the genesis key to compare.
            (Some(head), Some(last)) if head.identity_fp == last.next_identity_fp => {
                SpaceFounderStanding::Current
            }
            (Some(head), None) if head.signing_public == founder => SpaceFounderStanding::Current,
            // ⓘ Includes a founder key that is nowhere on the line — a Space founded under a key the
            // account has since retired without ever moving the Space. Which is the lag, exactly.
            (Some(_), _) => SpaceFounderStanding::Incomplete,
            (None, _) => SpaceFounderStanding::Unknown,
        },
        // Nothing was weighed, or the walk would have refused above.
        FounderLineage::Unresolved => SpaceFounderStanding::Unknown,
    };
    Ok(SpaceSuccession { chain, standing })
}

/// The founder authority in force: the genesis key until a settled transition moves it.
pub fn space_founder_key(genesis_key: &[u8; 32], chain: &[&SpaceFounderTransition]) -> [u8; 32] {
    chain
        .last()
        .map(|t| t.next_signing_public)
        .unwrap_or(*genesis_key)
}

/// The founder key entitled to sign a display revision at `seq`.
///
/// ⚡ This is the whole of *"historical signatures still verify, future ones do not"*. A revision below
/// a transition's [`SpaceFounderTransition::from_profile_seq`] is measured against the key that held
/// authority then; one at or above it is measured against the successor.
pub fn space_founder_key_at_profile_seq(
    genesis_key: &[u8; 32],
    chain: &[&SpaceFounderTransition],
    seq: u64,
) -> [u8; 32] {
    let mut key = *genesis_key;
    for t in chain {
        if t.from_profile_seq <= seq {
            key = t.next_signing_public;
        }
    }
    key
}

/// Each transition on the chain paired with the key it **retired**, oldest first.
///
/// ⚡ The pair is what a positional rule needs and what a caller cannot assemble from the chain
/// alone: a transition names the key it hands *to*, and every rule about what a retired key may still
/// have written is about the key it took *from*.
pub fn space_founder_steps<'a>(
    genesis_key: &[u8; 32],
    chain: &[&'a SpaceFounderTransition],
) -> Vec<(&'a SpaceFounderTransition, [u8; 32])> {
    let mut retired = *genesis_key;
    let mut steps = Vec::with_capacity(chain.len());
    for t in chain {
        steps.push((*t, retired));
        retired = t.next_signing_public;
    }
    steps
}

/// Every key that has held this Space's founding authority, genesis first, current last.
///
/// ⚠ **For reading a history, never for deciding a write.** A key in here that is not
/// [`space_founder_key`] is retired: it signed things that still stand, and it may sign nothing more.
pub fn space_founder_line(
    genesis_key: &[u8; 32],
    chain: &[&SpaceFounderTransition],
) -> Vec<[u8; 32]> {
    let mut keys = vec![*genesis_key];
    for t in chain {
        if !keys.contains(&t.next_signing_public) {
            keys.push(t.next_signing_public);
        }
    }
    keys
}

/// A Space authority that was **walked**, as something a consumer receives and cannot mint.
///
/// ## ⛔⛔ Why this type exists, stated plainly
///
/// The layer above used to take `VerifiedAuthority::from_engine_verified(did, key, scope)` — a public
/// constructor whose precondition lived in its name. Any caller could type a DID and 32 bytes and pass
/// the result off as the Engine's answer, and everything downstream of it was exact about a value
/// nobody had checked. **A name is not a boundary.** ⓘ The comment on that constructor said as much
/// and it was still the whole of the defence.
///
/// ⇒ the fields are private, there is one constructor, and that constructor is the walk:
/// [`verify_space_authority`] verifies the genesis signature, derives the `space_id` from it, settles
/// the succession against the founder's proved identity line through [`space_founder_chain`], honours
/// the reader's authority floor, and derives the founder key from the chain. Nothing on the way in is
/// carried through unchecked.
///
/// ## ⚠⚠ The honest residual, named rather than hidden
///
/// Two inputs are still the caller's: the **identity lineage** and the **held transitions**. Both are
/// verified — the lineage record by record, each transition against the handover its own records prove
/// — but that verification is `wisy-engine`'s, because identity-record verification lives there. ⇒
/// this constructor is only as strong as the lineage it is handed, and that is the same split every
/// other rule in this workspace keeps between *establishing* a fact and *acting* on one. What it
/// removes is the ability to skip the walk entirely.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedSpaceAuthority {
    space_id: String,
    founder_did: String,
    founder_signing_public: [u8; 32],
    scope_path: Vec<String>,
    standing: SpaceFounderStanding,
    chain: Vec<SpaceFounderTransition>,
}

/// The outermost segment of every Space scope path.
///
/// ⓘ A constant rather than a literal at each site, because a scope path is compared segment by
/// segment: one caller writing `"spaces"` would produce an authority that governs nothing and refuses
/// everything, which reads exactly like a permissions bug.
pub const SPACE_SCOPE_SEGMENT: &str = "space";

impl VerifiedSpaceAuthority {
    /// The id derived from the genesis signature — **not** a value anybody supplied.
    pub fn space_id(&self) -> &str {
        &self.space_id
    }
    /// The founder's DID as the genesis claims it. ⚠ Display only, exactly as on the genesis.
    pub fn founder_did(&self) -> &str {
        &self.founder_did
    }
    /// The founding key in force at the end of the settled chain.
    pub fn founder_signing_public(&self) -> &[u8; 32] {
        &self.founder_signing_public
    }
    /// The scope this authority governs: `["space", <space_id>]`.
    pub fn scope_path(&self) -> &[String] {
        &self.scope_path
    }
    /// `"current"`, `"incomplete"` or `"unknown"` — the word every reader hands back.
    pub fn standing(&self) -> SpaceFounderStanding {
        self.standing
    }
    /// The settled transitions, oldest first.
    pub fn chain(&self) -> &[SpaceFounderTransition] {
        &self.chain
    }

    /// Whether this authority covers `resource`.
    ///
    /// ⚠⚠ **This is what makes a proved authority resource-bound**, and it is the reason a token for
    /// one Space cannot be presented about another: containment is a prefix over segments, one way
    /// only. An authority over a Space covers a section inside it; an authority over a section covers
    /// nothing above it.
    pub fn governs(&self, resource: &[String]) -> bool {
        self.scope_path.len() <= resource.len()
            && self.scope_path.iter().zip(resource).all(|(a, b)| a == b)
    }
}

impl crate::authz::private::Sealed for VerifiedSpaceAuthority {}

impl crate::authz::RootAuthority for VerifiedSpaceAuthority {
    fn signing_public(&self) -> &[u8; 32] {
        &self.founder_signing_public
    }
    fn scope_path(&self) -> &[String] {
        &self.scope_path
    }
}

/// Walk a Space's authority and return what was proved — the **only** constructor of
/// [`VerifiedSpaceAuthority`].
///
/// `held` are the transitions this reader holds whose carried records prove the handover they name;
/// `lineage` is the founder DID's own verified identity line; `proved_floor_key` is the founding key
/// this reader has **already established** held the Space, if any.
///
/// ⛔⛔ **The floor is honoured monotonically here, not by the caller.** A settled succession is derived
/// from records somebody serves, so a repository that stops serving a transition has un-settled it and
/// the reader falls back to the key that transition *retired* — the attack is to withhold and it needs
/// no forgery. ⇒ a chain that has not reached the key this reader already proved is not a shorter
/// chain, it is an incomplete one.
pub fn verify_space_authority(
    genesis: &crate::space::SpaceGenesis,
    held: &[SpaceFounderTransition],
    lineage: FounderLineage<'_>,
    proved_floor_key: Option<&[u8; 32]>,
) -> Result<VerifiedSpaceAuthority> {
    // ⛔ Derived from the signature, never taken from a caller: an id somebody could supply is an id
    // that names whichever Space suits the answer. [[D64]]'s first clause, one more time.
    let space_id = crate::space::verify_space_genesis(genesis)?;
    let settled = space_founder_chain(&space_id, &genesis.founder_signing_public, held, lineage)?;
    let chain: Vec<SpaceFounderTransition> = settled.chain.iter().map(|t| (*t).clone()).collect();
    let founder_signing_public = space_founder_key(&genesis.founder_signing_public, &settled.chain);

    let standing = match proved_floor_key {
        Some(floor)
            if !space_founder_line(&genesis.founder_signing_public, &settled.chain)
                .iter()
                .any(|k| k == floor) =>
        {
            SpaceFounderStanding::Incomplete
        }
        _ => settled.standing,
    };

    Ok(VerifiedSpaceAuthority {
        scope_path: vec![SPACE_SCOPE_SEGMENT.to_string(), space_id.clone()],
        space_id,
        founder_did: genesis.founder_did.clone(),
        founder_signing_public,
        standing,
        chain,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::space::{
        sign_space_genesis, space_authority, verify_space_genesis, SpaceGenesis,
        SPACE_GENESIS_VERSION, SPACE_NONCE_LEN,
    };

    fn key(byte: u8) -> Ed25519KeyPair {
        Ed25519KeyPair::from_seed(&[byte; 32])
    }

    /// The account's identity line, in the order it lived them — the same synthetic fingerprints
    /// [`transition_at`] writes into a record.
    fn line(keys: &[&Ed25519KeyPair]) -> Vec<FounderIdentityStep> {
        keys.iter()
            .map(|k| FounderIdentityStep {
                identity_fp: format!("fp-{}", k.public_bytes()[0]),
                signing_public: k.public_bytes(),
            })
            .collect()
    }

    /// The settled chain, for the tests that are not about the line itself.
    fn settle<'a>(
        id: &str,
        genesis_key: &[u8; 32],
        held: &'a [SpaceFounderTransition],
        line: &[FounderIdentityStep],
    ) -> Vec<&'a SpaceFounderTransition> {
        space_founder_chain(id, genesis_key, held, FounderLineage::Resolved(line))
            .unwrap()
            .chain
    }

    fn genesis_by(k: &Ed25519KeyPair) -> SpaceGenesis {
        let nonce = [7u8; SPACE_NONCE_LEN];
        let did = "did:plc:founder";
        SpaceGenesis {
            version: SPACE_GENESIS_VERSION,
            founder_did: did.to_string(),
            created_at: "2026-08-13T00:00:00.000Z".to_string(),
            nonce,
            founder_signing_public: k.public_bytes(),
            signature: sign_space_genesis(
                k,
                SPACE_GENESIS_VERSION,
                did,
                "2026-08-13T00:00:00.000Z",
                &nonce,
            ),
        }
    }

    fn transition(
        signer: &Ed25519KeyPair,
        next: &Ed25519KeyPair,
        space_id: &str,
        parent: Option<&SpaceFounderTransition>,
        from_profile_seq: u64,
        rotated_at: &str,
    ) -> SpaceFounderTransition {
        transition_at(
            signer,
            next,
            space_id,
            parent,
            from_profile_seq,
            None,
            rotated_at,
        )
    }

    fn transition_at(
        signer: &Ed25519KeyPair,
        next: &Ed25519KeyPair,
        space_id: &str,
        parent: Option<&SpaceFounderTransition>,
        from_profile_seq: u64,
        at_profile: Option<String>,
        rotated_at: &str,
    ) -> SpaceFounderTransition {
        let mut t = SpaceFounderTransition {
            version: SPACE_FOUNDER_VERSION,
            space_id: space_id.to_string(),
            prev: parent.map(space_founder_transition_id),
            at_policy: None,
            at_profile,
            from_profile_seq,
            rotated_at: rotated_at.to_string(),
            did: "did:plc:founder".to_string(),
            prev_identity_fp: format!("fp-{}", signer.public_bytes()[0]),
            next_identity_fp: format!("fp-{}", next.public_bytes()[0]),
            next_signing_public: next.public_bytes(),
            signer_signing_public: signer.public_bytes(),
            signature: [0u8; 64],
            next_signature: [0u8; 64],
        };
        t.signature = sign_space_founder_transition(signer, &t);
        t.next_signature = accept_space_founder_transition(next, &t);
        t
    }

    /// What the retired key can make **alone**: everything but the successor's acceptance.
    fn unaccepted(
        signer: &Ed25519KeyPair,
        next: &Ed25519KeyPair,
        space_id: &str,
        parent: Option<&SpaceFounderTransition>,
        from_profile_seq: u64,
        at_profile: Option<String>,
        rotated_at: &str,
    ) -> SpaceFounderTransition {
        let mut t = transition_at(
            signer,
            next,
            space_id,
            parent,
            from_profile_seq,
            at_profile,
            rotated_at,
        );
        t.next_signature = [0u8; 64];
        t
    }

    fn profile_by(
        k: &Ed25519KeyPair,
        space_id: &str,
        seq: u64,
        name: &str,
        updated_at: &str,
    ) -> crate::space::SpaceProfile {
        let mut p = crate::space::SpaceProfile {
            version: crate::space::SPACE_PROFILE_VERSION,
            space_id: space_id.to_string(),
            seq,
            updated_at: updated_at.to_string(),
            name: name.to_string(),
            description: None,
            logo: None,
            about: None,
            cover: None,
            accent: None,
            tags: Vec::new(),
            language: None,
            listed: true,
            filing: crate::space::SpaceFiling::Open,
            signer_did: "did:plc:founder".to_string(),
            signer_signing_public: k.public_bytes(),
            signature: [0u8; 64],
        };
        p.signature = crate::space::sign_space_profile(k, &p);
        p
    }

    #[test]
    fn the_founder_hands_authority_on_and_stops_holding_it() {
        let founder = key(1);
        let successor = key(2);
        let g = genesis_by(&founder);
        let id = verify_space_genesis(&g).unwrap();

        let t = transition(
            &founder,
            &successor,
            &id,
            None,
            5,
            "2026-08-21T00:00:00.000Z",
        );
        let held = [t.clone()];
        let chain = settle(
            &id,
            &g.founder_signing_public,
            &held,
            &line(&[&founder, &successor]),
        );
        assert_eq!(chain.len(), 1);

        let now = space_founder_key(&g.founder_signing_public, &chain);
        assert_eq!(now, successor.public_bytes());
        // ⛔⛔ The whole point: the retired key is not in the authority any more, where before this
        // record existed it was in there unconditionally and for ever.
        let authority = space_authority(&now, None);
        assert!(!authority.contains(&g.founder_signing_public));
        assert!(authority.contains(&successor.public_bytes()));
    }

    #[test]
    fn a_manager_cannot_hand_the_space_to_themselves() {
        // ⛔⛔ The attack the unconditional genesis key existed to stop, arriving through the new door.
        // The signer is compared against the founder key alone, so a manager's signature is not
        // *weakly* authorised here — it is not authorised at all.
        let founder = key(1);
        let manager = key(2);
        let g = genesis_by(&founder);
        let id = verify_space_genesis(&g).unwrap();

        let grab = transition(&manager, &manager, &id, None, 1, "2026-08-21T00:00:00.000Z");
        // Signed by the manager, naming a different successor, so it is well-formed…
        assert_eq!(
            verify_space_founder_transition_record(&grab),
            Err(SpaceRefusal::SucceedsItself)
        );

        let stranger = key(3);
        let grab = transition(
            &manager,
            &stranger,
            &id,
            None,
            1,
            "2026-08-21T00:00:00.000Z",
        );
        assert_eq!(
            verify_space_founder_transition_record(&grab),
            Ok(id.clone())
        );
        // …and still not on the chain.
        assert_eq!(
            verify_space_founder_transition(&grab, &id, &g.founder_signing_public, None),
            Err(SpaceRefusal::NotTheFounder)
        );
        assert!(settle(
            &id,
            &g.founder_signing_public,
            &[grab],
            &line(&[&founder, &manager, &stranger]),
        )
        .is_empty());
    }

    #[test]
    fn a_retired_key_cannot_sign_the_next_transition() {
        let founder = key(1);
        let successor = key(2);
        let stranger = key(3);
        let g = genesis_by(&founder);
        let id = verify_space_genesis(&g).unwrap();

        let first = transition(
            &founder,
            &successor,
            &id,
            None,
            5,
            "2026-08-21T00:00:00.000Z",
        );
        // The old key tries to hand the Space on again, from where it used to stand.
        let again = transition(
            &founder,
            &stranger,
            &id,
            Some(&first),
            6,
            "2026-08-21T01:00:00.000Z",
        );
        let held = [first.clone(), again.clone()];
        let chain = settle(
            &id,
            &g.founder_signing_public,
            &held,
            &line(&[&founder, &successor, &stranger]),
        );
        assert_eq!(chain, vec![&first]);
        assert_eq!(
            space_founder_key(&g.founder_signing_public, &chain),
            successor.public_bytes()
        );
    }

    #[test]
    fn a_history_is_still_readable_under_the_key_that_signed_it() {
        // ⚡⚡ The other half of the rule. A revision below the pin is measured against the old key, so
        // moving an identity does not take the Space's name off it until somebody writes a new one.
        let founder = key(1);
        let successor = key(2);
        let g = genesis_by(&founder);
        let id = verify_space_genesis(&g).unwrap();

        let t = transition(
            &founder,
            &successor,
            &id,
            None,
            5,
            "2026-08-21T00:00:00.000Z",
        );
        let held = [t];
        let chain = settle(
            &id,
            &g.founder_signing_public,
            &held,
            &line(&[&founder, &successor]),
        );

        for seq in 0..5 {
            assert_eq!(
                space_founder_key_at_profile_seq(&g.founder_signing_public, &chain, seq),
                g.founder_signing_public,
                "revision {seq} was signed while the founder still held the Space",
            );
        }
        for seq in 5..8 {
            assert_eq!(
                space_founder_key_at_profile_seq(&g.founder_signing_public, &chain, seq),
                successor.public_bytes(),
                "revision {seq} is past the pin and belongs to the successor",
            );
        }
        assert_eq!(
            space_founder_line(&g.founder_signing_public, &chain),
            vec![g.founder_signing_public, successor.public_bytes()]
        );
    }

    #[test]
    fn a_pin_that_reached_backwards_is_refused() {
        let founder = key(1);
        let second = key(2);
        let third = key(3);
        let g = genesis_by(&founder);
        let id = verify_space_genesis(&g).unwrap();

        let first = transition(&founder, &second, &id, None, 9, "2026-08-21T00:00:00.000Z");
        let backwards = transition(
            &second,
            &third,
            &id,
            Some(&first),
            4,
            "2026-08-21T01:00:00.000Z",
        );
        assert_eq!(
            verify_space_founder_transition(&backwards, &id, &second.public_bytes(), Some(&first)),
            Err(SpaceRefusal::SuccessionWentBackwards {
                claimed: 4,
                at_least: 9
            })
        );
    }

    #[test]
    fn two_successors_are_settled_by_the_line_the_account_actually_walked() {
        // ⚡⚡ This test has now been wrong twice, in opposite directions, and both wrong versions read
        // perfectly reasonably. First it asserted lowest id — which is a rule the key that signs both
        // rivals simply wins. Then it asserted that a contest has no answer — which handed that same
        // key a permanent freeze instead of a theft. ⇒ neither answer is in these records: the
        // account's own identity line is, and it says which of the two happened.
        let founder = key(1);
        let real = key(2);
        let invented = key(3);
        let g = genesis_by(&founder);
        let id = verify_space_genesis(&g).unwrap();

        let phone = transition(&founder, &real, &id, None, 5, "2026-08-21T00:00:00.000Z");
        let claim = transition(
            &founder,
            &invented,
            &id,
            None,
            5,
            "2026-08-21T00:00:01.000Z",
        );
        let walked = line(&[&founder, &real]);

        for held in [
            [phone.clone(), claim.clone()],
            [claim.clone(), phone.clone()],
        ] {
            let chain = settle(&id, &g.founder_signing_public, &held, &walked);
            assert_eq!(chain, vec![&phone], "read in either order");
            assert_eq!(
                space_founder_key(&g.founder_signing_public, &chain),
                real.public_bytes()
            );
        }
    }

    #[test]
    fn a_claim_off_the_line_is_not_a_freeze_and_not_a_transfer() {
        // ⛔ The residual the previous shape left standing: publish one rival and the Space's founding
        // authority is unreadable for everybody. Here the only rival is off the line, so it is not a
        // step this account took — the authority stays exactly where it was, and nothing is stuck.
        let founder = key(1);
        let g = genesis_by(&founder);
        let id = verify_space_genesis(&g).unwrap();

        let claim = transition(&founder, &key(9), &id, None, 5, "2026-08-21T00:00:00.000Z");
        let held = [claim];
        let never_moved = line(&[&founder]);

        let succession = space_founder_chain(
            &id,
            &g.founder_signing_public,
            &held,
            FounderLineage::Resolved(&never_moved),
        )
        .unwrap();
        assert!(succession.chain.is_empty());
        assert_eq!(succession.standing, SpaceFounderStanding::Current);
        assert_eq!(
            space_founder_key(&g.founder_signing_public, &succession.chain),
            g.founder_signing_public,
        );
    }

    #[test]
    fn a_line_that_cannot_be_read_is_unresolved_and_never_the_retired_key() {
        // ⛔⛔ The failure this refusal exists for is the quiet one: with no line to judge against, a
        // walk that simply dropped what it could not weigh would answer with the key in force *before*
        // the transition — which is the key the transition retires — and every signature would still
        // verify.
        let founder = key(1);
        let successor = key(2);
        let g = genesis_by(&founder);
        let id = verify_space_genesis(&g).unwrap();

        let t = transition(
            &founder,
            &successor,
            &id,
            None,
            5,
            "2026-08-21T00:00:00.000Z",
        );
        assert_eq!(
            space_founder_chain(
                &id,
                &g.founder_signing_public,
                &[t],
                FounderLineage::Unresolved
            )
            .err(),
            Some(SpaceRefusal::SuccessionUnresolved),
        );

        // ⓘ And a Space with nothing to weigh does not need the line at all, so an unreadable identity
        // does not take every ordinary Space down with it.
        let quiet = space_founder_chain(
            &id,
            &g.founder_signing_public,
            &[],
            FounderLineage::Unresolved,
        )
        .unwrap();
        assert!(quiet.chain.is_empty());
        assert_eq!(quiet.standing, SpaceFounderStanding::Unknown);
    }

    #[test]
    fn a_space_follows_the_identity_step_by_step_and_may_lag_behind_it() {
        // ⚡⚡ Two handovers, and the Space holding one of them. The key in force is the one it was
        // handed, and the standing says out loud that the account has moved on — because *the key in
        // force is the account's* and *the Space has not caught up* must not read the same.
        let first = key(1);
        let second = key(2);
        let third = key(3);
        let g = genesis_by(&first);
        let id = verify_space_genesis(&g).unwrap();
        let walked = line(&[&first, &second, &third]);

        let one = transition(&first, &second, &id, None, 5, "2026-08-21T00:00:00.000Z");
        let two = transition(
            &second,
            &third,
            &id,
            Some(&one),
            9,
            "2026-08-22T00:00:00.000Z",
        );

        let lagging = [one.clone()];
        let behind = space_founder_chain(
            &id,
            &g.founder_signing_public,
            &lagging,
            FounderLineage::Resolved(&walked),
        )
        .unwrap();
        assert_eq!(behind.chain, vec![&one]);
        assert_eq!(behind.standing, SpaceFounderStanding::Incomplete);
        assert_eq!(
            space_founder_key(&g.founder_signing_public, &behind.chain),
            second.public_bytes(),
        );

        for held in [[one.clone(), two.clone()], [two.clone(), one.clone()]] {
            let caught_up = space_founder_chain(
                &id,
                &g.founder_signing_public,
                &held,
                FounderLineage::Resolved(&walked),
            )
            .unwrap();
            assert_eq!(caught_up.chain, vec![&one, &two]);
            assert_eq!(caught_up.standing, SpaceFounderStanding::Current);
        }

        // ⚠ A Space founded and never moved, by an account that has: the key in force is a key the
        // identity has retired, and saying so is the whole of the answer.
        let never_moved = space_founder_chain(
            &id,
            &g.founder_signing_public,
            &[],
            FounderLineage::Resolved(&walked),
        )
        .unwrap();
        assert!(never_moved.chain.is_empty());
        assert_eq!(never_moved.standing, SpaceFounderStanding::Incomplete);
    }

    #[test]
    fn a_transition_for_another_space_is_not_spliced_onto_this_one() {
        let founder = key(1);
        let g = genesis_by(&founder);
        let id = verify_space_genesis(&g).unwrap();

        let elsewhere = transition(
            &founder,
            &key(2),
            "OTHERSPACE",
            None,
            5,
            "2026-08-21T00:00:00.000Z",
        );
        assert!(matches!(
            verify_space_founder_transition(&elsewhere, &id, &g.founder_signing_public, None),
            Err(SpaceRefusal::WrongSpace { .. })
        ));
    }

    #[test]
    fn a_tampered_transition_is_refused_by_its_own_signature() {
        let founder = key(1);
        let g = genesis_by(&founder);
        let id = verify_space_genesis(&g).unwrap();

        let mut edited = transition(&founder, &key(2), &id, None, 5, "2026-08-21T00:00:00.000Z");
        edited.next_signing_public = key(9).public_bytes();
        assert_eq!(
            verify_space_founder_transition_record(&edited),
            Err(SpaceRefusal::NotSignedByItsOwnKey)
        );

        let mut moved = transition(&founder, &key(2), &id, None, 5, "2026-08-21T00:00:00.000Z");
        moved.from_profile_seq = 1;
        assert_eq!(
            verify_space_founder_transition_record(&moved),
            Err(SpaceRefusal::NotSignedByItsOwnKey)
        );
    }

    #[test]
    fn a_successor_can_write_the_first_policy_a_space_ever_had() {
        // ⛔⛔ A Space founded and never configured, then handed on. There is no policy to pin, so the
        // transition names none — and the head walk has to apply it at the root anyway, or the
        // successor owns a Space they can never name a manager in.
        use crate::space::{space_policy_head, SpaceManager, SpacePolicy, SPACE_POLICY_VERSION};

        let founder = key(1);
        let successor = key(2);
        let g = genesis_by(&founder);
        let id = verify_space_genesis(&g).unwrap();

        let t = transition(
            &founder,
            &successor,
            &id,
            None,
            1,
            "2026-08-21T00:00:00.000Z",
        );
        let held = [t];
        let chain = settle(
            &id,
            &g.founder_signing_public,
            &held,
            &line(&[&founder, &successor]),
        );
        assert_eq!(chain.len(), 1);

        let mut first = SpacePolicy {
            version: SPACE_POLICY_VERSION,
            space_id: id.clone(),
            prev: None,
            updated_at: "2026-08-21T01:00:00.000Z".to_string(),
            managers: vec![SpaceManager {
                did: "did:plc:helper".to_string(),
                signing_public: key(4).public_bytes(),
            }],
            signer_did: "did:plc:founder".to_string(),
            signer_signing_public: successor.public_bytes(),
            signature: [0u8; 64],
        };
        first.signature = crate::space::sign_space_policy(&successor, &first);

        let policies = [first.clone()];
        assert_eq!(
            space_policy_head(&id, &g.founder_signing_public, &policies, &chain),
            Some(&first),
            "the successor holds the Space, so the first policy it writes is the chain's root",
        );
    }

    #[test]
    fn a_retired_key_cannot_ground_a_lower_id_sibling_and_take_the_space_back() {
        // ⛔⛔ Settling siblings by lowest id is safe where every sibling was signed by *different*
        // authorised keys — a fork among equals. Here both siblings are signed by the same key, and
        // that key can mint as many as it likes: `rotated_at` is free-form and inside the transcript,
        // so a few hundred tries buy an id below any target. ⇒ arithmetic cannot settle this, and
        // agreeing on the successor is the only thing that makes two siblings the same answer.
        let founder = key(1);
        let successor = key(2);
        let thief = key(9);
        let g = genesis_by(&founder);
        let id = verify_space_genesis(&g).unwrap();

        let real = transition(
            &founder,
            &successor,
            &id,
            None,
            5,
            "2026-08-21T00:00:00.000Z",
        );
        let target = space_founder_transition_id(&real);

        let mut ground = None;
        for n in 0..4096u32 {
            let stamp = format!("2026-08-21T00:00:00.{n:03}Z");
            let rival = transition(&founder, &thief, &id, None, 5, &stamp);
            if space_founder_transition_id(&rival) < target {
                ground = Some(rival);
                break;
            }
        }
        let rival = ground.expect("a lower id is a few hundred tries away, which is the point");

        // ⇒ the grinding buys nothing, because the sort never reaches the id: the thief's key is not
        // one this account's identity ever handed over to, so its record is not a step and is not
        // weighed against the real one at all.
        let walked = line(&[&founder, &successor]);
        for held in [[real.clone(), rival.clone()], [rival.clone(), real.clone()]] {
            let chain = settle(&id, &g.founder_signing_public, &held, &walked);
            assert_eq!(chain, vec![&real], "read in either order");
            assert_eq!(
                space_founder_key(&g.founder_signing_public, &chain),
                successor.public_bytes(),
            );
        }
    }

    #[test]
    fn two_identical_intentions_still_settle() {
        // ⚡ The legitimate fork the settlement rule exists for: one founder, two machines, one
        // successor. They agree about the key, so they are the same answer and the walk takes one.
        let founder = key(1);
        let successor = key(2);
        let g = genesis_by(&founder);
        let id = verify_space_genesis(&g).unwrap();

        let phone = transition(
            &founder,
            &successor,
            &id,
            None,
            5,
            "2026-08-21T00:00:00.000Z",
        );
        let laptop = transition(
            &founder,
            &successor,
            &id,
            None,
            5,
            "2026-08-21T00:00:01.000Z",
        );
        let winner = if space_founder_transition_id(&phone) < space_founder_transition_id(&laptop) {
            phone.clone()
        } else {
            laptop.clone()
        };

        let walked = line(&[&founder, &successor]);
        for held in [
            [phone.clone(), laptop.clone()],
            [laptop.clone(), phone.clone()],
        ] {
            let chain = settle(&id, &g.founder_signing_public, &held, &walked);
            assert_eq!(chain, vec![&winner]);
            assert_eq!(
                space_founder_key(&g.founder_signing_public, &chain),
                successor.public_bytes()
            );
        }
    }

    #[test]
    fn a_rival_the_successor_never_accepted_is_not_a_second_intention() {
        // ⛔⛔ **One identity pair is not one intention.** Both records name `K0 → K1`, so the account's
        // line settles nothing between them — what differs is the **effect**: the revision the
        // transition pins, which decides what the Space is called for ever. The retired key can mint
        // those by the thousand and grind the stamp until an id lands below the real one, and every
        // rule but this one is satisfied. ⇒ what separates them is that the successor signed one.
        let founder = key(1);
        let successor = key(2);
        let g = genesis_by(&founder);
        let id = verify_space_genesis(&g).unwrap();

        let real = transition_at(
            &founder,
            &successor,
            &id,
            None,
            5,
            Some("PINNED-BY-BOTH".to_string()),
            "2026-08-21T00:00:00.000Z",
        );
        let target = space_founder_transition_id(&real);

        let mut ground = None;
        for n in 0..4096u32 {
            let stamp = format!("2026-08-21T00:00:00.{n:03}Z");
            let rival = unaccepted(
                &founder,
                &successor,
                &id,
                None,
                5,
                Some("PINNED-BY-THE-RETIRED-KEY".to_string()),
                &stamp,
            );
            if space_founder_transition_id(&rival) < target {
                ground = Some(rival);
                break;
            }
        }
        let rival = ground.expect("a lower id is a few hundred tries away, which is the point");
        assert_eq!(
            verify_space_founder_transition_record(&rival),
            Err(SpaceRefusal::NotAcceptedBySuccessor),
            "the successor is named and has accepted nothing",
        );

        let walked = line(&[&founder, &successor]);
        for held in [[real.clone(), rival.clone()], [rival.clone(), real.clone()]] {
            let chain = settle(&id, &g.founder_signing_public, &held, &walked);
            assert_eq!(chain, vec![&real], "read in either order");
            assert_eq!(
                chain[0].at_profile.as_deref(),
                Some("PINNED-BY-BOTH"),
                "the position that stands is the one both keys signed",
            );
            assert_eq!(
                space_founder_key(&g.founder_signing_public, &chain),
                successor.public_bytes(),
            );
        }
    }

    #[test]
    fn an_acceptance_of_one_position_does_not_carry_to_another() {
        // ⚠ The obvious cheap version of the rule would have the successor sign its own name, or a
        // digest of the fields somebody remembered to list. Then one acceptance covers every position
        // the retired key cares to pin, and the rule buys nothing. The acceptance is over the whole
        // transcript, so lifting it onto a neighbouring record fails.
        let founder = key(1);
        let successor = key(2);
        let g = genesis_by(&founder);
        let id = verify_space_genesis(&g).unwrap();

        let accepted = transition_at(
            &founder,
            &successor,
            &id,
            None,
            5,
            Some("ACCEPTED".to_string()),
            "2026-08-21T00:00:00.000Z",
        );
        let mut lifted = transition_at(
            &founder,
            &successor,
            &id,
            None,
            9,
            Some("NEVER-SEEN".to_string()),
            "2026-08-21T00:00:00.000Z",
        );
        lifted.next_signature = accepted.next_signature;
        assert_eq!(
            verify_space_founder_transition_record(&lifted),
            Err(SpaceRefusal::NotAcceptedBySuccessor),
        );
    }

    #[test]
    fn a_retired_key_cannot_rename_the_space_by_rivalling_the_revision_it_left_behind() {
        // ⛔⛔ `from_profile_seq` alone protects everything *above* the transition and nothing at it.
        // The current revision sits at `from_profile_seq - 1`, which is still the retired key's to
        // sign — so it publishes a rival at that same seq, grinds the id below the real one, and
        // `space_profile_current` breaks the tie in the thief's favour. The Space keeps its old key's
        // name for ever, and the successor cannot outbid it without raising the seq.
        use crate::space::{
            space_profile_admissible, space_profile_current, space_profile_id, space_profile_ref,
        };

        let founder = key(1);
        let successor = key(2);
        let g = genesis_by(&founder);
        let id = verify_space_genesis(&g).unwrap();

        let real = profile_by(&founder, &id, 4, "Sound Garden", "2026-08-20T00:00:00.000Z");
        let t = transition_at(
            &founder,
            &successor,
            &id,
            None,
            5,
            Some(space_profile_ref(&real)),
            "2026-08-21T00:00:00.000Z",
        );
        let held = [t.clone()];
        let chain = settle(
            &id,
            &g.founder_signing_public,
            &held,
            &line(&[&founder, &successor]),
        );

        let target = space_profile_id(&real);
        let mut ground = None;
        for n in 0..4096u32 {
            let stamp = format!("2026-08-20T00:00:00.{n:03}Z");
            let rival = profile_by(&founder, &id, 4, "Seized", &stamp);
            if space_profile_id(&rival) < target {
                ground = Some(rival);
                break;
            }
        }
        let rival = ground.expect("a lower id is a few hundred tries away");

        space_profile_admissible(&real, &id, &g.founder_signing_public, &chain, None)
            .expect("the pinned revision is one the retired key really wrote");
        assert_eq!(
            space_profile_admissible(&rival, &id, &g.founder_signing_public, &chain, None).err(),
            Some(SpaceRefusal::NotThePinnedRevision),
            "the retired key's history is what it already wrote, not what it can write beside it",
        );

        // ⓘ And once the rival is refused rather than merely out-ranked, the tiebreak never sees it —
        // which matters because the tiebreak would have handed it the Space's name.
        let admitted: Vec<_> = [real.clone(), rival]
            .into_iter()
            .filter(|p| {
                space_profile_admissible(p, &id, &g.founder_signing_public, &chain, None).is_ok()
            })
            .collect();
        assert_eq!(
            space_profile_current(&admitted).map(space_profile_id),
            Some(target),
        );
    }

    #[test]
    fn an_unsupported_version_is_refused_by_number() {
        let founder = key(1);
        let g = genesis_by(&founder);
        let id = verify_space_genesis(&g).unwrap();
        let mut t = transition(&founder, &key(2), &id, None, 5, "2026-08-21T00:00:00.000Z");
        t.version = 9;
        assert_eq!(
            verify_space_founder_transition_record(&t),
            Err(SpaceRefusal::UnsupportedVersion { claimed: 9 })
        );
    }
}
