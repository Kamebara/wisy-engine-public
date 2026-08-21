//! Spaces: a place whose name is computed from what its founder signed, so every copy of that
//! signature recomputes the same name.
//!
//! ## ⚡⚡ The one property everything here exists for
//!
//! **A Space's identity is its founding signature, and nothing else.** Not a row in an index, not an
//! address in a repository, not a domain, not a slug, and not whether its founder is still around.
//! `space_id` is a domain-separated hash of the immutable transcript the founder signed — so anybody
//! holding those bytes derives the same id, and a *copy* of the record is therefore evidence the
//! Space exists rather than a claim that it does.
//!
//! ⇒ that is what makes replication possible at all. A Space's genesis is written first into its
//! creator's repository and then, byte for byte, into the repository of everyone who takes part. Each
//! copy re-derives the id, re-checks the signature, and stands on its own. Losing the founder's copy
//! costs a Space nothing; losing every copy makes it **unavailable**, which is a different sentence
//! from deleted and must never be answered as one.
//!
//! ⛔ The previous scheme named a Space `<founderDid>~<rkey>` — derived from *where the record sat*.
//! That name cannot be recomputed from a copy, so a copy could not prove it was a copy, so nothing
//! but the founder's own repository (or an index's residual row) could ever attest that the Space
//! existed. There is no migration: an id in the old form is not a Space id here.
//!
//! ## What is signed, and what is not
//!
//! - **Genesis** is immutable. It carries no name, no logo and no configuration, precisely because
//!   those change and the id must not. What it carries is who founded it, when they said they did, a
//!   nonce, and the key that signed the whole thing.
//! - **Profile** is the mutable display record — name, description, logo — under a monotonic `seq`.
//! - **Policy** is the authority record: which keys may speak for the Space. Rooted at the genesis
//!   key, and every later policy names its parent by id and is signed by a key that parent authorised.
//!
//! ## ⚡⚡ Authority is a key, never a DID
//!
//! Every rule below compares **signing keys**, and no rule anywhere resolves a DID. A forged genesis
//! naming somebody else's DID in its `founder_did` field is not an attack on that person's Space — it
//! is *a different Space*, because the id is a hash of the whole transcript including the key that
//! signed it, and the two ids cannot collide. ⇒ `founder_did` is a display fact about the founder's
//! own claim, and it is never an input to a decision here.
//!
//! ⓘ Which means a verifier needs no network. A host that wants to show *and this really is that
//! person* compares the genesis key against the DID's published identity record, exactly as it does
//! everywhere else — a separate question, with a separate answer, that no rule here depends on.
//!
//! ## ⚡⚡ Nothing here may depend on the order records arrived in
//!
//! Two people holding one Space's records in different repositories read them in whatever order their
//! servers hand them over, and a rebuilt index reads them in a third order again. ⇒ **every rule below
//! is a function of the set of records held, never of the sequence they were seen in**, and the two
//! places that could have broken it are the two that are constructed against it:
//!
//! - A policy names its parent by [`space_policy_id`], so admitting one is a check against *that*
//!   record rather than against whatever the reader currently calls current. Two managers who both
//!   answer one parent have produced a **fork**, which is a legitimate act by legitimate authority and
//!   is settled by [`space_policy_head`] — a walk from the root taking the lowest id at each step, so
//!   every reader in the network lands on the same policy.
//! - A profile is admitted on its signature and its authority alone; *which* revision is current is
//!   [`space_profile_current`], the highest `seq` with ties broken the same way.
//!
//! ⛔ The counter is what the earlier version of this module got wrong: a monotonic `seq` checked
//! against the revision already held admits whichever of two rivals turns up first and refuses the
//! other for ever. That is arrival order deciding who speaks for a Space, and no amount of care
//! elsewhere recovers from it.

use crate::founding::SpaceFounderTransition;
use crate::framing::transcript;
use crate::info::{
    space_genesis_domain, space_id_domain, space_policy_domain, space_policy_id_domain,
    space_profile_domain, space_profile_id_domain,
};
use wisy_crypto::encoding::base32_crockford;
use wisy_crypto::hash::sha256;
use wisy_crypto::sign::{verify, Ed25519KeyPair};

/// Genesis record schema version. Bumped only on a shape change — and a shape change is a new id for
/// every Space written under it, since the version is inside the transcript the id hashes.
pub const SPACE_GENESIS_VERSION: u16 = 1;
/// Profile record schema version this implementation **writes**.
///
/// ⓘ 2 because the display record gained the fields a Space is actually presented with — a long
/// about, a cover, an accent, topics, a language, and the two statements a reader can act on:
/// whether it may be listed, and who may file a channel under it.
pub const SPACE_PROFILE_VERSION: u16 = 2;

/// The oldest profile version still **read**.
///
/// ⚡⚡ **Old bytes are never reinterpreted, and that is what makes adding a field safe.** A version 1
/// record's transcript is exactly the fields version 1 had, so a revision signed a month ago verifies
/// under the same bytes it was signed over — and the fields it did not have are read as absent rather
/// than as defaults that were never signed. ⇒ refusing it instead, the way the policy record refuses
/// version 1, would take the name off every Space already on the network.
pub const SPACE_PROFILE_VERSION_MIN: u16 = 1;

/// Most topics a profile may carry. A bound so verifying one is work an implementation chose.
pub const MAX_SPACE_TAGS: usize = 12;

/// Who may file a channel under a Space and have a reader list it there.
///
/// ⚡⚡ **The only form of *entry* a Space can actually have.** A Space has no members and holds
/// nothing — things declare they belong to it — so there is no door to admit anybody through. What
/// there is, is a **listing**, and a listing can be declined: this says whose declarations a reader
/// should honour. ⇒ `Managers` is moderation by delisting, which is the whole of the moderation this
/// design has.
///
/// ⚠ **It authorises nothing and prevents nothing.** Anybody may still write a channel record naming
/// this Space; what this decides is whether readers put it on the Space's own page. A field that
/// claimed to stop the write would be a claim no signature can keep.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SpaceFiling {
    /// Anybody's channel is listed under it.
    Open,
    /// Only a channel whose creator is the founder or a manager the policy names.
    Managers,
}

impl SpaceFiling {
    /// The word that goes in the transcript and on the wire.
    pub fn as_str(self) -> &'static str {
        match self {
            SpaceFiling::Open => "open",
            SpaceFiling::Managers => "managers",
        }
    }

    /// ⓘ Anything unrecognised reads as [`SpaceFiling::Open`] — a reader that cannot understand a
    /// restriction must not invent a stricter one, or a future word would silently empty a Space.
    ///
    /// ⓘ Named `from_word` and not `from_str`: this cannot fail, and the standard trait it would
    /// otherwise be mistaken for returns a `Result`.
    pub fn from_word(word: &str) -> Self {
        match word {
            "managers" => SpaceFiling::Managers,
            _ => SpaceFiling::Open,
        }
    }
}

/// Policy record schema version.
///
/// ⓘ 2 because the record lost its `seq` and gained [`SpacePolicy::prev`]. A version 1 policy is
/// refused by number rather than reinterpreted — its authority was decided by arrival order, and
/// nothing here can work out what that order had been.
pub const SPACE_POLICY_VERSION: u16 = 2;

/// Bytes of founding entropy.
///
/// ⚡ It is what stops two Spaces founded by one account in the same second from being one Space. The
/// id is a hash of the transcript, and every other field in that transcript is something the founder
/// might legitimately repeat.
pub const SPACE_NONCE_LEN: usize = 16;

/// Most managers a policy may name — a bound so that verifying one is work an implementation chose
/// rather than work its author's record chose for it.
pub const MAX_SPACE_MANAGERS: usize = 64;

/// A Space's founding record: immutable, self-naming, and freely copyable.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpaceGenesis {
    /// Schema version.
    pub version: u16,
    /// The founder's DID, as they claimed it. ⚠ Display only — see the module note on authority.
    pub founder_did: String,
    /// When the founder says they founded it (an ISO-8601 string, opaque here).
    pub created_at: String,
    /// Founding entropy.
    pub nonce: [u8; SPACE_NONCE_LEN],
    /// The Ed25519 key that signed this genesis, raw. **The root of the Space's authority.**
    pub founder_signing_public: [u8; 32],
    /// The founder's signature over [`space_genesis_transcript`].
    pub signature: [u8; 64],
}

/// One key a policy authorises to speak for a Space.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpaceManager {
    /// The manager's DID. ⚠ Display only, exactly as [`SpaceGenesis::founder_did`] is.
    pub did: String,
    /// The Ed25519 key that decides. This is the field every rule reads.
    pub signing_public: [u8; 32],
}

/// The mutable display record: what a person reads when they arrive.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpaceProfile {
    /// Schema version.
    pub version: u16,
    /// Which Space this is about.
    pub space_id: String,
    /// Monotonic revision. A profile replaces one already held only when this is strictly greater.
    pub seq: u64,
    /// When the signer says they wrote it (ISO-8601, opaque).
    pub updated_at: String,
    /// The Space's name.
    pub name: String,
    /// A short description.
    pub description: Option<String>,
    /// A logo reference (a blob CID or URL, opaque here).
    pub logo: Option<String>,
    /// The long text: what this Space is, at length. Version 2 and later.
    ///
    /// ⓘ Separate from [`SpaceProfile::description`] rather than replacing it, because the two are
    /// read in different places — one is the line under a name in a list, the other is a page.
    pub about: Option<String>,
    /// A cover image reference (a blob CID, opaque here). Version 2 and later.
    ///
    /// ⚡ A CID and not a `$link` object, for the same reason the logo is: a signed transcript can
    /// carry text, and the reference is reassembled from this and the repository of whoever signed
    /// the revision.
    pub cover: Option<String>,
    /// A colour, as the author wrote it (`#rrggbb`). Version 2 and later. Opaque here.
    pub accent: Option<String>,
    /// Topics, in the author's own order. Version 2 and later.
    ///
    /// ⚠ **Not sorted, unlike a policy's managers.** A manager list is a set two clients must agree
    /// on; topics are a sequence somebody typed, and re-ordering them would sign something other than
    /// what was written.
    pub tags: Vec<String>,
    /// The primary language, as a BCP-47 tag. Version 2 and later. Opaque here.
    pub language: Option<String>,
    /// Whether readers and indexes may offer this Space in a public listing. Version 2 and later.
    ///
    /// ⚠⚠ **`false` is *unlisted*, and never *private*.** Every record naming this Space is public,
    /// signed and copyable; what this asks for is not to be advertised. A client rendering it as
    /// privacy would be promising something no field here can deliver.
    pub listed: bool,
    /// Whose channels a reader should list under this Space. Version 2 and later.
    pub filing: SpaceFiling,
    /// Who signed it, as they claimed. Display only.
    pub signer_did: String,
    /// The key that signed it. This is what is measured against the Space's authority.
    pub signer_signing_public: [u8; 32],
    /// The signature over [`space_profile_transcript`].
    pub signature: [u8; 64],
}

/// The authority record: which keys may speak for a Space.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpacePolicy {
    /// Schema version.
    pub version: u16,
    /// Which Space this is about.
    pub space_id: String,
    /// The [`space_policy_id`] of the policy this one succeeds, or `None` for the root.
    ///
    /// ⚡⚡ **The chain, and the reason there is no `seq` here.** A number says *later*; this says
    /// *later than exactly this record*, which is the only form of the statement a second reader can
    /// check without knowing what the first one had already seen.
    ///
    /// ⚡ A string in the same encoding as [`space_id`], because it is also the **record's address**:
    /// every link in a chain has to sit at its own rkey, or publishing a successor would overwrite
    /// the record it succeeds and the chain would have no root to start from.
    pub prev: Option<String>,
    /// When the signer says they wrote it (ISO-8601, opaque).
    pub updated_at: String,
    /// The keys this policy authorises, besides the genesis key, which is authorised by construction.
    pub managers: Vec<SpaceManager>,
    /// Who signed it, as they claimed. Display only.
    pub signer_did: String,
    /// The key that signed it.
    pub signer_signing_public: [u8; 32],
    /// The signature over [`space_policy_transcript`].
    pub signature: [u8; 64],
}

/// Why a Space record is not admissible.
///
/// ⚡ Named rather than coarse, because each of these is a **different thing to tell somebody**: a
/// mangled byte and a stranger's signature both fail a verification, and only one of them means the
/// record was addressed to a different Space.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum SpaceRefusal {
    /// The signature does not verify under the key the record itself carries.
    NotSignedByItsOwnKey,
    /// A record schema version this implementation does not serve.
    UnsupportedVersion {
        /// The version the record claims.
        claimed: u16,
    },
    /// The record names a Space other than the one it was read for.
    WrongSpace {
        /// The id the record names.
        claimed: String,
        /// The id it was checked against.
        expected: String,
    },
    /// The signing key is not one this Space's authority names.
    NotAuthorised,
    /// The record carries more topics than [`MAX_SPACE_TAGS`].
    TooManyTags {
        /// How many it carries.
        count: usize,
    },
    /// The policy does not succeed the parent it was checked against.
    ///
    /// ⚠ Not a fork. A fork is two policies naming *the same* parent, which is admissible and is
    /// settled by [`space_policy_head`]. This is a policy naming a **different** parent — so it
    /// belongs somewhere else in the chain, and honouring it here would splice two histories.
    ChainDidNotFollow {
        /// The parent the record names, or `None` if it claims to be the root.
        claimed: Option<String>,
        /// The parent it was checked against, or `None` at the root.
        expected: Option<String>,
    },
    /// The policy names more managers than [`MAX_SPACE_MANAGERS`].
    TooManyManagers {
        /// How many it names.
        count: usize,
    },
    /// A founder transition is signed by a key that is not the founder authority in force.
    ///
    /// ⛔⛔ Distinct from [`SpaceRefusal::NotAuthorised`] on purpose. A manager **is** authorised to
    /// speak for the Space and is still not entitled to hand it away, and collapsing the two would
    /// make the difference invisible in the one place it decides everything.
    NotTheFounder,
    /// The founder transition does not succeed the transition it was checked against.
    SuccessionDidNotFollow {
        /// The predecessor the record names, or `None` if it claims to be the first.
        claimed: Option<String>,
        /// The predecessor it was checked against, or `None` at the root.
        expected: Option<String>,
    },
    /// A founder transition names a display revision its predecessor had already passed.
    SuccessionWentBackwards {
        /// The revision the record names.
        claimed: u64,
        /// The lowest it may name.
        at_least: u64,
    },
    /// A founder transition hands authority to the key that signed it, which settles nothing.
    SucceedsItself,
    /// A founder transition carries no valid acceptance by the key it hands authority to.
    ///
    /// ⛔⛔ **Not a formality, and not the same objection as an unknown successor.** The predecessor's
    /// signature names a *position* as well as a successor — a pinned policy link, a pinned revision,
    /// a seq floor — and a key that has been retired can sign any number of positions and grind their
    /// ids. What the successor's signature says is *this exact one*, so a position nobody accepted is
    /// not a transition at all.
    NotAcceptedBySuccessor,
    /// A transition asks to move this Space's founding authority, and the founder DID's own identity
    /// line — the authority that decides which of two signed statements the account meant — could not
    /// be read or could not be proved.
    ///
    /// ⛔⛔ **Answering with the key in force *before* the transition would be answering with the
    /// retired one**, silently and with every signature still verifying. A succession that cannot be
    /// judged is unavailable, exactly as an unreadable policy chain is.
    ///
    /// ⓘ Asked only where it is needed: a Space with no transition to weigh needs no line at all.
    SuccessionUnresolved,
    /// A display revision signed by a retired key sits at the revision its transition pinned, and is
    /// not that revision.
    ///
    /// ⚠ [`crate::founding::SpaceFounderTransition::from_profile_seq`] protects everything *above* a
    /// transition and nothing *at* it: the current revision sits one below, which is still the retired
    /// key's own seq to sign. Without naming the revision itself, the retired key publishes a rival
    /// beside it and the display tiebreak decides what the Space is called.
    NotThePinnedRevision,
    /// A policy hangs off a node above the link a founder transition pinned.
    ///
    /// ⛔ Which is the forgery the pin exists to refuse: the retired key was genuine authority at
    /// every node below the transition, so a branch grown from one of them satisfies every other rule.
    ForkedBelowThePin,
    /// A link the walk is required to pass through is not held, so the chain cannot be placed.
    ///
    /// ⚠ **Not *there is no policy*.** Answering with the shorter chain would be answering with
    /// exactly what the pin refuses, so this is unavailability and has to read as unavailability.
    PolicyChainUnavailable,
}

impl SpaceRefusal {
    /// The same objection with no value in it — the sentence a binding hands a host.
    pub fn reason(&self) -> &'static str {
        match self {
            SpaceRefusal::NotSignedByItsOwnKey => "a space record is not signed by its own key",
            SpaceRefusal::UnsupportedVersion { .. } => {
                "a space record claims an unsupported version"
            }
            SpaceRefusal::WrongSpace { .. } => "a space record belongs to a different space",
            SpaceRefusal::NotAuthorised => {
                "a space record is signed by a key this space does not authorise"
            }
            SpaceRefusal::ChainDidNotFollow { .. } => {
                "a space policy does not succeed the policy it was checked against"
            }
            SpaceRefusal::TooManyManagers { .. } => {
                "a space policy names more managers than the protocol allows"
            }
            SpaceRefusal::TooManyTags { .. } => {
                "a space profile names more topics than the protocol allows"
            }
            SpaceRefusal::NotTheFounder => {
                "a space founder transition is not signed by the founder authority in force"
            }
            SpaceRefusal::SuccessionDidNotFollow { .. } => {
                "a space founder transition does not succeed the one it was checked against"
            }
            SpaceRefusal::SuccessionWentBackwards { .. } => {
                "a space founder transition reaches back past its predecessor"
            }
            SpaceRefusal::SucceedsItself => {
                "a space founder transition hands authority to the key that signed it"
            }
            SpaceRefusal::NotAcceptedBySuccessor => {
                "a space founder transition is not accepted by the key it hands authority to"
            }
            SpaceRefusal::SuccessionUnresolved => {
                "this space's founding identity line cannot be read from the records held"
            }
            SpaceRefusal::NotThePinnedRevision => {
                "a retired key wrote this beside the revision its succession pinned"
            }
            SpaceRefusal::ForkedBelowThePin => {
                "a space policy branches below the link its founder succession pinned"
            }
            SpaceRefusal::PolicyChainUnavailable => {
                "this space's authority chain cannot be read from the records held"
            }
        }
    }
}

impl core::fmt::Display for SpaceRefusal {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            SpaceRefusal::NotSignedByItsOwnKey => f.write_str(self.reason()),
            SpaceRefusal::UnsupportedVersion { claimed } => {
                write!(f, "space record version {claimed} is not served")
            }
            SpaceRefusal::WrongSpace { claimed, expected } => {
                write!(f, "space record names {claimed}, read for {expected}")
            }
            SpaceRefusal::NotAuthorised => f.write_str(self.reason()),
            SpaceRefusal::ChainDidNotFollow { claimed, expected } => {
                let name = |v: &Option<String>| v.clone().unwrap_or_else(|| "the root".to_string());
                write!(
                    f,
                    "space policy succeeds {}, checked against {}",
                    name(claimed),
                    name(expected)
                )
            }
            SpaceRefusal::TooManyManagers { count } => {
                write!(f, "space policy names {count} managers")
            }
            SpaceRefusal::TooManyTags { count } => {
                write!(f, "space profile names {count} topics")
            }
            SpaceRefusal::NotTheFounder
            | SpaceRefusal::SucceedsItself
            | SpaceRefusal::NotAcceptedBySuccessor
            | SpaceRefusal::SuccessionUnresolved
            | SpaceRefusal::NotThePinnedRevision
            | SpaceRefusal::ForkedBelowThePin
            | SpaceRefusal::PolicyChainUnavailable => f.write_str(self.reason()),
            SpaceRefusal::SuccessionDidNotFollow { claimed, expected } => {
                let name =
                    |v: &Option<String>| v.clone().unwrap_or_else(|| "the first".to_string());
                write!(
                    f,
                    "space founder transition succeeds {}, checked against {}",
                    name(claimed),
                    name(expected)
                )
            }
            SpaceRefusal::SuccessionWentBackwards { claimed, at_least } => {
                write!(
                    f,
                    "space founder transition names revision {claimed}, and may not name below {at_least}"
                )
            }
        }
    }
}

impl std::error::Error for SpaceRefusal {}

/// Convenience alias for the results in this module.
pub type Result<T> = core::result::Result<T, SpaceRefusal>;

// --- genesis -----------------------------------------------------------------

/// The canonical bytes a Space's founding signature covers.
///
/// ⚠⚠ **Frozen.** Every field here is inside the id, so adding, removing or reordering one renames
/// every Space that has ever existed. That is the cost the immutability is worth paying: everything
/// that could sensibly want to change lives in the profile or the policy instead.
pub fn space_genesis_transcript(
    version: u16,
    founder_did: &str,
    created_at: &str,
    nonce: &[u8; SPACE_NONCE_LEN],
    founder_signing_public: &[u8; 32],
) -> Vec<u8> {
    transcript(space_genesis_domain())
        .u64(version as u64)
        .text(founder_did)
        .text(created_at)
        .field(nonce)
        .field(founder_signing_public)
        .into_bytes()
}

/// The transcript of one genesis value.
fn genesis_bytes(g: &SpaceGenesis) -> Vec<u8> {
    space_genesis_transcript(
        g.version,
        &g.founder_did,
        &g.created_at,
        &g.nonce,
        &g.founder_signing_public,
    )
}

/// A Space's durable id: a domain-separated hash of its own signed genesis transcript.
///
/// ⓘ **Crockford Base32, where the engine's other derived ids are Base64.** A record id travels
/// inside JSON; a Space id travels inside a URL and gets read aloud, and standard Base64's `/` ends a
/// path segment. One value, one encoding — the id is never re-encoded anywhere.
pub fn space_id(signed_genesis_transcript: &[u8]) -> String {
    base32_crockford(&sha256(
        &transcript(space_id_domain())
            .field(signed_genesis_transcript)
            .into_bytes(),
    ))
}

/// Sign a Space's genesis.
pub fn sign_space_genesis(
    signing: &Ed25519KeyPair,
    version: u16,
    founder_did: &str,
    created_at: &str,
    nonce: &[u8; SPACE_NONCE_LEN],
) -> [u8; 64] {
    signing.sign(&space_genesis_transcript(
        version,
        founder_did,
        created_at,
        nonce,
        &signing.public_bytes(),
    ))
}

/// Verify a genesis and return the Space id it derives to.
///
/// ⚡⚡ **This is the whole of what a replica has to satisfy.** It reads no index, resolves no DID and
/// asks no server, so a copy found in a stranger's repository is as good as the founder's own — which
/// is the only reason a Space can outlive the account that started it.
pub fn verify_space_genesis(g: &SpaceGenesis) -> Result<String> {
    if g.version != SPACE_GENESIS_VERSION {
        return Err(SpaceRefusal::UnsupportedVersion { claimed: g.version });
    }
    let bytes = genesis_bytes(g);
    verify(&g.founder_signing_public, &bytes, &g.signature)
        .map_err(|_| SpaceRefusal::NotSignedByItsOwnKey)?;
    Ok(space_id(&bytes))
}

// --- profile -----------------------------------------------------------------

/// The canonical bytes a Space profile's signature covers.
///
/// ⚡⚡ **Version 1's bytes are version 1's bytes, for ever.** The fields added in version 2 are
/// appended *after* the version 1 transcript and only when the record says version 2 — so a revision
/// signed before they existed still hashes to what its author signed. A single transcript that always
/// wrote the new fields would have invalidated every profile already published, which is a rename
/// nobody asked for on every Space at once.
pub fn space_profile_transcript(p: &SpaceProfile) -> Vec<u8> {
    let mut w = transcript(space_profile_domain())
        .u64(p.version as u64)
        .text(&p.space_id)
        .u64(p.seq)
        .text(&p.updated_at)
        .text(&p.name)
        .opt_text(p.description.as_deref())
        .opt_text(p.logo.as_deref())
        .text(&p.signer_did)
        .field(&p.signer_signing_public);

    if p.version >= 2 {
        w = w
            .opt_text(p.about.as_deref())
            .opt_text(p.cover.as_deref())
            .opt_text(p.accent.as_deref())
            .opt_text(p.language.as_deref())
            .flag(p.listed)
            .text(p.filing.as_str())
            .u64(p.tags.len() as u64);
        for tag in &p.tags {
            w = w.text(tag);
        }
    }

    w.into_bytes()
}

/// Sign a Space profile. The signer's own key is written into the transcript, so a record cannot be
/// re-attributed by editing the field beside the signature.
pub fn sign_space_profile(signing: &Ed25519KeyPair, p: &SpaceProfile) -> [u8; 64] {
    let mut with_key = p.clone();
    with_key.signer_signing_public = signing.public_bytes();
    signing.sign(&space_profile_transcript(&with_key))
}

/// A display record's own name, used to break a tie between two revisions.
/// A display revision's id as text — how a founder transition names the revision it pinned.
///
/// ⓘ Crockford Base32, the same encoding [`space_policy_id`] already answers in. The byte form below
/// is what the tiebreak compares; a name that travels in a record has to be a string.
pub fn space_profile_ref(p: &SpaceProfile) -> String {
    base32_crockford(&space_profile_id(p))
}

/// A display revision's own name, as bytes — what [`space_profile_current`] breaks a tie on.
pub fn space_profile_id(p: &SpaceProfile) -> [u8; 32] {
    sha256(
        &transcript(space_profile_id_domain())
            .field(&space_profile_transcript(p))
            .field(&p.signature)
            .into_bytes(),
    )
}

/// Whether a display record is a well-formed profile signed by the key it itself carries — with no
/// Space, no genesis and no authority consulted, and returning the Space it names.
///
/// ## ⚡⚡ What an index needs in order to *hold* a record without *honouring* it
///
/// Holding and honouring are two acts, and an implementation that cannot separate them is forced to
/// decide a record's standing at the moment it arrives — which is arrival order deciding authority,
/// the one thing this module exists to prevent. A profile can reach a reader before its Space's
/// genesis, or before the policy that authorises its signer; both are ordinary on a network where
/// three servers relay independently, and both are permanent losses if the record is refused on the
/// spot, because nothing re-offers it later.
///
/// ⇒ **store on this, decide on [`verify_space_profile`].** What this proves is that the bytes are a
/// profile and that whoever holds the named key wrote them, which is all a store needs and is a fact
/// about the record alone. Whether the Space authorises that key is a fact about the *set*, and it is
/// answered every time the record is read rather than once when it was filed.
///
/// ⚠ The honest residual: a store built on this holds records signed by keys no Space authorises, so
/// anybody able to write into an observed repository can occupy space in it. That is a quota question.
/// The alternative — refusing what cannot yet be placed — is a correctness question, and the two are
/// not the same size.
pub fn verify_space_profile_record(p: &SpaceProfile) -> Result<String> {
    if p.version < SPACE_PROFILE_VERSION_MIN || p.version > SPACE_PROFILE_VERSION {
        return Err(SpaceRefusal::UnsupportedVersion { claimed: p.version });
    }
    // ⚠ Refused before the signature is checked, because the bound is about work: a record naming
    // ten thousand topics is signed perfectly well and is still somebody else deciding how much this
    // implementation does.
    if p.tags.len() > MAX_SPACE_TAGS {
        return Err(SpaceRefusal::TooManyTags {
            count: p.tags.len(),
        });
    }
    verify(
        &p.signer_signing_public,
        &space_profile_transcript(p),
        &p.signature,
    )
    .map_err(|_| SpaceRefusal::NotSignedByItsOwnKey)?;
    // ⓘ Returned rather than left for the caller to read off the struct: the field is inside the
    // transcript, so it is only meaningful *after* the signature holds — and handing it back is what
    // makes reading it before the check impossible rather than merely discouraged.
    Ok(p.space_id.clone())
}

/// Verify a Space profile against a Space's id and its current authority.
///
/// ⚡⚡ **Nothing is compared against a revision already held.** A record either is a validly signed
/// profile by an authorised key for this Space or it is not, and that answer is the same on a reader
/// seeing it first and a reader seeing it last. Which of several admissible revisions is *current* is
/// [`space_profile_current`], a question about the set rather than about this record.
pub fn verify_space_profile(
    p: &SpaceProfile,
    space_id: &str,
    authority: &[[u8; 32]],
) -> Result<()> {
    let claimed = verify_space_profile_record(p)?;
    if claimed != space_id {
        return Err(SpaceRefusal::WrongSpace {
            claimed,
            expected: space_id.to_string(),
        });
    }
    if !authority.contains(&p.signer_signing_public) {
        return Err(SpaceRefusal::NotAuthorised);
    }
    Ok(())
}

/// Which of the display records held is the current one: the highest `seq`, ties by lowest id.
///
/// ⚡ The tiebreak is not decoration. Two managers can legitimately publish `seq` 4, and without a rule
/// both readers compute, one shows a Space one name and the other shows it another — for ever, since
/// neither will ever see a reason to change its mind.
pub fn space_profile_current(held: &[SpaceProfile]) -> Option<&SpaceProfile> {
    held.iter().max_by(|a, b| {
        a.seq
            .cmp(&b.seq)
            .then(space_profile_id(b).cmp(&space_profile_id(a)))
    })
}

// --- policy ------------------------------------------------------------------

/// The canonical bytes a Space policy's signature covers.
///
/// ⓘ Managers are sorted by key, so two clients holding one manager list sign the same bytes whatever
/// order they assembled it in — the same reason an identity record sorts its device list.
pub fn space_policy_transcript(p: &SpacePolicy) -> Vec<u8> {
    let mut managers: Vec<&SpaceManager> = p.managers.iter().collect();
    managers.sort_by_key(|m| m.signing_public);

    let mut w = transcript(space_policy_domain())
        .u64(p.version as u64)
        .text(&p.space_id)
        .opt_text(p.prev.as_deref())
        .text(&p.updated_at)
        .text(&p.signer_did)
        .field(&p.signer_signing_public)
        .u64(managers.len() as u64);
    for m in managers {
        w = w.text(&m.did).field(&m.signing_public);
    }
    w.into_bytes()
}

/// Sign a Space policy.
pub fn sign_space_policy(signing: &Ed25519KeyPair, p: &SpacePolicy) -> [u8; 64] {
    let mut with_key = p.clone();
    with_key.signer_signing_public = signing.public_bytes();
    signing.sign(&space_policy_transcript(&with_key))
}

/// The keys a Space authorises: the **founder authority in force**, plus whatever its current
/// verified policy names.
///
/// ⚡⚡ **The founder key is in here unconditionally, and that is the succession rule, not an
/// oversight.** A policy that dropped it could be published by a manager the founder had added —
/// which would be an account taking a Space away from the person who made it, and nothing on the
/// network could undo it. ⇒ managers are added by policy and the founder is never removed by one.
///
/// ⚡⚡ **`founder_key` is the genesis key only until a signed transition moves it.** That is
/// [`crate::founding`], and it is what this function's residual used to be: *a founder cannot resign,
/// and a compromised founding key cannot be rotated out*. Both are now a record the founder
/// themself signs — and the third case nobody had listed, a founder who **moves their identity to a
/// new key**, is the same record and the reason it exists.
///
/// ⚠ **So the caller decides which key this is, and getting that wrong is silent.** Passing the
/// genesis key where a succession has been published authorises a retired key; passing the successor
/// where none has been authorises nobody. Both are computed in one place —
/// [`crate::founding::space_founder_key`] — and no caller here should assemble it any other way.
pub fn space_authority(founder_key: &[u8; 32], policy: Option<&SpacePolicy>) -> Vec<[u8; 32]> {
    let mut keys = vec![*founder_key];
    if let Some(p) = policy {
        for m in &p.managers {
            if !keys.contains(&m.signing_public) {
                keys.push(m.signing_public);
            }
        }
    }
    keys
}

/// An authority record's own name — what its successor names as [`SpacePolicy::prev`], and the rkey
/// it is published at.
///
/// ⓘ The signature is inside it, so two policies identical in every signed field but signed by two
/// different authorised keys are two links rather than one.
///
/// ⚡ Crockford Base32, the same as [`space_id`] and for the same reason: it is an address as well as
/// a value, and one value gets one encoding.
pub fn space_policy_id(p: &SpacePolicy) -> String {
    base32_crockford(&sha256(
        &transcript(space_policy_id_domain())
            .field(&space_policy_transcript(p))
            .field(&p.signature)
            .into_bytes(),
    ))
}

/// Whether an authority record is a well-formed policy signed by the key it itself carries — with no
/// Space, no genesis and no parent consulted, and returning the Space it names.
///
/// ⚡⚡ **The link that lets a chain be assembled out of order.** A successor routinely reaches a
/// reader before the parent it names — the two were written into different repositories and relayed
/// by different servers — and a reader that refuses what it cannot yet place loses it for good, since
/// nothing offers it again when the parent turns up. On this, a store keeps every link it is shown and
/// [`space_policy_head`] decides which of them are on the chain, every time it is asked.
///
/// ⇒ holding a link is not honouring it. A record kept here authorises nobody until the walk reaches
/// it, and the walk re-derives that from the whole set rather than remembering a verdict.
pub fn verify_space_policy_record(p: &SpacePolicy) -> Result<String> {
    if p.version != SPACE_POLICY_VERSION {
        return Err(SpaceRefusal::UnsupportedVersion { claimed: p.version });
    }
    if p.managers.len() > MAX_SPACE_MANAGERS {
        return Err(SpaceRefusal::TooManyManagers {
            count: p.managers.len(),
        });
    }
    verify(
        &p.signer_signing_public,
        &space_policy_transcript(p),
        &p.signature,
    )
    .map_err(|_| SpaceRefusal::NotSignedByItsOwnKey)?;
    Ok(p.space_id.clone())
}

/// Verify a Space policy as the successor of the parent it names.
///
/// A policy is admissible when it is signed by a key its **parent** authorised — which, at the root,
/// is the founder key alone — and when the parent it names is the one it is being checked against.
/// That is the chain: authority is only ever handed on by somebody who already had it, to a record
/// that says which hand it came from.
///
/// ⚠ `founder_key` is the founder authority **at this point on the chain**, not necessarily the one in
/// force today: a link signed before a succession was signed while the old key still held the Space.
/// [`space_policy_head`] is what works that out; a caller checking one link in isolation has to say
/// which position it is asking about.
pub fn verify_space_policy(
    p: &SpacePolicy,
    space_id: &str,
    founder_key: &[u8; 32],
    parent: Option<&SpacePolicy>,
) -> Result<()> {
    let claimed = verify_space_policy_record(p)?;
    if claimed != space_id {
        return Err(SpaceRefusal::WrongSpace {
            claimed,
            expected: space_id.to_string(),
        });
    }

    let expected = parent.map(space_policy_id);
    if p.prev != expected {
        return Err(SpaceRefusal::ChainDidNotFollow {
            claimed: p.prev.clone(),
            expected,
        });
    }
    if !space_authority(founder_key, parent).contains(&p.signer_signing_public) {
        return Err(SpaceRefusal::NotAuthorised);
    }
    Ok(())
}

/// The policy in force, computed from every policy held for the Space.
///
/// ⚡⚡ **A walk, not a memory.** Start at the root — the policy naming no parent — and at each step
/// take the admissible successor with the lowest [`space_policy_id`]. The answer is a function of the
/// set, so two readers holding the same records agree, a rebuilt index agrees with the live one, and a
/// fork is settled by arithmetic instead of by whose write reached which server first.
///
/// ⚠ A record that fails [`verify_space_policy`] against the node it hangs off is simply not walked
/// into. Holding it costs nothing: it names a parent, and either that parent is on the chain or it is
/// not.
///
/// ## ⛔⛔ What `succession` is for, and why it cannot be left out
///
/// A founder transition ([`crate::founding`]) retires the key that founded the Space — but the walk
/// above would still admit that key at every node **below** the transition, because it was genuinely
/// authority there. ⇒ a retired or compromised founding key could publish a rival successor to an old
/// node, win the lowest-id comparison, name itself a manager on that branch, and be back inside
/// [`space_authority`] with every rule satisfied. The succession would have moved nothing.
///
/// ⇒ each transition names the head it happened at, and that link becomes a **waypoint the walk is
/// required to pass through**. Because a policy id covers the parent it names, and that parent's id
/// covers its own parent, naming one link pins the whole chain beneath it — so there is nothing left
/// for a rival to attach to.
///
/// ⚠⚠ **A pinned link that is not held makes the answer `None`, not a shorter chain.** Falling back
/// would return precisely the chain the pin exists to refuse. *We do not hold the policy* and *this
/// Space has no policy* are different sentences and a reader has to be able to tell them apart —
/// which it can, because this returns `None` for the second only when nothing is held at all.
pub fn space_policy_head<'a>(
    space_id: &str,
    genesis_key: &[u8; 32],
    held: &'a [SpacePolicy],
    succession: &[&SpaceFounderTransition],
) -> Option<&'a SpacePolicy> {
    // The deepest waypoint, whose ancestry covers every earlier one.
    let pin = succession.iter().rev().find_map(|t| t.at_policy.as_deref());
    let (mut current, founder, _) = walk_to(space_id, genesis_key, held, succession, pin).ok()?;

    // Past the pin, the founder in force today is the only one, and the walk is the ordinary one.
    for _ in 0..=held.len() {
        let next = held
            .iter()
            .filter(|c| verify_space_policy(c, space_id, &founder, current).is_ok())
            .min_by_key(|c| space_policy_id(c));
        match next {
            Some(step) => current = Some(step),
            None => break,
        }
    }
    current
}

/// Whether a policy may be written where it says it belongs, read from the whole set.
///
/// ⚡⚡ **The call a writer and a reader both want, and the one [`verify_space_policy`] cannot be.**
/// That function takes a founder key and a parent and answers honestly about *that* position — so
/// somebody has to work out which position a link is at, and which key held the Space there. Doing
/// it at the call site is how a caller ends up measuring a link its founder signed years ago against
/// the key that holds the Space today, and refusing the Space's entire history the moment it moves.
///
/// ⛔⛔ **A link hanging off a node above the pin is refused outright**, not merely left off the head:
/// the retired key was genuine authority at every one of those nodes, so a branch grown from one of
/// them satisfies every other rule there is.
pub fn space_policy_admissible(
    candidate: &SpacePolicy,
    space_id: &str,
    genesis_key: &[u8; 32],
    held: &[SpacePolicy],
    succession: &[&SpaceFounderTransition],
) -> Result<()> {
    let (parent, founder, ancestry) = walk_to(
        space_id,
        genesis_key,
        held,
        succession,
        candidate.prev.as_deref(),
    )?;
    // ⚠ *At* the waypoint is on the way; above it is the branch. The pinned link itself is the last
    // thing the retired key legitimately wrote, so verifying that record must not be refused.
    let here = space_policy_id(candidate);
    for t in succession {
        if let Some(pin) = t.at_policy.as_deref() {
            if pin != here && !ancestry.iter().any(|id| id == pin) {
                return Err(SpaceRefusal::ForkedBelowThePin);
            }
        }
    }
    verify_space_policy(candidate, space_id, &founder, parent)
}

/// Walk from the root to `parent_id`, verifying every link, and answer with that link and the founder
/// key in force **for its children**.
///
/// ⚡ Where every founder transition is applied: one at `None` moves the authority before the chain
/// begins — a Space founded, handed on and only then configured, which is the commonest Space there
/// is — and one naming a link moves it as the walk steps past that link.
#[allow(clippy::type_complexity)]
fn walk_to<'a>(
    space_id: &str,
    genesis_key: &[u8; 32],
    held: &'a [SpacePolicy],
    succession: &[&SpaceFounderTransition],
    parent_id: Option<&str>,
) -> Result<(Option<&'a SpacePolicy>, [u8; 32], Vec<String>)> {
    let mut founder = *genesis_key;
    // ⛔ A transition signed when the Space had no policy at all applies before the root, or a
    // successor could never write the first policy the Space ever had — which is the commonest
    // Space there is: founded, named, handed on, and only then given a manager.
    for t in succession {
        if t.at_policy.is_none() {
            founder = t.next_signing_public;
        }
    }

    let prefix = match parent_id {
        None => Vec::new(),
        Some(id) => pinned_prefix(held, id).ok_or(SpaceRefusal::PolicyChainUnavailable)?,
    };

    // ⚡ The prefix is verified rather than trusted. It is named by a signature, but the *records* it
    // names are ordinary held records, and one that does not follow its parent is not a chain.
    let mut current: Option<&'a SpacePolicy> = None;
    let mut ancestry = Vec::with_capacity(prefix.len());
    for link in &prefix {
        verify_space_policy(link, space_id, &founder, current)?;
        // Any transition that happened *at* this link retires its signer from here on.
        let here = space_policy_id(link);
        for t in succession {
            if t.at_policy.as_deref() == Some(here.as_str()) {
                founder = t.next_signing_public;
            }
        }
        ancestry.push(here);
        current = Some(link);
    }
    Ok((current, founder, ancestry))
}

/// Whether a display revision is admissible for a Space, from the whole set.
///
/// ⚡⚡ **Two positional rules that [`verify_space_profile`] cannot see**, because both are facts about
/// the succession rather than about the record:
///
/// - the key entitled to sign a revision is the one that held the Space **at that `seq`**, so a
///   history stays readable under the keys that wrote it;
/// - and a retired key's revision at the `seq` its transition pinned must be *the* pinned revision,
///   because otherwise it can publish a rival beside it and the display tiebreak decides the name.
pub fn space_profile_admissible(
    candidate: &SpaceProfile,
    space_id: &str,
    genesis_key: &[u8; 32],
    succession: &[&SpaceFounderTransition],
    policy: Option<&SpacePolicy>,
) -> Result<()> {
    let founder =
        crate::founding::space_founder_key_at_profile_seq(genesis_key, succession, candidate.seq);
    verify_space_profile(candidate, space_id, &space_authority(&founder, policy))?;

    for (t, retired) in crate::founding::space_founder_steps(genesis_key, succession) {
        let Some(pinned) = t.at_profile.as_deref() else {
            continue;
        };
        if candidate.signer_signing_public == retired
            && candidate.seq + 1 >= t.from_profile_seq
            && space_profile_ref(candidate) != pinned
        {
            return Err(SpaceRefusal::NotThePinnedRevision);
        }
    }
    Ok(())
}

/// The links from the root down to `id`, root first, or `None` if one of them is not held.
///
/// ⚡⚡ **What a reader that cannot place the head still knows.** A Space whose founding authority has
/// moved past what its records carry has an authority chain that continues *somewhere* — but every
/// link below a point the reader can place was written while the key that signed it genuinely held the
/// Space, and stays a link. ⇒ this is how [`space_policy_head`] is bounded to what a reader has proved
/// instead of being refused entire.
///
/// ⓘ Walked backwards, because that is the direction the records point: each names its parent, and a
/// child is found by search while a parent is found by name.
pub fn space_policy_prefix<'a>(held: &'a [SpacePolicy], id: &str) -> Option<Vec<&'a SpacePolicy>> {
    pinned_prefix(held, id)
}

fn pinned_prefix<'a>(held: &'a [SpacePolicy], id: &str) -> Option<Vec<&'a SpacePolicy>> {
    let mut back: Vec<&'a SpacePolicy> = Vec::new();
    let mut want = Some(id.to_string());
    while let Some(name) = want {
        let link = held.iter().find(|p| space_policy_id(p) == name)?;
        back.push(link);
        want = link.prev.clone();
        // A policy id covers the parent it names, so a cycle cannot be constructed — but the bound is
        // written down rather than reasoned about, because the input is a stranger's repository.
        if back.len() > held.len() {
            return None;
        }
    }
    back.reverse();
    Some(back)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(byte: u8) -> Ed25519KeyPair {
        Ed25519KeyPair::from_seed(&[byte; 32])
    }

    fn genesis_by(k: &Ed25519KeyPair, did: &str) -> SpaceGenesis {
        let nonce = [7u8; SPACE_NONCE_LEN];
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

    fn profile_for(k: &Ed25519KeyPair, space_id: &str, seq: u64, name: &str) -> SpaceProfile {
        let mut p = blank_profile(k, space_id, seq, name, SPACE_PROFILE_VERSION);
        p.signature = sign_space_profile(k, &p);
        p
    }

    /// A profile at a chosen version with nothing optional set. Unsigned.
    fn blank_profile(
        k: &Ed25519KeyPair,
        space_id: &str,
        seq: u64,
        name: &str,
        version: u16,
    ) -> SpaceProfile {
        SpaceProfile {
            version,
            space_id: space_id.to_string(),
            seq,
            updated_at: "2026-08-13T00:00:01.000Z".to_string(),
            name: name.to_string(),
            description: None,
            logo: None,
            about: None,
            cover: None,
            accent: None,
            tags: Vec::new(),
            language: None,
            listed: true,
            filing: SpaceFiling::Open,
            signer_did: "did:plc:founder".to_string(),
            signer_signing_public: k.public_bytes(),
            signature: [0u8; 64],
        }
    }

    fn policy_for(
        k: &Ed25519KeyPair,
        space_id: &str,
        parent: Option<&SpacePolicy>,
        managers: Vec<SpaceManager>,
    ) -> SpacePolicy {
        policy_at(k, space_id, parent, managers, "2026-08-13T00:00:02.000Z")
    }

    fn policy_at(
        k: &Ed25519KeyPair,
        space_id: &str,
        parent: Option<&SpacePolicy>,
        managers: Vec<SpaceManager>,
        updated_at: &str,
    ) -> SpacePolicy {
        let mut p = SpacePolicy {
            version: SPACE_POLICY_VERSION,
            space_id: space_id.to_string(),
            prev: parent.map(space_policy_id),
            updated_at: updated_at.to_string(),
            managers,
            signer_did: "did:plc:founder".to_string(),
            signer_signing_public: k.public_bytes(),
            signature: [0u8; 64],
        };
        p.signature = sign_space_policy(k, &p);
        p
    }

    /// A founder transition pinned at `at_policy`, signed by `signer`.
    fn moved_at(
        signer: &Ed25519KeyPair,
        next: &Ed25519KeyPair,
        space_id: &str,
        at_policy: Option<String>,
    ) -> SpaceFounderTransition {
        let mut t = SpaceFounderTransition {
            version: crate::founding::SPACE_FOUNDER_VERSION,
            space_id: space_id.to_string(),
            prev: None,
            at_policy,
            at_profile: None,
            from_profile_seq: 1,
            rotated_at: "2026-08-21T00:00:00.000Z".to_string(),
            did: "did:plc:founder".to_string(),
            prev_identity_fp: "fp-before".to_string(),
            next_identity_fp: "fp-after".to_string(),
            next_signing_public: next.public_bytes(),
            signer_signing_public: signer.public_bytes(),
            signature: [0u8; 64],
            next_signature: [0u8; 64],
        };
        t.signature = crate::founding::sign_space_founder_transition(signer, &t);
        t.next_signature = crate::founding::accept_space_founder_transition(next, &t);
        t
    }

    /// The identity line `moved_at` names, so the walk can settle what it built.
    fn moved_line(
        signer: &Ed25519KeyPair,
        next: &Ed25519KeyPair,
    ) -> Vec<crate::founding::FounderIdentityStep> {
        vec![
            crate::founding::FounderIdentityStep {
                identity_fp: "fp-before".to_string(),
                signing_public: signer.public_bytes(),
            },
            crate::founding::FounderIdentityStep {
                identity_fp: "fp-after".to_string(),
                signing_public: next.public_bytes(),
            },
        ]
    }

    fn manager(k: &Ed25519KeyPair, did: &str) -> SpaceManager {
        SpaceManager {
            did: did.to_string(),
            signing_public: k.public_bytes(),
        }
    }

    #[test]
    fn the_id_is_a_function_of_the_signed_bytes_and_of_nothing_else() {
        // ⚡⚡ The property replication rests on: two readers holding the same signature, in different
        // repositories, at different addresses, derive one id.
        let k = key(1);
        let g = genesis_by(&k, "did:plc:founder");
        let founder_copy = verify_space_genesis(&g).unwrap();
        let participant_copy = verify_space_genesis(&g.clone()).unwrap();
        assert_eq!(founder_copy, participant_copy);
        assert_eq!(founder_copy, space_id(&genesis_bytes(&g)));
    }

    #[test]
    fn one_flipped_byte_is_refused_rather_than_renamed() {
        let k = key(1);
        let mut g = genesis_by(&k, "did:plc:founder");
        g.created_at = "2026-08-13T00:00:00.001Z".to_string();
        assert_eq!(
            verify_space_genesis(&g),
            Err(SpaceRefusal::NotSignedByItsOwnKey)
        );
    }

    #[test]
    fn a_stranger_naming_the_founder_founds_a_different_space() {
        // ⚡⚡ The reason no rule here resolves a DID. Copying somebody's `founder_did` produces its own
        // id, so the forgery cannot land on the Space it is impersonating.
        let real = genesis_by(&key(1), "did:plc:founder");
        let forged = genesis_by(&key(2), "did:plc:founder");
        assert_ne!(
            verify_space_genesis(&real).unwrap(),
            verify_space_genesis(&forged).unwrap()
        );
    }

    #[test]
    fn the_nonce_separates_two_spaces_founded_in_one_instant() {
        let k = key(1);
        let a = genesis_by(&k, "did:plc:founder");
        let mut b = a.clone();
        b.nonce = [9u8; SPACE_NONCE_LEN];
        b.signature = sign_space_genesis(&k, b.version, &b.founder_did, &b.created_at, &b.nonce);
        assert_ne!(
            verify_space_genesis(&a).unwrap(),
            verify_space_genesis(&b).unwrap()
        );
    }

    #[test]
    fn a_profile_needs_the_space_and_the_authority_it_names() {
        let founder = key(1);
        let stranger = key(2);
        let g = genesis_by(&founder, "did:plc:founder");
        let id = verify_space_genesis(&g).unwrap();
        let authority = space_authority(&g.founder_signing_public, None);

        let good = profile_for(&founder, &id, 1, "Kamebara");
        assert_eq!(verify_space_profile(&good, &id, &authority), Ok(()));

        let outsider = profile_for(&stranger, &id, 1, "Kamebara");
        assert_eq!(
            verify_space_profile(&outsider, &id, &authority),
            Err(SpaceRefusal::NotAuthorised)
        );

        let elsewhere = profile_for(&founder, "OTHERSPACE", 1, "Kamebara");
        assert!(matches!(
            verify_space_profile(&elsewhere, &id, &authority),
            Err(SpaceRefusal::WrongSpace { .. })
        ));
    }

    #[test]
    fn which_profile_is_current_does_not_depend_on_the_order_they_arrived() {
        // ⚡⚡ The fault this replaced: a revision was admitted only if it beat the one already held, so
        // the loser of a race was refused for ever. Now both are valid records and the *set* decides.
        let founder = key(1);
        let g = genesis_by(&founder, "did:plc:founder");
        let id = verify_space_genesis(&g).unwrap();
        let authority = space_authority(&g.founder_signing_public, None);

        let older = profile_for(&founder, &id, 3, "Old");
        let newer = profile_for(&founder, &id, 4, "New");
        for p in [&older, &newer] {
            assert_eq!(verify_space_profile(p, &id, &authority), Ok(()));
        }

        let forwards = [older.clone(), newer.clone()];
        let backwards = [newer.clone(), older.clone()];
        let one = space_profile_current(&forwards).unwrap();
        assert_eq!(Some(one), space_profile_current(&backwards));
        assert_eq!(one.name, "New");
    }

    #[test]
    fn two_profiles_at_one_sequence_are_settled_by_arithmetic() {
        let founder = key(1);
        let manager_key = key(2);
        let g = genesis_by(&founder, "did:plc:founder");
        let id = verify_space_genesis(&g).unwrap();

        let a = profile_for(&founder, &id, 4, "One");
        let b = profile_for(&manager_key, &id, 4, "Two");
        let expected = if space_profile_id(&a) < space_profile_id(&b) {
            &a
        } else {
            &b
        };
        let forwards = [a.clone(), b.clone()];
        let backwards = [b.clone(), a.clone()];
        assert_eq!(space_profile_current(&forwards), Some(expected));
        assert_eq!(space_profile_current(&backwards), Some(expected));
    }

    #[test]
    fn authority_is_handed_on_only_by_somebody_who_had_it() {
        let founder = key(1);
        let manager_key = key(2);
        let stranger = key(3);
        let g = genesis_by(&founder, "did:plc:founder");
        let id = verify_space_genesis(&g).unwrap();

        // A stranger cannot write the first policy.
        let usurped = policy_for(&stranger, &id, None, vec![]);
        assert_eq!(
            verify_space_policy(&usurped, &id, &g.founder_signing_public, None),
            Err(SpaceRefusal::NotAuthorised)
        );

        // The founder can, and it admits a manager.
        let first = policy_for(
            &founder,
            &id,
            None,
            vec![manager(&manager_key, "did:plc:manager")],
        );
        assert_eq!(
            verify_space_policy(&first, &id, &g.founder_signing_public, None),
            Ok(())
        );

        // The manager can now write a profile, and the next policy.
        let authority = space_authority(&g.founder_signing_public, Some(&first));
        let by_manager = profile_for(&manager_key, &id, 1, "Kamebara");
        assert_eq!(verify_space_profile(&by_manager, &id, &authority), Ok(()));
        let second = policy_for(&manager_key, &id, Some(&first), vec![]);
        assert_eq!(
            verify_space_policy(&second, &id, &g.founder_signing_public, Some(&first)),
            Ok(())
        );
    }

    #[test]
    fn a_policy_naming_a_different_parent_is_not_spliced_onto_this_one() {
        let founder = key(1);
        let g = genesis_by(&founder, "did:plc:founder");
        let id = verify_space_genesis(&g).unwrap();

        let first = policy_for(&founder, &id, None, vec![]);
        let second = policy_for(&founder, &id, Some(&first), vec![]);
        // `second` succeeds `first`, so checking it at the root must refuse rather than accept.
        assert!(matches!(
            verify_space_policy(&second, &id, &g.founder_signing_public, None),
            Err(SpaceRefusal::ChainDidNotFollow { .. })
        ));
    }

    #[test]
    fn a_fork_lands_on_one_head_whichever_order_it_is_read_in() {
        // ⚡⚡ The fault this replaced. Two authorised keys both answered the same parent — both acts
        // legitimate — and the head used to be whichever the reader happened to see first.
        let founder = key(1);
        let manager_key = key(2);
        let g = genesis_by(&founder, "did:plc:founder");
        let id = verify_space_genesis(&g).unwrap();

        let root = policy_for(
            &founder,
            &id,
            None,
            vec![manager(&manager_key, "did:plc:manager")],
        );
        // Two rivals, same parent, distinguished only by what they say and who signed them.
        let mine = policy_at(
            &founder,
            &id,
            Some(&root),
            vec![],
            "2026-08-13T01:00:00.000Z",
        );
        let theirs = policy_at(
            &manager_key,
            &id,
            Some(&root),
            vec![],
            "2026-08-13T01:00:01.000Z",
        );

        let forwards = [root.clone(), mine.clone(), theirs.clone()];
        let backwards = [theirs.clone(), mine.clone(), root.clone()];
        let one = space_policy_head(&id, &g.founder_signing_public, &forwards, &[])
            .unwrap()
            .clone();
        let other = space_policy_head(&id, &g.founder_signing_public, &backwards, &[])
            .unwrap()
            .clone();

        assert_eq!(one, other);
        let winner = if space_policy_id(&mine) < space_policy_id(&theirs) {
            &mine
        } else {
            &theirs
        };
        assert_eq!(&one, winner);
    }

    #[test]
    fn a_head_walks_past_every_link_it_holds() {
        let founder = key(1);
        let g = genesis_by(&founder, "did:plc:founder");
        let id = verify_space_genesis(&g).unwrap();

        let a = policy_for(&founder, &id, None, vec![]);
        let b = policy_at(&founder, &id, Some(&a), vec![], "2026-08-13T02:00:00.000Z");
        let c = policy_at(&founder, &id, Some(&b), vec![], "2026-08-13T03:00:00.000Z");

        // Held out of order, and with the middle link missing the answer stops where the chain does.
        let all = [c.clone(), a.clone(), b.clone()];
        let gapped = [c.clone(), a.clone()];
        assert_eq!(
            space_policy_head(&id, &g.founder_signing_public, &all, &[]),
            Some(&c)
        );
        assert_eq!(
            space_policy_head(&id, &g.founder_signing_public, &gapped, &[]),
            Some(&a)
        );
        assert_eq!(
            space_policy_head(&id, &g.founder_signing_public, &[], &[]),
            None
        );
    }

    /// ⛔⛔ The attack the waypoint exists for. A retired founding key was legitimate authority at
    /// every node below the transition — so without the pin it could publish a rival successor there,
    /// win the lowest-id comparison, put itself in the managers of the branch it had just created, and
    /// walk back into [`space_authority`] with every existing rule satisfied.
    #[test]
    fn a_retired_founder_cannot_fork_the_chain_under_the_transition() {
        use crate::founding::{space_founder_chain, space_founder_key};

        let founder = key(1);
        let successor = key(2);
        let g = genesis_by(&founder, "did:plc:founder");
        let id = verify_space_genesis(&g).unwrap();

        let root = policy_for(&founder, &id, None, vec![]);
        let transitions = [moved_at(
            &founder,
            &successor,
            &id,
            Some(space_policy_id(&root)),
        )];
        let walked = moved_line(&founder, &successor);
        let chain = space_founder_chain(
            &id,
            &g.founder_signing_public,
            &transitions,
            crate::founding::FounderLineage::Resolved(&walked),
        )
        .unwrap()
        .chain;
        assert_eq!(
            space_founder_key(&g.founder_signing_public, &chain),
            successor.public_bytes()
        );

        // The retired key answers the pinned link, naming itself a manager of the branch.
        let grab = policy_at(
            &founder,
            &id,
            Some(&root),
            vec![manager(&founder, "did:plc:founder")],
            "2026-08-21T01:00:00.000Z",
        );
        let held = [root.clone(), grab.clone()];
        let head = space_policy_head(&id, &g.founder_signing_public, &held, &chain);
        assert_eq!(head, Some(&root), "the retired key extended the chain");
        assert!(
            !space_authority(&space_founder_key(&g.founder_signing_public, &chain), head)
                .contains(&founder.public_bytes())
        );

        // …and the successor's own link is taken, from the same set.
        let carried = policy_at(
            &successor,
            &id,
            Some(&root),
            vec![],
            "2026-08-21T02:00:00.000Z",
        );
        let held = [root.clone(), grab, carried.clone()];
        assert_eq!(
            space_policy_head(&id, &g.founder_signing_public, &held, &chain),
            Some(&carried)
        );
    }

    /// ⚠⚠ *We do not hold the policy* is not *this Space has no policy*, and answering the second for
    /// the first would hand back the shorter chain the pin exists to refuse.
    #[test]
    fn a_waypoint_that_is_not_held_leaves_the_head_unknown() {
        let founder = key(1);
        let g = genesis_by(&founder, "did:plc:founder");
        let id = verify_space_genesis(&g).unwrap();
        let root = policy_for(&founder, &id, None, vec![]);

        let moved = moved_at(&founder, &key(2), &id, Some(space_policy_id(&root)));
        let chain = [&moved];

        assert_eq!(
            space_policy_head(&id, &g.founder_signing_public, &[], &chain),
            None
        );
    }

    #[test]
    fn the_founding_key_cannot_be_dropped_by_a_policy() {
        // ⚡ Stated as a test because the alternative is silent: a manager publishing a policy that
        // omits the founder would otherwise take the Space away from the person who made it.
        let founder = key(1);
        let manager_key = key(2);
        let g = genesis_by(&founder, "did:plc:founder");
        let id = verify_space_genesis(&g).unwrap();
        let purge = policy_for(
            &manager_key,
            &id,
            None,
            vec![manager(&manager_key, "did:plc:manager")],
        );
        assert!(space_authority(&g.founder_signing_public, Some(&purge))
            .contains(&g.founder_signing_public));
    }

    #[test]
    fn a_manager_list_signs_the_same_bytes_in_any_order() {
        let founder = key(1);
        let g = genesis_by(&founder, "did:plc:founder");
        let id = verify_space_genesis(&g).unwrap();
        let a = manager(&key(4), "did:plc:a");
        let b = manager(&key(5), "did:plc:b");
        let one = policy_for(&founder, &id, None, vec![a.clone(), b.clone()]);
        let other = policy_for(&founder, &id, None, vec![b, a]);
        assert_eq!(
            space_policy_transcript(&one),
            space_policy_transcript(&other)
        );
    }

    #[test]
    fn the_genesis_transcript_is_written_out_to_the_byte() {
        // ⚠⚠ By hand rather than through the encoder, so this fails if the framing moves instead of
        // agreeing with it. These bytes are every Space's name.
        let k = key(1);
        let nonce = [7u8; SPACE_NONCE_LEN];
        let f = |b: &[u8]| {
            let mut out = (b.len() as u32).to_le_bytes().to_vec();
            out.extend_from_slice(b);
            out
        };
        let want: Vec<u8> = [
            f(space_genesis_domain().as_bytes()),
            1u64.to_le_bytes().to_vec(),
            f(b"did:plc:founder"),
            f(b"2026-08-13T00:00:00.000Z"),
            f(&nonce),
            f(&k.public_bytes()),
        ]
        .concat();
        assert_eq!(
            space_genesis_transcript(
                1,
                "did:plc:founder",
                "2026-08-13T00:00:00.000Z",
                &nonce,
                &k.public_bytes()
            ),
            want
        );
        assert_eq!(space_id(&want).len(), 52);
    }

    #[test]
    fn a_record_can_be_held_before_there_is_anything_to_place_it_against() {
        // ⚡⚡ The whole reason the record-level check exists: a profile signed by a manager, and a
        // policy naming a parent, are both *readable* long before the Space's genesis or that parent
        // has been seen. A store that could not say "this is a real record, I do not yet know where it
        // belongs" would have to throw them away, and nothing would ever hand them back.
        let founder = key(1);
        let manager_key = key(2);
        let g = genesis_by(&founder, "did:plc:founder");
        let id = verify_space_genesis(&g).unwrap();

        let root = policy_for(
            &founder,
            &id,
            None,
            vec![manager(&manager_key, "did:plc:manager")],
        );
        let child = policy_at(
            &manager_key,
            &id,
            Some(&root),
            vec![],
            "2026-08-13T04:00:00.000Z",
        );
        let by_manager = profile_for(&manager_key, &id, 1, "Kamebara");

        // Placeable against nothing yet, and still admitted as records — each naming its own Space.
        assert_eq!(verify_space_policy_record(&child), Ok(id.clone()));
        assert_eq!(verify_space_profile_record(&by_manager), Ok(id.clone()));
        // …while the placed checks, given the wrong context, still refuse. Holding is not honouring.
        assert!(matches!(
            verify_space_policy(&child, &id, &g.founder_signing_public, None),
            Err(SpaceRefusal::ChainDidNotFollow { .. })
        ));
        assert_eq!(
            verify_space_profile(
                &by_manager,
                &id,
                &space_authority(&g.founder_signing_public, None)
            ),
            Err(SpaceRefusal::NotAuthorised)
        );
    }

    #[test]
    fn a_record_level_check_still_refuses_a_tampered_one() {
        // ⚠ The cheap check must not be the weak one: what it drops is the *context*, never the
        // signature. A store built on something that admitted these would be a store of forgeries.
        let founder = key(1);
        let g = genesis_by(&founder, "did:plc:founder");
        let id = verify_space_genesis(&g).unwrap();

        let mut edited = profile_for(&founder, &id, 1, "Kamebara");
        edited.name = "Somebody Else".to_string();
        assert_eq!(
            verify_space_profile_record(&edited),
            Err(SpaceRefusal::NotSignedByItsOwnKey)
        );

        let mut moved = policy_for(&founder, &id, None, vec![]);
        moved.prev = Some("ZZZZ".to_string());
        assert_eq!(
            verify_space_policy_record(&moved),
            Err(SpaceRefusal::NotSignedByItsOwnKey)
        );

        let mut wrong_version = profile_for(&founder, &id, 1, "Kamebara");
        wrong_version.version = 9;
        assert_eq!(
            verify_space_profile_record(&wrong_version),
            Err(SpaceRefusal::UnsupportedVersion { claimed: 9 })
        );
    }

    #[test]
    fn an_unsupported_version_is_refused_by_number() {
        let k = key(1);
        let mut g = genesis_by(&k, "did:plc:founder");
        g.version = 2;
        assert_eq!(
            verify_space_genesis(&g),
            Err(SpaceRefusal::UnsupportedVersion { claimed: 2 })
        );
    }

    // --- the fields version 2 added ------------------------------------------------------------

    /// ⚡⚡ The compatibility rule, as a counterexample rather than as a comment: a version 1 record
    /// still verifies, and **the fields version 2 added cannot reach its transcript**. If they could,
    /// every profile published before today would stop verifying and every Space would lose its name.
    #[test]
    fn a_version_one_profile_still_verifies_and_ignores_the_new_fields() {
        let k = key(7);
        let mut old = blank_profile(&k, "SPACE", 1, "Kamebara", 1);
        old.signature = sign_space_profile(&k, &old);
        assert_eq!(verify_space_profile_record(&old), Ok("SPACE".to_string()));

        let signed = space_profile_transcript(&old);
        let mut dressed = old.clone();
        dressed.about = Some("a long text".to_string());
        dressed.cover = Some("bafycover".to_string());
        dressed.tags = vec!["one".to_string()];
        dressed.listed = false;
        dressed.filing = SpaceFiling::Managers;
        assert_eq!(space_profile_transcript(&dressed), signed);
        assert_eq!(
            verify_space_profile_record(&dressed),
            Ok("SPACE".to_string())
        );
    }

    /// ⚠ And the other half of it: at version 2 those same fields **are** covered, so editing one
    /// after signing is caught. A field outside the transcript is a field anybody may rewrite.
    #[test]
    fn a_version_two_profile_signs_over_every_new_field() {
        let k = key(8);
        let mut p = blank_profile(&k, "SPACE", 1, "Kamebara", 2);
        p.about = Some("what it is for".to_string());
        p.cover = Some("bafycover".to_string());
        p.accent = Some("#e2551f".to_string());
        p.tags = vec!["photography".to_string(), "tbilisi".to_string()];
        p.language = Some("ka".to_string());
        p.listed = false;
        p.filing = SpaceFiling::Managers;
        p.signature = sign_space_profile(&k, &p);
        assert_eq!(verify_space_profile_record(&p), Ok("SPACE".to_string()));

        for edited in [
            SpaceProfile {
                about: Some("something else".to_string()),
                ..p.clone()
            },
            SpaceProfile {
                cover: None,
                ..p.clone()
            },
            SpaceProfile {
                accent: Some("#000000".to_string()),
                ..p.clone()
            },
            SpaceProfile {
                tags: vec!["tbilisi".to_string(), "photography".to_string()],
                ..p.clone()
            },
            SpaceProfile {
                language: Some("en".to_string()),
                ..p.clone()
            },
            SpaceProfile {
                listed: true,
                ..p.clone()
            },
            SpaceProfile {
                filing: SpaceFiling::Open,
                ..p.clone()
            },
        ] {
            assert_eq!(
                verify_space_profile_record(&edited),
                Err(SpaceRefusal::NotSignedByItsOwnKey),
            );
        }
    }

    /// ⓘ Topics are the author's sequence, not a set — so two orders are two different records, which
    /// is the assertion above. Here: the bound is refused before the signature is even looked at.
    #[test]
    fn more_topics_than_the_protocol_allows_are_refused() {
        let k = key(9);
        let mut p = blank_profile(&k, "SPACE", 1, "Kamebara", 2);
        p.tags = (0..=MAX_SPACE_TAGS).map(|n| format!("tag{n}")).collect();
        p.signature = sign_space_profile(&k, &p);
        assert_eq!(
            verify_space_profile_record(&p),
            Err(SpaceRefusal::TooManyTags {
                count: MAX_SPACE_TAGS + 1
            })
        );
    }

    /// ⚡ A word this build has never heard of reads as `open`. A reader that invented a stricter
    /// meaning for what it cannot understand would empty a Space it merely failed to keep up with.
    #[test]
    fn an_unknown_filing_word_reads_as_open() {
        assert_eq!(SpaceFiling::from_word("managers"), SpaceFiling::Managers);
        assert_eq!(SpaceFiling::from_word("open"), SpaceFiling::Open);
        assert_eq!(
            SpaceFiling::from_word("committee-of-seven"),
            SpaceFiling::Open
        );
        assert_eq!(SpaceFiling::from_word(""), SpaceFiling::Open);
    }
}
