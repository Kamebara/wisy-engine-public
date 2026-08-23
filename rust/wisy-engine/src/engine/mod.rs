//! The stateful engine: an identity plus the epoch keys it currently holds.
//!
//! This is the object a client owns for a session. The private identity key and every raw epoch key
//! live INSIDE it and never cross the boundary — only ciphertext, signatures, and public metadata come
//! out. That is what makes the "the key was erased" claim honest: dropping the [`Engine`] zeroizes the
//! held keys, and a host language never held a copy to leak.
//!
//! ⚠⚠ **Positions on the message ratchet used to be the caller's state and are now the engine's.** The
//! doc here said *the app owns the send counter*, which made a counter that restarts an ordinary event
//! rather than a bug — two messages at one coordinate under one key, a coordinate that stops
//! identifying a message, and one key's birthday margin spent twice as fast. Both directions live in
//! [`crate::chains`] now, and both are sealed into the checkpoint, because a restart that forgot them
//! would reopen exactly what they close.

use core::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, HashMap};

use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::chains::Chains;
use serde::{Deserialize, Serialize};
use wisy_crypto::aead::NONCE_LEN;
use wisy_crypto::ecdh::EcdhKeyPair;
use wisy_crypto::encoding::{b64, b64_decode};
use wisy_crypto::sign::{verify, KEY_LEN as SIGN_KEY_LEN};
use wisy_protocol::capability::{
    verify_capability, verify_redemption, AdmitCapability, AdmitMode, Redemption,
};
use wisy_protocol::channel::ChannelIdentity;
use wisy_protocol::checkpoint::{self, SecretBuffer};
use wisy_protocol::coverage::{
    self, CoverageRefusal, CoverageView, DeviceRecipient, DeviceSnapshot, NotWrapped,
    ResolvedIdentity, VerifiedCoverage,
};
use wisy_protocol::delegation;
use wisy_protocol::device::{self, Attestation, DeviceKeyPackage, DeviceKeyPair};
use wisy_protocol::dna;
use wisy_protocol::epoch::{
    epoch_key_commitment, generate_epoch_key, unwrap_epoch_key_for_device,
    wrap_epoch_key_for_device, DeviceWrapContext, WrappedEpochKey, EPOCH_KEY_LEN,
};
use wisy_protocol::fork::{MintAuthority, Renunciations, Statements};
use wisy_protocol::gate;
use wisy_protocol::identity::{
    fingerprints_from_public, signing_fingerprint, Fingerprints, Identity, CRYPTO_IDENTITY_VERSION,
    CRYPTO_SUITE,
};
use wisy_protocol::info::EpochKeyCommitCtx;
use wisy_protocol::instant;
use wisy_protocol::keyring;
use wisy_protocol::member_set::{
    compute_member_set, is_canonical, member_set_hash, MemberSetEntry, Role,
};
use wisy_protocol::message::{self, open_v2, seal_v2, RatchetPos, SealedMessage};
use wisy_protocol::passphrase;
use wisy_protocol::policy::{
    Authority, Gate, GateKind, GateSecrets, Join, Policy, SealedCode, GATE_WINDOW_MS,
    RULES_VERSION_ROTATING_GATE,
};
use wisy_protocol::refs::{self, derive_branch_tag, derive_channel_tag};
use wisy_protocol::renewal::{self, DeviceContest, DeviceRenewal, RenewalRefusal};
use wisy_protocol::sealing;
use wisy_protocol::self_index;
use wisy_protocol::transition::{self, Admission, EpochView, Refusal, TransitionDelta};
use wisy_protocol::wire::{
    self, DeviceBundleHeader, DeviceListEntry, DeviceWrapDigestEntry, EpochRef, EpochRefEnvelope,
    IdentityHeader, RotationHeader,
};
use wisy_protocol::SUPPORTED_EPOCH_VERSIONS;

use crate::error::{EngineError, Result};
use crate::types::{
    EngineAcceptParams, EngineAcceptedEpoch, EngineAccountKeyWrap, EngineAdmission,
    EngineAdmitCapability, EngineBranchRoute, EngineBundle, EngineChannelHead,
    EngineChannelIdentity, EngineDeviceContest, EngineDeviceKey, EngineDeviceKeyMint,
    EngineDeviceList, EngineDeviceRenewal, EngineDeviceRenewalMint, EngineDeviceSnapshot,
    EngineDna, EngineEncryptedRef, EngineEnrolled, EngineEnrollment, EngineEnrollmentClaim,
    EngineEnrollmentGrant, EngineEnrollmentProposal, EngineEpochRef, EngineFingerprints,
    EngineForkStatement, EngineGate, EngineGateSecrets, EngineIdentityRecord, EngineKeyring,
    EngineMember, EngineMemberSetEntry, EngineNotWrapped, EnginePolicy, EngineProvisionParams,
    EngineRebase, EngineRecoveryFault, EngineRedemption, EngineResolvedDevices,
    EngineResolvedIdentity, EngineRevocation, EngineRotationProof, EngineSealedCode,
    EngineSealedField, EngineSealedMessage, EngineSealedQuote, EngineSeqFloor, EngineShadowSeal,
    EngineTransitionDelta, EngineWrappedKey,
};

/// A session authority, the device keys it can open wraps with, and the epoch keys it holds.
pub struct Engine {
    /// Whose keys are in here: the account's, or one endorsed device's ([`authority`]).
    authority: SessionAuthority,
    did: String,
    /// The key this account seals its own private state under — its self-index, each channel's
    /// acceptance checkpoint, each Space authority floor.
    ///
    /// ⚡⚡ **One key for all three, and it is the only secret an endorsed device is ever given.** On an
    /// account that has never published a keyring it is [`keyring::LEGACY_VERSION`], which is a real
    /// version derived from the identity scalar rather than an absence
    /// ([`wisy_protocol::keyring::AccountKey`]). ⇒ nothing already sealed moved, and everything sealed
    /// from here on is under a key a revoke can re-draw.
    ///
    /// ⚠ A device-scoped engine can only ever hold a drawn version: the legacy constructor takes the
    /// identity scalar, which is exactly what a device does not have.
    ///
    /// ⚡⚡ **A history, not a slot, and the reason is the same one the device ring already learned.**
    /// A rotation does not reach back: everything sealed under version *n* stays sealed under version
    /// *n* for ever, because nobody goes back to rewrite a seal. So a session that *replaced* its
    /// account key on a rotation lost its own self-index, its own channel checkpoints and its own
    /// Space floors in the same instant — silently, because from the inside an unopenable ciphertext
    /// and a tampered one are the same thing. ⇒ every version this session has legitimately taken up
    /// is kept, and a read selects the exact one its field names.
    ///
    /// ⛔ Keeping a version is not the same as being on it. [`Engine::current_key_version`] is the
    /// only version anything is *written* under, it moves forward only, and a past version admitted
    /// here can never move it back — see [`Engine::adopt_past_account_key`].
    account_keys: BTreeMap<u32, keyring::AccountKey>,
    /// The version everything is sealed under from now on. Monotonic; never lowered by anything.
    current_key_version: u32,
    /// This device's key pairs, by key id.
    ///
    /// ⚡⚡ **More than one, and that is the design rather than a convenience.** A rotation does not
    /// retire the old key: it stays `superseded`, a required recipient until `notAfter`, because a
    /// minter working from a snapshot that predates the rotation must still be able to reach this
    /// device. ⇒ a device that dropped its predecessor the moment it minted a successor would lock
    /// itself out of exactly the epochs handshake-free delivery exists to deliver.
    device_keys: HashMap<String, DeviceKeyPair>,
    /// Held epoch roots, by the channel they belong to and the epoch inside it.
    ///
    /// ⚠⚠ **The channel is half the key, because an `epochId` is a string its minter chooses and
    /// nothing makes it unique.** Keyed on the epoch id alone, a stranger mints a channel of their
    /// own, names its genesis with the id of an epoch in *your* channel, and adds you — they can, your
    /// device key is published. You walk their chain, hold their root under that name, and the rule
    /// that an epoch has one key then refuses your real channel's root **for ever**. ⇒ an epoch is
    /// identified by the pair, which is what it always was: an epoch belongs to a channel.
    ///
    /// ⚠⚠ And the channel half is `(foundedBy, channelId)`, never the rkey alone — an rkey is unique
    /// in one repository, so the same denial arrives one level up otherwise (D10, see
    /// [`EngineChannelIdentity`]).
    ///
    /// ⚠⚠ **And the epoch half is a [`EpochSlot`] rather than the `epochId`, because two rivals share
    /// one.** Keyed on the minter-chosen string, the second of two records at a contested height was
    /// refused by *an epoch has one key* — a rule shipped on purpose, doing the opposite of what it
    /// was for. Both rivals' roots must be held: holding a key is not a decision, and it is what keeps
    /// a losing branch's messages readable after the argument is over.
    epoch_keys: BTreeMap<(EngineChannelIdentity, EpochSlot), HeldEpoch>,
    /// Per-channel acceptance state: which genesis the chain started from, where its head was read,
    /// and how high each member's identity sequence has ratcheted.
    ///
    /// ⚡⚡ **This is what makes acceptance a trust boundary instead of a stateless check.** A stateless
    /// `accept_epoch` verified one transition and had to be *told* the predecessor and the floor — so
    /// a caller could hand it a self-made "epoch 1" in place of the genesis the chain really started
    /// from, or reset the ratchet by passing an empty floor. Both facts are things this engine
    /// established by accepting, and neither is anybody's to state.
    channels: BTreeMap<EngineChannelIdentity, ChannelState>,
    /// Who each DID this engine has established an identity for **is**, across every channel.
    ///
    /// ⚡⚡ **A person is not a person once per place.** Held per channel, the same reader met the same
    /// DID a second time in a second channel and called it first contact — so an attacker who could
    /// not get past the anchor in the channel where the real identity was established only had to open
    /// a channel of their own, name that DID a member, and be believed. The identity layer answers
    /// *who* and the channel answers *where*, and the first question has no second answer.
    ///
    /// ⚠ Which is also why the sequence rollback rule is **not** here: an old chain cites old records,
    /// and a walk of a second channel's history from its genesis would refuse every one of them. What a
    /// chain cited is [`ChannelState::floor`], per channel, shared with every reader of it.
    identities: BTreeMap<String, IdentityAnchor>,
    /// Every device verify key this engine has ever established, by `(did, keyId)` — and never
    /// forgotten.
    ///
    /// ⚡⚡ **A verify key was held on the identity's *head* link, and a head is the wrong shape for
    /// it.** The head moves: a rotation replaces the device list, and a later record may legitimately
    /// prune a package whose window has closed. Both are correct as statements about *who this person
    /// is now* — and both silently destroyed the ability to check a signature written a month ago, on a
    /// message whose branch still names that key id. ⇒ history is not a fact about the present, so it
    /// does not live in a field the present overwrites.
    ///
    /// ⚡ **Immutable, and that costs nothing to enforce, because a key id is the hash of the package's
    /// own signed transcript and that transcript contains the verify key.** `(did, keyId)` therefore
    /// *determines* the key — so the conflict refusal below is not a security boundary but the assertion
    /// that the binding still holds: it can only fire if [`device::verify_device_set`] stopped checking
    /// that a key id is its package's hash, or if SHA-256 did. That is exactly the regression worth
    /// having an alarm on.
    ///
    /// ⚠⚠ **It answers *what key*, never *whose turn to speak*.** Admissibility stays where it was — the
    /// branch's own pinned member set and device snapshot ([`Branch::senders`]) — so a catalog entry for
    /// a key the branch does not name opens nothing. ⓘ Which is what makes filling it liberally safe and
    /// keeping it for ever correct.
    devices: BTreeMap<(String, String), [u8; SIGN_KEY_LEN]>,
}

/// Which epoch inside a channel a held root belongs to.
///
/// ⚡⚡ **Two states, because a minter holds a root before its address exists.** A record's content
/// address is assigned by the repository that stored it, so between provisioning an epoch and reading
/// the published record back there is nothing to key a root on except the `epochId` its own minter
/// chose. That is not a name the protocol trusts — two rivals can share one — so it is not a name the
/// engine keeps: the first acceptance that supplies an address **promotes** the slot, and from then on
/// the root is filed under the one value in the record nobody chose (D57).
///
/// ⚠ The promotion is the reason this is an enum rather than an `Option<String>` beside a key: a
/// pending slot and a published one must never collide, and a `Pending` that was quietly readable as a
/// `Published` is exactly the collision.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum EpochSlot {
    /// Minted here and not yet read back: no record exists, so no address does. ⓘ Unique among this
    /// device's own un-published mints, which is all it has to be.
    Pending(String),
    /// Accepted at a record: its branch id.
    Published(String),
}

/// A held epoch root, and the record it was accepted at if it has been.
///
/// ⚡⚡ **The two travel together because the second is what names the first on the wire.** A message is
/// sealed under a chain hung off `(branchId, sender, device)`, and the branch is the derived name
/// of the record this epoch was accepted at — never its `epochId`, which is a string its minter chose
/// (D57). ⇒ the same lookup that finds the key finds the coordinate it is used at, and there is no
/// second copy of either for a caller to be wrong about.
struct HeldEpoch {
    root: Zeroizing<[u8; EPOCH_KEY_LEN]>,
    /// `None` while this engine has the root but has not accepted a record naming it — the case a
    /// minter is in between provisioning an epoch and reading its own published record back.
    ///
    /// ⚡ **Which is a rule, not a gap: you cannot send into an epoch before the record naming it
    /// exists.** The address is assigned by the repository that stored it, so a minter who could seal
    /// under it beforehand would be sealing under an address they had chosen — the exact input D57
    /// refuses. ⓘ The gate-redemption path has always had the same shape for the same reason.
    branch: Option<Branch>,
}

/// One root's effect on the key store, decided before anything moves.
///
/// ⓘ A value rather than a mutation, for [`Engine::stage_devices`]'s reason: a set of roots restored
/// at once has to be checked against each other as well as against the store, and a refusal raised
/// halfway through installing them is a refusal in name only.
pub(super) struct HoldStep {
    /// Where the root ends up.
    slot: EpochSlot,
    /// The pending slot it is promoted out of, when its minter is reading its own record back.
    promotes: Option<EpochSlot>,
    /// The root, and the record naming it.
    epoch: HeldEpoch,
}

/// What one accepted record says about the epoch it carries, beyond the key.
struct Branch {
    /// The record's branch id — the chain coordinate, and since D64 a value no host or caller has any
    /// say in: it is a hash of the bytes the minter signed, not the address it was served at.
    branch_id: String,
    /// `branchTag` for this root **at this record**, derived once and compared against, never trusted
    /// from a message.
    ///
    /// ⚡⚡ **The tag is proof of possession, which is what makes it safe as a selector.** Only a holder
    /// of the root can compute it, so a message filed under a tag is answered by matching it against
    /// the tags of the roots this engine **holds** — a hostile host that mislabels a message finds no
    /// match, and one that invents a label finds no match either.
    ///
    /// ⚠⚠ **And it is derived over the branch id, because possession of the root does not distinguish
    /// the record it arrived in.** A minter draws its own epoch key and can reuse one across two records;
    /// under `HKDF(root, channel)` both answered one tag, and an engine holding both then selected a
    /// key schedule by whichever entry it happened to reach first — which is not even deterministic.
    tag: String,
    /// Rule 0's admissible senders: each member of this record's signed member set, mapped to the key
    /// ids its device snapshot lists as live for them.
    senders: BTreeMap<String, BTreeSet<String>>,
    /// The protocol version the record carrying this epoch was written under.
    ///
    /// ⚡⚡ **A message's signature covers the version it was written at, and the compile-time constant
    /// is the version this build *reads* at.** They are the same number today and will not be after the
    /// next break — at which point every message of every epoch minted before it would fail to verify,
    /// including the ones a History Vault restore exists to give back. ⇒ the number travels with the
    /// branch, because that is where it was signed.
    ///
    /// ⓘ Nothing is loosened by this: a bundle whose version this build does not implement is refused
    /// at acceptance, so the only values that ever reach here are ones a verifier vouched for.
    protocol_version: u16,
}

/// What this engine has established about one channel's chain.
struct ChannelState {
    /// Every accepted record, the evidence over them, and what they come to
    /// ([`crate::engine::branches`]).
    ///
    /// ⚡⚡ **This was one `head` and is now a set with a function over it.** A head is a decision
    /// taken when a record arrived; a canonicalization is a decision taken from what the parties
    /// signed. The whole of phase 5.1 is that substitution — see [`wisy_protocol::fork`].
    branches: Branches,
    /// The identity-sequence floor the chain's acceptances have raised (D43).
    ///
    /// ⚠⚠ **Not [`Engine::identities`] with fewer fields, and the two must not be merged.** This is
    /// what the *chain* cited and every reader of it agrees on; that is what *this* reader fetched, and
    /// only it knows. Ratcheting the shared number on a private fetch would have one reader refusing an
    /// epoch another accepts, which is a chain split dressed as a security check — and reading the
    /// private one as a floor would refuse every honest older citation in the next channel along.
    floor: BTreeMap<String, u64>,
    /// The message chains this channel's branches carry, in both directions ([`crate::chains`]).
    chains: Chains,
}

/// What one acceptance established, as the engine keeps and seals it.
///
/// ⚡⚡ **[`EngineAcceptedEpoch`] minus `held`, and that is the whole point of the type.** Whether a
/// root is in hand is a fact about *this session's key store*, and everything here is a fact about a
/// chain. Keeping the two together meant a stale answer sat in memory and in the durable bytes, waiting
/// for some later code path to read it — and a field that has to be overwritten on the way out is one
/// the record should never have carried. ⇒ `held` exists in exactly one place, the value handed to the
/// caller, computed there from the store ([`Engine::answer`]).
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct AcceptedRecord {
    epoch_id: String,
    delta: EngineTransitionDelta,
    confirmed: Vec<EngineSeqFloor>,
    unverified: Vec<String>,
    seq_floor: Vec<EngineSeqFloor>,
    first_contact: Vec<String>,
}

/// The shape a [`CheckpointEnvelope`]'s payload is written and read at.
///
/// ⚠⚠ **Its own number, and `PROTOCOL_VERSION` cannot stand in for it.** The protocol version governs
/// the public chain arithmetic every party must agree on; this governs how one host decodes a durable
/// local blob it wrote itself. They move for different reasons and at different times — a checkpoint
/// whose layout changed under an unchanged protocol would otherwise be read as the old shape, which is
/// the failure a version exists to make impossible.
const CHECKPOINT_FORMAT: u32 = 10;

/// How many leading bytes of a sealed checkpoint are the format number.
///
/// ⚡⚡ **A version inside the thing it versions is not a version**, and a version *parsed out of* the
/// thing it versions is barely better. The number used to be one field of a JSON envelope whose other
/// field was the payload — so reading it meant running a JSON parser over the whole blob, and a later
/// format was rejected only if it still happened to be JSON. ⓘ Worse for what is inside: the envelope
/// held the payload as a [`serde_json::Value`], so every chain key in it was copied into a tree of
/// heap strings nothing was going to wipe.
///
/// ⇒ four little-endian bytes, then the payload, in **one** buffer that zeroizes. The number is read by
/// looking at it, and everything after it is secret until the number says this build can read it.
const CHECKPOINT_VERSION_LEN: usize = 4;

/// A channel's acceptance state as it is sealed to the identity (D48). Private on purpose: the sealed
/// bytes cross the boundary, their shape does not.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CheckpointPayload {
    channel: EngineChannelIdentity,
    /// Every record this engine has accepted for the channel, with what accepting each established.
    ///
    /// ⚠⚠ **Format 8's change, and it is not *more of the same field*.** A checkpoint that carried one
    /// head came back as an engine that had made a decision it could no longer justify: the rival it
    /// had seen, the withdrawal that ended the argument, and the branch whose root it was still
    /// holding were all gone, so a restored session answered *which chain is this* from a stored
    /// verdict instead of from evidence — which is [[I13]] failing across a restart rather than across
    /// a network.
    ///
    /// ⓘ Format 9 dropped the compacted floor with the settlement it stood on, and normalized the
    /// statements; format 10 keys every record on its **branch id** and stores no locator at all, so a
    /// value chosen by whoever served the bytes is no longer carried in this engine's trusted state
    /// (D64). There is **no bridge**: Protocol 5 is unreleased, so an older blob is refused by the four
    /// leading bytes rather than interpreted.
    records: Vec<AcceptedBranch>,
    /// The withdrawals and votes this engine has verified, **normalized**: one bounded row per
    /// `(slot, signer)`, so what a restart has to carry is not a quantity a signer chooses.
    ///
    /// ⓘ The canonicalization itself is **not** sealed: it is `f(evidence)`, and a stored copy is a
    /// second answer that a build with a corrected function would keep believing.
    withdrawals: Renunciations,
    votes: Statements,
    floor: Vec<EngineSeqFloor>,
    /// ⚠⚠ **Restored with the head, and the restart is worthless without it.** A checkpoint that
    /// carried the chain position and forgot whose keys the chain had established would come back
    /// treating every member as first contact — so a compromised repository's answer is to wait for a
    /// restart, and the ratchet reopens exactly where it cannot be watched.
    anchors: Vec<IdentityAnchor>,
    /// The device verify keys this channel taught the engine, so a restored session can still check a
    /// signature written before the restart ([`Engine::devices`]).
    ///
    /// ⚠ Carried per channel like the anchors, and merged rather than replaced on import: the catalog
    /// is engine-wide and append-only, so a checkpoint is a *subset* of it and never an account of it.
    #[serde(default)]
    devices: Vec<CatalogEntry>,
    /// The message chains, both directions, positions and keys.
    ///
    /// ⚠⚠ **A restart that forgot these would reopen what corrections 3 and 4 close** — the send
    /// counter would restart at 0 and spend a key's coordinates twice, and every receive chain would
    /// come back at `next = 0` and treat an already-consumed position as a fresh one.
    ///
    /// ⓘ **And sealing chain keys here discloses nothing the checkpoint did not already imply**: the
    /// head bundle inside these same bytes carries the wrap this device opens the epoch root with, and
    /// the root is what every chain key is derived from.
    chains: Chains,
}

/// One row of the device catalog in memory: the pair that names a device key, and the key.
type CatalogRow = ((String, String), [u8; SIGN_KEY_LEN]);

/// One `(did, keyId) → verify key` row of the device catalog, as it is sealed.
///
/// ⓘ A list of named fields rather than a map, for [`crate::chains::Chains`]' reason: the key is a
/// pair, and rendering a pair as one string means choosing a separator.
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CatalogEntry {
    did: String,
    key_id: String,
    #[serde(with = "serde_bytes")]
    signing_public: Vec<u8>,
}

impl Engine {
    /// Load an identity from the `identitySeed` half of its DNA backup: 32 bytes from which the
    /// Ed25519 signing key and the P-256 self-seal key are both derived.
    ///
    /// ⓘ What this refuses is the length, and — at about 2⁻²⁰⁴⁸ — a rejection search that ran out of
    /// draws. The v2 constructor took a stored P-256 scalar and an independent ML-KEM root, and could
    /// fail on an out-of-range scalar; a seed is 32 bytes of anything, and the scalar is drawn from it
    /// rather than handed in.
    pub fn from_identity_seed(did: impl Into<String>, identity_seed: &[u8]) -> Result<Self> {
        let seed = to_array::<32>(identity_seed, "identity seed must be 32 bytes")?;
        let identity = Identity::from_seed(&seed)?;
        // ⓘ Version 0 until the account adopts a published keyring
        // ([`Engine::adopt_account_key`]) — which is not a fallback, it is what an account with no
        // keyring genuinely is.
        let account_key = keyring::AccountKey::legacy(&identity.ecdh().scalar_bytes());
        Ok(Self::new(
            did.into(),
            SessionAuthority::Account(Box::new(identity)),
            account_key,
        ))
    }

    /// Build a session on an **endorsed device**: this device's own keys, the account's published
    /// record, and one wrap of the account key.
    ///
    /// ⚡⚡ **No identity seed goes in and none exists here afterwards.** What this constructs can mint
    /// epochs, admit, redeem and take a side in a fork, because [`wisy_protocol::delegation`] accepts a
    /// live device key wherever it accepts the identity's; and it can open and re-seal the account's
    /// own private state, because the keyring addressed the account key to it. Everything else refuses
    /// — see [`crate::engine::authority`].
    ///
    /// ⚠⚠ **`published` must be the record read from the account's own server**, and every check here
    /// is against it rather than against anything the caller assembled: the record's signature, its
    /// device set, that this `key_id` is in it, that the package is **live right now**, and that its
    /// public halves are the ones this seed reproduces. ⇒ a device whose endorsement has been revoked
    /// or has expired cannot construct a session at all, rather than constructing one that quietly
    /// signs artefacts nobody accepts.
    ///
    /// ⛔ And the keyring is checked for currentness against the version the record **signs**
    /// ([`wisy_protocol::keyring::check_currentness`]), so a host cannot re-admit a withdrawn device to
    /// the account's private state by serving it an older keyring.
    ///
    /// ⓘ This is the whole of what a reload needs: the host keeps the device seed and its key id, and
    /// fetches the other two. Nothing about the session is durable state a host could tamper with.
    pub fn from_device_key(
        published: &EngineIdentityRecord,
        renewals: &[EngineDeviceRenewal],
        key_id: &str,
        device_seed: &[u8],
        published_keyring: &EngineKeyring,
        now_ms: u64,
    ) -> Result<Self> {
        let ring = to_keyring(published_keyring)?;
        keyring::check_currentness(&ring, keyring::stated_version(published.key_version))
            .map_err(|r| EngineError::Invalid(r.reason()))?;
        Self::on_device(published, renewals, key_id, device_seed, now_ms, |pair| {
            keyring::open_for_device(pair, &published.did, key_id, &ring)
                .map_err(|r| EngineError::Invalid(r.reason()))
        })
    }

    /// Finish the enrollment ceremony **and open the session it produced**, in one call.
    ///
    /// ⚡⚡ **The grant is the bootstrap, and this is the window it exists for.** A rotation publishes
    /// the keyring before the record, but taking a device *in* is the other order — the package has to
    /// be in the identity record before anybody can address a wrap to it — so between the two writes
    /// the arriving device is listed and not yet addressed. The grant carries one wrap of the account
    /// key under a label of its own so that window costs nothing.
    ///
    /// ⓘ From the next session on it is [`Engine::from_device_key`], off the published keyring, and
    /// the grant is never used again. ⚠ Everything [`complete_device_enrollment`] refuses is refused
    /// here, in the same order and before any private key is put anywhere.
    pub fn from_device_enrollment(
        staged_seed: &[u8],
        claim: &EngineEnrollmentClaim,
        grant: &EngineEnrollmentGrant,
        published: &EngineIdentityRecord,
        now_ms: u64,
    ) -> Result<Self> {
        let enrolled = complete_device_enrollment(staged_seed, claim, grant, published, now_ms)?;
        // ⓘ No successions: an arriving device's key was minted by the account seconds ago, so there
        // is nothing for it to have carried forward from.
        Self::on_device(
            published,
            &[],
            &enrolled.key_id,
            staged_seed,
            now_ms,
            |pair| open_enrollment_key(pair, claim, grant),
        )
    }

    /// The checks and the construction both device constructors share; `key` is where the account key
    /// comes from, which is the only thing that differs between them.
    fn on_device(
        published: &EngineIdentityRecord,
        renewals: &[EngineDeviceRenewal],
        key_id: &str,
        device_seed: &[u8],
        now_ms: u64,
        key: impl FnOnce(&DeviceKeyPair) -> Result<keyring::AccountKey>,
    ) -> Result<Self> {
        let fingerprints = verify_identity_record(published)?;
        let identity_ecdh_public = to_array::<65>(
            &published.ecdh_public,
            "identity ecdh public must be 65 bytes",
        )?;
        let identity_signing_public = to_array::<32>(
            &published.signing_public,
            "identity signing public must be 32 bytes",
        )?;

        // ⚡⚡ **The record's own keys, plus the ones they carried themselves forward to.** A device
        // that has renewed is not in the identity record under its current key and never will be —
        // that is what a succession is — so a session that looked only at the record would refuse to
        // reload the very device the renewal was for.
        let mut published_keys = to_device_packages(&published.device_keys)?;
        let resolution =
            renewal::resolve(&published_keys, &to_renewals(renewals)?).map_err(renewal_refused)?;
        // ⛔⛔ **Before the lookup, or an unresolved device would come back as a missing one.** The
        // key is genuinely absent from the resolved set — that is what a contest does — so the
        // ordinary refusal below is *true and useless*: it sends a person to re-enrol a device that
        // is working, and says nothing about the two futures their account published.
        contest_over(&resolution.contested, key_id)?;
        published_keys.extend(resolution.keys);
        let package = published_keys
            .into_iter()
            .find(|p| p.key_id == key_id)
            .ok_or(EngineError::Invalid(
                "this account's identity record does not list this device key",
            ))?;
        if !package.is_live_at(now_ms) {
            return Err(EngineError::Invalid(
                "this device's endorsement has been revoked or has expired, so it cannot act for \
                 this account",
            ));
        }

        let seed =
            to_array::<{ device::DEVICE_SEED_LEN }>(device_seed, "a device seed must be 32 bytes")?;
        let pair = DeviceKeyPair::from_seed(&seed)?;
        if pair.public_halves()
            != (
                package.ecdh_public,
                package.mlkem_public.clone(),
                package.signing_public,
            )
        {
            return Err(EngineError::Invalid(
                "this device seed does not reproduce the key the account published under that id",
            ));
        }

        let account_key = key(&pair)?;

        // ⓘ The identity fingerprints are recomputed rather than read off the record — `verified` has
        // already established they agree, and deriving here means this engine never carries a value it
        // did not compute.
        debug_assert_eq!(
            fingerprints.identity,
            fingerprints_from_public(
                &published.did,
                &identity_ecdh_public,
                &identity_signing_public
            )
            .identity
        );

        let mut engine = Self::new(
            published.did.clone(),
            SessionAuthority::Device(Box::new(DeviceAuthority {
                pair,
                key_id: key_id.to_string(),
                identity_ecdh_public,
                identity_signing_public,
            })),
            account_key,
        );
        // ⚡ The same pair again, in the store that opens epoch wraps. A device that could act but
        // could not read the keys addressed to it would be a device in name only, and there is exactly
        // one seed behind both.
        engine.load_device_key(key_id, &seed)?;
        Ok(engine)
    }

    fn new(did: String, authority: SessionAuthority, account_key: keyring::AccountKey) -> Self {
        let current_key_version = account_key.version();
        Self {
            authority,
            did,
            account_keys: BTreeMap::from([(current_key_version, account_key)]),
            current_key_version,
            device_keys: HashMap::new(),
            epoch_keys: BTreeMap::new(),
            channels: BTreeMap::new(),
            identities: BTreeMap::new(),
            devices: BTreeMap::new(),
        }
    }

    /// Take up the account key a published keyring carries, so this session's private state is sealed
    /// under the version the account is actually on.
    ///
    /// ⚡⚡ **The account's own call, and it is not optional once a keyring exists.** An account engine
    /// starts at [`keyring::LEGACY_VERSION`], which is right for an account that has never had a
    /// keyring and wrong for every other one: a checkpoint sealed at version 0 by the laptop is a
    /// checkpoint the phone cannot read, and a self-index written there is one the account's own
    /// devices are locked out of.
    ///
    /// ⛔ Monotonic in both directions it can be walked: a keyring below what the record signs, and a
    /// keyring below what this session has already taken up, are both refused. ⇒ a host that answers
    /// the same request twice with different vintages cannot walk a live session backwards.
    ///
    /// ⓘ Version 0 is never *adopted* — it is where an account starts. A keyring always carries a
    /// drawn version, so this only ever moves forward off it.
    pub fn adopt_account_key(
        &mut self,
        published_keyring: &EngineKeyring,
        record_key_version: Option<u32>,
    ) -> Result<u32> {
        let ring = to_keyring(published_keyring)?;
        let floor = keyring::stated_version(record_key_version).max(self.current_key_version);
        keyring::check_currentness(&ring, floor).map_err(|r| EngineError::Invalid(r.reason()))?;
        let key = self.open_keyring(&ring)?;
        let version = key.version();
        self.account_keys.insert(version, key);
        self.current_key_version = version;
        Ok(version)
    }

    /// Take up a **past** version of the account key, so state sealed before a rotation opens again.
    ///
    /// ⚡⚡ **Why a rotation needs its own predecessor, said plainly.** Withdrawing a device draws a
    /// new account key; every self-index, checkpoint and Space floor the account already wrote stays
    /// sealed under the old one. Without this call the session that performed the withdrawal could
    /// not read its own channels one second later — which is exactly what shipped, and it reported
    /// itself as `crypto error: decryption failed` on every channel the account had.
    ///
    /// ⛔ **It admits a key and moves nothing.** [`Engine::current_key_version`] is untouched, so a
    /// host serving an old keyring cannot use this to walk a live session backwards — the worst it
    /// can do is hand back a version this session already holds. A keyring at or above the current
    /// version is refused here and belongs to [`Engine::adopt_account_key`], which is the one call
    /// that may move the session forward and the one that checks the signed record before doing it.
    ///
    /// ⓘ Refused too if the keyring does not open to this authority: a past version is still the
    /// account's own key, and one this device was never a recipient of is not this device's to hold.
    pub fn adopt_past_account_key(&mut self, published_keyring: &EngineKeyring) -> Result<u32> {
        let ring = to_keyring(published_keyring)?;
        if ring.version >= self.current_key_version {
            return Err(EngineError::Invalid(
                "that keyring is not a past version, so it must be adopted as the current one",
            ));
        }
        let key = self.open_keyring(&ring)?;
        let version = key.version();
        self.account_keys.insert(version, key);
        Ok(version)
    }

    /// Open a keyring with whatever this session's authority is. ⓘ The only difference between an
    /// account session and a device one, in this file.
    fn open_keyring(&self, ring: &keyring::Keyring) -> Result<keyring::AccountKey> {
        match &self.authority {
            SessionAuthority::Account(identity) => {
                keyring::open_for_owner(&self.did, &identity.ecdh().scalar_bytes(), ring)
            }
            SessionAuthority::Device(device) => {
                keyring::open_for_device(&device.pair, &self.did, &device.key_id, ring)
            }
        }
        .map_err(|r| EngineError::Invalid(r.reason()))
    }

    /// Which version of the account key this session is sealing under, and reading an unversioned
    /// field under.
    pub fn account_key_version(&self) -> u32 {
        self.current_key_version
    }

    /// Every account key version this session holds, lowest first. ⓘ What a caller shows when it has
    /// to say *which* version is missing rather than that one is.
    pub fn account_key_versions(&self) -> Vec<u32> {
        self.account_keys.keys().copied().collect()
    }

    /// The key everything written from here on is sealed under.
    ///
    /// ⓘ Infallible: `current_key_version` is only ever set to a version inserted in the same call.
    pub(super) fn account_key(&self) -> &keyring::AccountKey {
        self.account_keys
            .get(&self.current_key_version)
            .expect("the current account key version is always held")
    }

    /// The exact key a sealed field names, or an honest refusal saying which version is missing.
    ///
    /// ⛔⛔ **No search and no fallback.** `None` is the one compatibility case — a field written
    /// before versions were marked, or one that is not account-keyed at all — and it resolves to the
    /// current key, which is a single candidate rather than a choice. A named version that is not
    /// held is *unavailable*, and saying so is the whole point: a reader that quietly tried its other
    /// keys would turn a fetch that did not happen into a decryption that failed.
    pub(super) fn account_key_at(&self, version: Option<u32>) -> Result<&keyring::AccountKey> {
        let Some(version) = version else {
            return Ok(self.account_key());
        };
        // ⚡ Structural, not a sentence. A caller telling *locked away until an earlier key is
        // adopted* from *malformed input* used to match a substring of the message below; the
        // variant carries the distinction across every binding instead.
        self.account_keys
            .get(&version)
            .ok_or(EngineError::AccountKeyVersionUnavailable(version))
    }

    // --- internals ---------------------------------------------------------

    /// Which slot a caller-supplied `epochId` names in one channel.
    ///
    /// ⚡⚡ **A published record's address wins over a pending mint of the same name, and that is the
    /// promotion working rather than a preference.** A minter holds its root under `Pending(epochId)`
    /// until it reads its own record back; once it has, the pending slot is gone and the only answer
    /// is the address. ⓘ Two accepted records sharing one `epochId` is refused rather than guessed at
    /// — see [`Branches::by_epoch_id`].
    fn slot_of(&self, channel: &EngineChannelIdentity, epoch_id: &str) -> Result<EpochSlot> {
        if let Some(state) = self.channels.get(channel) {
            if let Some(branch) = state.branches.by_epoch_id(epoch_id)? {
                return Ok(EpochSlot::Published(branch.branch_id.clone()));
            }
        }
        Ok(EpochSlot::Pending(epoch_id.to_string()))
    }

    fn epoch_key(
        &self,
        channel: &EngineChannelIdentity,
        epoch_id: &str,
    ) -> Result<&Zeroizing<[u8; EPOCH_KEY_LEN]>> {
        self.held(channel, epoch_id).map(|h| &h.root)
    }

    fn held(&self, channel: &EngineChannelIdentity, epoch_id: &str) -> Result<&HeldEpoch> {
        let slot = self.slot_of(channel, epoch_id)?;
        self.epoch_keys
            .get(&(channel.clone(), slot))
            .ok_or(EngineError::Invalid("epoch key not held"))
    }

    /// Give one held epoch the same root bytes as another, the way a minter reusing a key would.
    ///
    /// ⚠⚠ **Test-only, and what it simulates is outside this engine entirely.** A minter draws the
    /// epoch key on its own machine, so nothing here can stop it drawing the same one twice — that is
    /// the threat-model boundary already ruled. What is *inside* the boundary is what this engine then
    /// does when two roots it holds are equal, and that is the question the test asks.
    #[cfg(test)]
    fn force_shared_root(&mut self, channel: &EngineChannelIdentity, from: &str, to: &str) {
        let (from, to) = (
            self.slot_of(channel, from).unwrap(),
            self.slot_of(channel, to).unwrap(),
        );
        let root = self.epoch_keys[&(channel.clone(), from)].root.clone();
        let held = self
            .epoch_keys
            .get_mut(&(channel.clone(), to))
            .expect("the epoch to re-root is held");
        if let Some(branch) = held.branch.as_mut() {
            branch.tag = branch_tag_of(root.as_slice(), channel, &branch.branch_id);
        }
        held.root = root;
    }

    /// What every channel **other** than this one is holding in chains and retained message keys.
    ///
    /// ⚡⚡ **The quantity a per-channel ceiling cannot see, and the one that is actually memory.**
    /// Nothing bounds how many channels a device is in — anybody may found one, name this device a
    /// member and have it walked — so a rule that let each channel hold 2048 chains was a rule that
    /// let a stranger choose the multiplier. ⓘ Summed at the moment of the question rather than kept
    /// as a running total: a counter maintained alongside the maps is a second answer to *how many*,
    /// and the two only ever disagree in the direction that allows more.
    ///
    /// ⚠ Saturating, for the reason [`crate::chains::Chains::within_limits`] gives: these counts come
    /// out of durable blobs, and a sum that wrapped would be a *small* number handed to a comparison
    /// that was supposed to refuse it.
    fn chains_elsewhere(&self, channel: &EngineChannelIdentity) -> crate::chains::Totals {
        self.channels.iter().filter(|(id, _)| *id != channel).fold(
            crate::chains::Totals::default(),
            |acc, (_, state)| crate::chains::Totals {
                chains: acc.chains.saturating_add(state.chains.recv_chains()),
                retained: acc.retained.saturating_add(state.chains.skipped_keys()),
            },
        )
    }

    /// How many receive chains one channel has allocated, and how many HKDF invocations its chains
    /// have cost. ⓘ Test-only, and it exists because *nothing was allocated* and *no derivation ran*
    /// are the two halves of what a bounded refusal has to prove.
    #[cfg(test)]
    fn chain_cost(&self, channel: &EngineChannelIdentity) -> (usize, u64) {
        self.channels
            .get(channel)
            .map(|s| (s.chains.recv_chains(), s.chains.derivations()))
            .unwrap_or((0, 0))
    }
}

/// One instant this engine is about to write onto a record, measured against the protocol's bound.
///
/// ⛔⛔ **Refused at the source, and not only where a reader would meet it.** A timestamp past
/// [`wisy_protocol::instant::MAX_INSTANT`] cannot be serialised to a client exactly, so a record
/// carrying one dies at the boundary rather than at a rule — with no name, and at the far end of
/// somebody else's session. ⇒ the engine will not write one, and every reading rule refuses one by
/// name.
///
/// ⚡ The **bound** is the protocol's and the **sentence** is the caller's: here the fault is an
/// argument somebody passed, and at the reading side it is a document somebody published. A refusal
/// that reads the same in both places is one nobody can act on.
fn writes_a_readable_instant(ms: u64, refusal: &'static str) -> Result<()> {
    if !instant::representable(ms) {
        return Err(EngineError::Invalid(refusal));
    }
    Ok(())
}

// ⚡ **One import surface, and the submodules take it whole.** Each file below opens with
// `use super::*`, so the protocol imports at the top of this module are the engine's vocabulary in
// every one of them — rather than ten `use` lists that drift apart and then disagree about which
// `CryptoService` was meant.
use acceptance::*;
use authority::{DeviceAuthority, SessionAuthority, Signer};
use branches::{may_mint_of, AcceptedBranch, Branches};
use convert::*;
pub use identity::verified_record_id;
use identity::{devices_of, IdentityAnchor};
use messaging::{admissible_senders, branch_tag_of};
use naming::channel_of;
// ⓘ Reached only by the test that re-signs a rewritten message.
#[cfg(test)]
use messaging::signed_view;

// ⓘ **None of these is named for the protocol module it wraps** — `dna_code` rather than `dna`,
// `messaging` rather than `message`, `session` rather than `checkpoint`. A child module shadows the
// `use wisy_protocol::…` of its parent, so a same-named pair would silently make every `dna::` in this
// crate mean the wrapper instead of the protocol.
mod acceptance;
mod admission;
mod authority;
mod branches;
mod convert;
mod dna_code;
mod enrolling;
mod epoch;
mod fork;
mod history;
mod identity;
mod messaging;
mod naming;
mod quoting;
mod session;
mod signer;
mod space_authority;
mod space_records;
mod spaces;
mod succession;

#[cfg(test)]
mod tests;

pub use acceptance::{inspect_epoch_transition, verify_epoch_bundle, verify_epoch_genesis};
pub use admission::{capability_refusal, create_gate, issue_gate_capability};
pub use convert::{branch_id, default_policy};
pub use dna_code::{create_dna, decode_dna, encode_dna};
pub use enrolling::{begin_device_enrollment, complete_device_enrollment};
use enrolling::{open_enrollment_key, to_keyring};
pub use identity::{resolve_device_keys, verify_identity_record, verify_identity_successor};
pub use naming::{derive_channel_ref, derive_invitee_ref, open_channel_field, seal_channel_field};
pub use signer::{current_signer, signer_at_seq, verified_signers, VerifiedSigner};
pub use space_authority::{merge_space_authority_floors, EngineSpaceAuthority};
pub use spaces::{
    engine_space_authority, space_founder_chain, space_founder_key, space_founder_transition_id,
    space_policy_head, space_policy_id, space_profile_current, space_profile_ref,
    verify_space_founder_transition, verify_space_founder_transition_record, verify_space_genesis,
    verify_space_policy, verify_space_policy_record, verify_space_profile,
    verify_space_profile_record,
};
pub use succession::{
    engine_collection_head, verify_rotation_checkpoint, EngineCollectionHead,
    VerifiedRotationCheckpoint,
};
