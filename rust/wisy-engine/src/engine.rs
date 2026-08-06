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
use wisy_protocol::admission;
use wisy_protocol::channel::ChannelIdentity;
use wisy_protocol::checkpoint;
use wisy_protocol::coverage::{
    self, CoverageRefusal, CoverageView, DeviceRecipient, DeviceSnapshot, NotWrapped,
    ResolvedIdentity, VerifiedCoverage,
};
use wisy_protocol::device::{self, DeviceKeyPackage, DeviceKeyPair};
use wisy_protocol::dna;
use wisy_protocol::epoch::{
    epoch_key_commitment, generate_epoch_key, unwrap_epoch_key_for_device,
    wrap_epoch_key_for_device, DeviceWrapContext, WrappedEpochKey, EPOCH_KEY_LEN,
};
use wisy_protocol::identity::{
    fingerprints_from_public, Fingerprints, Identity, CRYPTO_IDENTITY_VERSION, CRYPTO_SUITE,
};
use wisy_protocol::info::EpochKeyCommitCtx;
use wisy_protocol::member_set::{
    compute_member_set, is_canonical, member_set_hash, MemberSetEntry, Role,
};
use wisy_protocol::message::{self, open_v2, seal_v2, RatchetPos, SealedMessage};
use wisy_protocol::policy::{Authority, Gate, Join, Policy};
use wisy_protocol::refs::{self, derive_branch_tag, derive_channel_tag};
use wisy_protocol::sealing;
use wisy_protocol::self_index;
use wisy_protocol::transition::{self, EpochView, Refusal, TransitionDelta};
use wisy_protocol::wire::{
    self, DeviceBundleHeader, DeviceListEntry, DeviceWrapDigestEntry, EpochRef, EpochRefEnvelope,
    IdentityHeader, RotationHeader,
};
use wisy_protocol::PROTOCOL_VERSION;

use crate::error::{EngineError, Result};
use crate::types::{
    EngineAcceptParams, EngineAcceptedEpoch, EngineBundle, EngineChannelHead,
    EngineChannelIdentity, EngineDeviceKey, EngineDeviceKeyMint, EngineDeviceList,
    EngineDeviceSnapshot, EngineDna, EngineEncryptedRef, EngineEpochRef, EngineFingerprints,
    EngineGateEnvelope, EngineIdentityRecord, EngineLocatedBundle, EngineLocatedIdentity,
    EngineMemberSetEntry, EngineNotWrapped, EnginePassphraseEnvelope, EnginePolicy,
    EngineProvisionParams, EngineQuestionGate, EngineRecoveryFault, EngineRotationProof,
    EngineSealedField, EngineSealedMessage, EngineSeqFloor, EngineShadowSeal,
    EngineTransitionDelta, EngineWrappedKey,
};

/// A session identity, the device keys it can open wraps with, and the epoch keys it holds.
pub struct Engine {
    identity: Identity,
    did: String,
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
    epoch_keys: HashMap<(EngineChannelIdentity, String), HeldEpoch>,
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

/// A held epoch root, and the record it was accepted at if it has been.
///
/// ⚡⚡ **The two travel together because the second is what names the first on the wire.** A message is
/// sealed under a chain hung off `(branchCid, sender, device)`, and the branch is the content address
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

/// What one accepted record says about the epoch it carries, beyond the key.
struct Branch {
    /// The record's content address — the chain coordinate, and the one value in it nobody chooses.
    cid: String,
    /// `branchTag` for this root **at this record**, derived once and compared against, never trusted
    /// from a message.
    ///
    /// ⚡⚡ **The tag is proof of possession, which is what makes it safe as a selector.** Only a holder
    /// of the root can compute it, so a message filed under a tag is answered by matching it against
    /// the tags of the roots this engine **holds** — a hostile host that mislabels a message finds no
    /// match, and one that invents a label finds no match either.
    ///
    /// ⚠⚠ **And it is derived over the CID, because possession of the root does not distinguish the
    /// record it arrived in.** A minter draws its own epoch key and can reuse one across two records;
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
    /// The accepted head, exactly as it was read — the whole bundle, because verifying the next
    /// transition needs the predecessor's member set, policy and height, not a digest of them.
    head: EngineLocatedBundle,
    /// The identity-sequence floor the chain's acceptances have raised (D43).
    ///
    /// ⚠⚠ **Not [`Engine::identities`] with fewer fields, and the two must not be merged.** This is
    /// what the *chain* cited and every reader of it agrees on; that is what *this* reader fetched, and
    /// only it knows. Ratcheting the shared number on a private fetch would have one reader refusing an
    /// epoch another accepts, which is a chain split dressed as a security check — and reading the
    /// private one as a floor would refuse every honest older citation in the next channel along.
    floor: BTreeMap<String, u64>,
    /// The result the head's acceptance produced, so re-accepting the head is idempotent: a re-walked
    /// chain or an at-least-once delivery re-presents records, and a refusal would make every caller
    /// keep its own bookkeeping of what it already handed in.
    last: AcceptedRecord,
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
const CHECKPOINT_FORMAT: u32 = 7;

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
    head: EngineLocatedBundle,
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
    last: AcceptedRecord,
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
        Ok(Self::new(did.into(), Identity::from_seed(&seed)?))
    }

    fn new(did: String, identity: Identity) -> Self {
        Self {
            identity,
            did,
            device_keys: HashMap::new(),
            epoch_keys: HashMap::new(),
            channels: BTreeMap::new(),
            identities: BTreeMap::new(),
            devices: BTreeMap::new(),
        }
    }

    // --- identity ----------------------------------------------------------

    /// This identity's DID.
    pub fn did(&self) -> &str {
        &self.did
    }

    /// The raw uncompressed SEC1 self-seal ECDH public point (65 bytes).
    ///
    /// ⚠ **Not what peers wrap epoch keys to** — that has been a device key since D46. This is the
    /// published commitment to the key this account seals its own state with.
    pub fn ecdh_public(&self) -> Vec<u8> {
        self.identity.ecdh_public_raw().to_vec()
    }

    /// The raw Ed25519 signing public key (32 bytes) — verifies this identity's bundles and records.
    pub fn signing_public(&self) -> Vec<u8> {
        self.identity.signing_public().to_vec()
    }

    /// The three identity fingerprints under this identity's DID.
    pub fn fingerprints(&self) -> EngineFingerprints {
        to_engine_fp(self.identity.fingerprints(&self.did))
    }

    /// This identity's Shadow Seal (readable code + QR) to compare out of band.
    pub fn shadow_seal(&self) -> EngineShadowSeal {
        let seal = self.identity.shadow_seal(&self.did);
        EngineShadowSeal {
            code: seal.code,
            qr: seal.qr,
        }
    }

    // --- signed identity record --------------------------------------------

    /// Mint a device key for this identity: the seed the host must store, and the signed package it
    /// publishes.
    ///
    /// ⚠⚠ **The seed is the one secret that leaves the engine, and it has to.** See
    /// [`EngineDeviceKeyMint`]. `created_at` is milliseconds since the Unix epoch, and the validity
    /// window is the protocol's rather than the caller's.
    /// ⓘ The minted pair is **installed** as well as returned. A device that had to hand its own seed
    /// back to itself before it could open anything would be a device with one more chance to lose it.
    pub fn mint_device_key(
        &mut self,
        device_id: &str,
        created_at: u64,
    ) -> Result<EngineDeviceKeyMint> {
        let (pair, seed) = DeviceKeyPair::generate()?;
        let package = pair.package(self.identity.signing(), &self.did, device_id, created_at);
        let key = to_engine_device_key(&package);
        self.device_keys.insert(package.key_id.clone(), pair);
        Ok(EngineDeviceKeyMint {
            seed: b64(seed.as_slice()),
            key,
        })
    }

    /// Reproduce a device key from the seed the host stored, and hold it under `key_id`.
    ///
    /// ⚠ The engine cannot check that `key_id` is this seed's own: a key id hashes the **package**, and
    /// a package names a `createdAt` the seed does not carry. A mismatch is not a hole — the key id is
    /// bound into every wrap's HKDF context, so a mislabelled key opens nothing — but it does mean the
    /// failure surfaces at the first unwrap rather than here.
    ///
    /// ⓘ Loading a key also takes up whatever it can now open among the channel heads this engine has
    /// already accepted ([`Engine::take_up`]) — the arrival of the key *is* the event, so a restored
    /// session needs no ordering rule and no second call.
    ///
    /// ⚡⚡ **The returned list is every channel where that sweep hit a fault, and it is the news.** A
    /// wrap addressed to this key that does not open is somebody's fault — a minter who wrote a bad
    /// ciphertext, a root that does not commit to its own epoch, a seed loaded under a key id that is
    /// not its own, a slot already holding a different key. Reported as *not held*, all four are
    /// indistinguishable from *this epoch never addressed me*, and a faulty distribution stays invisible
    /// for ever. ⓘ Empty is the ordinary answer, and a channel's absence from it says nothing about
    /// whether the root came up — that is [`Engine::holds_epoch`], which is a question and not an event.
    /// ⚡ One channel's fault does not stop the sweep: this call is about a key, and the other channels'
    /// roots are owed to it regardless.
    ///
    /// ⚠⚠ **A key id is a published name, so a second and different key under it is refused and the one
    /// already loaded stays.** The id names the package peers wrapped to, the identity record listed,
    /// and every wrap's HKDF context binds — it is not a slot the host may reuse. Overwritten, a restore
    /// that produced the wrong seed would evict the only key that opens anything, and the evidence would
    /// be an epoch that quietly stopped opening. ⓘ The same seed twice is a restore running again, not
    /// an event: identical derived pairs are idempotent. ⚡ The comparison is on the public halves and
    /// needs no constant time — they are public.
    pub fn load_device_key(
        &mut self,
        key_id: &str,
        seed: &str,
    ) -> Result<Vec<EngineRecoveryFault>> {
        let raw = b64_decode(seed).map_err(EngineError::from)?;
        let seed = to_array::<{ device::DEVICE_SEED_LEN }>(&raw, "device seed must be 32 bytes")?;
        let pair = DeviceKeyPair::from_seed(&seed)?;
        match self.device_keys.get(key_id) {
            // ⚡ **Every half a device key has**, and the comparison is one value rather than a list of
            // `||`s: [`DeviceKeyPair::public_halves`] destructures the pair, so a fourth key added
            // later fails to compile instead of being quietly excluded. What the list had left out was
            // the signing half — the one that says *who wrote this message*, and the one part with no
            // wrap to fail afterwards: the epoch would still open, and every message would go out
            // signed by a key nobody's record names.
            Some(held) if held.public_halves() != pair.public_halves() => {
                return Err(EngineError::Invalid(
                    "a different device key is already loaded under this key id",
                ));
            }
            Some(_) => {}
            None => {
                self.device_keys.insert(key_id.to_string(), pair);
            }
        }
        let mut faults = Vec::new();
        for channel in self.channels.keys().cloned().collect::<Vec<_>>() {
            if let Err(reason) = self.take_up(&channel) {
                faults.push(EngineRecoveryFault {
                    epoch_id: self.channels[&channel].head.bundle.epoch_id.clone(),
                    channel,
                    reason: reason.to_string(),
                });
            }
        }
        Ok(faults)
    }

    /// Whether this engine can open a wrap addressed to `key_id`.
    pub fn holds_device_key(&self, key_id: &str) -> bool {
        self.device_keys.contains_key(key_id)
    }

    /// Drop one device key pair. What D37's erasure schedule is made of: past `notAfter + grace` a
    /// device destroys the private half, and every epoch wrapped only to it becomes unreadable here.
    pub fn forget_device_key(&mut self, key_id: &str) {
        self.device_keys.remove(key_id);
    }

    /// Build and sign this identity's public crypto-identity record (a fresh, un-rotated identity).
    /// `created_at` is an ISO-8601 string; `handle` is display-only and never a trust input.
    ///
    /// `identity_seq` must be higher than the one on the record this replaces — a verifier reading an
    /// epoch that cites an older copy uses it to refuse a stale snapshot (D43), and it only ever
    /// climbs.
    pub fn sign_identity_record(
        &self,
        created_at: &str,
        handle: Option<&str>,
        devices: EngineDeviceList,
    ) -> EngineIdentityRecord {
        self.build_identity_record(created_at, handle, None, None, devices)
    }

    /// Build and sign a rotated identity record that continues from a previous identity. `rotation` is
    /// the [`EngineRotationProof`] produced by the previous identity via [`Engine::attest_successor`].
    pub fn sign_rotated_identity_record(
        &self,
        created_at: &str,
        handle: Option<&str>,
        rotated_at: &str,
        rotation: EngineRotationProof,
        devices: EngineDeviceList,
    ) -> EngineIdentityRecord {
        self.build_identity_record(
            created_at,
            handle,
            Some(rotated_at),
            Some(rotation),
            devices,
        )
    }

    /// As the PREVIOUS identity, attest to a successor identity fingerprint: sign the rotation proof so
    /// a verifier can chain trust from this identity to the new one. `new_identity_fp` is the successor's
    /// `fingerprints().identity`; `rotated_at` is an ISO-8601 string.
    pub fn attest_successor(&self, new_identity_fp: &str, rotated_at: &str) -> EngineRotationProof {
        let fp = self.identity.fingerprints(&self.did);
        let payload =
            wire::rotation_proof_payload(&self.did, &fp.identity, new_identity_fp, rotated_at);
        let sig = self.identity.signing().sign(&payload);
        EngineRotationProof {
            prev_identity_fp: fp.identity,
            prev_signing_public_key: b64(&self.identity.signing_public()),
            proof: b64(&sig),
        }
    }

    /// Seal a short value so that only this identity can read it back — a channel address on the
    /// member's own participation record, which is otherwise addressed opaquely.
    ///
    /// ⚡ Keyed on the identity scalar and on nothing about the machine, so the same person recovers
    /// the value after restoring their DNA backup somewhere else. See [`wisy_protocol::self_index`]
    /// for what this does and does not hide.
    ///
    /// ⚠ A fresh nonce per call: the bytes differ every time over identical input, so a caller
    /// deciding whether a record needs rewriting must compare this field's presence, not its value.
    pub fn seal_self_index(&self, plaintext: &str) -> Result<EngineSealedField> {
        let scalar = self.identity.ecdh().scalar_bytes();
        let sealed = self_index::seal_self_index(&scalar, plaintext)?;
        Ok(EngineSealedField {
            iv: b64(&sealed.iv),
            ciphertext: b64(&sealed.ciphertext),
        })
    }

    /// Recover a value this identity sealed to itself.
    ///
    /// Fails on a value sealed by another identity, on tampered bytes and on a malformed envelope —
    /// the same answer to a caller in each case, and an ordinary one: a repository swept after a
    /// re-key holds fields the current scalar cannot open, and refusing them one at a time is what
    /// lets the rest of the sweep succeed.
    pub fn open_self_index(&self, field: &EngineSealedField) -> Result<String> {
        let iv = b64_decode(&field.iv).map_err(EngineError::from)?;
        let ciphertext = b64_decode(&field.ciphertext).map_err(EngineError::from)?;
        let sealed = sealing::SealedField {
            iv: to_array::<12>(&iv, "sealed field iv must be 12 bytes")?,
            ciphertext,
        };
        let scalar = self.identity.ecdh().scalar_bytes();
        Ok(self_index::open_self_index(&scalar, &sealed)?)
    }

    fn build_identity_record(
        &self,
        created_at: &str,
        handle: Option<&str>,
        rotated_at: Option<&str>,
        rotation: Option<EngineRotationProof>,
        devices: EngineDeviceList,
    ) -> EngineIdentityRecord {
        let fp = self.identity.fingerprints(&self.did);
        let ecdh = self.identity.ecdh_public_raw();
        let signing = self.identity.signing_public();

        let rotation_header = rotation.as_ref().map(|r| RotationHeader {
            prev_identity_fp: &r.prev_identity_fp,
            prev_signing_public_key: &r.prev_signing_public_key,
            proof: &r.proof,
        });
        let listed: Vec<DeviceListEntry> = devices
            .keys
            .iter()
            .map(|d| DeviceListEntry {
                key_id: &d.key_id,
                revoked_at: d.revoked_at,
            })
            .collect();
        let header = IdentityHeader {
            did: &self.did,
            handle,
            version: CRYPTO_IDENTITY_VERSION,
            suite: CRYPTO_SUITE,
            ecdh_public: &ecdh,
            signing_public: &signing,
            fingerprints: &fp,
            created_at,
            rotated_at,
            rotation: rotation_header,
            identity_seq: devices.identity_seq,
            device_keys: &listed,
        };
        let signature = wire::sign_identity(self.identity.signing(), &header).to_vec();
        drop(listed);

        EngineIdentityRecord {
            did: self.did.clone(),
            handle: handle.map(str::to_string),
            version: CRYPTO_IDENTITY_VERSION,
            suite: CRYPTO_SUITE.to_string(),
            ecdh_public: ecdh.to_vec(),
            signing_public: signing.to_vec(),
            fingerprints: to_engine_fp(fp),
            created_at: created_at.to_string(),
            rotated_at: rotated_at.map(str::to_string),
            rotation,
            identity_seq: devices.identity_seq,
            device_keys: devices.keys,
            signature,
        }
    }

    // --- epoch lifecycle ---------------------------------------------------

    /// Provision a fresh epoch: generate a root, wrap it for every live device key of every member,
    /// state what was read about each of them, sign the bundle, and HOLD the root for message
    /// encryption.
    ///
    /// ⚠⚠ **Liveness is judged at the epoch's own signed `createdAt`, not at the caller's now.** A
    /// minter who could pick the instant could make a recipient `pending` or `expired` and leave them
    /// out while looking honest; a reader who judged at *its* now would answer differently on every
    /// re-read of the same chain. ⇒ the engine selects from each member's packages here, and the
    /// caller's only say is the timestamp it signs.
    ///
    /// ⓘ A member with no live key is not an error: they go into `notWrapped`, which is a signed
    /// statement that this epoch could address nobody of theirs. What *is* an error is an epoch with no
    /// members at all, and one whose minter is not among them — a minter who cannot open the epoch it
    /// just made has produced something nobody can continue.
    pub fn provision_epoch(&mut self, params: EngineProvisionParams) -> Result<EngineBundle> {
        if params.members.is_empty() {
            return Err(EngineError::Invalid("epoch must have at least one member"));
        }
        if !params.members.iter().any(|m| m.did == self.did) {
            return Err(EngineError::Invalid(
                "an epoch's minter must be one of its members",
            ));
        }
        // ⚡ The one thing a minter can be wrong about here. At height 1 the founder *is* whoever mints,
        // and `verify_epoch_genesis` will say so on the reading side — refusing it at the source turns a
        // chain nobody can accept into a call that fails immediately.
        if params.epoch_number == 1 && params.channel.founded_by != self.did {
            return Err(EngineError::Invalid(
                "a genesis epoch is founded by whoever mints it",
            ));
        }
        names_its_predecessor(
            params.epoch_number,
            params.previous_member_set_hash.as_deref(),
            params.previous_bundle_cid.as_deref(),
        )?;
        let policy = to_policy(&params.policy)?;
        let epoch_key = generate_epoch_key()?;
        let created_by = self.did.clone();

        let descriptors: Vec<MemberSetEntry> = params
            .members
            .iter()
            .map(|m| MemberSetEntry {
                did: m.did.clone(),
                role: role_of(m.is_operator),
            })
            .collect();
        let (member_set, member_set_hash) = compute_member_set(&descriptors);

        let commitment = b64(&epoch_key_commitment(
            &epoch_key,
            &EpochKeyCommitCtx {
                channel: channel_of(&params.channel),
                epoch_number: params.epoch_number,
                previous_bundle_cid: params.previous_bundle_cid.as_deref(),
                member_set_hash: &member_set_hash,
            },
        )?);

        let mut wraps: Vec<EngineWrappedKey> = Vec::new();
        let mut snapshot: Vec<EngineDeviceSnapshot> = Vec::new();
        let mut not_wrapped: Vec<EngineNotWrapped> = Vec::new();

        for m in &params.members {
            let packages = to_device_packages(&m.device_keys)?;
            let live: Vec<&DeviceKeyPackage> = packages
                .iter()
                .filter(|p| p.is_live_at(params.created_at))
                .collect();
            if live.is_empty() {
                not_wrapped.push(EngineNotWrapped {
                    did: m.did.clone(),
                    identity_cid: m.identity_cid.clone(),
                    identity_seq: m.identity_seq,
                });
                continue;
            }
            for p in &live {
                let w = wrap_epoch_key_for_device(
                    &epoch_key,
                    &p.ecdh_public,
                    &p.mlkem_public,
                    &DeviceWrapContext {
                        bundle_rkey: &params.bundle_rkey,
                        epoch_number: params.epoch_number,
                        key_id: &p.key_id,
                        created_by: &created_by,
                    },
                )?;
                wraps.push(device_wrap(m.did.clone(), p.key_id.clone(), w));
            }
            snapshot.push(EngineDeviceSnapshot {
                did: m.did.clone(),
                identity_cid: m.identity_cid.clone(),
                identity_seq: m.identity_seq,
                key_ids: live.iter().map(|p| p.key_id.clone()).collect(),
            });
        }

        let (device_wraps_digest, device_claims_digest) = digests(&wraps, &snapshot, &not_wrapped)?;

        let header = DeviceBundleHeader {
            protocol_version: PROTOCOL_VERSION,
            channel_id: &params.channel.channel_id,
            epoch_id: &params.epoch_id,
            epoch_number: params.epoch_number,
            previous_epoch_id: params.previous_epoch_id.as_deref(),
            created_by: &created_by,
            created_at: params.created_at,
            member_set_hash: &member_set_hash,
            previous_member_set_hash: params.previous_member_set_hash.as_deref(),
            previous_bundle_cid: params.previous_bundle_cid.as_deref(),
            epoch_key_commitment: &commitment,
            policy: &policy,
            device_wraps_digest: &device_wraps_digest,
            device_claims_digest: &device_claims_digest,
        };
        let signature = wire::sign_device_bundle(self.identity.signing(), &header).to_vec();

        // ⓘ Held without a branch: the record does not exist yet, so it has no address, and an address
        // this engine invented for it would be the one input D57 refuses. The minter can send once
        // they have accepted their own published record — see [`HeldEpoch::branch`].
        self.hold(&params.channel, &params.epoch_id, epoch_key, None)?;

        Ok(EngineBundle {
            channel_id: params.channel.channel_id,
            epoch_id: params.epoch_id,
            epoch_number: params.epoch_number,
            previous_epoch_id: params.previous_epoch_id,
            created_by,
            created_at: params.created_at,
            member_set: member_set.into_iter().map(member_set_entry).collect(),
            member_set_hash,
            previous_member_set_hash: params.previous_member_set_hash,
            previous_bundle_cid: params.previous_bundle_cid,
            epoch_key_commitment: commitment,
            policy: params.policy,
            device_wraps: wraps,
            device_wraps_digest,
            device_snapshot: snapshot,
            not_wrapped,
            device_claims_digest,
            signature,
            signing_public_key: self.identity.signing_public().to_vec(),
            protocol_version: PROTOCOL_VERSION,
        })
    }

    /// Accept one epoch of a channel's chain: check everything about it, hold its root if it
    /// addresses this device, and advance the channel's state to it.
    ///
    /// ⚡⚡ **One entry point, because the alternative is an ordering every client has to remember.** An
    /// engine that exposes *open this wrap* and *check this epoch* as two calls is an engine whose
    /// safety depends on four clients making the second call, in the right order, on every path — which
    /// is the divergence this crate exists to end. So opening is not public: a root enters the engine
    /// through this function, or through a gate redemption it has already vouched for
    /// ([`Engine::hold_redeemed`]), and never otherwise.
    ///
    /// What it establishes, in order:
    ///
    /// 1. **Where this epoch stands is the engine's own state, never the caller's account of it.** A
    ///    genesis is accepted only where no chain exists yet, anchored to `creator_did`; every later
    ///    epoch must be built on the head this engine last accepted — the height after it, naming the
    ///    CID *it* was read at. ⓘ Re-presenting the accepted head answers with what acceptance
    ///    answered (an at-least-once delivery is not a fault); a rival at or below the head is refused.
    /// 2. The bundle is intact and self-consistent, and the chain rule accepts it: the right height, a
    ///    minter the previous signed set names, roles nobody restated
    ///    ([`verify_epoch_transition`] / [`verify_epoch_genesis`]).
    /// 3. **Every resolved identity record is verified here, and every fact is derived from what
    ///    survived.** The signing key, the sequence, and which device keys were live at the epoch's
    ///    signed instant are read off the verified record, never off an argument — and one DID
    ///    answered for by two records is refused before either is believed.
    /// 4. **The signing key is `createdBy`'s own**, from the minter's verified record. ⚠⚠ Without it
    ///    the chain proves the minter was *a member* and the signature proves *somebody* made the
    ///    bytes, and nothing joins the two: an ex-member with any valid signing key mints epochs in a
    ///    stranger's name and every other check here passes.
    /// 5. Device coverage against what the reader resolved, and the sequence ratchet (D43) — against
    ///    the floor this engine's own acceptances raised, which no argument can lower.
    /// 6. The wrap addressed to a device key this engine holds, if there is one, opened and checked
    ///    against the epoch's commitment.
    ///
    /// ⓘ A member the reader could not resolve is simply absent from `resolved` — except the minter,
    /// whose record is not optional. An epoch nobody can attribute is one this function refuses rather
    /// than accepts-and-notes, because *who signed it* is the question every later rule is measured
    /// against.
    ///
    /// On `Err` the channel's state is unchanged — except that a gate candidate proven wrong by this
    /// epoch's commitment has been discarded, which is exactly what lets the same call succeed when
    /// retried.
    pub fn accept_epoch(&mut self, params: EngineAcceptParams) -> Result<EngineAcceptedEpoch> {
        let EngineAcceptParams {
            next,
            founded_by,
            resolved,
        } = params;
        let bundle = &next.bundle;
        // ⚡⚡ Which channel this is, and it is not the rkey. The same rkey in another repository is
        // another channel (D10) — before this pair was the key, an honest second channel that happened
        // to reuse an id was refused as *the creator is not the one this chain was anchored to*, and
        // whichever of the two arrived first owned the slot for ever.
        let channel = EngineChannelIdentity {
            founded_by: founded_by.clone(),
            channel_id: bundle.channel_id.clone(),
        };

        // 1 · Where this epoch stands, judged against the engine's own state.
        let delta = match self.channels.get(&channel) {
            None => {
                if bundle.epoch_number != 1 {
                    return Err(EngineError::Invalid(
                        "an epoch after the first cannot be accepted before the chain that leads to it",
                    ));
                }
                verify_epoch_genesis(bundle, &founded_by)?;
                EngineTransitionDelta::default()
            }
            Some(state) => {
                let head = &state.head;
                if bundle.epoch_number == head.bundle.epoch_number && next.cid == head.cid {
                    // ⚡ Re-presenting the head re-derives access rather than replaying it: a fresh
                    // session that loaded a checkpoint has the acceptance and none of the keys, and
                    // `held` is a fact about this key store at this moment. ⓘ A fault taking the root
                    // up is refused here exactly as it would be on a first acceptance — the record
                    // being one this engine has seen before does not make its wrap any less broken.
                    self.take_up(&channel)?;
                    // ⚡⚡ **And the evidence beside it is read, which it used to not be.** Returning
                    // here on the strength of *I have seen this record* threw away every identity
                    // record the caller had just fetched — so a member unresolvable at acceptance
                    // stayed unattributable for the life of the epoch, and the only ways out were a
                    // new epoch or a fresh engine re-walking the chain. See [`Engine::enrich`].
                    return self.enrich(&channel, &resolved);
                }
                if bundle.epoch_number <= head.bundle.epoch_number {
                    // ⚡⚡ A rival. At a contested height every field the two records can state about
                    // themselves agrees; what settles it is that this engine already accepted one of
                    // them, and a decision taken is not retaken because somebody re-asks.
                    return Err(EngineError::Invalid(
                        "this height is already accepted, and this is not the record it was accepted at",
                    ));
                }
                if bundle.epoch_number > head.bundle.epoch_number + 1 {
                    return Err(EngineError::Invalid(
                        "it is built above the accepted head, and the chain between them is missing",
                    ));
                }
                // ⚡⚡ The predecessor is the head this engine accepted, named by the address *it* was
                // read at — never by a claim the new epoch makes about its own parentage. Two rivals
                // at height `N` can agree on every stated field; only this says which one the chain
                // continued from.
                if bundle.previous_bundle_cid.as_deref() != Some(head.cid.as_str()) {
                    return Err(EngineError::Invalid(
                        "it does not name the record its predecessor was read at",
                    ));
                }
                // ⓘ The founder is the policy authority `mayMint: creator` reads. They are the same DID
                // until D6's transfer separates governing a channel from having founded it; the chain
                // rule will read the founder either way, which is why the state keys on it.
                verify_epoch_transition(&head.bundle, bundle, &founded_by)?
            }
        };

        // 3 · Evidence: every record verified, continued from the identity this engine has already
        // established for that member, and every fact derived from what survived.
        let Evidence {
            readings,
            established,
        } = verify_readings(&resolved, bundle.created_at, &self.identities)?;

        // 4 · ⚡⚡ The join the chain rule cannot make. `createdBy` is a name the bundle writes about
        // itself; the identity record binds that name to a signing key inside one signature.
        let minter = readings
            .get(bundle.created_by.as_str())
            .ok_or(EngineError::Invalid(
                "the minter's identity record was not resolved, so who signed this epoch is unestablished",
            ))?;
        coverage::verify_minter_key(
            &bundle.created_by,
            &to_array::<32>(
                &bundle.signing_public_key,
                "bundle signing public must be 32 bytes",
            )?,
            &minter.did,
            &minter.signing,
        )
        .map_err(coverage_refused)?;

        // 5 · Coverage, against the reader's findings and the engine's own floor.
        let live: Vec<Vec<&str>> = readings
            .values()
            .map(|r| r.live.iter().map(String::as_str).collect())
            .collect();
        let resolved_view: BTreeMap<&str, ResolvedIdentity> = readings
            .values()
            .zip(&live)
            .map(|(r, keys)| {
                (
                    r.did.as_str(),
                    ResolvedIdentity::Seen {
                        identity_cid: &r.cid,
                        identity_seq: r.seq,
                        live_key_ids: keys,
                        signing_public: &r.signing,
                    },
                )
            })
            .collect();
        let mut floor = self
            .channels
            .get(&channel)
            .map(|s| s.floor.clone())
            .unwrap_or_default();
        let entries = entries_of(bundle);
        let verified = check_coverage(bundle, &entries, &resolved_view, &floor)?;

        // 6 · ⚠⚠ **And the join above was only worth the record it was made against.** The minter's
        // key was joined to whatever the reader resolved for that DID; the rule that has just run says
        // whether that was the record this epoch *cites*. Resolving something else answers a different
        // question — coverage says so by returning the member as `unverified` — so accepting on it
        // would credit an exhibit the same acceptance had already declined to credit, which is exactly
        // what a server able to serve one record in place of another needs.
        if !verified
            .confirmed()
            .contains_key(bundle.created_by.as_str())
        {
            return Err(EngineError::Invalid(
                "the record resolved for the minter is not the one this epoch cites, so who signed it is unestablished",
            ));
        }

        // 7 · Last of the checks, because nothing above it depends on this engine being a member at
        // all: a reader walking a chain for a channel it is not in accepts every epoch and holds none.
        if let Some(key) = self.open_epoch(&founded_by, bundle, &next.rkey)? {
            self.hold(&channel, &bundle.epoch_id, key, Some(&next))?;
        }

        coverage::raise_seq_floor(&mut floor, &verified);
        // ⚡⚡ **Only what coverage confirmed is established.** A record resolved at some other address
        // than the one this epoch cites, and a record about somebody this epoch never names, are both
        // exhibits for a question nobody asked — and adopting either would let a server that cannot
        // beat the anchor simply write it, once, from a record no rule ever looked at. ⓘ The map is
        // DID-keyed, so `firstContact` comes out sorted without being sorted.
        let mut first_contact = Vec::new();
        for (did, e) in established {
            if !verified.confirmed().contains_key(&did) {
                continue;
            }
            if e.first_contact {
                first_contact.push(did.clone());
            }
            self.adopt_devices(e.devices)?;
            // ⚡ Only the members this epoch confirmed move; a member it said nothing about keeps the
            // identity this engine last established for them. An acceptance is not an occasion to
            // forget.
            self.identities.insert(did, e.anchor);
        }
        let last = AcceptedRecord {
            epoch_id: bundle.epoch_id.clone(),
            delta,
            confirmed: seq_floor(verified.confirmed()),
            unverified: verified.unverified().to_vec(),
            seq_floor: seq_floor(&floor),
            first_contact,
        };
        // ⓘ Answered from the key store like every other acceptance, rather than from what this call
        // happened to do: a joiner who redeemed a gate holds the root without any wrap addressing them,
        // and *did this bundle carry a wrap for me* is not the question the caller asked.
        let accepted = self.answer(&channel, &last);
        // ⓘ The chains carry across the height, because they are per **branch** and not per head: a
        // message of epoch `N` can still arrive after `N+1` is accepted, and its chain is the one that
        // knows which of its positions have already been spent.
        let chains = self
            .channels
            .remove(&channel)
            .map(|s| s.chains)
            .unwrap_or_default();
        self.channels.insert(
            channel,
            ChannelState {
                head: next,
                floor,
                last,
                chains,
            },
        );
        Ok(accepted)
    }

    /// Open the wraps this device is addressed by, if this epoch addressed any.
    ///
    /// ⚡ The whole wrap context comes out of the bundle and the rkey it was read at, so there is no
    /// second copy of it for a caller to get wrong. The device keys are chosen the same way: the engine
    /// works through the wraps addressed to key ids it holds, rather than being told which of its own to
    /// try.
    ///
    /// ⚠⚠ **Every one of them, and not the first that opens.** A device rotating its key holds two at
    /// once and is addressed twice, which is the entire point of the overlap — so a stop-at-the-first
    /// read makes the incoming key's wrap unobservable for precisely as long as the outgoing key is
    /// alive to hide it. ⓘ The failure is then permanent and silent: the old key is destroyed on
    /// schedule, the root goes with it, and what is left is a signed epoch that passes coverage.
    ///
    /// ⚡⚡ **And the root is checked against the epoch's published commitment before it is returned.** A
    /// key that decrypts and then does not commit is a key for a different epoch — the ordinary unwrap
    /// is self-checking at the cost of one HKDF, which is what manifest item 11 bought beyond D44.
    /// ⓘ That is also what makes *an epoch has one root* checkable here rather than assumed: a value
    /// that reproduces the commitment **is** the root, so a second wrap is compared against the first
    /// and only the first is committed against. Two roots that both committed would be a KDF collision,
    /// and the comparison names the fault that can actually happen.
    ///
    /// ⓘ `None` — no wrap for this device — is not an error, and a wrap that *is* here and does not
    /// open is: the first is what a non-member sees, and the second is somebody's fault.
    fn open_epoch(
        &self,
        founded_by: &str,
        bundle: &EngineBundle,
        bundle_rkey: &str,
    ) -> Result<Option<Zeroizing<[u8; EPOCH_KEY_LEN]>>> {
        let mut root: Option<Zeroizing<[u8; EPOCH_KEY_LEN]>> = None;
        for mine in bundle
            .device_wraps
            .iter()
            .filter(|w| self.device_keys.contains_key(&w.key_id))
        {
            let pair = &self.device_keys[&mine.key_id];
            let wrapped = to_wrapped_epoch_key(mine.clone())?;
            let key = unwrap_epoch_key_for_device(
                pair,
                &wrapped,
                &DeviceWrapContext {
                    bundle_rkey,
                    epoch_number: bundle.epoch_number,
                    key_id: &mine.key_id,
                    created_by: &bundle.created_by,
                },
            )?;

            match &root {
                None => {
                    if !commits_to(founded_by, bundle, &key)? {
                        return Err(EngineError::Invalid(
                            "the unwrapped root does not commit to this epoch",
                        ));
                    }
                    root = Some(key);
                }
                Some(first) => {
                    if !bool::from(first.as_slice().ct_eq(key.as_slice())) {
                        return Err(EngineError::Invalid(
                            "two wraps addressed to this device open to different roots",
                        ));
                    }
                }
            }
        }
        Ok(root)
    }

    /// Hold a root a gate redemption produced, against the epoch's own signed commitment.
    ///
    /// ⚡⚡ **A gate proves the code, and says nothing about which epoch the key inside belongs to.**
    /// The envelope names an `epochId` nobody signed, so holding what it hands over on its own say-so
    /// let a forgery take the slot: an epoch has one key, so a wrong key arriving first would refuse
    /// the right one for ever, for the price of one record. The epoch's `epochKeyCommitment` is a KDF
    /// over the real root and that epoch's own coordinates ⇒ a key that reproduces it **is** the root.
    ///
    /// ⚡ **So the epoch has to be accepted first, and that ordering removes the problem rather than
    /// reporting it.** An earlier draft parked an unvouched key until an acceptance could judge it —
    /// and a parked forgery then made an *honest* epoch's acceptance fail, which is the wrong party
    /// punished and a refusal a stranger can steer. ⓘ Nothing is lost: the gate envelope comes off a
    /// channel record the joiner has already read, and accepting that channel's epoch needs no key at
    /// all — a non-member accepts every epoch and holds none.
    fn hold_redeemed(
        &mut self,
        channel: &EngineChannelIdentity,
        epoch_id: &str,
        key: Zeroizing<[u8; EPOCH_KEY_LEN]>,
    ) -> Result<()> {
        let head = self
            .channels
            .get(channel)
            .map(|s| s.head.clone())
            .filter(|h| h.bundle.epoch_id == epoch_id)
            .ok_or(EngineError::Invalid(
                "this epoch is not the accepted head of that channel, so nothing can vouch for the key",
            ))?;
        if !commits_to(&channel.founded_by, &head.bundle, &key)? {
            return Err(EngineError::Invalid(
                "a redeemed gate key does not commit to this epoch",
            ));
        }
        self.hold(channel, epoch_id, key, Some(&head))
    }

    /// Take up the root of a channel's accepted head, if this session can now open it and does not
    /// already hold it. Answers whether it is held afterwards.
    ///
    /// ⚡⚡ **Because `held` is a fact about a key store and acceptance is a fact about a chain, and a
    /// checkpoint carries only the second.** A restored session has the whole accepted head — the
    /// bundle, its rkey, its wraps — and no keys at all; the wrap addressed to this device is sitting
    /// inside the state it just loaded. So there is nothing for a caller to supply and no new operation
    /// to call: the two events that can change the answer are *a device key arrived*
    /// ([`Engine::load_device_key`]) and *acceptance state arrived*
    /// ([`Engine::import_channel_checkpoint`]), and both run this. ⇒ neither order of the two leaves a
    /// session that accepted an epoch unable to read it.
    ///
    /// ⚠⚠ **`Ok(false)` is *not addressed*, and a fault is an `Err`.** The two are one answer only if a
    /// bad wrap is as ordinary as no wrap, and it is the opposite: *no wrap for this device* is what
    /// every non-member sees, while *a wrap for this device that will not open* is somebody's fault and
    /// the only place it can ever be noticed. Collapsed into `false`, a minter who addressed a member
    /// with a ciphertext that decrypts to nothing looks exactly like a minter who left them out —
    /// deliberately, and undetectably, for as long as nobody re-walks the chain.
    ///
    /// ⚠⚠ **And already holding the root is not a reason to skip the wraps.** *The root is up* and *every
    /// wrap written to me opens* are two different facts, and this is the sweep that establishes the
    /// second: a key arriving to a channel whose root another key already opened is exactly the rotation
    /// case, and answering `true` off the key store would retire the check at the moment it is owed.
    /// ⓘ The answer is still read off the store afterwards, so a root taken up by a redeemed gate — with
    /// no wrap addressing this device at all — is reported held rather than absent.
    fn take_up(&mut self, channel: &EngineChannelIdentity) -> Result<bool> {
        let Some(state) = self.channels.get(channel) else {
            return Ok(false);
        };
        let epoch_id = state.head.bundle.epoch_id.clone();
        let head = state.head.clone();
        match self.open_epoch(&channel.founded_by, &head.bundle, &head.rkey)? {
            Some(key) => {
                self.hold(channel, &epoch_id, key, Some(&head))?;
                Ok(true)
            }
            None => Ok(self.holds_epoch(channel, &epoch_id)),
        }
    }

    /// Add verified device verify keys to the catalog, refusing a second and different key under a
    /// name already taken.
    ///
    /// ⚡ **Nothing here ever overwrites**, and the refusal is an alarm rather than a gate: a key id is
    /// the hash of the package's own signed transcript, and the verify key is inside that transcript,
    /// so two different keys under one `(did, keyId)` means either a verifier stopped checking that a
    /// key id is its package's hash, or SHA-256 collided. Both are worth a name.
    fn adopt_devices(&mut self, entries: Vec<CatalogRow>) -> Result<()> {
        for (name, key) in entries {
            match self.devices.get(&name) {
                Some(known) if *known != key => {
                    return Err(EngineError::Invalid(
                        "two different device verify keys are claimed under one key id",
                    ))
                }
                Some(_) => {}
                None => {
                    self.devices.insert(name, key);
                }
            }
        }
        Ok(())
    }

    /// Fold evidence that arrived **after** an epoch was accepted into what this engine knows, without
    /// touching the chain it accepted.
    ///
    /// ⚡⚡ **Re-presenting the head used to return before the evidence beside it was looked at, and
    /// that made an ordinary outage permanent.** A member the reader could not resolve at acceptance is
    /// recorded `unverified`, and since [[D60]] their messages cannot be attributed at all — so a
    /// channel accepted while one PDS was down stayed unreadable for that member until a *new* epoch
    /// was minted, or the whole chain was re-walked from genesis into a fresh engine. Neither is
    /// something a reader can cause, and both are absurd answers to *their server came back*.
    ///
    /// ⚠⚠ **What may move and what may not.** This adds confirmed identities, raises the sequence
    /// floor, and fills the device catalog — every one of them a fact the same records would have
    /// established at acceptance. It does **not** touch the head, the branch, the held roots or the
    /// message chains: evidence answers *who*, and *which record the chain continued from* was settled
    /// by the acceptance and is not re-opened by somebody producing a document afterwards.
    ///
    /// ⓘ The minter join is not re-run and does not need to be — it was established when this record
    /// became the head, and its answer is in [`ChannelState::last`]. What re-runs is coverage, which is
    /// what decides whether a record answers the question *this epoch* asked.
    fn enrich(
        &mut self,
        channel: &EngineChannelIdentity,
        resolved: &[EngineLocatedIdentity],
    ) -> Result<EngineAcceptedEpoch> {
        let state = self.channels.get(channel).ok_or(EngineError::Invalid(
            "no acceptance state is held for this channel",
        ))?;
        let bundle = state.head.bundle.clone();
        let mut floor = state.floor.clone();
        let mut last = state.last.clone();

        let Evidence {
            readings,
            established,
        } = verify_readings(resolved, bundle.created_at, &self.identities)?;
        let live: Vec<Vec<&str>> = readings
            .values()
            .map(|r| r.live.iter().map(String::as_str).collect())
            .collect();
        let resolved_view: BTreeMap<&str, ResolvedIdentity> = readings
            .values()
            .zip(&live)
            .map(|(r, keys)| {
                (
                    r.did.as_str(),
                    ResolvedIdentity::Seen {
                        identity_cid: &r.cid,
                        identity_seq: r.seq,
                        live_key_ids: keys,
                        signing_public: &r.signing,
                    },
                )
            })
            .collect();
        let entries = entries_of(&bundle);
        let verified = check_coverage(&bundle, &entries, &resolved_view, &floor)?;
        coverage::raise_seq_floor(&mut floor, &verified);

        for (did, e) in established {
            if !verified.confirmed().contains_key(&did) {
                continue;
            }
            self.adopt_devices(e.devices)?;
            if e.first_contact && !last.first_contact.contains(&did) {
                last.first_contact.push(did.clone());
            }
            self.identities.insert(did, e.anchor);
        }

        // ⓘ The answer is rebuilt from the union rather than replaced by this call's view: a caller
        // that resolves one straggler has said nothing about the members the acceptance already
        // confirmed, and an answer that forgot them would report a channel going backwards.
        let mut confirmed: BTreeMap<String, u64> = last
            .confirmed
            .iter()
            .map(|c| (c.did.clone(), c.seq))
            .collect();
        for (did, seq) in verified.confirmed() {
            let entry = confirmed.entry(did.clone()).or_insert(*seq);
            *entry = (*entry).max(*seq);
        }
        last.unverified.retain(|did| !confirmed.contains_key(did));
        last.confirmed = seq_floor(&confirmed);
        last.first_contact.sort();
        last.seq_floor = seq_floor(&floor);

        let accepted = self.answer(channel, &last);
        let state = self.channels.get_mut(channel).expect("looked up above");
        state.floor = floor;
        state.last = last;
        Ok(accepted)
    }

    /// One acceptance's result with `held` read off the key store rather than off what was recorded.
    fn answer(
        &self,
        channel: &EngineChannelIdentity,
        last: &AcceptedRecord,
    ) -> EngineAcceptedEpoch {
        EngineAcceptedEpoch {
            epoch_id: last.epoch_id.clone(),
            delta: last.delta.clone(),
            confirmed: last.confirmed.clone(),
            unverified: last.unverified.clone(),
            seq_floor: last.seq_floor.clone(),
            first_contact: last.first_contact.clone(),
            held: self.holds_epoch(channel, &last.epoch_id),
        }
    }

    /// Hold a root under one channel's epoch, refusing a second and different answer.
    ///
    /// ⚡⚡ **An epoch has one key, so a second one is a fault and never an update.** Every path that
    /// installs a root comes through here — acceptance, a vouched gate redemption, minting — and the
    /// rule is the same for all of them: re-holding what is already held is a no-op, and holding
    /// something else under a name already taken is refused. ⚠ Without it, a root arriving by any
    /// route at all silently replaces one that arrived by a checked one.
    ///
    /// ⚠⚠ The name is **the channel and the epoch**, never the epoch alone — see [`Engine::epoch_keys`]
    /// for the denial that keying on a minter-chosen string invites.
    /// ⚡ `at` is the record this epoch was accepted at, when there is one. Re-holding what is already
    /// held is a no-op **except** for the branch: a root minted before its record was published gets
    /// the address the first time an acceptance supplies it, which is the whole of how a minter becomes
    /// able to send into their own epoch.
    fn hold(
        &mut self,
        channel: &EngineChannelIdentity,
        epoch_id: &str,
        key: Zeroizing<[u8; EPOCH_KEY_LEN]>,
        at: Option<&EngineLocatedBundle>,
    ) -> Result<()> {
        let branch = at.map(|located| Branch {
            cid: located.cid.clone(),
            tag: branch_tag_of(key.as_slice(), channel, &located.cid),
            senders: admissible_senders(&located.bundle),
            protocol_version: located.bundle.protocol_version,
        });
        let slot = (channel.clone(), epoch_id.to_string());
        if let Some(existing) = self.epoch_keys.get_mut(&slot) {
            if !bool::from(existing.root.as_slice().ct_eq(key.as_slice())) {
                return Err(EngineError::Invalid(
                    "a different key is already held for this epoch",
                ));
            }
            if existing.branch.is_none() {
                existing.branch = branch;
            }
            return Ok(());
        }
        self.epoch_keys
            .insert(slot, HeldEpoch { root: key, branch });
        Ok(())
    }

    /// Whether this engine currently holds the key for one channel's epoch.
    pub fn holds_epoch(&self, channel: &EngineChannelIdentity, epoch_id: &str) -> bool {
        self.epoch_keys
            .contains_key(&(channel.clone(), epoch_id.to_string()))
    }

    /// Drop a single held epoch key **and every secret derived from it** (all zeroized on drop).
    /// No-op if not held.
    ///
    /// ⚠⚠ **The root was never the only thing to erase.** Each branch of that epoch carries a send
    /// chain key and a receive chain key — each of which opens every position from where it stands
    /// onwards — plus the retained keys of positions that never arrived. Removing the root and leaving
    /// those is not an erasure, and the checkpoint written afterwards would have carried them all
    /// forward into the next session.
    ///
    /// ⓘ **What that costs, said plainly:** history this device already read stays read, and history it
    /// has not is only reachable by replaying the records in order under a root that has come back —
    /// from a re-walk or from the History Vault. ⚡ And a branch whose chains were dropped is one
    /// [`Engine::seal_message`] refuses to send on, because a chain that restarts at zero writes a
    /// second message at a coordinate this key has already used.
    pub fn forget_epoch(&mut self, channel: &EngineChannelIdentity, epoch_id: &str) {
        let branch = self
            .epoch_keys
            .remove(&(channel.clone(), epoch_id.to_string()))
            .and_then(|held| held.branch)
            .map(|b| b.cid);
        if let (Some(cid), Some(state)) = (branch, self.channels.get_mut(channel)) {
            state.chains.forget_branch(&cid);
        }
    }

    /// Drop every held epoch key and every message chain derived from any of them.
    pub fn forget_all_epochs(&mut self) {
        self.epoch_keys.clear();
        for state in self.channels.values_mut() {
            state.chains.forget_all();
        }
    }

    // --- channel acceptance state ------------------------------------------

    /// Where one channel's accepted chain currently ends, if this engine has accepted any of it.
    pub fn channel_head(&self, channel: &EngineChannelIdentity) -> Option<EngineChannelHead> {
        self.channels
            .get(channel)
            .map(|state| head_of(channel, state))
    }

    /// Seal one channel's acceptance state to this identity, for reload after a restart.
    ///
    /// ⚡ The alternative is re-walking the chain from genesis, which stays correct and stays
    /// available; this is the honest shortcut. The seal is the identity's own
    /// ([`wisy_protocol::checkpoint`]): another identity cannot load it and an altered byte fails
    /// closed. ⚠ It is authenticated, never fresh — see that module for what replaying an old one can
    /// and cannot do.
    pub fn export_channel_checkpoint(
        &self,
        channel: &EngineChannelIdentity,
    ) -> Result<EngineSealedField> {
        let state = self.channels.get(channel).ok_or(EngineError::Invalid(
            "no acceptance state is held for this channel",
        ))?;
        let payload = CheckpointPayload {
            channel: channel.clone(),
            head: state.head.clone(),
            floor: seq_floor(&state.floor),
            // ⓘ Derived rather than tracked: an anchor is only ever established for a member coverage
            // confirmed, and confirming a member is what raises their floor — so the floor's DIDs are
            // exactly the people this channel taught this engine about.
            anchors: state
                .floor
                .keys()
                .filter_map(|did| self.identities.get(did))
                .cloned()
                .collect(),
            // ⓘ Derived from the same DIDs, for the same reason: what this channel taught the engine
            // about a member is what this channel's checkpoint owes back.
            devices: self
                .devices
                .iter()
                .filter(|((did, _), _)| state.floor.contains_key(did))
                .map(|((did, key_id), key)| CatalogEntry {
                    did: did.clone(),
                    key_id: key_id.clone(),
                    signing_public: key.to_vec(),
                })
                .collect(),
            last: state.last.clone(),
            chains: state.chains.clone(),
        };
        // ⚠⚠ One buffer, wiped when it goes: the chain keys and the head's wrap are both inside it.
        let mut bytes = Zeroizing::new(CHECKPOINT_FORMAT.to_le_bytes().to_vec());
        serde_json::to_writer(&mut *bytes, &payload)
            .map_err(|_| EngineError::Invalid("checkpoint does not serialize"))?;
        let scalar = self.identity.ecdh().scalar_bytes();
        let sealed = checkpoint::seal_checkpoint(&scalar, &bytes)?;
        Ok(EngineSealedField {
            iv: b64(&sealed.iv),
            ciphertext: b64(&sealed.ciphertext),
        })
    }

    /// Load a channel's acceptance state this identity sealed earlier, and resume the chain from it.
    ///
    /// Refused when the engine already holds state for the channel: a live chain is not rolled back
    /// by an import, whatever the import says. An engine that should prefer a checkpoint over what it
    /// has accepted since is a fresh engine.
    ///
    /// ⚡ **Nothing is installed unless the whole import succeeds, access included.** The head's root is
    /// taken up *before* the state goes in, so a checkpoint whose head carries a broken wrap for this
    /// device is refused entire and can be handed in again once the fault is fixed — rather than half
    /// applied, with a second attempt answered *acceptance state for this channel is already held*. ⓘ
    /// The same head walked from genesis refuses for the same reason, so neither route is the lucky one.
    pub fn import_channel_checkpoint(
        &mut self,
        field: &EngineSealedField,
    ) -> Result<EngineChannelHead> {
        let iv = b64_decode(&field.iv).map_err(EngineError::from)?;
        let ciphertext = b64_decode(&field.ciphertext).map_err(EngineError::from)?;
        let sealed = sealing::SealedField {
            iv: to_array::<12>(&iv, "checkpoint iv must be 12 bytes")?,
            ciphertext,
        };
        let scalar = self.identity.ecdh().scalar_bytes();
        let bytes = checkpoint::open_checkpoint(&scalar, &sealed)?;
        // ⚡⚡ The version is **looked at**, not parsed out of the payload — four leading bytes, before
        // anything decides what shape the rest is. A number a decoder has to succeed at to read is a
        // number that only works when it is not needed.
        let version = bytes
            .get(..CHECKPOINT_VERSION_LEN)
            .and_then(|head| <[u8; CHECKPOINT_VERSION_LEN]>::try_from(head).ok())
            .map(u32::from_le_bytes)
            .ok_or(EngineError::Invalid(
                "this checkpoint was written in a format this engine does not know",
            ))?;
        // ⚠ Refused rather than read hopefully. The seal proves this identity wrote it; it says
        // nothing about which shape was written, and a newer host's layout decoded as this one is a
        // silently wrong chain position.
        if version != CHECKPOINT_FORMAT {
            return Err(EngineError::Invalid(
                "this checkpoint was written in a format this engine does not know",
            ));
        }
        let CheckpointPayload {
            channel,
            head,
            floor,
            anchors,
            devices,
            last,
            chains,
        } = serde_json::from_slice(&bytes[CHECKPOINT_VERSION_LEN..])
            .map_err(|_| EngineError::Invalid("checkpoint does not parse"))?;
        if self.channels.contains_key(&channel) {
            return Err(EngineError::Invalid(
                "acceptance state for this channel is already held",
            ));
        }
        // ⚡ And the head's root comes back with it where this session can open it — the wrap is inside
        // the state being loaded, so a restore that left it shut would have made `holdsEpoch` false
        // about an epoch this engine had accepted and could read.
        // ⚠ Folded into a copy first: a checkpoint that disagrees with this session about who somebody
        // is refuses the whole import, and a refusal that had already rewritten half the address book
        // would be a refusal in name only.
        let mut identities = self.identities.clone();
        for incoming in anchors {
            match identities.get_mut(&incoming.did) {
                Some(mine) => mine.merge(incoming)?,
                None => {
                    identities.insert(incoming.did.clone(), incoming);
                }
            }
        }
        // ⓘ The catalog is merged before anything is installed, for the reason the anchors are: a
        // checkpoint that contradicts this session about what a device key **is** refuses the whole
        // import rather than half of it.
        let restored: Vec<CatalogRow> = devices
            .into_iter()
            .map(|e| {
                Ok((
                    (e.did, e.key_id),
                    to_array::<SIGN_KEY_LEN>(
                        &e.signing_public,
                        "device signing public must be 32 bytes",
                    )?,
                ))
            })
            .collect::<Result<_>>()?;
        if let Some(key) = self.open_epoch(&channel.founded_by, &head.bundle, &head.rkey)? {
            self.hold(&channel, &head.bundle.epoch_id, key, Some(&head))?;
        }
        self.adopt_devices(restored)?;
        let state = ChannelState {
            head,
            floor: floor.iter().map(|f| (f.did.clone(), f.seq)).collect(),
            last,
            chains,
        };
        let summary = head_of(&channel, &state);
        self.identities = identities;
        self.channels.insert(channel, state);
        Ok(summary)
    }

    // --- messages (v2 ratchet) --------------------------------------------

    /// Seal a message under a held epoch key using the v2 ratchet. `key_id` names which of this
    /// identity's device keys is sending; the position is the engine's. Errors if the epoch key is not
    /// held, if no record has been accepted for it yet, or if the chain has reached its epoch's cap.
    ///
    /// ⚠⚠ **`channel_id` names the key and never travels with the message.** It is how the engine
    /// finds the root — an epoch is identified by its channel and its id — and it deliberately stays
    /// out of [`EngineSealedMessage`], because a channel id beside a ciphertext is the identifier
    /// `channelTag` and `channelUriEnc` exist to keep off a public record. The caller reading a
    /// conversation already knows which one it is in.
    pub fn seal_message(
        &mut self,
        channel: &EngineChannelIdentity,
        epoch_id: &str,
        key_id: &str,
        plaintext: &[u8],
    ) -> Result<EngineSealedMessage> {
        let held = self
            .epoch_keys
            .get(&(channel.clone(), epoch_id.to_string()))
            .ok_or(EngineError::Invalid("epoch key not held"))?;
        let branch = held.branch.as_ref().ok_or(EngineError::Invalid(
            "this epoch has not been accepted at a record yet, so there is no branch to send on",
        ))?;
        // ⚡⚡ **You send into the epoch the chain has arrived at, never into one it has left.** Which
        // is derived rather than flagged: an epoch whose chain state was dropped by
        // [`Engine::forget_epoch`] — or whose root came back out of the History Vault — restarts its
        // send counter at zero, and a restarted counter writes a second message at a coordinate one
        // key has already used. There is no field saying *this branch was forgotten*; there is the
        // head, and a branch that is not the head is one this device has no business sending on.
        let at_head = self
            .channels
            .get(channel)
            .is_some_and(|s| s.head.cid == branch.cid);
        if !at_head {
            return Err(EngineError::Invalid(
                "this epoch is not the channel's accepted head, and a chain that has been left is not one to send on",
            ));
        }
        // ⛔ Rule 0, on the sending side, and it runs before the counter moves. A key this engine
        // holds is not the same fact as a key this branch admits: a device that was revoked, has
        // expired, or was minted after the epoch was cut is loaded here and named by nothing the
        // branch signed — so every recipient would refuse the message, at a position this chain had
        // already spent. ⓘ The same two set lookups the receive side runs, against the same map.
        if !branch
            .senders
            .get(&self.did)
            .is_some_and(|keys| keys.contains(key_id))
        {
            return Err(EngineError::Invalid(
                "this branch's member set does not name this identity on that device key",
            ));
        }
        // ⚡ **A device this engine does not hold cannot be sent from**, which used to be true only by
        // accident: `key_id` was a string nobody read, so a caller could name any device at all and
        // the message went out under a coordinate its supposed author never touched. Now the key that
        // signs is the key that is named, and there is one place to get it.
        let device = self.device_keys.get(key_id).ok_or(EngineError::Invalid(
            "this device key is not loaded, so nothing here can sign as it",
        ))?;
        // ⚠⚠ **The nonce is drawn before the counter moves.** A platform out of randomness on the
        // draw *after* `send_at` would burn a position on a message that was never written — every
        // reader keeps that position as a hole for the life of the epoch, and the sender can never
        // fill it. ⇒ everything that can fail happens before anything is spent.
        let mut iv = [0u8; NONCE_LEN];
        wisy_crypto::random::fill(&mut iv)?;
        let (root, tag, cid, version) = (
            held.root.clone(),
            branch.tag.clone(),
            branch.cid.clone(),
            branch.protocol_version,
        );
        let chains = &mut self
            .channels
            .get_mut(channel)
            .ok_or(EngineError::Invalid(
                "no acceptance state is held for this channel",
            ))?
            .chains;
        let (pos, key) = chains.send_at(root.as_slice(), &cid, &self.did, key_id)?;
        let coord = RatchetPos {
            branch_cid: &cid,
            sender_did: &self.did,
            key_id,
            pos,
        };
        let mut sealed = EngineSealedMessage {
            branch_tag: tag,
            sender_did: self.did.clone(),
            sender_key_id: key_id.to_string(),
            pos,
            iv: iv.to_vec(),
            ciphertext: seal_v2(&key, &coord, &iv, plaintext),
            signature: Vec::new(),
        };
        sealed.signature = message::sign_message(device, &signed_view(&sealed, version)).to_vec();
        Ok(sealed)
    }

    /// Open a sealed message. Errors if no held root of this channel answers the tag it was filed
    /// under, if its sender is not one this branch's signed member set names, if its position is
    /// further ahead of the chain than a chain may jump, or if authentication fails.
    ///
    /// ⚡⚡ **The branch is selected here and never accepted from a caller (D57).** `branchTag` is
    /// `HKDF(epochRootKey, channel, branchCid)`, so producing one is proof of holding the root, and it
    /// is distinct per record even where one root was used twice; this engine derives the tag of every
    /// branch it holds for the channel and looks for the one that matches. ⇒ the chain runs **tag →
    /// held root → the record that root was accepted at → its CID**, closed at both ends by values the
    /// engine computed itself. A host that mislabels a message finds no match, and one that invents a
    /// label finds no match either — where a `branchCid` parameter would have let it choose the key
    /// schedule the message is judged under.
    pub fn open_message(
        &mut self,
        channel: &EngineChannelIdentity,
        msg: &EngineSealedMessage,
    ) -> Result<Vec<u8>> {
        let iv = to_array::<NONCE_LEN>(&msg.iv, "message iv must be 12 bytes")?;
        let held = self
            .epoch_keys
            .iter()
            .find(|((c, _), h)| {
                c == channel && h.branch.as_ref().is_some_and(|b| b.tag == msg.branch_tag)
            })
            .map(|(_, h)| h)
            .ok_or(EngineError::Invalid(
                "no epoch key this engine holds for that channel answers the tag this message was filed under",
            ))?;
        let branch = held.branch.as_ref().expect("matched on a branch");
        // ⛔ Rule 0, and it runs before anything is allocated or derived: two set lookups against the
        // branch's own signed member set and device snapshot. Without it the chain map is keyed on two
        // strings off the wire, and a stranger allocates a chain per invented device id.
        if !branch
            .senders
            .get(&msg.sender_did)
            .is_some_and(|keys| keys.contains(&msg.sender_key_id))
        {
            return Err(EngineError::Invalid(
                "this branch's member set does not name that sender on that device",
            ));
        }
        // ⛔ **Who wrote it, before anything is derived and long before anything is kept.** Opening a
        // ciphertext proves only that somebody holding the epoch root wrote it, and every member holds
        // the root — so the ratchet authenticates the channel and the signature authenticates the
        // person (Q24). ⚡ Running it *first* also costs a forgery one Ed25519 verification instead of
        // up to `MAX_FORWARD_GAP` HKDF derivations, which is the residual D58 left open.
        //
        // ⚡⚡ **The key comes out of the catalog, which is keyed by the device and not by the person.**
        // Reading it off the sender's *current* identity link made a rotation — or a pruned package —
        // destroy the ability to check a signature that was valid when it was written, and made the
        // head's key the answer to a question about a key id the head no longer lists. The branch
        // decides admissibility; the catalog only says what that key **is**.
        let verify_key = *self
            .devices
            .get(&(msg.sender_did.clone(), msg.sender_key_id.clone()))
            .ok_or(EngineError::Invalid(
                "no identity record this engine has established for that sender names the device key it claims",
            ))?;
        let signature = to_array::<64>(&msg.signature, "message signature must be 64 bytes")?;
        message::verify_message(
            &verify_key,
            &signed_view(msg, branch.protocol_version),
            &signature,
        )
        .map_err(|_| {
            EngineError::Invalid("this message is not signed by the device it says wrote it")
        })?;
        let coord = RatchetPos {
            branch_cid: &branch.cid,
            sender_did: &msg.sender_did,
            key_id: &msg.sender_key_id,
            pos: msg.pos,
        };
        let chains = &mut self
            .channels
            .get_mut(channel)
            .ok_or(EngineError::Invalid(
                "no acceptance state is held for this channel",
            ))?
            .chains;
        let opening = chains.recv_prepare(
            held.root.as_slice(),
            coord.branch_cid,
            coord.sender_did,
            coord.key_id,
            coord.pos,
        )?;
        // ⚡⚡ **Authenticate, then keep.** A position is consumed because a message was heard at it, and
        // nothing is heard until AES-GCM says so — so a `?` here leaves the chain, the retained holes
        // and every consumed position exactly as they were, and the real message behind the forgery
        // still has its key.
        let plaintext = open_v2(opening.key(), &coord, &iv, &msg.ciphertext)?;
        chains.keep(opening);
        Ok(plaintext)
    }

    // --- metadata-privacy references --------------------------------------

    /// The per-epoch opaque channel pseudonym ("channelTag") for a held epoch. Members-only: rotates
    /// each epoch, and only a holder of the epoch key can compute it. Errors if the key is not held.
    pub fn channel_tag(&self, channel: &EngineChannelIdentity, epoch_id: &str) -> Result<String> {
        let key = self.epoch_key(channel, epoch_id)?;
        Ok(derive_channel_tag(key.as_slice(), &channel_of(channel)))
    }

    /// Encrypt the channel reference under a held epoch key → opaque blob for a public record.
    pub fn encrypt_epoch_ref(
        &self,
        channel: &EngineChannelIdentity,
        epoch_id: &str,
        reference: &EngineEpochRef,
    ) -> Result<EngineEncryptedRef> {
        let key = self.epoch_key(channel, epoch_id)?;
        let env = wire::encrypt_epoch_ref(key, &to_epoch_ref(reference))?;
        Ok(EngineEncryptedRef {
            iv: env.iv.to_vec(),
            ciphertext: env.ciphertext,
        })
    }

    /// Recover a channel reference from a held epoch key. Errors if the key is not held or the blob is
    /// malformed / not for this epoch.
    pub fn decrypt_epoch_ref(
        &self,
        channel: &EngineChannelIdentity,
        epoch_id: &str,
        env: &EngineEncryptedRef,
    ) -> Result<EngineEpochRef> {
        let key = self.epoch_key(channel, epoch_id)?;
        let iv = to_array::<NONCE_LEN>(&env.iv, "epoch-ref iv must be 12 bytes")?;
        let reference = wire::decrypt_epoch_ref(
            key,
            &EpochRefEnvelope {
                iv,
                ciphertext: env.ciphertext.clone(),
            },
        )?;
        Ok(from_epoch_ref(reference))
    }

    // --- admission gates ---------------------------------------------------

    /// Provisioner side: wrap a held epoch key under a one-time code (an epoch-code gate). The wrap uses
    /// PBKDF2, so the low-entropy code stays costly to guess offline. Errors if the key is not held.
    pub fn build_epoch_code_gate(
        &self,
        channel: &EngineChannelIdentity,
        epoch_id: &str,
        code: &str,
    ) -> Result<EnginePassphraseEnvelope> {
        let key = self.epoch_key(channel, epoch_id)?;
        Ok(to_engine_env(admission::build_epoch_code_gate(key, code)?))
    }

    /// Joiner side: recover an epoch key from an epoch-code gate and hold it — **once that epoch has
    /// been accepted**, whose own signed commitment is what vouches for the key. A wrong code fails
    /// closed, and so does an epoch that is not this channel's accepted head.
    ///
    /// ⚡⚡ Redeeming proves the code and never the key: the envelope names an `epoch_id` nothing
    /// signed. See [`Engine::hold_redeemed`] for why the answer is an ordering rather than a parked
    /// candidate.
    pub fn redeem_epoch_code_gate(
        &mut self,
        channel: &EngineChannelIdentity,
        epoch_id: &str,
        env: &EnginePassphraseEnvelope,
        code: &str,
    ) -> Result<()> {
        let key = admission::redeem_epoch_code_gate(&from_engine_env(env), code)?;
        self.hold_redeemed(channel, epoch_id, key)
    }

    /// Provisioner side: ECDH-wrap a held epoch key for a channel's question-gate public key (needs no
    /// answer). Rides the epoch upload so rotation keeps the gate live. Errors if the key is not held.
    pub fn wrap_epoch_for_gate(
        &self,
        channel: &EngineChannelIdentity,
        epoch_id: &str,
        gate_public: &[u8],
    ) -> Result<EngineGateEnvelope> {
        let key = self.epoch_key(channel, epoch_id)?;
        let env = admission::wrap_epoch_for_gate(key, gate_public, &channel_of(channel), epoch_id)?;
        Ok(EngineGateEnvelope {
            ephemeral_public: env.ephemeral_public.to_vec(),
            iv: env.iv.to_vec(),
            ciphertext: env.ciphertext,
        })
    }

    /// Joiner side: recover the gate private key with the answer, ECDH-unwrap the epoch key, and hold
    /// it — **once that epoch has been accepted**, exactly as [`Engine::redeem_epoch_code_gate`]
    /// describes. A wrong answer or a mismatched channel/epoch context fails closed.
    pub fn redeem_question_gate(
        &mut self,
        channel: &EngineChannelIdentity,
        epoch_id: &str,
        env: &EngineGateEnvelope,
        wrapped_private: &EnginePassphraseEnvelope,
        answer: &str,
    ) -> Result<()> {
        let gate = admission::recover_gate_private(&from_engine_env(wrapped_private), answer)?;
        let gate_env = admission::GateEnvelope {
            ephemeral_public: to_array::<65>(
                &env.ephemeral_public,
                "gate ephemeral public must be 65 bytes",
            )?,
            iv: to_array::<NONCE_LEN>(&env.iv, "gate iv must be 12 bytes")?,
            ciphertext: env.ciphertext.clone(),
        };
        let key =
            admission::unwrap_epoch_with_gate(&gate_env, &gate, &channel_of(channel), epoch_id)?;
        self.hold_redeemed(channel, epoch_id, key)
    }

    // --- internals ---------------------------------------------------------

    fn epoch_key(
        &self,
        channel: &EngineChannelIdentity,
        epoch_id: &str,
    ) -> Result<&Zeroizing<[u8; EPOCH_KEY_LEN]>> {
        self.held(channel, epoch_id).map(|h| &h.root)
    }

    fn held(&self, channel: &EngineChannelIdentity, epoch_id: &str) -> Result<&HeldEpoch> {
        self.epoch_keys
            .get(&(channel.clone(), epoch_id.to_string()))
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
        let root = self.epoch_keys[&(channel.clone(), from.to_string())]
            .root
            .clone();
        let held = self
            .epoch_keys
            .get_mut(&(channel.clone(), to.to_string()))
            .expect("the epoch to re-root is held");
        if let Some(branch) = held.branch.as_mut() {
            branch.tag = branch_tag_of(root.as_slice(), channel, &branch.cid);
        }
        held.root = root;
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

/// Rule 0's admissible senders for one accepted record: every member of its signed member set, mapped
/// to the key ids its device snapshot lists as live for them.
///
/// ⚡⚡ **Both halves come out of the same signed bundle, which is what makes the bound a bound.** The
/// member set says who may speak here and the snapshot says on which devices; a sender named by
/// neither gets no chain, so the number of chains one branch can ever hold is the sum over its member
/// set of its live key ids — a quantity nobody outside the channel can move. ⓘ A member the minter
/// could address no live key of contributes nothing, which is correct: they have no device to send
/// from and the epoch says so on its face.
fn admissible_senders(bundle: &EngineBundle) -> BTreeMap<String, BTreeSet<String>> {
    let members: BTreeSet<&str> = bundle.member_set.iter().map(|m| m.did.as_str()).collect();
    bundle
        .device_snapshot
        .iter()
        .filter(|s| members.contains(s.did.as_str()))
        .map(|s| (s.did.clone(), s.key_ids.iter().cloned().collect()))
        .collect()
}

/// One sealed message as the signature over it reads it.
///
/// ⚡ **One wiring, three callers** — sealing, opening, and the test that re-signs a rewritten message.
/// A second copy of *which fields are signed* is a second answer to that question, and the copies only
/// ever disagree in the direction that verifies something.
fn signed_view(msg: &EngineSealedMessage, protocol_version: u16) -> SealedMessage<'_> {
    SealedMessage {
        protocol_version,
        branch_tag: &msg.branch_tag,
        sender_did: &msg.sender_did,
        sender_key_id: &msg.sender_key_id,
        pos: msg.pos,
        iv: &msg.iv,
        ciphertext: &msg.ciphertext,
    }
}

/// The selector one held root answers at one record.
///
/// ⚠ **One function rather than the expression written twice**, because the test that proves the CID
/// belongs in here derives the tag too — and a helper repeating the derivation would have gone on
/// passing with the rule removed from the engine.
fn branch_tag_of(key: &[u8], channel: &EngineChannelIdentity, cid: &str) -> String {
    derive_branch_tag(key, &channel_of(channel), cid)
}

/// The engine's owned channel identity as the protocol's borrowed one.
fn channel_of(channel: &EngineChannelIdentity) -> ChannelIdentity<'_> {
    ChannelIdentity::new(&channel.founded_by, &channel.channel_id)
}

/// The per-channel opaque reference, derivable by anyone who knows the channel — no key needed.
///
/// ⚠ Takes the founder as well as the rkey (D10). This is a **global address**: membership records
/// and epoch copies are filed under it, so two channels sharing one meant a joiner of a same-rkey
/// decoy overwrote your real membership record and your own copies of your real epochs.
pub fn derive_channel_ref(channel: &EngineChannelIdentity) -> String {
    refs::derive_channel_ref(&channel_of(channel))
}

/// The opaque per-(channel, invitee) reference, keeping the invitation graph closed. Key-free.
pub fn derive_invitee_ref(channel: &EngineChannelIdentity, invitee_did: &str) -> String {
    refs::derive_invitee_ref(&channel_of(channel), invitee_did)
}

// --- the DNA code -----------------------------------------------------------

/// Draw a fresh account: two independent 32-byte seeds under `did`.
///
/// ⚡ **The engine draws them, not the host.** A host that generates its own key material is a host
/// that can generate it badly — and there are two seeds precisely because neither may be a function of
/// the other ([`wisy_protocol::dna`]), which is a property a caller cannot be trusted to remember.
///
/// ⚠⚠ The returned seeds are secrets. `identitySeed` goes to [`Engine::from_identity_seed`] and is what
/// a device keeps; the whole value goes to [`encode_dna`] once, to be written down. Neither is a value
/// to log, and the DNA code is the only form either is meant to be stored in outside the engine.
/// ⚠ Fallible, and this is the call where a panic would have been worst: an account is drawn once, and
/// a process that dies here dies in front of somebody who was signing up.
pub fn create_dna(did: &str) -> Result<EngineDna> {
    let mut identity_seed = Zeroizing::new([0u8; dna::SEED_LEN]);
    let mut vault_seed = Zeroizing::new([0u8; dna::SEED_LEN]);
    wisy_crypto::random::fill(identity_seed.as_mut_slice())?;
    wisy_crypto::random::fill(vault_seed.as_mut_slice())?;
    Ok(EngineDna {
        did: did.to_string(),
        identity_seed: identity_seed.to_vec(),
        vault_seed: vault_seed.to_vec(),
    })
}

/// Write the DNA code a person keeps: `WISY-KEY-2.` and the two seeds under it.
pub fn encode_dna(dna: &EngineDna) -> Result<String> {
    Ok(dna::encode(&to_backup(dna)?).to_string())
}

/// Read a DNA code back, or refuse it with a reason a client can turn into a sentence.
///
/// ⚡ A `WISY-KEY-1` code comes back as [`EngineError::UnsupportedVersion`] carrying `1`, never as a
/// parse failure: it is a real backup of a real account, in a key model protocol 5 replaced. There is
/// no migration — a v1 identity's every derived key is different — and a caller can only say so if the
/// refusal tells it which version it was holding.
pub fn decode_dna(code: &str) -> Result<EngineDna> {
    let backup = dna::decode(code).map_err(|fault| match fault {
        dna::DnaFault::NotAKeyCode => EngineError::Invalid("not a Wisy key code"),
        dna::DnaFault::UnsupportedVersion(v) => EngineError::UnsupportedVersion(v),
        dna::DnaFault::Damaged => EngineError::Invalid("this key code is damaged"),
    })?;
    Ok(EngineDna {
        did: backup.did,
        identity_seed: backup.identity_seed.to_vec(),
        vault_seed: backup.vault_seed.to_vec(),
    })
}

fn to_backup(dna: &EngineDna) -> Result<dna::DnaBackup> {
    if dna.did.is_empty() {
        return Err(EngineError::Invalid("a DNA code must name a DID"));
    }
    Ok(dna::DnaBackup {
        did: dna.did.clone(),
        identity_seed: Zeroizing::new(to_array::<{ dna::SEED_LEN }>(
            &dna.identity_seed,
            "identity seed must be 32 bytes",
        )?),
        vault_seed: Zeroizing::new(to_array::<{ dna::SEED_LEN }>(
            &dna.vault_seed,
            "vault seed must be 32 bytes",
        )?),
    })
}

/// Mint a fresh question-gate: a stable ECDH pseudo-member for a channel whose private key is wrapped
/// under the human answer. The raw private key is generated, wrapped, and dropped — never returned. The
/// provisioner publishes [`EngineQuestionGate::gate_public`] on the channel record and wraps each epoch
/// for it with [`Engine::wrap_epoch_for_gate`]; a joiner redeems with [`Engine::redeem_question_gate`].
pub fn create_question_gate(answer: &str) -> Result<EngineQuestionGate> {
    let gate = admission::generate_gate_keypair()?;
    let wrapped_private = admission::wrap_gate_private(&gate, answer)?;
    Ok(EngineQuestionGate {
        gate_public: gate.public_raw().to_vec(),
        wrapped_private: to_engine_env(wrapped_private),
    })
}

/// Seal one display field of a channel record — its name, description, tags or note.
///
/// Keyed on the `channel_id` alone (the record's own rkey), so every participant can open it and a
/// later joiner is not locked out by forward secrecy. Each field is sealed separately.
///
/// ⚠ This is metadata privacy, **not** message secrecy: it keeps the field out of an index, a log or
/// a relay, and anyone holding the record can open it. See [`wisy_protocol::sealing`].
pub fn seal_channel_field(channel_id: &str, plaintext: &str) -> Result<EngineSealedField> {
    let sealed = sealing::seal_channel_field(channel_id, plaintext)?;
    Ok(EngineSealedField {
        iv: b64(&sealed.iv),
        ciphertext: b64(&sealed.ciphertext),
    })
}

/// Recover one sealed display field. Needs only the `channel_id`.
///
/// Fails on a wrong channelId, tampered bytes, or a malformed envelope — all of which mean the same
/// thing to a caller: this record belongs to a channel it cannot name. Show the reader that honestly
/// rather than a blank.
pub fn open_channel_field(channel_id: &str, field: &EngineSealedField) -> Result<String> {
    let iv = b64_decode(&field.iv).map_err(EngineError::from)?;
    let ciphertext = b64_decode(&field.ciphertext).map_err(EngineError::from)?;
    let sealed = sealing::SealedField {
        iv: to_array::<12>(&iv, "sealed field iv must be 12 bytes")?,
        ciphertext,
    };
    Ok(sealing::open_channel_field(channel_id, &sealed)?)
}

/// Verify a public crypto-identity record end to end: its fingerprints match its keys, its own signature
/// is valid, and (if it claims to continue a previous identity) the previous key attested to it. Returns
/// the verified fingerprints. This is pure cryptography — deciding whether the DID or the previous
/// identity is TRUSTED (via a Shadow Seal or a prior contact) is a separate, out-of-band decision.
pub fn verify_identity_record(record: &EngineIdentityRecord) -> Result<EngineFingerprints> {
    // ⚠⚠ **Version and suite are checked, not merely hashed.** The fingerprint is computed with the
    // constants this build knows, so a record naming a different version still produces a fingerprint
    // that matches its keys — the two fields would be a *signed* claim nobody ever reads. A record
    // saying `version: 999` and one saying `2` would then be equally acceptable, which is the same
    // failure as accepting an unknown protocol version anywhere else: *cannot check* dressed as
    // *checked*.
    if record.version != CRYPTO_IDENTITY_VERSION {
        return Err(EngineError::Invalid(
            "identity record is not this protocol's version",
        ));
    }
    if record.suite != CRYPTO_SUITE {
        return Err(EngineError::Invalid(
            "identity record names a different crypto suite",
        ));
    }

    // ⚠⚠ **On the curve, not merely 65 bytes long.** A signed point that is off the curve is a key
    // nobody can agree with, and the error surfaces at whoever is *obliged* to use it rather than at
    // its owner. Length is a shape check; this is the validity one.
    EcdhKeyPair::validate_public(&record.ecdh_public)
        .map_err(|_| EngineError::Invalid("identity ecdh public is not a P-256 point"))?;
    let ecdh = to_array::<65>(&record.ecdh_public, "identity ecdh public must be 65 bytes")?;
    let signing = to_array::<32>(
        &record.signing_public,
        "identity signing public must be 32 bytes",
    )?;
    let signature = to_array::<64>(&record.signature, "identity signature must be 64 bytes")?;

    // A signer cannot claim a fingerprint it did not derive from its own keys.
    let expected = fingerprints_from_public(&record.did, &ecdh, &signing);
    let claimed = from_engine_fp(&record.fingerprints);
    if expected != claimed {
        return Err(EngineError::Invalid(
            "identity fingerprints do not match keys",
        ));
    }

    let rotation_header = record.rotation.as_ref().map(|r| RotationHeader {
        prev_identity_fp: &r.prev_identity_fp,
        prev_signing_public_key: &r.prev_signing_public_key,
        proof: &r.proof,
    });
    let listed: Vec<DeviceListEntry> = record
        .device_keys
        .iter()
        .map(|d| DeviceListEntry {
            key_id: &d.key_id,
            revoked_at: d.revoked_at,
        })
        .collect();
    let header = IdentityHeader {
        did: &record.did,
        handle: record.handle.as_deref(),
        version: record.version,
        suite: &record.suite,
        ecdh_public: &ecdh,
        signing_public: &signing,
        fingerprints: &claimed,
        created_at: &record.created_at,
        rotated_at: record.rotated_at.as_deref(),
        rotation: rotation_header,
        identity_seq: record.identity_seq,
        device_keys: &listed,
    };
    wire::verify_identity(&signing, &header, &signature)?;

    // ⚡ The record signature says *this is my device list*. It does not say the packages in it are
    // well-formed, and a caller that stopped here would be trusting a signed list of anything. Each
    // package is checked against its own contents and its own identity signature, and a set that fails
    // takes the record down with it — a device list nobody could use is not a detail of a valid record.
    let packages = to_device_packages(&record.device_keys)?;
    device::verify_device_set(&packages, &record.did, &signing).map_err(device_refused)?;

    // If it continues a previous identity, the PREVIOUS key must have signed this identity's fingerprint.
    if let Some(r) = &record.rotation {
        let rotated_at = record
            .rotated_at
            .as_deref()
            .ok_or(EngineError::Invalid("rotated record missing rotatedAt"))?;
        let prev_pub = to_array::<32>(
            &b64_decode(&r.prev_signing_public_key)?,
            "previous signing public must be 32 bytes",
        )?;
        let proof = to_array::<64>(&b64_decode(&r.proof)?, "rotation proof must be 64 bytes")?;
        let payload = wire::rotation_proof_payload(
            &record.did,
            &r.prev_identity_fp,
            &claimed.identity,
            rotated_at,
        );
        verify(&prev_pub, &payload, &proof)?;
    }

    Ok(record.fingerprints.clone())
}

/// One identity a DID has been: the public values a succession is judged against, and where this
/// engine last read it.
///
/// ⚡⚡ **The values, and nothing else.** Keeping the whole predecessor record would be keeping a
/// document to re-read the same four fields out of; keeping a bare sequence number — which is what
/// D43's floor is — cannot tell one identity from another at all.
/// ⓘ The signing key is here *as well as* the fingerprint because the fingerprint hashes two keys and
/// a rotation proof names one of them, so a verifier holding only the hash can compare neither.
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct IdentityLink {
    identity_fp: String,
    #[serde(with = "serde_bytes")]
    signing_public: Vec<u8>,
    identity_seq: u64,
    /// Where the record carrying this sequence was read.
    ///
    /// ⚠ `None` is *this reader never said*, which is what an intermediate record of a rotation chain
    /// is: a rotation is proved by signatures, and a link in it is evidence rather than an address. A
    /// walk always ends at the record the caller located, so what is kept is always an address.
    cid: Option<String>,
}

impl IdentityLink {
    fn of(
        record: &EngineIdentityRecord,
        fingerprints: &EngineFingerprints,
        cid: Option<&str>,
    ) -> Self {
        Self {
            identity_fp: fingerprints.identity.clone(),
            signing_public: record.signing_public.clone(),
            identity_seq: record.identity_seq,
            cid: cid.map(str::to_string),
        }
    }
}

/// One record's device verify keys as catalog entries: `(did, keyId) → Ed25519 public key`.
///
/// ⓘ Read off the record rather than off a package list a caller assembled, and only ever from one
/// [`verify_identity_record`] has already put through [`device::verify_device_set`] — which is what
/// checks that each key id really is the hash of the package claiming it, and that the identity signed
/// the package at all.
fn devices_of(record: &EngineIdentityRecord) -> Result<Vec<CatalogRow>> {
    record
        .device_keys
        .iter()
        .map(|d| {
            Ok((
                (record.did.clone(), d.key_id.clone()),
                to_array::<SIGN_KEY_LEN>(
                    &d.signing_public,
                    "device signing public must be 32 bytes",
                )?,
            ))
        })
        .collect()
}

/// Every identity one DID has been, as this engine established them.
///
/// ⚡⚡ **An identity is a chain, so an anchor is a chain too.** Holding only the current link, a reader
/// that had followed Alice across a re-keying could no longer read any chain that cites her *older*
/// record — which is every chain older than the rotation, walked from its genesis. A record of an
/// identity this engine watched retire is one it knows the owner of; what it must never do is treat it
/// as the identity to continue *from*.
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct IdentityAnchor {
    did: String,
    /// The identity this DID is now.
    head: IdentityLink,
    /// The fingerprints it had before that, oldest first. ⓘ Fingerprints alone: a retired identity is
    /// only ever *recognised*, and every value a succession is judged against belongs to the head.
    retired: Vec<String>,
}

impl IdentityAnchor {
    /// The anchor a first contact leaves behind. ⓘ Private, and takes the fingerprints
    /// [`verify_identity_record`] returned rather than the ones the record claims — a value built from
    /// an unverified record is the one thing this type must not be constructible from.
    fn adopt(
        record: &EngineIdentityRecord,
        fingerprints: &EngineFingerprints,
        cid: Option<&str>,
    ) -> Self {
        Self {
            did: record.did.clone(),
            head: IdentityLink::of(record, fingerprints, cid),
            retired: Vec::new(),
        }
    }

    /// Every identity this DID has been, oldest first.
    fn history(&self) -> Vec<&str> {
        self.retired
            .iter()
            .map(String::as_str)
            .chain(core::iter::once(self.head.identity_fp.as_str()))
            .collect()
    }

    /// Admit `next` under this anchor, moving it if the record says more than the anchor holds.
    ///
    /// ⚡⚡ **The one place the succession rule is written.** It has two callers — the two-record
    /// [`verify_identity_successor`] and the acceptance boundary's walk from what this engine
    /// established — and they ask the same question of different evidence. Two copies of it would be
    /// two rules, and the second one is always the lenient one.
    ///
    /// ⓘ A rotation proof's *signature* is not verified here and does not need to be:
    /// [`verify_identity_record`] already verified it against the `prevSigningPublicKey` and
    /// `prevIdentityFp` written beside it. What is missing there, and supplied here, is that those two
    /// values are the anchor's own — which is what turns *somebody signed this handover* into *the
    /// previous identity signed it*.
    fn admit(
        &mut self,
        next: &EngineIdentityRecord,
        next_fp: &EngineFingerprints,
        next_cid: Option<&str>,
    ) -> Result<()> {
        if next.did != self.did {
            return Err(EngineError::Invalid(
                "a continuing identity record must carry the same DID",
            ));
        }
        // ⓘ The fingerprint hashes the DID and both public keys, so *the same fingerprint* is the same
        // identity restated — a new device list, a new sequence, the same keys. Nothing to prove.
        if next_fp.identity == self.head.identity_fp {
            match next.identity_seq.cmp(&self.head.identity_seq) {
                // ⚠⚠ **One sequence, one record.** Two device lists numbered alike are a contradiction
                // by their own author, and the floor cannot see it: the floor bars a *lower* sequence,
                // and this is the same one. Readers served one each then wrap to different device sets
                // and agree on every check they can run.
                Ordering::Equal => match (next_cid, self.head.cid.as_deref()) {
                    (Some(next_cid), Some(known)) if next_cid != known => {
                        return Err(EngineError::Invalid(
                            "this is a second identity record at a sequence this identity already used",
                        ))
                    }
                    (Some(next_cid), None) => self.head.cid = Some(next_cid.to_string()),
                    _ => {}
                },
                Ordering::Greater => {
                    self.head.identity_seq = next.identity_seq;
                    self.head.cid = next_cid.map(str::to_string);
                }
                // ⚠ An earlier revision of the identity that is already established. Admissible on
                // purpose: an epoch is entitled to cite an older record (D43), and refusing it here
                // would make every chain this reader has not been following unwalkable. How fresh a
                // *cited* record must be is the channel's floor, which is the number every reader of
                // that chain shares.
                Ordering::Less => {}
            }
            return Ok(());
        }
        // An identity this DID has since replaced: recognised, and never the one to continue from.
        if self.retired.contains(&next_fp.identity) {
            return Ok(());
        }
        let Some(rotation) = &next.rotation else {
            // ⓘ *Claims nothing* must not read as *continues whatever it is presented beside*.
            return Err(EngineError::Invalid(
                "this record is a different identity, and claims no handover from the one it continues",
            ));
        };
        // ⚠⚠ A handover is a step, so it cannot happen at a standstill or backwards. Without this, a
        // compromised key and the identity it belongs to sit at one sequence and D43's ratchet can
        // never tell which of the two a later snapshot is citing.
        if next.identity_seq <= self.head.identity_seq {
            return Err(EngineError::Invalid(
                "a successor identity must carry a higher identitySeq than the identity it continues",
            ));
        }
        if rotation.prev_identity_fp != self.head.identity_fp {
            return Err(EngineError::Invalid(
                "the successor names a previous identity fingerprint that is not the one it continues",
            ));
        }
        if rotation.prev_signing_public_key != b64(&self.head.signing_public) {
            return Err(EngineError::Invalid(
                "the rotation proof was not made by the previous identity's key",
            ));
        }
        self.retired.push(self.head.identity_fp.clone());
        self.head = IdentityLink::of(next, next_fp, next_cid);
        Ok(())
    }

    /// Fold a checkpoint's anchor for this DID into the one this session holds.
    ///
    /// ⚡ **Both were written by this identity's own acceptances, so neither outranks the other — but
    /// an identity chain is append-only, so one history must be a prefix of the other.** That makes
    /// *which is later* a question with an answer, and a divergence a contradiction worth naming
    /// rather than a tie to break by arrival order.
    fn merge(&mut self, other: IdentityAnchor) -> Result<()> {
        let (mine, theirs) = (self.history(), other.history());
        let shared = mine.len().min(theirs.len());
        if mine[..shared] != theirs[..shared] {
            return Err(EngineError::Invalid(
                "a checkpoint and this session disagree about which identities a member's DID has been",
            ));
        }
        match theirs.len().cmp(&mine.len()) {
            Ordering::Greater => *self = other,
            Ordering::Less => {}
            Ordering::Equal => match other.head.identity_seq.cmp(&self.head.identity_seq) {
                Ordering::Greater => self.head = other.head,
                Ordering::Less => {}
                Ordering::Equal => {
                    if let (Some(a), Some(b)) = (&self.head.cid, &other.head.cid) {
                        if a != b {
                            return Err(EngineError::Invalid(
                                "this is a second identity record at a sequence this identity already used",
                            ));
                        }
                    }
                    self.head.cid = self.head.cid.take().or(other.head.cid);
                }
            },
        }
        Ok(())
    }
}

/// Verify that `next` really is the identity `previous` handed over to: both records are valid, they
/// are one account, and the previous identity's own key attested to exactly this succession.
///
/// ⚡⚡ **A succession is a claim about two records, so it takes two.** [`verify_identity_record`] can
/// check that the proof beside a record was made by the key the record names — and nothing in that one
/// record says the key is the *previous identity's*. An attacker signs a perfectly valid proof with
/// their own key, writes somebody else's fingerprint into `prevIdentityFp`, and every signature checks
/// out. What closes it is the predecessor's record: it carries the public keys the fingerprint is
/// computed from, so the two claims can be compared instead of believed.
///
/// ⇒ **clients must not assemble this themselves.** Five checks, five chances to keep four of them, on
/// every implementation — which is the same argument that moved the DNA codec in here.
///
/// ⚠ Still cryptography, not trust: this proves the handover happened. Whether `previous` was ever the
/// person you meant is the Shadow Seal's question, out of band, exactly as before.
pub fn verify_identity_successor(
    previous: &EngineIdentityRecord,
    next: &EngineIdentityRecord,
) -> Result<EngineFingerprints> {
    let previous_fp = verify_identity_record(previous)?;
    let next_fp = verify_identity_record(next)?;
    // ⓘ The continuity rule accepts an identity restating itself, which is right where it is asked
    // *may this record follow that one*. Here the question is *did a handover happen*, and a record
    // that is the same identity is an answer of no.
    if next_fp.identity == previous_fp.identity {
        return Err(EngineError::Invalid(
            "a successor identity must not be the identity it continues",
        ));
    }
    IdentityAnchor::adopt(previous, &previous_fp, None).admit(next, &next_fp, None)?;
    Ok(next_fp)
}

/// Verify a signed epoch bundle end to end: its member set and its wrap list hash to the values the
/// header claims, and the provisioner's signature covers that header.
///
/// The signature covers two *hashes*, not the two lists themselves — which means a signature that
/// checks out proves nothing on its own about the member set attached beside it. Both are recomputed
/// here first, so a swapped member set is a failure rather than a bundle that still verifies. That
/// member set is the thing a reader acts on: it decides who is allowed to mint the next epoch.
///
/// ⚠ This is cryptography, not authorization. It proves the bundle is intact and that whoever holds
/// `signing_public_key` produced it. Whether that key belongs to `created_by`, and whether
/// `created_by` was entitled to mint this epoch, are decisions a trust layer makes with the previous
/// epoch's member set — the engine has no opinion on either.
///
/// Refuses any protocol version other than the current one. Versions 3 and 4 exist in pre-release data
/// and sign different bytes; this build cannot reproduce them, and pretending otherwise would turn
/// "cannot check" into "checked".
///
/// ⚡⚡ **The coverage rule runs here as far as it can go offline, and no further.** Steps that need the
/// network — did the member's cited identity record really list these keys — need what the *reader*
/// fetched, which this function is not given and must not invent. Everything checkable from the
/// bundle's own bytes runs: each member claimed exactly once and in exactly one list, no claim about a
/// non-member, every wrap addressed to a key the epoch itself lists, and every listed key wrapped for.
/// ⓘ That ordering is deliberate — a client offline on a train refuses a malformed epoch instead of
/// deferring the whole verdict.
pub fn verify_epoch_bundle(bundle: &EngineBundle) -> Result<()> {
    if bundle.protocol_version != PROTOCOL_VERSION {
        return Err(EngineError::UnsupportedVersion(bundle.protocol_version));
    }

    let signing = to_array::<32>(
        &bundle.signing_public_key,
        "bundle signing public must be 32 bytes",
    )?;
    let signature = to_array::<64>(&bundle.signature, "bundle signature must be 64 bytes")?;

    names_its_predecessor(
        bundle.epoch_number,
        bundle.previous_member_set_hash.as_deref(),
        bundle.previous_bundle_cid.as_deref(),
    )?;

    let entries = entries_of(bundle);
    // ⚡⚡ Order is asserted, not inferred from the hash agreeing. The hash is taken over the entries as
    // they arrive, so a minter that never sorted signs the hash of what it published and every check
    // that recomputes it agrees — with itself. ⚠ Strictly ascending, which is also what makes one DID
    // twice, in two roles, a shape the member set cannot represent.
    if !is_canonical(&entries) {
        return Err(EngineError::Invalid(
            "member set is not in canonical order, or names somebody twice",
        ));
    }
    if member_set_hash(&entries) != bundle.member_set_hash {
        return Err(EngineError::Invalid(
            "member set does not hash to the signed memberSetHash",
        ));
    }

    let (wraps_digest, claims_digest) = digests(
        &bundle.device_wraps,
        &bundle.device_snapshot,
        &bundle.not_wrapped,
    )?;
    if wraps_digest != bundle.device_wraps_digest {
        return Err(EngineError::Invalid(
            "device wraps do not hash to the signed deviceWrapsDigest",
        ));
    }
    if claims_digest != bundle.device_claims_digest {
        return Err(EngineError::Invalid(
            "device claims do not hash to the signed deviceClaimsDigest",
        ));
    }

    let policy = to_policy(&bundle.policy)?;
    let header = DeviceBundleHeader {
        protocol_version: bundle.protocol_version,
        channel_id: &bundle.channel_id,
        epoch_id: &bundle.epoch_id,
        epoch_number: bundle.epoch_number,
        previous_epoch_id: bundle.previous_epoch_id.as_deref(),
        created_by: &bundle.created_by,
        created_at: bundle.created_at,
        member_set_hash: &bundle.member_set_hash,
        previous_member_set_hash: bundle.previous_member_set_hash.as_deref(),
        previous_bundle_cid: bundle.previous_bundle_cid.as_deref(),
        epoch_key_commitment: &bundle.epoch_key_commitment,
        policy: &policy,
        device_wraps_digest: &bundle.device_wraps_digest,
        device_claims_digest: &bundle.device_claims_digest,
    };
    wire::verify_device_bundle(&signing, &header, &signature)?;

    check_coverage(bundle, &entries, &Default::default(), &Default::default())?;
    Ok(())
}

/// The coverage rule over a bundle, with whatever the reader established about its members.
///
/// ⚡⚡ **And the lists must be the same list.** Everything the caller checked before this proves the
/// bundle is intact — and intact is exactly what a bundle wrapping a key for a device its own snapshot
/// never mentions would be, because the signature covers the digests and every one of them would be
/// correct. Every roster in the system is drawn from the member set, so a passenger admitted this way
/// reads the channel while appearing in no list of who can.
///
/// ⓘ One function for the offline call and the resolved one, differing only in what is passed: two
/// copies of a rule are two rules, and the second one is discovered by a client that disagrees.
fn check_coverage(
    bundle: &EngineBundle,
    entries: &[MemberSetEntry],
    resolved: &BTreeMap<&str, ResolvedIdentity>,
    floor: &BTreeMap<String, u64>,
) -> Result<VerifiedCoverage> {
    let recipients: Vec<DeviceRecipient> = bundle
        .device_wraps
        .iter()
        .map(|w| DeviceRecipient {
            did: &w.member_did,
            key_id: &w.key_id,
        })
        .collect();
    let key_ids: Vec<Vec<&str>> = bundle
        .device_snapshot
        .iter()
        .map(|s| s.key_ids.iter().map(String::as_str).collect())
        .collect();
    let snapshots: Vec<DeviceSnapshot> = bundle
        .device_snapshot
        .iter()
        .zip(&key_ids)
        .map(|(s, ids)| DeviceSnapshot {
            did: &s.did,
            identity_cid: &s.identity_cid,
            identity_seq: s.identity_seq,
            key_ids: ids,
        })
        .collect();
    let missed: Vec<NotWrapped> = bundle
        .not_wrapped
        .iter()
        .map(|n| NotWrapped {
            did: &n.did,
            identity_cid: &n.identity_cid,
            identity_seq: n.identity_seq,
        })
        .collect();
    coverage::verify_device_coverage(
        &CoverageView {
            members: entries,
            recipients: &recipients,
            snapshots: &snapshots,
            not_wrapped: &missed,
        },
        resolved,
        floor,
    )
    .map_err(coverage_refused)
}

/// A DID-keyed sequence map as the boundary's sorted list.
fn seq_floor(map: &BTreeMap<String, u64>) -> Vec<EngineSeqFloor> {
    map.iter()
        .map(|(did, seq)| EngineSeqFloor {
            did: did.clone(),
            seq: *seq,
        })
        .collect()
}

/// What one verified identity record establishes, in the shape the acceptance rules read.
struct Reading {
    did: String,
    cid: String,
    seq: u64,
    live: Vec<String>,
    signing: [u8; 32],
}

/// What one DID's records would establish — pending the coverage verdict that decides whether this
/// acceptance may credit them at all.
struct Established {
    anchor: IdentityAnchor,
    /// Whether this engine had never established an identity for that DID before.
    first_contact: bool,
    /// Every device verify key named by **every** record of the walk, not only its last.
    ///
    /// ⚡ A rotation hands in the records in between, and each of them is a verified statement about
    /// devices that were live under it. Reading only the record the walk ends at would learn the
    /// present and drop precisely the history a late reader came for.
    devices: Vec<CatalogRow>,
}

/// Everything the resolved records established, including what the *next* acceptance will judge
/// against — kept together because the anchors are only true of a walk that finished.
struct Evidence {
    readings: BTreeMap<String, Reading>,
    established: BTreeMap<String, Established>,
}

/// Verify every resolved record and derive the acceptance facts from what survived.
///
/// ⚡⚡ **Nothing here is taken from an argument that a record can answer.** The signing key, the
/// sequence, and which device keys are live at the epoch's signed instant used to be five loose
/// fields a caller asserted; each is now read off a record that passed [`verify_identity_record`] —
/// signature, fingerprints, device set, rotation chain. A record that fails refuses the whole
/// acceptance: a corrupt exhibit is a fault, where an honest reader that could not resolve somebody
/// simply says nothing.
///
/// ⚠⚠ **One DID, one record.** A member answered for twice used to split — one lookup took the first
/// exhibit, another kept the last — so one "evidence" could answer the minter rule with one key and
/// the coverage rule with another. Two exhibits for one question is a refusal, not a choice.
///
/// ⚠⚠ **And a record is judged against the identity this chain already established for that DID, not
/// on its own.** A record proves things about its own author and nothing about who that author is
/// (D56), so a server that can write into somebody's repository publishes a whole new identity under
/// their DID — new signing key, new device set — and every one-record check passes. What that buys is
/// not academic: the new key then satisfies the minter join, so the epoch it mints is accepted **in
/// that member's name**, and the device set it publishes is who the next epoch is wrapped for. ⇒ the
/// anchor, and a rotation is the one way past it — proved, not asserted.
///
/// ⓘ The `cid` stays the caller's statement, exactly as a bundle's is: a record cannot carry its own
/// hash, and *where it was fetched from* — the fact that makes it **that DID's** record at all — is a
/// fact about the fetch, which an engine with no network can carry but never establish. That is the
/// one oath the boundary still administers instead of checking, and the anchor is what bounds it to
/// **one** moment per DID instead of every epoch for ever.
///
/// ⚠⚠ **And nothing here is committed.** Whether the record answered the question this epoch asked is
/// the coverage rule's verdict, and it has not been reached yet — so what a walk arrives at is handed
/// back for the caller to credit or drop, never written where the next acceptance will read it.
fn verify_readings(
    resolved: &[EngineLocatedIdentity],
    created_at: u64,
    identities: &BTreeMap<String, IdentityAnchor>,
) -> Result<Evidence> {
    let mut readings = BTreeMap::new();
    let mut established: BTreeMap<String, Established> = BTreeMap::new();
    for located in resolved {
        // The links this record must attach to, oldest first. ⓘ Only the last carries an address:
        // the rest are a rotation's intermediate records, which are proved by their signatures.
        let mut walk: Vec<(&EngineIdentityRecord, Option<&str>)> =
            located.chain.iter().map(|r| (r, None)).collect();
        walk.push((&located.record, Some(located.cid.as_str())));
        let mut devices = Vec::new();
        let (mut anchor, first_contact) = match identities.get(&located.record.did) {
            Some(known) => (known.clone(), false),
            None => {
                // ⚠⚠ **First contact, named as its own case because it is one.** There is nothing
                // behind the oldest record handed in, so it is *adopted* rather than checked — and
                // the caller is told, because a client that cannot tell this moment from the others
                // is one that can never know when to ask for a Shadow Seal.
                let (oldest, cid) = walk.remove(0);
                let fp = verify_identity_record(oldest)?;
                devices.extend(devices_of(oldest)?);
                (IdentityAnchor::adopt(oldest, &fp, cid), true)
            }
        };
        for (next, cid) in walk {
            let fp = verify_identity_record(next)?;
            anchor.admit(next, &fp, cid)?;
            devices.extend(devices_of(next)?);
        }
        established.insert(
            located.record.did.clone(),
            Established {
                anchor,
                first_contact,
                devices,
            },
        );

        let packages = to_device_packages(&located.record.device_keys)?;
        let live = packages
            .iter()
            .filter(|p| p.is_live_at(created_at))
            .map(|p| p.key_id.clone())
            .collect();
        let signing = to_array::<32>(
            &located.record.signing_public,
            "identity signing public must be 32 bytes",
        )?;
        let reading = Reading {
            did: located.record.did.clone(),
            cid: located.cid.clone(),
            seq: located.record.identity_seq,
            live,
            signing,
        };
        if readings
            .insert(located.record.did.clone(), reading)
            .is_some()
        {
            return Err(EngineError::Invalid(
                "one member is answered for by two resolved identity records",
            ));
        }
    }
    Ok(Evidence {
        readings,
        established,
    })
}

/// Whether a key reproduces this epoch's published root commitment (manifest item 11).
///
/// One function for every path a root can arrive by — the device wrap and a gate candidate — because
/// two copies of the vouching rule are two rules.
///
/// ⓘ `founded_by` comes in separately because a bundle does not carry it and must not: the founder is
/// established by which repository the channel record was read from and by the genesis anchor this
/// engine holds, and a self-asserted `foundedBy` field would let an impostor copy a whole chain and
/// declare it theirs (D6).
fn commits_to(founded_by: &str, bundle: &EngineBundle, key: &[u8; EPOCH_KEY_LEN]) -> Result<bool> {
    let commitment = epoch_key_commitment(
        key,
        &EpochKeyCommitCtx {
            channel: ChannelIdentity::new(founded_by, &bundle.channel_id),
            epoch_number: bundle.epoch_number,
            previous_bundle_cid: bundle.previous_bundle_cid.as_deref(),
            member_set_hash: &bundle.member_set_hash,
        },
    )?;
    Ok(b64(&commitment) == bundle.epoch_key_commitment)
}

/// One channel's acceptance state as the boundary reports it.
fn head_of(channel: &EngineChannelIdentity, state: &ChannelState) -> EngineChannelHead {
    EngineChannelHead {
        channel: channel.clone(),
        epoch_id: state.head.bundle.epoch_id.clone(),
        epoch_number: state.head.bundle.epoch_number,
        cid: state.head.cid.clone(),
        seq_floor: seq_floor(&state.floor),
    }
}

/// Whether `next` is the chain's height after `previous`, and what it changed.
///
/// ⚡ **The other half of [`verify_epoch_bundle`], and neither is the other.** That one proves a
/// bundle is intact and self-consistent; a stranger can produce one of those for a channel they have
/// never been in, because an ECDH wrap is addressed to a *published* public key. This one says
/// whether the chain accepts it: the right height, a minter the previous signed set names, and roles
/// nobody restated on the way through.
///
/// ⚡⚡ **It verifies both bundles itself, and that is the point.** This reads two member sets, and a
/// member set nobody checked is a list its own author chose — so an earlier draft asked the caller to
/// verify first. A rule whose safety depends on four callers each remembering a second call is the
/// same divergence this function exists to end, one indirection further along. The cost is one extra
/// signature check per step of a sweep, which is nothing beside the fetch that produced the record.
///
/// ⚠ It is not an identity check. That the signing key belongs to `createdBy` is the identity
/// record's job and is out of band by design.
///
/// `creator_did` is the channel's creator, which a caller walking a chain already established with
/// [`verify_epoch_genesis`]. It is what `mayMint`/`mayAdmit: creator` are measured against.
pub fn verify_epoch_transition(
    previous: &EngineBundle,
    next: &EngineBundle,
    creator_did: &str,
) -> Result<EngineTransitionDelta> {
    verify_epoch_bundle(previous)?;
    verify_epoch_bundle(next)?;
    let before = entries_of(previous);
    let after = entries_of(next);
    let (before_policy, after_policy) = (to_policy(&previous.policy)?, to_policy(&next.policy)?);
    let delta = transition::verify_epoch_transition(
        &view(previous, &before, &before_policy),
        &view(next, &after, &after_policy),
        creator_did,
    )
    .map_err(refused)?;
    Ok(delta_of(delta))
}

/// Whether a channel's first epoch is one a chain may start from: minted by the channel's creator,
/// and naming them.
///
/// A channel's identifier is the rkey of a record in its creator's own repository, so who the creator
/// is cannot be moved by an index. That anchor is the whole of the genesis rule.
///
/// Verifies the bundle itself first, for the reason given on [`verify_epoch_transition`].
pub fn verify_epoch_genesis(first: &EngineBundle, creator_did: &str) -> Result<()> {
    verify_epoch_bundle(first)?;
    let entries = entries_of(first);
    let policy = to_policy(&first.policy)?;
    transition::verify_epoch_genesis(&view(first, &entries, &policy), creator_did).map_err(refused)
}

fn view<'a>(
    bundle: &'a EngineBundle,
    entries: &'a [MemberSetEntry],
    policy: &'a Policy,
) -> EpochView<'a> {
    EpochView {
        channel_id: &bundle.channel_id,
        epoch_id: &bundle.epoch_id,
        epoch_number: bundle.epoch_number,
        previous_epoch_id: bundle.previous_epoch_id.as_deref(),
        created_by: &bundle.created_by,
        created_at: bundle.created_at,
        member_set: entries,
        member_set_hash: &bundle.member_set_hash,
        previous_member_set_hash: bundle.previous_member_set_hash.as_deref(),
        policy,
    }
}

fn entries_of(bundle: &EngineBundle) -> Vec<MemberSetEntry> {
    bundle
        .member_set
        .iter()
        .map(|e| MemberSetEntry {
            did: e.did.clone(),
            role: role_of(e.is_operator),
        })
        .collect()
}

fn delta_of(delta: TransitionDelta) -> EngineTransitionDelta {
    EngineTransitionDelta {
        added: delta.added,
        removed: delta.removed,
    }
}

/// A refusal as an engine error.
///
/// ⓘ The DID inside a refusal is dropped here on purpose: [`EngineError`] carries `&'static str` by
/// design, so nothing it returns can be a channel for data. The message names *what* was wrong, and a
/// caller that needs *who* has both member sets in hand already.
fn refused(refusal: Refusal) -> EngineError {
    EngineError::Invalid(match refusal {
        Refusal::NotThisChannel => "the two epochs are not about the same channel",
        Refusal::NotTheNextNumber { .. } => "it is not the next epoch number",
        Refusal::DoesNotFollowThePredecessor => "it does not name the epoch before it",
        Refusal::MinterNotNamed => "it was minted by somebody the previous epoch did not name",
        Refusal::GenesisNotByTheCreator => {
            "the first epoch was not minted by the channel's creator"
        }
        Refusal::CreatorNotInGenesis => "the first epoch does not name its own creator",
        Refusal::MintedBeforeItsPredecessor { .. } => "it is dated before the epoch it follows",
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
        _ => "the epoch was refused",
    })
}

/// A device refusal as an engine error. The key id is dropped for the same reason a DID is above.
fn device_refused(refusal: device::DeviceRefusal) -> EngineError {
    use device::DeviceRefusal as D;
    EngineError::Invalid(match refusal {
        D::NotSignedByTheIdentity(_) => "a device key is not signed by this identity",
        D::KeyIdIsNotItsContents { .. } => "a device key does not match its own id",
        D::WrongSubject(_) => "a device key belongs to a different account",
        D::ImpossibleWindow(_) => "a device key expires no later than it begins",
        D::LifetimeTooLong { .. } => "a device key claims a longer life than the protocol allows",
        D::BackdatedWindow(_) => "a device key is valid from before it was made",
        D::MalformedPublicKey(_) => "a device key carries a public key nobody can wrap to",
        D::TooManyDeviceKeys { .. } => {
            "this identity lists more device keys than the protocol allows"
        }
        D::DuplicateKeyId(_) => "a device key is listed twice",
        D::RevokedBeforeIssued(_) => "a device key was revoked before it was made",
        _ => "a device key was refused",
    })
}

/// Rebuild the protocol-layer packages from the record's own device list.
fn to_device_packages(keys: &[EngineDeviceKey]) -> Result<Vec<DeviceKeyPackage>> {
    keys.iter()
        .map(|d| {
            Ok(DeviceKeyPackage {
                key_id: d.key_id.clone(),
                did: d.did.clone(),
                device_id: d.device_id.clone(),
                ecdh_public: to_array::<65>(&d.ecdh_public, "device ecdh public must be 65 bytes")?,
                mlkem_public: d.mlkem_public.clone(),
                signing_public: to_array::<32>(
                    &d.signing_public,
                    "device signing public must be 32 bytes",
                )?,
                not_before: d.not_before,
                not_after: d.not_after,
                created_at: d.created_at,
                revoked_at: d.revoked_at,
                signature: to_array::<64>(&d.signature, "device signature must be 64 bytes")?,
            })
        })
        .collect()
}

fn to_engine_device_key(pkg: &DeviceKeyPackage) -> EngineDeviceKey {
    EngineDeviceKey {
        key_id: pkg.key_id.clone(),
        did: pkg.did.clone(),
        device_id: pkg.device_id.clone(),
        ecdh_public: pkg.ecdh_public.to_vec(),
        mlkem_public: pkg.mlkem_public.clone(),
        signing_public: pkg.signing_public.to_vec(),
        not_before: pkg.not_before,
        not_after: pkg.not_after,
        created_at: pkg.created_at,
        revoked_at: pkg.revoked_at,
        signature: pkg.signature.to_vec(),
    }
}

fn role_of(is_operator: bool) -> Role {
    if is_operator {
        Role::Operator
    } else {
        Role::Member
    }
}

fn member_set_entry(e: MemberSetEntry) -> EngineMemberSetEntry {
    EngineMemberSetEntry {
        did: e.did,
        is_operator: matches!(e.role, Role::Operator),
    }
}

fn device_wrap(member_did: String, key_id: String, w: WrappedEpochKey) -> EngineWrappedKey {
    EngineWrappedKey {
        member_did,
        key_id,
        ephemeral_public: w.ephemeral_public.to_vec(),
        iv: w.iv.to_vec(),
        encrypted_key: w.encrypted_key,
        kem_ciphertext: w.kem_ciphertext,
    }
}

/// The two digests a protocol-5 bundle signs, computed from the boundary types.
///
/// ⓘ One function, used by the minter and by the verifier. Two copies of a canonicalisation are two
/// canonicalisations, and the second one is discovered by a signature that stops checking out.
fn digests(
    wraps: &[EngineWrappedKey],
    snapshot: &[EngineDeviceSnapshot],
    not_wrapped: &[EngineNotWrapped],
) -> Result<(String, String)> {
    let recipients: Vec<DeviceRecipient> = wraps
        .iter()
        .map(|w| DeviceRecipient {
            did: &w.member_did,
            key_id: &w.key_id,
        })
        .collect();
    let converted: Vec<WrappedEpochKey> = wraps
        .iter()
        .cloned()
        .map(to_wrapped_epoch_key)
        .collect::<Result<_>>()?;
    let entries: Vec<DeviceWrapDigestEntry> = recipients
        .iter()
        .zip(&converted)
        .map(|(recipient, wrapped)| DeviceWrapDigestEntry { recipient, wrapped })
        .collect();
    let wraps_digest = wire::device_wraps_digest(&entries);

    let key_ids: Vec<Vec<&str>> = snapshot
        .iter()
        .map(|s| s.key_ids.iter().map(String::as_str).collect())
        .collect();
    let snapshots: Vec<DeviceSnapshot> = snapshot
        .iter()
        .zip(&key_ids)
        .map(|(s, ids)| DeviceSnapshot {
            did: &s.did,
            identity_cid: &s.identity_cid,
            identity_seq: s.identity_seq,
            key_ids: ids,
        })
        .collect();
    let missed: Vec<NotWrapped> = not_wrapped
        .iter()
        .map(|n| NotWrapped {
            did: &n.did,
            identity_cid: &n.identity_cid,
            identity_seq: n.identity_seq,
        })
        .collect();
    Ok((
        wraps_digest,
        wire::device_claims_digest(&snapshots, &missed),
    ))
}

/// Read the boundary policy into the protocol's own type.
///
/// ⚠ Every token is refused rather than defaulted. A policy field that fell back to a value when it
/// could not be read would be the *"no field ⇒ no check"* failure with an extra step: the epoch would
/// verify under rules nobody wrote.
fn to_policy(p: &EnginePolicy) -> Result<Policy> {
    Ok(Policy {
        rules_version: p.rules_version,
        join: match p.join.as_str() {
            "open" => Join::Open,
            "invite" => Join::Invite,
            "gated" => Join::Gated,
            "closed" => Join::Closed,
            _ => return Err(EngineError::Invalid("unknown join policy")),
        },
        gate: match &p.gate {
            None => None,
            // ⚡ The pairing is checked here because the protocol type cannot express a wrong one: an
            // epoch-code gate has no public key and a question gate is nothing without one.
            Some(g) => Some(match (g.kind.as_str(), g.public_key.as_deref()) {
                ("epoch-code", None) => Gate::EpochCode,
                ("question", Some(key)) => Gate::Question {
                    public_key: key.to_string(),
                },
                _ => return Err(EngineError::Invalid("unknown or malformed gate")),
            }),
        },
        may_mint: to_authority(&p.may_mint)?,
        may_admit: to_authority(&p.may_admit)?,
        may_change_policy: to_authority(&p.may_change_policy)?,
        self_admit: p.self_admit,
    })
}

/// A protocol-5 bundle above genesis names the predecessor it was built on, both ways.
///
/// ⚡⚡ **`Option` is genesis's, not a writer's.** Both fields exist as options because height 1 has no
/// predecessor and no encoding can supply a statement nobody made — the same rule the epoch-key
/// commitment applies to `previousBundleCid`. What they must never be is *optional to state*: an
/// optional field is a check a writer can decline, and the rule checks a claim rather than deciding
/// whether the claim was worth making.
///
/// ⓘ The two are not duplicates of each other. The member-set hash is what a verifier can check
/// offline against a predecessor already in hand; the CID is what pins *which* of two rivals at that
/// height — and the engine can only carry it, because computing a record's address is the host's.
fn names_its_predecessor(
    epoch_number: u64,
    previous_member_set_hash: Option<&str>,
    previous_bundle_cid: Option<&str>,
) -> Result<()> {
    let genesis = epoch_number == 1;
    let named = previous_member_set_hash.is_some() && previous_bundle_cid.is_some();
    let silent = previous_member_set_hash.is_none() && previous_bundle_cid.is_none();
    match (genesis, named, silent) {
        (true, _, true) => Ok(()),
        (true, _, _) => Err(EngineError::Invalid(
            "the genesis epoch names a predecessor",
        )),
        (false, true, _) => Ok(()),
        (false, _, _) => Err(EngineError::Invalid(
            "an epoch above genesis must name the epoch it was built on",
        )),
    }
}

fn to_authority(token: &str) -> Result<Authority> {
    match token {
        "any-member" => Ok(Authority::AnyMember),
        "operators" => Ok(Authority::Operators),
        "creator" => Ok(Authority::Creator),
        _ => Err(EngineError::Invalid("unknown authority")),
    }
}

/// The rules a new channel is created with, so a caller does not have to spell out seven fields to say
/// *the ordinary thing*. ⓘ `mayChangePolicy: creator` is D42.3's default, and the one value here that
/// is a decision rather than a convenience.
pub fn default_policy() -> EnginePolicy {
    EnginePolicy {
        rules_version: wisy_protocol::policy::RULES_VERSION_FLOOR,
        join: Join::Open.as_wire().to_string(),
        gate: None,
        may_mint: Authority::AnyMember.as_wire().to_string(),
        may_admit: Authority::AnyMember.as_wire().to_string(),
        may_change_policy: Authority::Creator.as_wire().to_string(),
        self_admit: false,
    }
}

/// A coverage refusal as an engine error. The DID and key id are dropped for the reason [`refused`]
/// gives: [`EngineError`] carries `&'static str` so nothing it returns can be a channel for data.
fn coverage_refused(refusal: CoverageRefusal) -> EngineError {
    use CoverageRefusal as C;
    EngineError::Invalid(match refusal {
        C::RecipientDeviceNotNamed { .. } => {
            "a key is wrapped for a device this epoch does not list"
        }
        C::DeviceNotWrappedFor { .. } => "a device this epoch lists as live has no wrapped key",
        C::DuplicateDeviceRecipient { .. } => "a device key is wrapped for more than once",
        C::ContradictoryDeviceClaim { .. } => "a member is claimed about twice",
        C::ClaimAboutANonMember { .. } => "the epoch claims something about a non-member",
        C::IncompleteDeviceCoverage { .. } => {
            "a member of the epoch is claimed about in neither list"
        }
        C::RevokedDeviceWrapped { .. } => "a key is wrapped for a device that was not live",
        C::UnjustifiedNotWrapped { .. } => {
            "a member was called unaddressable while their record had a live key"
        }
        C::SequenceIsNotTheRecords { .. } => {
            "a cited identity sequence is not the one that record carries"
        }
        C::StaleIdentitySnapshot { .. } => {
            "it cites an identity record older than one the chain already cited"
        }
        C::MinterKeyIsNotTheirs { .. } => {
            "the bundle's signing key is not the one its minter publishes"
        }
        _ => "the epoch's device coverage was refused",
    })
}

fn to_wrapped_epoch_key(w: EngineWrappedKey) -> Result<WrappedEpochKey> {
    Ok(WrappedEpochKey {
        ephemeral_public: to_array::<65>(
            &w.ephemeral_public,
            "ephemeral public key must be 65 bytes",
        )?,
        iv: to_array::<NONCE_LEN>(&w.iv, "wrapped-key iv must be 12 bytes")?,
        encrypted_key: w.encrypted_key,
        kem_ciphertext: w.kem_ciphertext,
    })
}

fn to_epoch_ref(r: &EngineEpochRef) -> EpochRef {
    EpochRef {
        founded_by: r.channel.founded_by.clone(),
        channel_id: r.channel.channel_id.clone(),
        epoch_id: r.epoch_id.clone(),
        epoch_number: r.epoch_number,
        previous_epoch_id: r.previous_epoch_id.clone(),
    }
}

fn from_epoch_ref(r: EpochRef) -> EngineEpochRef {
    EngineEpochRef {
        channel: EngineChannelIdentity {
            founded_by: r.founded_by,
            channel_id: r.channel_id,
        },
        epoch_id: r.epoch_id,
        epoch_number: r.epoch_number,
        previous_epoch_id: r.previous_epoch_id,
    }
}

fn to_array<const N: usize>(bytes: &[u8], err: &'static str) -> Result<[u8; N]> {
    bytes.try_into().map_err(|_| EngineError::Invalid(err))
}

fn to_engine_fp(fp: Fingerprints) -> EngineFingerprints {
    EngineFingerprints {
        ecdh: fp.ecdh,
        signing: fp.signing,
        identity: fp.identity,
    }
}

fn from_engine_fp(fp: &EngineFingerprints) -> Fingerprints {
    Fingerprints {
        ecdh: fp.ecdh.clone(),
        signing: fp.signing.clone(),
        identity: fp.identity.clone(),
    }
}

fn to_engine_env(env: admission::PassphraseEnvelope) -> EnginePassphraseEnvelope {
    EnginePassphraseEnvelope {
        salt: env.salt,
        iv: env.iv,
        ciphertext: env.ciphertext,
    }
}

fn from_engine_env(env: &EnginePassphraseEnvelope) -> admission::PassphraseEnvelope {
    admission::PassphraseEnvelope {
        salt: env.salt.clone(),
        iv: env.iv.clone(),
        ciphertext: env.ciphertext.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::EngineMember;
    use wisy_crypto::sign::Ed25519KeyPair;
    use zeroize::Zeroize;

    fn identity_seed(seed: u8) -> [u8; 32] {
        let mut s = [0u8; 32];
        for (i, b) in s.iter_mut().enumerate() {
            *b = (i as u8).wrapping_add(seed);
        }
        s
    }

    fn engine(did: &str, seed: u8) -> Engine {
        Engine::from_identity_seed(did, &identity_seed(seed)).unwrap()
    }

    fn devices(identity_seq: u64, keys: Vec<EngineDeviceKey>) -> EngineDeviceList {
        EngineDeviceList { identity_seq, keys }
    }

    const NOW: u64 = 1_721_800_000_000;
    const RKEY: &str = "3kbundlerkeyone";

    /// The channel these tests are about: Alice's, at rkey `chan`.
    fn chan() -> EngineChannelIdentity {
        founded("did:plc:alice", "chan")
    }

    fn founded(founder: &str, id: &str) -> EngineChannelIdentity {
        EngineChannelIdentity {
            founded_by: founder.into(),
            channel_id: id.into(),
        }
    }

    /// A member with one live device key, as a minter would have read them.
    ///
    /// ⓘ `&mut` because minting installs: the engine that owns the key is the engine that can open a
    /// wrap addressed to it, and a test that had to hand the seed back would be testing the host.
    fn member_of(e: &mut Engine, operator: bool) -> EngineMember {
        let mint = e.mint_device_key("dev", NOW).unwrap();
        EngineMember {
            did: e.did().to_string(),
            is_operator: operator,
            identity_cid: format!("bafy-{}", e.did()),
            identity_seq: 1,
            device_keys: vec![mint.key.clone()],
        }
    }

    fn provision(alice: &mut Engine, members: Vec<EngineMember>) -> EngineBundle {
        provision_at(alice, 1, None, members)
    }

    /// ⓘ The predecessor is passed whole rather than as a number, because protocol 5 binds *which* of
    /// two rivals at that height this epoch was built on — a test that could only name the height
    /// would be one that cannot express the contested case at all.
    fn provision_at(
        minter: &mut Engine,
        number: u64,
        previous: Option<&EngineBundle>,
        members: Vec<EngineMember>,
    ) -> EngineBundle {
        provision_naming(
            minter,
            chan(),
            number,
            previous,
            previous.map(|p| format!("bafy-{}", p.epoch_id)),
            members,
        )
    }

    /// The general form: the channel named outright and the predecessor's CID stated separately, so a
    /// test can mint in somebody else's channel, or an epoch built on the *rival* record of the same
    /// height.
    fn provision_naming(
        minter: &mut Engine,
        channel: EngineChannelIdentity,
        number: u64,
        previous: Option<&EngineBundle>,
        previous_cid: Option<String>,
        members: Vec<EngineMember>,
    ) -> EngineBundle {
        minter
            .provision_epoch(EngineProvisionParams {
                channel,
                epoch_id: format!("chan_epoch_{number}"),
                bundle_rkey: format!("3kbundle{number}"),
                epoch_number: number,
                previous_epoch_id: previous.map(|p| p.epoch_id.clone()),
                previous_member_set_hash: previous.map(|p| p.member_set_hash.clone()),
                previous_bundle_cid: previous_cid,
                created_at: NOW,
                policy: default_policy(),
                members,
            })
            .unwrap()
    }

    /// A bundle as a reader holds it: the record's own address and content address.
    ///
    /// ⓘ The CID follows `provision_at`'s convention, so the epoch after it names the same string a
    /// reader would have fetched it at. That agreement *is* the predecessor rule.
    fn located(bundle: &EngineBundle) -> EngineLocatedBundle {
        EngineLocatedBundle {
            bundle: bundle.clone(),
            rkey: format!("3kbundle{}", bundle.epoch_number),
            cid: format!("bafy-{}", bundle.epoch_id),
        }
    }

    /// This member's identity record as a reader would have fetched it: signed by the member's own
    /// engine, listing the same device keys the minter read, at the CID the snapshot cites.
    ///
    /// ⓘ The record replaces what used to be a five-field summary — the engine now derives the
    /// signing key, the sequence and the live key ids from the record itself, so a test (like a
    /// caller) can no longer just assert them.
    fn reading_of(e: &Engine, m: &EngineMember) -> EngineLocatedIdentity {
        EngineLocatedIdentity {
            record: e.sign_identity_record(
                "2026-07-25T00:00:00.000Z",
                None,
                EngineDeviceList {
                    identity_seq: m.identity_seq,
                    keys: m.device_keys.clone(),
                },
            ),
            cid: m.identity_cid.clone(),
            chain: Vec::new(),
        }
    }

    fn accept(
        reader: &mut Engine,
        next: &EngineBundle,
        resolved: Vec<EngineLocatedIdentity>,
    ) -> Result<EngineAcceptedEpoch> {
        reader.accept_epoch(EngineAcceptParams {
            next: located(next),
            founded_by: "did:plc:alice".into(),
            resolved,
        })
    }

    /// The key id one member sends from, read off the epoch's own device snapshot.
    ///
    /// ⚠⚠ **A key id is a hash of the published package, never the human string the device was minted
    /// under** — so a test naming its own `"devA"` was naming a device no epoch ever listed. Rule 0 is
    /// what turned that from harmless into a refusal: a sender is admissible on the key ids the branch
    /// says are live for them, and on no others.
    fn device_of(bundle: &EngineBundle, did: &str) -> String {
        bundle
            .device_snapshot
            .iter()
            .find(|s| s.did == did)
            .expect("a member of this epoch")
            .key_ids[0]
            .clone()
    }

    /// A rewritten message, re-signed by the device it names.
    ///
    /// ⚠⚠ **Not a shortcut past the rule — it *is* the attack the rule leaves standing.** Since Q24 a
    /// message can only be rewritten by somebody able to sign as the device it names, which is that
    /// device. So every test using this is about a member attacking their own channel; everybody else
    /// is refused before a single derivation runs, and the tests that assert *that* do not use it.
    fn re_signed(sender: &Engine, mut msg: EngineSealedMessage) -> EngineSealedMessage {
        let device = sender
            .device_keys
            .get(&msg.sender_key_id)
            .expect("a device this engine holds");
        msg.signature =
            message::sign_message(device, &signed_view(&msg, PROTOCOL_VERSION)).to_vec();
        msg
    }

    /// Put a minter in a position to send: accept the record their own epoch was published at.
    ///
    /// ⚡ **Not ceremony — the branch a message is sealed on is that record's address**, and an
    /// address is assigned by the repository that stored it. A minter able to seal beforehand would
    /// be sealing under a name they chose, which is the one input D57 refuses.
    fn sending(minter: &mut Engine, bundle: &EngineBundle, readings: &[EngineLocatedIdentity]) {
        accept(minter, bundle, readings.to_vec()).unwrap();
    }

    /// The ordinary two-member genesis, with everything a reader would have resolved about it.
    fn genesis() -> (Engine, Engine, EngineBundle, Vec<EngineLocatedIdentity>) {
        let mut alice = engine("did:plc:alice", 1);
        let mut bob = engine("did:plc:bob", 2);
        let (am, bm) = (member_of(&mut alice, true), member_of(&mut bob, false));
        let readings = vec![reading_of(&alice, &am), reading_of(&bob, &bm)];
        let bundle = provision(&mut alice, vec![am, bm]);
        (alice, bob, bundle, readings)
    }

    #[test]
    fn full_provision_unwrap_and_message_roundtrip() {
        let (mut alice, mut bob, bundle, readings) = genesis();

        // The bundle is signed by Alice and verifies.
        assert_eq!(bundle.signing_public_key, alice.signing_public());
        assert_eq!(bundle.device_wraps.len(), 2);
        assert!(bundle.not_wrapped.is_empty());
        assert_eq!(bundle.protocol_version, PROTOCOL_VERSION);
        verify_epoch_bundle(&bundle).unwrap();

        // Bob accepts the epoch, which is the only thing that can have opened it — and his engine now
        // holds the chain's head, so the next height needs no account of this one.
        let accepted = accept(&mut bob, &bundle, readings.clone()).unwrap();
        assert!(accepted.held);
        assert_eq!(accepted.epoch_id, "chan_epoch_1");
        assert!(accepted.unverified.is_empty());
        assert_eq!(accepted.seq_floor.len(), 2);
        assert!(bob.holds_epoch(&chan(), "chan_epoch_1"));
        assert!(alice.holds_epoch(&chan(), "chan_epoch_1"));
        let head = bob.channel_head(&chan()).unwrap();
        assert_eq!(head.epoch_number, 1);
        assert_eq!(head.cid, "bafy-chan_epoch_1");
        assert_eq!(head.channel, chan());

        // ⚡ Alice accepts her own published record before she can send into it. The branch a message
        // is sealed on is that record's address, and an address is assigned by the repository that
        // stored it — so a minter sealing beforehand would be sealing under a name they chose (D57).
        let dev = device_of(&bundle, "did:plc:alice");
        assert_eq!(
            alice
                .seal_message(&chan(), "chan_epoch_1", &dev, b"too early")
                .unwrap_err(),
            EngineError::Invalid(
                "this epoch has not been accepted at a record yet, so there is no branch to send on"
            )
        );
        accept(&mut alice, &bundle, readings).unwrap();

        // Alice sends, Bob reads. Neither states a position: the counter is the engine's.
        let msg = alice
            .seal_message(&chan(), "chan_epoch_1", &dev, b"hello bob")
            .unwrap();
        assert_eq!(msg.pos, 0);
        assert_eq!(bob.open_message(&chan(), &msg).unwrap(), b"hello bob");
        assert_eq!(
            alice
                .seal_message(&chan(), "chan_epoch_1", &dev, b"and again")
                .unwrap()
                .pos,
            1
        );

        // Both derive the same members-only channel tag.
        assert_eq!(
            alice.channel_tag(&chan(), "chan_epoch_1").unwrap(),
            bob.channel_tag(&chan(), "chan_epoch_1").unwrap()
        );
    }

    #[test]
    fn a_non_member_accepts_the_epoch_and_holds_nothing() {
        // ⚡ Mallory holds device keys of her own — she simply is not addressed, and that is an ordinary
        // outcome rather than a fault: a reader walking a chain for a channel it is not in accepts
        // every epoch of it and holds none of them.
        let (_alice, _bob, bundle, readings) = genesis();
        let mut mallory = engine("did:plc:mallory", 9);
        mallory.mint_device_key("hers", NOW).unwrap();

        let accepted = accept(&mut mallory, &bundle, readings).unwrap();
        assert!(!accepted.held);
        assert!(!mallory.holds_epoch(&chan(), "chan_epoch_1"));
    }

    #[test]
    fn a_wrap_read_from_the_wrong_record_does_not_open() {
        // ⚠ The rkey is not in the bundle — a record cannot state its own address — so it comes from
        // the reader that fetched it, and a wrong one fails closed.
        let (_alice, mut bob, bundle, readings) = genesis();

        assert_eq!(
            bob.accept_epoch(EngineAcceptParams {
                next: EngineLocatedBundle {
                    rkey: "3ksomeotherrkey".into(),
                    ..located(&bundle)
                },
                founded_by: "did:plc:alice".into(),
                resolved: readings.clone(),
            })
            .err(),
            Some(EngineError::Crypto("decryption failed"))
        );
        // ⓘ And a refused acceptance advanced nothing: no key, no state, and the honest retry works.
        assert!(!bob.holds_epoch(&chan(), "chan_epoch_1"));
        assert!(bob.channel_head(&chan()).is_none());
        assert!(accept(&mut bob, &bundle, readings).unwrap().held);
    }

    #[test]
    fn a_root_that_does_not_commit_to_this_epoch_is_refused_after_it_decrypts() {
        // ⚡⚡ What manifest item 11 buys on the ordinary path: the wrap opens — it really is a wrap for
        // Bob's device, minted by Alice, at this rkey — and the epoch it belongs to is still checked.
        // The bundle's stated predecessor is edited after signing, so the root no longer commits.
        //
        // ⓘ Asked of the opening step directly, because the commitment is the *last* thing acceptance
        // checks and every rule before it would refuse this bundle first. That ordering is right — the
        // cheap checks come first — and it is exactly why this one needs its own test.
        let (_alice, bob, mut bundle, _readings) = genesis();
        bundle.previous_bundle_cid = Some("bafy-a-different-predecessor".into());

        assert_eq!(
            bob.open_epoch("did:plc:alice", &bundle, "3kbundle1").err(),
            Some(EngineError::Invalid(
                "the unwrapped root does not commit to this epoch"
            ))
        );
    }

    #[test]
    fn a_second_and_different_root_never_replaces_one_already_held() {
        // ⚡⚡ The overwrite this closes. Mallory wraps a root of her own choosing to Bob's *published*
        // device key — she can, it is public — and hands him a bundle naming the epoch he already
        // holds. Every route into the engine goes through one hold, and the channel and the epoch are
        // the only things the two roots have to agree on.
        let (_alice, mut bob, real, readings) = genesis();
        assert!(accept(&mut bob, &real, readings).unwrap().held);

        assert_eq!(
            bob.hold(&chan(), "chan_epoch_1", generate_epoch_key().unwrap(), None)
                .err(),
            Some(EngineError::Invalid(
                "a different key is already held for this epoch"
            ))
        );
        // ⓘ And re-holding what is already held is a no-op, so re-walking a chain is not a fault.
        let same = bob
            .open_epoch("did:plc:alice", &real, "3kbundle1")
            .unwrap()
            .unwrap();
        bob.hold(&chan(), "chan_epoch_1", same, None).unwrap();
        assert!(bob.holds_epoch(&chan(), "chan_epoch_1"));
    }

    #[test]
    fn an_epoch_signed_by_a_key_that_is_not_the_minters_is_refused() {
        // ⚡⚡ The join nothing else makes. The chain rule proves `createdBy` is somebody it names, and
        // the signature proves *whoever holds this key* wrote the bytes — and until the two meet, an
        // ex-member with any valid signing key mints epochs in Alice's name and every other check here
        // passes. Resealed with a stranger's key: the bundle is intact, the genesis rule is satisfied,
        // and the only thing wrong is who actually signed it.
        let (_alice, mut bob, bundle, readings) = genesis();
        let forged = reseal(bundle);
        verify_epoch_bundle(&forged).unwrap();
        verify_epoch_genesis(&forged, "did:plc:alice").unwrap();

        assert_eq!(
            accept(&mut bob, &forged, readings).err(),
            Some(EngineError::Invalid(
                "the bundle's signing key is not the one its minter publishes"
            ))
        );
        assert!(!bob.holds_epoch(&chan(), "chan_epoch_1"));
    }

    #[test]
    fn an_epoch_whose_minter_was_not_resolved_is_not_accepted() {
        // ⚠ Not an *unverified* member like any other: who signed the epoch is the question every rule
        // above is measured against, so a reader that could not establish it has no verdict to record.
        let (_alice, mut bob, bundle, readings) = genesis();
        let without_the_minter: Vec<_> = readings
            .into_iter()
            .filter(|r| r.record.did != "did:plc:alice")
            .collect();

        assert_eq!(
            accept(&mut bob, &bundle, without_the_minter).err(),
            Some(EngineError::Invalid(
                "the minter's identity record was not resolved, so who signed this epoch is unestablished"
            ))
        );
    }

    #[test]
    fn an_epoch_built_on_a_rival_at_the_same_height_is_refused() {
        // ⚡⚡ The contested height, closed by state. Alice mints an epoch 2 built on the *rival*
        // record of the genesis Bob accepted: same bundle bytes, same member-set hash, so every field
        // the two records can state about themselves agrees — only the address each was read at
        // differs, and Bob's engine remembers which one it accepted.
        let mut alice = engine("did:plc:alice", 1);
        let mut bob = engine("did:plc:bob", 2);
        let (am, bm) = (member_of(&mut alice, true), member_of(&mut bob, false));
        let readings = vec![reading_of(&alice, &am), reading_of(&bob, &bm)];
        let first = provision(&mut alice, vec![am.clone(), bm.clone()]);
        assert!(accept(&mut bob, &first, readings.clone()).unwrap().held);

        let on_the_rival = provision_naming(
            &mut alice,
            chan(),
            2,
            Some(&first),
            Some("bafy-the-other-one".into()),
            vec![am.clone(), bm.clone()],
        );
        assert_eq!(
            accept(&mut bob, &on_the_rival, readings.clone()).err(),
            Some(EngineError::Invalid(
                "it does not name the record its predecessor was read at"
            ))
        );

        // And on the record the chain really continues from, the next height is accepted. ⓘ The
        // forget in between is the one-key rule reaching the minter herself: an engine that just
        // minted one epoch 2 refuses to hold a second, different root under the same name.
        alice.forget_epoch(&chan(), "chan_epoch_2");
        let second = provision_at(&mut alice, 2, Some(&first), vec![am, bm]);
        assert!(accept(&mut bob, &second, readings).unwrap().held);
    }

    #[test]
    fn a_rival_of_an_accepted_height_is_refused_and_the_head_stands() {
        // ⚡⚡ The other face of the contested height: the rival is offered not as a predecessor but as
        // the epoch itself. The engine accepted one record at this height; re-presenting that record
        // answers with what acceptance answered, and presenting the other one is refused — a decision
        // taken is not retaken because somebody re-asks.
        let (_alice, mut bob, bundle, readings) = genesis();
        let accepted = accept(&mut bob, &bundle, readings.clone()).unwrap();

        let again = accept(&mut bob, &bundle, readings.clone()).unwrap();
        assert_eq!(again, accepted);

        assert_eq!(
            bob.accept_epoch(EngineAcceptParams {
                next: EngineLocatedBundle {
                    cid: "bafy-the-other-one".into(),
                    ..located(&bundle)
                },
                founded_by: "did:plc:alice".into(),
                resolved: readings,
            })
            .err(),
            Some(EngineError::Invalid(
                "this height is already accepted, and this is not the record it was accepted at"
            ))
        );
        assert_eq!(bob.channel_head(&chan()).unwrap().cid, "bafy-chan_epoch_1");
    }

    /// A rival: the same height on the same predecessor, under an epoch id of its own — which is the
    /// only thing that makes it a second record rather than the same one twice.
    fn provision_rival(
        minter: &mut Engine,
        epoch_id: &str,
        number: u64,
        previous: &EngineBundle,
        previous_cid: &str,
        members: Vec<EngineMember>,
    ) -> EngineBundle {
        minter
            .provision_epoch(EngineProvisionParams {
                channel: chan(),
                epoch_id: epoch_id.into(),
                bundle_rkey: format!("3kbundle{number}"),
                epoch_number: number,
                previous_epoch_id: Some(previous.epoch_id.clone()),
                previous_member_set_hash: Some(previous.member_set_hash.clone()),
                previous_bundle_cid: Some(previous_cid.into()),
                created_at: NOW,
                policy: default_policy(),
                members,
            })
            .unwrap()
    }

    #[test]
    fn two_readers_served_different_rivals_first_split_the_channel_for_ever() {
        // ⚠⚠ **This test asserts a fault, not a guarantee, and nothing here fixes it.** It is written
        // so the fault is a thing the suite states rather than a paragraph somebody has to believe;
        // when the canonicalization question is answered it is this test that inverts.
        //
        // ⚡⚡ **`first-seen` is a rule about the reader, not about the chain.** Two members may both
        // mint the height after a head they both accepted — `mayMint: anyMember` says so — and the two
        // records agree on every field either can state: same height, same predecessor CID, same
        // member set. What settles which one continues the chain is which one reached *this engine*
        // first, so two honest readers can settle it differently.
        //
        // ⚠ And the split is **permanent**, which is the part a `first-seen` rule hides: the successor
        // must name the CID its predecessor was read at, so from here every epoch either reader accepts
        // is unacceptable to the other. One channel becomes two, under one name, with no rejoin.
        let mut alice = engine("did:plc:alice", 1);
        let mut bob = engine("did:plc:bob", 2);
        let (am, bm) = (member_of(&mut alice, true), member_of(&mut bob, false));
        let readings = vec![reading_of(&alice, &am), reading_of(&bob, &bm)];
        let members = vec![am, bm];
        let first = provision(&mut alice, members.clone());
        let head = "bafy-chan_epoch_1";
        accept(&mut alice, &first, readings.clone()).unwrap();
        accept(&mut bob, &first, readings.clone()).unwrap();

        // Two epochs 2, both honest, both built on the head both readers hold.
        let a2 = provision_rival(
            &mut alice,
            "chan_epoch_2a",
            2,
            &first,
            head,
            members.clone(),
        );
        let b2 = provision_rival(&mut bob, "chan_epoch_2b", 2, &first, head, members.clone());
        // ⓘ Nothing inside the records tells them apart: every field the chain rule reads agrees.
        assert_eq!(a2.epoch_number, b2.epoch_number);
        assert_eq!(a2.previous_bundle_cid, b2.previous_bundle_cid);
        assert_eq!(a2.member_set_hash, b2.member_set_hash);

        // Each reader is served one of them first, and each is right to take it.
        assert!(accept(&mut alice, &a2, readings.clone()).unwrap().held);
        assert!(accept(&mut bob, &b2, readings.clone()).unwrap().held);

        // The other one now arrives, and is refused as a rival of a settled height — on both sides.
        let settled = Some(EngineError::Invalid(
            "this height is already accepted, and this is not the record it was accepted at",
        ));
        assert_eq!(accept(&mut alice, &b2, readings.clone()).err(), settled);
        assert_eq!(accept(&mut bob, &a2, readings.clone()).err(), settled);

        // ⚠⚠ And it does not end at the contested height. Each reader continues its own branch, and
        // each refuses the other's continuation for ever — for naming a predecessor it never read.
        let a3 = provision_rival(
            &mut alice,
            "chan_epoch_3a",
            3,
            &a2,
            "bafy-chan_epoch_2a",
            members.clone(),
        );
        let b3 = provision_rival(
            &mut bob,
            "chan_epoch_3b",
            3,
            &b2,
            "bafy-chan_epoch_2b",
            members,
        );

        // ⓘ Offered at a height neither reader has yet reached — so this is not the contested-height
        // rule speaking. It is **ancestry**: a height nobody is arguing about is unreachable because
        // of a record read one step earlier.
        let unreachable = Some(EngineError::Invalid(
            "it does not name the record its predecessor was read at",
        ));
        assert_eq!(accept(&mut alice, &b3, readings.clone()).err(), unreachable);
        assert_eq!(accept(&mut bob, &a3, readings.clone()).err(), unreachable);

        assert!(accept(&mut alice, &a3, readings.clone()).unwrap().held);
        assert!(accept(&mut bob, &b3, readings).unwrap().held);

        // Two heads, two histories, one channel identity — and no message either sends is readable by
        // the other, because they no longer hold an epoch in common.
        assert_eq!(
            alice.channel_head(&chan()).unwrap().cid,
            "bafy-chan_epoch_3a"
        );
        assert_eq!(bob.channel_head(&chan()).unwrap().cid, "bafy-chan_epoch_3b");
        assert!(!alice.holds_epoch(&chan(), "chan_epoch_3b"));
        assert!(!bob.holds_epoch(&chan(), "chan_epoch_3a"));
    }

    #[test]
    fn the_chain_position_is_the_engines_state_and_not_the_callers_account() {
        // ⚠⚠ What the stateless shape left to the caller. `previous` was an argument, so a self-made
        // "epoch 1" could stand in for the genesis a chain really started from; now the predecessor
        // is the head this engine accepted, and an epoch with no chain under it has nowhere to stand.
        let mut alice = engine("did:plc:alice", 1);
        let mut bob = engine("did:plc:bob", 2);
        let (am, bm) = (member_of(&mut alice, true), member_of(&mut bob, false));
        let readings = vec![reading_of(&alice, &am), reading_of(&bob, &bm)];
        let first = provision(&mut alice, vec![am.clone(), bm.clone()]);
        let second = provision_at(&mut alice, 2, Some(&first), vec![am.clone(), bm.clone()]);

        assert_eq!(
            accept(&mut bob, &second, readings.clone()).err(),
            Some(EngineError::Invalid(
                "an epoch after the first cannot be accepted before the chain that leads to it"
            ))
        );

        // With the chain walked in order, a height above the head is refused until the gap is filled.
        assert!(accept(&mut bob, &first, readings.clone()).unwrap().held);
        let fourth = provision_at(&mut alice, 4, Some(&second), vec![am, bm]);
        assert_eq!(
            accept(&mut bob, &fourth, readings.clone()).err(),
            Some(EngineError::Invalid(
                "it is built above the accepted head, and the chain between them is missing"
            ))
        );
        assert!(accept(&mut bob, &second, readings).unwrap().held);
    }

    #[test]
    fn the_founder_anchor_is_the_channels_name_and_not_a_field_to_re_state() {
        // ⚡⚡ This used to be a comparison — the anchor stored, and every later call checked against
        // it. D10 made it structural instead: the founder is half of *which channel this is*, so a
        // caller naming a different one is not contradicting the engine, it is asking about a channel
        // whose chain this engine has not walked. ⇒ the refusal is that epoch 2 has no epoch 1, which
        // is exactly what is true, and the anchor can no longer be re-stated because it is not a field.
        let mut alice = engine("did:plc:alice", 1);
        let mut bob = engine("did:plc:bob", 2);
        let (am, bm) = (member_of(&mut alice, true), member_of(&mut bob, false));
        let readings = vec![reading_of(&alice, &am), reading_of(&bob, &bm)];
        let first = provision(&mut alice, vec![am.clone(), bm.clone()]);
        let second = provision_at(&mut alice, 2, Some(&first), vec![am, bm]);
        assert!(accept(&mut bob, &first, readings.clone()).unwrap().held);

        assert_eq!(
            bob.accept_epoch(EngineAcceptParams {
                next: located(&second),
                founded_by: "did:plc:eve".into(),
                resolved: readings,
            })
            .err(),
            Some(EngineError::Invalid(
                "an epoch after the first cannot be accepted before the chain that leads to it"
            ))
        );
        // ⓘ And the real chain is untouched by the attempt — nothing was rolled back or re-anchored.
        assert_eq!(bob.channel_head(&chan()).unwrap().epoch_number, 1);
        assert!(bob.channel_head(&founded("did:plc:eve", "chan")).is_none());
    }

    #[test]
    fn the_sequence_ratchet_is_the_engines_and_no_argument_can_reset_it() {
        // ⚡ D43 through the acceptance path: the floor an accepted epoch establishes lives in the
        // engine, and the epoch after it cannot cite anything below it — with no floor argument left
        // for a caller to pass empty. ⚠ It still rises only on what the reader confirmed: a claim
        // nobody checked ratchets nothing.
        let mut alice = engine("did:plc:alice", 1);
        let mut bob = engine("did:plc:bob", 2);
        let am = member_of(&mut alice, true);
        let fresh = EngineMember {
            identity_seq: 3,
            ..member_of(&mut bob, false)
        };
        let readings = vec![reading_of(&alice, &am), reading_of(&bob, &fresh)];
        let first = provision(&mut alice, vec![am.clone(), fresh.clone()]);
        let accepted = accept(&mut bob, &first, readings.clone()).unwrap();
        assert_eq!(
            accepted.confirmed,
            vec![
                EngineSeqFloor {
                    did: "did:plc:alice".into(),
                    seq: 1
                },
                EngineSeqFloor {
                    did: "did:plc:bob".into(),
                    seq: 3
                },
            ]
        );

        let stale = EngineMember {
            identity_seq: 1,
            ..fresh
        };
        let second = provision_at(&mut alice, 2, Some(&first), vec![am, stale]);
        assert_eq!(
            accept(&mut bob, &second, readings).err(),
            Some(EngineError::Invalid(
                "it cites an identity record older than one the chain already cited"
            ))
        );
    }

    // --- evidence: verified records, not claims ----------------------------

    #[test]
    fn a_resolved_record_that_does_not_verify_refuses_the_acceptance() {
        // ⚠ A corrupt exhibit is a fault, not an absence. An honest reader that could not resolve
        // somebody omits them; a reader handing over a record that fails its own signature is handing
        // over evidence it never checked, and nothing derived from it can be believed.
        let (_alice, mut bob, bundle, mut readings) = genesis();
        readings[0].record.signature[0] ^= 0xff;

        assert_eq!(
            accept(&mut bob, &bundle, readings).err(),
            Some(EngineError::Crypto("bad signature"))
        );
        assert!(!bob.holds_epoch(&chan(), "chan_epoch_1"));
    }

    #[test]
    fn one_member_answered_for_by_two_records_is_refused() {
        // ⚠⚠ The split this closes: with duplicates allowed, one lookup took the first exhibit and
        // another kept the last, so the minter rule and the coverage rule could be answered by two
        // different "resolutions" of one member.
        let (_alice, mut bob, bundle, mut readings) = genesis();
        readings.push(readings[0].clone());

        assert_eq!(
            accept(&mut bob, &bundle, readings).err(),
            Some(EngineError::Invalid(
                "one member is answered for by two resolved identity records"
            ))
        );
    }

    #[test]
    fn liveness_is_read_off_the_record_and_not_claimed() {
        // ⚡⚡ `liveKeyIds` used to be an argument, so a caller could call anything live. Now the engine
        // computes liveness from the verified record at the epoch's signed instant: Bob's record shows
        // the key revoked, and a wrap addressed to it is refused however the caller feels about it.
        let mut alice = engine("did:plc:alice", 1);
        let mut bob = engine("did:plc:bob", 2);
        let (am, bm) = (member_of(&mut alice, true), member_of(&mut bob, false));
        let mut revoked = bm.clone();
        revoked.device_keys[0].revoked_at = Some(NOW);
        let readings = vec![reading_of(&alice, &am), reading_of(&bob, &revoked)];
        let bundle = provision(&mut alice, vec![am, bm]);

        let mut carol = engine("did:plc:carol", 4);
        assert_eq!(
            accept(&mut carol, &bundle, readings).err(),
            Some(EngineError::Invalid(
                "a key is wrapped for a device that was not live"
            ))
        );
    }

    #[test]
    fn the_one_oath_left_to_the_caller_is_where_a_record_came_from() {
        // ⚠⚠ The boundary's honest residual, pinned so that closing it some day is a conscious flip.
        // An identity record is signed by the key it itself publishes, so an impostor with Alice's DID
        // in their mouth produces a record every check here passes — what makes a record *Alice's* is
        // that it sits in Alice's repository, and where a thing was fetched from is a fact about the
        // fetch. An engine with no network can carry that fact, and only the caller can swear to it.
        let mut impostor = engine("did:plc:alice", 7);
        let mut bob = engine("did:plc:bob", 2);
        let (am, bm) = (member_of(&mut impostor, true), member_of(&mut bob, false));
        let readings = vec![reading_of(&impostor, &am), reading_of(&bob, &bm)];
        let bundle = provision(&mut impostor, vec![am, bm]);

        // Every in-engine rule passes: the chain, the coverage, and the minter join — against the
        // impostor's own self-consistent record. The reading's cid is the caller's oath, and here the
        // caller has sworn falsely.
        assert!(accept(&mut bob, &bundle, readings).unwrap().held);
    }

    #[test]
    fn a_second_identity_under_a_did_the_chain_already_anchored_is_refused() {
        // ⚡⚡ The other half of the oath above, and the half a compromised PDS attacks. First contact
        // has nothing behind it and is anchored rather than verified; **every contact after it does**.
        // A server that can write into Alice's repository publishes a whole new identity under her
        // DID — new signing key, new device set, no rotation claim at all — and mints the next epoch
        // with it. Each record verifies alone (D56), so nothing but the anchor can tell the two apart.
        let mut alice = engine("did:plc:alice", 1);
        let mut bob = engine("did:plc:bob", 2);
        let (am, bm) = (member_of(&mut alice, true), member_of(&mut bob, false));
        let bobs = reading_of(&bob, &bm);
        let first = provision(&mut alice, vec![am.clone(), bm.clone()]);
        accept(
            &mut bob,
            &first,
            vec![reading_of(&alice, &am), bobs.clone()],
        )
        .unwrap();

        let mut forger = engine("did:plc:alice", 9);
        let forged = EngineMember {
            identity_cid: "bafy-alice-forged".into(),
            identity_seq: 2,
            ..member_of(&mut forger, true)
        };
        let forged_reading = reading_of(&forger, &forged);
        // ⓘ It is a faultless record on its own, and the test says so out loud: the one-record
        // verifier is not what is being fixed, and a reader holding only this cannot see anything.
        verify_identity_record(&forged_reading.record).unwrap();
        assert_ne!(forged_reading.record.signing_public, alice.signing_public());

        let second = provision_at(&mut forger, 2, Some(&first), vec![forged, bm]);
        assert_eq!(
            accept(&mut bob, &second, vec![forged_reading, bobs]).err(),
            Some(EngineError::Invalid(
                "this record is a different identity, and claims no handover from the one it continues"
            ))
        );
        // ⚠ And the refusal leaves the chain where it was rather than half-moved.
        assert_eq!(bob.channel_head(&chan()).unwrap().epoch_number, 1);
    }

    /// A re-keyed identity's record: the new identity's own device list, carrying the previous
    /// identity's attestation to exactly this handover.
    fn rotate(
        previous: &Engine,
        next: &mut Engine,
        seq: u64,
        at: &str,
    ) -> (EngineMember, EngineLocatedIdentity) {
        let cid = format!("bafy-alice-{seq}");
        let member = EngineMember {
            identity_cid: cid.clone(),
            identity_seq: seq,
            ..member_of(next, true)
        };
        let record = next.sign_rotated_identity_record(
            "2026-07-26T00:00:00.000Z",
            None,
            at,
            previous.attest_successor(&next.fingerprints().identity, at),
            EngineDeviceList {
                identity_seq: seq,
                keys: member.device_keys.clone(),
            },
        );
        (
            member,
            EngineLocatedIdentity {
                record,
                cid,
                chain: Vec::new(),
            },
        )
    }

    #[test]
    fn a_rotation_the_reader_can_see_carries_the_member_across() {
        // ⚡ The positive control the refusal above needs. *Refuse a key that changed* is easy and
        // wrong — an identity that re-keys is the case the whole rotation proof exists for, and a fix
        // that broke it would be indistinguishable from this one on the attack test alone.
        let mut alice = engine("did:plc:alice", 1);
        let mut bob = engine("did:plc:bob", 2);
        let (am, bm) = (member_of(&mut alice, true), member_of(&mut bob, false));
        let bobs = reading_of(&bob, &bm);
        let first = provision(&mut alice, vec![am.clone(), bm.clone()]);
        let genesis = accept(
            &mut bob,
            &first,
            vec![reading_of(&alice, &am), bobs.clone()],
        )
        .unwrap();
        assert_eq!(
            genesis.first_contact,
            vec!["did:plc:alice".to_string(), "did:plc:bob".to_string()]
        );

        let mut alice2 = engine("did:plc:alice", 5);
        let (am2, alices) = rotate(&alice, &mut alice2, 2, "2026-07-26T00:00:00.000Z");
        let second = provision_at(&mut alice2, 2, Some(&first), vec![am2, bm]);
        let accepted = accept(&mut bob, &second, vec![alices, bobs]).unwrap();
        // ⚠ And nobody is first contact twice. A member the chain has established is established.
        assert!(accepted.first_contact.is_empty());
        assert_eq!(bob.channel_head(&chan()).unwrap().epoch_number, 2);
    }

    #[test]
    fn a_rotation_the_reader_was_away_for_needs_the_records_in_between() {
        // ⚡⚡ Two re-keyings while this reader was not looking. The newest record attests to the one
        // before it and knows nothing of the anchor, so *the handover happened* is a claim about a
        // sequence of records — and the caller hands over the sequence rather than being believed.
        let mut alice = engine("did:plc:alice", 1);
        let mut bob = engine("did:plc:bob", 2);
        let (am, bm) = (member_of(&mut alice, true), member_of(&mut bob, false));
        let bobs = reading_of(&bob, &bm);
        let first = provision(&mut alice, vec![am.clone(), bm.clone()]);
        accept(
            &mut bob,
            &first,
            vec![reading_of(&alice, &am), bobs.clone()],
        )
        .unwrap();

        let mut alice2 = engine("did:plc:alice", 5);
        let mut alice3 = engine("did:plc:alice", 6);
        let (_, second_identity) = rotate(&alice, &mut alice2, 2, "2026-07-26T00:00:00.000Z");
        let (am3, third_identity) = rotate(&alice2, &mut alice3, 3, "2026-07-27T00:00:00.000Z");
        let second = provision_at(&mut alice3, 2, Some(&first), vec![am3, bm]);

        // Handed only the newest record, the engine sees a stranger — and says so rather than
        // assuming the gap was innocent.
        assert_eq!(
            accept(
                &mut bob,
                &second,
                vec![third_identity.clone(), bobs.clone()]
            )
            .err(),
            Some(EngineError::Invalid(
                "the successor names a previous identity fingerprint that is not the one it continues"
            ))
        );

        // With the record in between, every link is checked and the walk arrives.
        let with_chain = EngineLocatedIdentity {
            chain: vec![second_identity.record],
            ..third_identity
        };
        let accepted = accept(&mut bob, &second, vec![with_chain, bobs]).unwrap();
        assert!(accepted.first_contact.is_empty());
    }

    #[test]
    fn an_identity_record_older_than_the_one_established_is_refused() {
        // ⚠ A rollback needs no forgery at all: Alice's own earlier record is genuine, signed by her,
        // and lists a device she has since replaced. What makes it inadmissible is only that this
        // chain has already moved past it.
        //
        // ⚡⚡ **And the rule that says so is the chain's floor, not the identity anchor.** The floor is
        // what *this chain* cited and every reader of it agrees on; the anchor is what *this reader*
        // fetched, in every channel at once. Reading the private one as a freshness bar would refuse
        // the next channel's genesis for citing an older record of the same person, which D43 permits
        // and an honest history is made of.
        let mut alice = engine("did:plc:alice", 1);
        let mut bob = engine("did:plc:bob", 2);
        let am = EngineMember {
            identity_seq: 4,
            ..member_of(&mut alice, true)
        };
        let bm = member_of(&mut bob, false);
        let bobs = reading_of(&bob, &bm);
        let first = provision(&mut alice, vec![am.clone(), bm.clone()]);
        accept(
            &mut bob,
            &first,
            vec![reading_of(&alice, &am), bobs.clone()],
        )
        .unwrap();

        let older = EngineMember {
            identity_seq: 2,
            ..am
        };
        let second = provision_at(&mut alice, 2, Some(&first), vec![older.clone(), bm]);
        assert_eq!(
            accept(&mut bob, &second, vec![reading_of(&alice, &older), bobs]).err(),
            Some(EngineError::Invalid(
                "it cites an identity record older than one the chain already cited"
            ))
        );
    }

    #[test]
    fn a_restart_does_not_reopen_the_identity_a_chain_established() {
        // ⚠⚠ Otherwise the answer to the anchor is *wait*: a checkpoint that carried the chain
        // position and forgot whose keys the chain had established would come back treating every
        // member as first contact, and a compromised repository would only have to outlast a restart.
        let mut alice = engine("did:plc:alice", 1);
        let mut bob = engine("did:plc:bob", 2);
        let (am, bm) = (member_of(&mut alice, true), member_of(&mut bob, false));
        let bobs = reading_of(&bob, &bm);
        let first = provision(&mut alice, vec![am.clone(), bm.clone()]);
        accept(
            &mut bob,
            &first,
            vec![reading_of(&alice, &am), bobs.clone()],
        )
        .unwrap();
        let sealed = bob.export_channel_checkpoint(&chan()).unwrap();

        let mut next_session = engine("did:plc:bob", 2);
        next_session.import_channel_checkpoint(&sealed).unwrap();

        let mut forger = engine("did:plc:alice", 9);
        let forged = EngineMember {
            identity_cid: "bafy-alice-forged".into(),
            identity_seq: 2,
            ..member_of(&mut forger, true)
        };
        let forged_reading = reading_of(&forger, &forged);
        let second = provision_at(&mut forger, 2, Some(&first), vec![forged, bm]);
        assert_eq!(
            accept(&mut next_session, &second, vec![forged_reading, bobs]).err(),
            Some(EngineError::Invalid(
                "this record is a different identity, and claims no handover from the one it continues"
            ))
        );
    }

    #[test]
    fn an_identity_this_engine_anchored_holds_in_every_channel() {
        // ⚡⚡ **A person is not a person once per place.** Bob establishes Alice in Alice's channel.
        // Mallory — who can write into Alice's repository, which is the whole premise — founds a
        // channel of her own, names Alice a member with a forged identity, and adds Bob so he walks
        // it. With the anchor kept per channel, that second place is a **first contact**: the same
        // reader, the same DID, the same session, and the forgery is adopted anyway.
        let mut alice = engine("did:plc:alice", 1);
        let mut bob = engine("did:plc:bob", 2);
        let mut mallory = engine("did:plc:mallory", 9);
        let (am, bm) = (member_of(&mut alice, true), member_of(&mut bob, false));
        let mm = member_of(&mut mallory, true);
        let bobs = reading_of(&bob, &bm);
        let real = provision(&mut alice, vec![am.clone(), bm.clone()]);
        accept(&mut bob, &real, vec![reading_of(&alice, &am), bobs.clone()]).unwrap();

        let mut forger = engine("did:plc:alice", 9);
        let forged = EngineMember {
            identity_cid: "bafy-alice-forged".into(),
            identity_seq: 2,
            ..member_of(&mut forger, true)
        };
        let forged_reading = reading_of(&forger, &forged);
        let hers = mallory
            .provision_epoch(EngineProvisionParams {
                channel: founded("did:plc:mallory", "hers"),
                epoch_id: "hers_epoch_1".into(),
                bundle_rkey: "3kbundle1".into(),
                epoch_number: 1,
                previous_epoch_id: None,
                previous_member_set_hash: None,
                previous_bundle_cid: None,
                created_at: NOW,
                policy: default_policy(),
                members: vec![mm.clone(), forged, bm],
            })
            .unwrap();
        assert_eq!(
            bob.accept_epoch(EngineAcceptParams {
                next: EngineLocatedBundle {
                    bundle: hers,
                    rkey: "3kbundle1".into(),
                    cid: "bafy-hers-1".into(),
                },
                founded_by: "did:plc:mallory".into(),
                resolved: vec![reading_of(&mallory, &mm), forged_reading, bobs],
            })
            .err(),
            Some(EngineError::Invalid(
                "this record is a different identity, and claims no handover from the one it continues"
            ))
        );
    }

    /// A genesis in a channel somebody else founded, as a reader would have located it.
    fn accept_elsewhere(
        reader: &mut Engine,
        founder: &str,
        bundle: &EngineBundle,
        resolved: Vec<EngineLocatedIdentity>,
    ) -> Result<EngineAcceptedEpoch> {
        reader.accept_epoch(EngineAcceptParams {
            next: EngineLocatedBundle {
                bundle: bundle.clone(),
                rkey: "3kbundle1".into(),
                cid: format!("bafy-{}-1", bundle.epoch_id),
            },
            founded_by: founder.into(),
            resolved,
        })
    }

    #[test]
    fn an_identity_established_in_one_channel_is_not_met_again_in_the_next() {
        // ⚡ The positive control the refusal above needs. *Refuse a DID that turns up somewhere else*
        // is easy and wrong: the ordinary case is meeting the same people in the next channel, and it
        // must arrive as somebody already known rather than as a second first contact.
        let mut alice = engine("did:plc:alice", 1);
        let mut bob = engine("did:plc:bob", 2);
        let mut mallory = engine("did:plc:mallory", 9);
        let (am, bm) = (member_of(&mut alice, true), member_of(&mut bob, false));
        let mm = member_of(&mut mallory, true);
        let (alices, bobs) = (reading_of(&alice, &am), reading_of(&bob, &bm));
        let real = provision(&mut alice, vec![am.clone(), bm.clone()]);
        accept(&mut bob, &real, vec![alices.clone(), bobs.clone()]).unwrap();

        let hers = provision_naming(
            &mut mallory,
            founded("did:plc:mallory", "hers"),
            1,
            None,
            None,
            vec![mm.clone(), am, bm],
        );
        let accepted = accept_elsewhere(
            &mut bob,
            "did:plc:mallory",
            &hers,
            vec![reading_of(&mallory, &mm), alices, bobs],
        )
        .unwrap();
        assert_eq!(accepted.first_contact, vec!["did:plc:mallory".to_string()]);
    }

    #[test]
    fn a_record_of_an_identity_this_did_has_retired_is_still_recognised() {
        // ⚡⚡ **The other half of holding the identity globally, and the half that is liveness.** Bob
        // follows Alice through a re-keying in her channel; every chain older than that rotation cites
        // her *previous* record, and walking one from its genesis is the ordinary way to join. An
        // anchor that kept only the current link would call each of those records a stranger and make
        // every such channel unreachable for ever. ⇒ an identity this engine watched retire is one it
        // knows the owner of — and never the one a successor may be continued from.
        let mut alice = engine("did:plc:alice", 1);
        let mut bob = engine("did:plc:bob", 2);
        let mut mallory = engine("did:plc:mallory", 9);
        let (am, bm) = (member_of(&mut alice, true), member_of(&mut bob, false));
        let mm = member_of(&mut mallory, true);
        let bobs = reading_of(&bob, &bm);
        let first = provision(&mut alice, vec![am.clone(), bm.clone()]);
        accept(
            &mut bob,
            &first,
            vec![reading_of(&alice, &am), bobs.clone()],
        )
        .unwrap();

        let mut alice2 = engine("did:plc:alice", 5);
        let (am2, alices2) = rotate(&alice, &mut alice2, 2, "2026-07-26T00:00:00.000Z");
        let second = provision_at(&mut alice2, 2, Some(&first), vec![am2, bm.clone()]);
        accept(&mut bob, &second, vec![alices2, bobs.clone()]).unwrap();

        // An older channel, minted before the rotation, citing the record Alice has since replaced.
        let older = provision_naming(
            &mut mallory,
            founded("did:plc:mallory", "hers"),
            1,
            None,
            None,
            vec![mm.clone(), am.clone(), bm],
        );
        let accepted = accept_elsewhere(
            &mut bob,
            "did:plc:mallory",
            &older,
            vec![reading_of(&mallory, &mm), reading_of(&alice, &am), bobs],
        )
        .unwrap();
        assert_eq!(accepted.first_contact, vec!["did:plc:mallory".to_string()]);
    }

    #[test]
    fn a_retired_signing_key_still_mints_where_the_rotation_never_reached() {
        // ⚠⚠ **A fault this test states rather than prevents.** The other half of the rule above: an
        // identity this engine watched retire is one whose *records* it must keep reading, and that is
        // liveness. But nothing distinguishes reading an old record from **authorising a new
        // transition with the key that signed it** — so the retired key mints the next epoch of a
        // channel whose floor never reached the rotation, and every check passes.
        //
        // ⚡⚡ The sharp part is the last assertion: **the engine is holding the fact that would refuse
        // it.** It knows this identity was replaced; it has no rule that says a replaced identity may
        // no longer speak for the future. A rotation is very often *because* the old key leaked.
        let mut alice = engine("did:plc:alice", 1);
        let mut bob = engine("did:plc:bob", 2);
        let mut mallory = engine("did:plc:mallory", 9);
        let (am, bm) = (member_of(&mut alice, true), member_of(&mut bob, false));
        let mm = member_of(&mut mallory, true);
        let bobs = reading_of(&bob, &bm);
        let first = provision(&mut alice, vec![am.clone(), bm.clone()]);
        accept(
            &mut bob,
            &first,
            vec![reading_of(&alice, &am), bobs.clone()],
        )
        .unwrap();

        // Alice re-keys, and Bob is there for it.
        let mut alice2 = engine("did:plc:alice", 5);
        let (am2, alices2) = rotate(&alice, &mut alice2, 2, "2026-07-26T00:00:00.000Z");
        let second = provision_at(&mut alice2, 2, Some(&first), vec![am2, bm.clone()]);
        accept(&mut bob, &second, vec![alices2, bobs.clone()]).unwrap();

        // Another channel, whose chain has only ever cited Alice at sequence 1.
        let stale = provision_naming(
            &mut mallory,
            founded("did:plc:mallory", "hers"),
            1,
            None,
            None,
            vec![mm.clone(), am.clone(), bm.clone()],
        );
        accept_elsewhere(
            &mut bob,
            "did:plc:mallory",
            &stale,
            vec![
                reading_of(&mallory, &mm),
                reading_of(&alice, &am),
                bobs.clone(),
            ],
        )
        .unwrap();

        // ⚠ And the key Alice retired mints that channel's next epoch, for a set it chooses.
        let stolen = provision_naming(
            &mut alice,
            founded("did:plc:mallory", "hers"),
            2,
            Some(&stale),
            Some("bafy-chan_epoch_1-1".into()),
            vec![mm.clone(), am.clone(), bm],
        );
        let accepted = bob
            .accept_epoch(EngineAcceptParams {
                next: EngineLocatedBundle {
                    bundle: stolen,
                    rkey: "3kbundle2".into(),
                    cid: "bafy-hers-2".into(),
                },
                founded_by: "did:plc:mallory".into(),
                resolved: vec![reading_of(&mallory, &mm), reading_of(&alice, &am), bobs],
            })
            .unwrap();
        assert!(accepted.held);

        // ⚡⚡ What the engine knew while it accepted: this DID's current identity is the one that
        // replaced the minter's, and the minter's is on the retired list.
        let anchor = &bob.identities["did:plc:alice"];
        assert_eq!(anchor.head.identity_seq, 2);
        assert_eq!(anchor.retired, vec![alice.fingerprints().identity]);
    }

    #[test]
    fn a_checkpoint_that_disagrees_about_who_a_member_is_refuses_the_import() {
        // ⚠⚠ Two states this identity sealed itself, and they cannot both be right. An identity chain
        // is append-only, so one history is a prefix of the other or somebody's first contact was a
        // forgery — and *arrived second* is not a reason to believe either.
        let mut alice = engine("did:plc:alice", 1);
        let mut bob = engine("did:plc:bob", 2);
        let mut mallory = engine("did:plc:mallory", 9);
        let (am, bm) = (member_of(&mut alice, true), member_of(&mut bob, false));
        let mm = member_of(&mut mallory, true);
        let bobs = reading_of(&bob, &bm);
        let real = provision(&mut alice, vec![am.clone(), bm.clone()]);
        accept(&mut bob, &real, vec![reading_of(&alice, &am), bobs.clone()]).unwrap();
        let sealed = bob.export_channel_checkpoint(&chan()).unwrap();

        // A second session of the same identity, which met Alice in Mallory's channel first — and was
        // served a forgery there, where nothing it held could yet contradict it.
        let mut other_session = engine("did:plc:bob", 2);
        let mut forger = engine("did:plc:alice", 7);
        let forged = EngineMember {
            identity_cid: "bafy-alice-forged".into(),
            ..member_of(&mut forger, false)
        };
        let hers = provision_naming(
            &mut mallory,
            founded("did:plc:mallory", "hers"),
            1,
            None,
            None,
            vec![mm.clone(), forged.clone(), bm],
        );
        accept_elsewhere(
            &mut other_session,
            "did:plc:mallory",
            &hers,
            vec![
                reading_of(&mallory, &mm),
                reading_of(&forger, &forged),
                bobs,
            ],
        )
        .unwrap();
        assert_eq!(
            other_session.import_channel_checkpoint(&sealed).err(),
            Some(EngineError::Invalid(
                "a checkpoint and this session disagree about which identities a member's DID has been"
            ))
        );
        // ⚠ And the refusal leaves the session as it was rather than half-loaded.
        assert!(other_session.channel_head(&chan()).is_none());
    }

    #[test]
    fn a_second_identity_record_at_one_sequence_is_refused() {
        // ⚠⚠ **One sequence, one record.** The anchor asked only *is this the same identity*, so
        // Alice's own key could sign two different device lists and number them both `1`: the floor
        // bars a *lower* sequence and has nothing to say about a second record at the same one. The
        // second list adds a device — and every reader that saw the other one wraps to a different
        // set, which is a split the chain cannot see.
        let mut alice = engine("did:plc:alice", 1);
        let mut bob = engine("did:plc:bob", 2);
        let (am, bm) = (member_of(&mut alice, true), member_of(&mut bob, false));
        let bobs = reading_of(&bob, &bm);
        let first = provision(&mut alice, vec![am.clone(), bm.clone()]);
        accept(
            &mut bob,
            &first,
            vec![reading_of(&alice, &am), bobs.clone()],
        )
        .unwrap();

        let extra = alice.mint_device_key("dev2", NOW).unwrap();
        let equivocal = EngineMember {
            identity_cid: "bafy-alice-also-one".into(),
            device_keys: vec![am.device_keys[0].clone(), extra.key.clone()],
            ..am
        };
        let second = provision_at(&mut alice, 2, Some(&first), vec![equivocal.clone(), bm]);
        assert_eq!(
            accept(
                &mut bob,
                &second,
                vec![reading_of(&alice, &equivocal), bobs]
            )
            .err(),
            Some(EngineError::Invalid(
                "this is a second identity record at a sequence this identity already used"
            ))
        );
    }

    #[test]
    fn a_record_the_epoch_does_not_cite_establishes_nothing() {
        // ⚡⚡ **Coverage's verdict and the anchor's were two different answers to one question.** The
        // epoch cites Alice's real record; the reader is served a forgery at another address.
        // Coverage says so honestly — a record at a different CID answered a different question, so
        // Alice comes back `unverified` — and the forgery was adopted as who Alice is anyway. ⇒ the
        // real Alice is then locked out of her own DID for as long as this engine lives, which is the
        // denial an unchecked exhibit buys without ever passing a check.
        let mut alice = engine("did:plc:alice", 1);
        let mut bob = engine("did:plc:bob", 2);
        let mut carol = engine("did:plc:carol", 3);
        let (am, bm) = (member_of(&mut alice, true), member_of(&mut bob, false));
        let cm = member_of(&mut carol, false);
        let (alices, bobs) = (reading_of(&alice, &am), reading_of(&bob, &bm));
        let first = provision(&mut alice, vec![am.clone(), bm.clone(), cm.clone()]);

        let mut forger = engine("did:plc:carol", 9);
        let forged = EngineMember {
            identity_cid: "bafy-carol-forged".into(),
            ..member_of(&mut forger, false)
        };
        let accepted = accept(
            &mut bob,
            &first,
            vec![alices.clone(), bobs.clone(), reading_of(&forger, &forged)],
        )
        .unwrap();
        assert_eq!(accepted.unverified, vec!["did:plc:carol".to_string()]);
        assert_eq!(
            accepted.first_contact,
            vec!["did:plc:alice".to_string(), "did:plc:bob".to_string()]
        );

        // And Carol's real record, cited and resolved, is still the first thing established about her.
        let second = provision_at(&mut alice, 2, Some(&first), vec![am, bm, cm.clone()]);
        let accepted = accept(
            &mut bob,
            &second,
            vec![alices, bobs, reading_of(&carol, &cm)],
        )
        .unwrap();
        assert_eq!(accepted.first_contact, vec!["did:plc:carol".to_string()]);
    }

    #[test]
    fn a_record_about_somebody_the_epoch_does_not_name_establishes_nothing() {
        // ⓘ The same rule from the cheapest direction: an exhibit for a question nobody asked. The
        // epoch says nothing about Mallory, so nothing about her was checked against anything — and
        // she was being anchored, and reported as somebody this acceptance met.
        let (_, mut bob, bundle, mut readings) = genesis();
        let mut mallory = engine("did:plc:mallory", 9);
        let mm = member_of(&mut mallory, true);
        readings.push(reading_of(&mallory, &mm));
        let accepted = accept(&mut bob, &bundle, readings).unwrap();
        assert_eq!(
            accepted.first_contact,
            vec!["did:plc:alice".to_string(), "did:plc:bob".to_string()]
        );
    }

    #[test]
    fn the_minters_key_is_read_off_the_record_this_epoch_cites() {
        // ⚡⚡ **The join is only worth the record it is made against.** The epoch names Alice as its
        // minter and cites her real record; it is signed with a forged key, and the reader is served
        // the forgery at an address of its own. Coverage answers *nobody checked the record this
        // epoch cites* — and the minter join was made against the record nobody checked, so the
        // epoch is accepted in Alice's name on the strength of an exhibit the same acceptance had
        // just declined to credit.
        let mut forger = engine("did:plc:alice", 9);
        let mut bob = engine("did:plc:bob", 2);
        let bm = member_of(&mut bob, false);
        let bobs = reading_of(&bob, &bm);
        let am = EngineMember {
            identity_cid: "bafy-alice-real".into(),
            ..member_of(&mut forger, true)
        };
        let forged_reading = EngineLocatedIdentity {
            cid: "bafy-alice-forged".into(),
            ..reading_of(&forger, &am)
        };
        let bundle = provision(&mut forger, vec![am, bm]);
        assert_eq!(
            accept(&mut bob, &bundle, vec![forged_reading, bobs]).err(),
            Some(EngineError::Invalid(
                "the record resolved for the minter is not the one this epoch cites, so who signed it is unestablished"
            ))
        );
    }

    // --- acceptance state across a restart ----------------------------------

    #[test]
    fn acceptance_state_survives_a_restart_through_a_sealed_checkpoint() {
        let mut alice = engine("did:plc:alice", 1);
        let mut bob = engine("did:plc:bob", 2);
        let (am, bm) = (member_of(&mut alice, true), member_of(&mut bob, false));
        let readings = vec![reading_of(&alice, &am), reading_of(&bob, &bm)];
        let first = provision(&mut alice, vec![am.clone(), bm.clone()]);
        let second = provision_at(&mut alice, 2, Some(&first), vec![am.clone(), bm.clone()]);
        accept(&mut bob, &first, readings.clone()).unwrap();
        accept(&mut bob, &second, readings.clone()).unwrap();
        let sealed = bob.export_channel_checkpoint(&chan()).unwrap();

        // A fresh engine from the same DNA loads the checkpoint and continues from the head — no
        // re-walk, and the third epoch needs no account of the first two.
        let mut next_session = engine("did:plc:bob", 2);
        let head = next_session.import_channel_checkpoint(&sealed).unwrap();
        assert_eq!(head.epoch_number, 2);
        assert_eq!(head.cid, "bafy-chan_epoch_2");
        assert_eq!(head.channel, chan());

        let third = provision_at(&mut alice, 3, Some(&second), vec![am, bm]);
        let accepted = accept(&mut next_session, &third, readings).unwrap();
        assert_eq!(accepted.epoch_id, "chan_epoch_3");
        assert_eq!(next_session.channel_head(&chan()).unwrap().epoch_number, 3);

        // And an import cannot roll a live chain back: the engine that accepted past the checkpoint
        // refuses to forget that it did.
        assert_eq!(
            next_session.import_channel_checkpoint(&sealed).err(),
            Some(EngineError::Invalid(
                "acceptance state for this channel is already held"
            ))
        );
    }

    #[test]
    fn a_checkpoint_is_the_identitys_own() {
        let (_alice, mut bob, bundle, readings) = genesis();
        accept(&mut bob, &bundle, readings).unwrap();
        let sealed = bob.export_channel_checkpoint(&chan()).unwrap();

        // Another identity cannot load it, and an altered byte fails closed — the same refusal for
        // both, on purpose.
        let mut mallory = engine("did:plc:mallory", 9);
        assert_eq!(
            mallory.import_channel_checkpoint(&sealed).err(),
            Some(EngineError::Crypto("decryption failed"))
        );

        let mut torn = sealed.clone();
        let mut raw = b64_decode(&torn.ciphertext).unwrap();
        raw[0] ^= 0x01;
        torn.ciphertext = b64(&raw);
        let mut next_session = engine("did:plc:bob", 2);
        assert_eq!(
            next_session.import_channel_checkpoint(&torn).err(),
            Some(EngineError::Crypto("decryption failed"))
        );

        // And exporting a channel this engine never accepted is refused rather than invented.
        assert_eq!(
            bob.export_channel_checkpoint(&founded("did:plc:alice", "not-a-chan"))
                .err(),
            Some(EngineError::Invalid(
                "no acceptance state is held for this channel"
            ))
        );
    }

    #[test]
    fn a_stranger_cannot_take_the_slot_of_an_epoch_in_somebody_elses_channel() {
        // ⚡⚡ The denial that keying on `epochId` alone invites. An epoch id is a string its minter
        // chooses and nothing makes it unique, so Mallory mints a channel of her own, names its
        // genesis with the id of an epoch in Bob's REAL channel, and adds Bob — she can, his device
        // key is published. Bob walks her chain and holds her root. Under a map keyed on the id alone
        // the one-key rule then refuses his real channel's root **for ever**, for the price of one
        // record. ⇒ the slot is the pair, and the two roots never meet.
        let mut alice = engine("did:plc:alice", 1);
        let mut bob = engine("did:plc:bob", 2);
        let mut mallory = engine("did:plc:mallory", 9);
        let (am, bm) = (member_of(&mut alice, true), member_of(&mut bob, false));
        let mm = member_of(&mut mallory, true);
        let real = provision(&mut alice, vec![am.clone(), bm.clone()]);
        let readings = vec![reading_of(&alice, &am), reading_of(&bob, &bm)];

        let hers = mallory
            .provision_epoch(EngineProvisionParams {
                channel: founded("did:plc:mallory", "hers"),
                epoch_id: "chan_epoch_1".into(), // ⚠ Bob's real channel's epoch id, chosen freely.
                bundle_rkey: "3kbundle1".into(),
                epoch_number: 1,
                previous_epoch_id: None,
                previous_member_set_hash: None,
                previous_bundle_cid: None,
                created_at: NOW,
                policy: default_policy(),
                members: vec![mm.clone(), bm.clone()],
            })
            .unwrap();
        let her_readings = vec![reading_of(&mallory, &mm), reading_of(&bob, &bm)];
        assert!(
            bob.accept_epoch(EngineAcceptParams {
                next: EngineLocatedBundle {
                    bundle: hers,
                    rkey: "3kbundle1".into(),
                    cid: "bafy-hers-1".into(),
                },
                founded_by: "did:plc:mallory".into(),
                resolved: her_readings,
            })
            .unwrap()
            .held
        );

        // Bob's real channel is untouched, and both roots are held side by side.
        assert!(accept(&mut bob, &real, readings.clone()).unwrap().held);
        assert!(bob.holds_epoch(&chan(), "chan_epoch_1"));
        assert!(bob.holds_epoch(&founded("did:plc:mallory", "hers"), "chan_epoch_1"));
        sending(&mut alice, &real, &readings);
        let msg = alice
            .seal_message(
                &chan(),
                "chan_epoch_1",
                &device_of(&real, "did:plc:alice"),
                b"still reachable",
            )
            .unwrap();
        assert_eq!(bob.open_message(&chan(), &msg).unwrap(), b"still reachable");
        // ⓘ And the key is found by the pair, not by the name: the other channel's root does not open
        // this message, and asking under the wrong channel is *not held* rather than a wrong answer.
        assert!(bob
            .open_message(&founded("did:plc:mallory", "hers"), &msg)
            .is_err());
    }

    #[test]
    fn minting_a_second_channel_is_not_blocked_by_an_epoch_id_already_in_use() {
        // ⓘ The same collision from the minter's side: before the slot was a pair, an honest second
        // channel that happened to name its genesis the same way could not be minted at all.
        let mut alice = engine("did:plc:alice", 1);
        let mut bob = engine("did:plc:bob", 2);
        let (am, bm) = (member_of(&mut alice, true), member_of(&mut bob, false));
        provision(&mut alice, vec![am.clone(), bm.clone()]);

        let elsewhere = alice
            .provision_epoch(EngineProvisionParams {
                channel: founded("did:plc:alice", "other"),
                epoch_id: "chan_epoch_1".into(),
                bundle_rkey: "3kbundle1".into(),
                epoch_number: 1,
                previous_epoch_id: None,
                previous_member_set_hash: None,
                previous_bundle_cid: None,
                created_at: NOW,
                policy: default_policy(),
                members: vec![am, bm],
            })
            .unwrap();
        assert_eq!(elsewhere.channel_id, "other");
        assert!(alice.holds_epoch(&chan(), "chan_epoch_1"));
        assert!(alice.holds_epoch(&founded("did:plc:alice", "other"), "chan_epoch_1"));
    }

    #[test]
    fn a_member_with_no_live_device_key_is_stated_rather_than_skipped() {
        // ⚡⚡ The difference D35 rests on. Bob published a key that expired before this epoch: he is
        // not wrapped for, and the epoch *says so* under its own signature. A minter that quietly
        // omitted him would be indistinguishable from one that never read his record.
        let mut alice = engine("did:plc:alice", 1);
        let mut bob = engine("did:plc:bob", 2);
        let stale = bob
            .mint_device_key("old", NOW - 60 * 24 * 60 * 60 * 1000)
            .unwrap();

        let members = vec![
            member_of(&mut alice, true),
            EngineMember {
                did: bob.did().to_string(),
                is_operator: false,
                identity_cid: "bafy-bob".into(),
                identity_seq: 1,
                device_keys: vec![stale.key.clone()],
            },
        ];
        let bundle = provision(&mut alice, members);

        assert_eq!(bundle.device_wraps.len(), 1);
        assert_eq!(bundle.not_wrapped.len(), 1);
        assert_eq!(bundle.not_wrapped[0].did, "did:plc:bob");
        assert_eq!(bundle.member_set.len(), 2);
        verify_epoch_bundle(&bundle).unwrap();
        assert!(bob
            .open_epoch("did:plc:alice", &bundle, "3kbundle1")
            .unwrap()
            .is_none());
    }

    #[test]
    fn an_epoch_its_minter_is_not_a_member_of_is_refused() {
        let mut alice = engine("did:plc:alice", 1);
        let mut bob = engine("did:plc:bob", 2);
        let members = vec![member_of(&mut bob, false)];
        assert_eq!(
            alice
                .provision_epoch(EngineProvisionParams {
                    channel: chan(),
                    epoch_id: "chan_epoch_1".into(),
                    bundle_rkey: RKEY.into(),
                    epoch_number: 1,
                    previous_epoch_id: None,
                    previous_member_set_hash: None,
                    previous_bundle_cid: None,
                    created_at: NOW,
                    policy: default_policy(),
                    members,
                })
                .err(),
            Some(EngineError::Invalid(
                "an epoch's minter must be one of its members"
            ))
        );
    }

    #[test]
    fn a_device_key_reloaded_from_its_stored_seed_opens_the_same_wrap() {
        // ⚡ The lifecycle D45 describes, end to end: the host keeps one value, hands it back next
        // session, and the same wraps open. Nothing else about the device is persisted.
        let mut alice = engine("did:plc:alice", 1);
        let mut bob = engine("did:plc:bob", 2);
        let mint = bob.mint_device_key("phone", NOW).unwrap();
        let members = vec![
            member_of(&mut alice, true),
            EngineMember {
                did: bob.did().to_string(),
                is_operator: false,
                identity_cid: "bafy-bob".into(),
                identity_seq: 1,
                device_keys: vec![mint.key.clone()],
            },
        ];
        let bundle = provision(&mut alice, members);

        let mut next_session = engine("did:plc:bob", 2);
        assert!(!next_session.holds_device_key(&mint.key.key_id));
        next_session
            .load_device_key(&mint.key.key_id, &mint.seed)
            .unwrap();
        let key = next_session
            .open_epoch("did:plc:alice", &bundle, "3kbundle1")
            .unwrap();
        assert!(key.is_some());

        // And forgetting the device key is what makes the epoch unreachable again.
        next_session.forget_device_key(&mint.key.key_id);
        let third = engine("did:plc:bob", 2);
        assert!(third
            .open_epoch("did:plc:alice", &bundle, "3kbundle1")
            .unwrap()
            .is_none());
    }

    /// Genesis, with both sides ready to talk: Bob has accepted, Alice has accepted her own record.
    fn talking() -> (Engine, Engine, EngineBundle, String) {
        let (mut alice, mut bob, bundle, readings) = genesis();
        accept(&mut bob, &bundle, readings.clone()).unwrap();
        sending(&mut alice, &bundle, &readings);
        let dev = device_of(&bundle, "did:plc:alice");
        (alice, bob, bundle, dev)
    }

    #[test]
    fn a_hostile_position_is_refused_before_a_single_derivation() {
        // ⚡⚡ The live denial of service, and the assertion is the work rather than the answer.
        // `message_key_at` walked the chain from position 0 on **every** open, up to
        // `MAX_CHAIN_POSITION`, and the sender chooses `pos` — so one message could ask for a hundred
        // thousand HKDF invocations, repeatedly, and stored chain state alone did not close it: a
        // hostile position arriving FIRST leaves `next = 0` and every later message pays the walk
        // again. ⇒ the bound is checked before the work, and costs one comparison.
        let (mut alice, mut bob, _bundle, dev) = talking();
        assert_eq!(bob.chain_cost(&chan()), (0, 0));

        let mut hostile = alice
            .seal_message(&chan(), "chan_epoch_1", &dev, b"unreachable")
            .unwrap();
        hostile.pos = wisy_protocol::message::MAX_CHAIN_POSITION;
        // ⓘ Re-signed, because since Q24 a rewritten position is refused for the signature before the
        // gap is ever consulted — so the bound is now only reachable by the member whose own device is
        // named, which is exactly who it has to hold against.
        let hostile = re_signed(&alice, hostile);
        assert_eq!(
            bob.open_message(&chan(), &hostile).unwrap_err(),
            EngineError::Invalid(
                "this position is further ahead of the chain than a chain is allowed to jump"
            )
        );
        // ⛔ Nothing derived, nothing allocated — the two halves of what a bounded refusal has to
        // prove, counted rather than timed.
        assert_eq!(bob.chain_cost(&chan()), (0, 0));

        // ⇒ And a refusal is not a queue: offering it again cannot grow the engine either.
        assert!(bob.open_message(&chan(), &hostile).is_err());
        assert_eq!(bob.chain_cost(&chan()), (0, 0));

        // The positive control: the honest message at the same moment is opened, for one chain and a
        // bounded handful of derivations. ⓘ Four rather than two, and the reason is the test's own
        // doing — the refused message was a real seal at position 0 whose `pos` was then rewritten, so
        // this one is at 1 and the chain keeps the hole under it. Which is the rule working: a
        // retained key is forward secrecy traded on purpose, and it is bounded by the gap.
        let honest = alice
            .seal_message(&chan(), "chan_epoch_1", &dev, b"hello")
            .unwrap();
        assert_eq!(honest.pos, 1);
        assert_eq!(bob.open_message(&chan(), &honest).unwrap(), b"hello");
        assert_eq!(bob.chain_cost(&chan()), (1, 4));
    }

    #[test]
    fn a_sender_this_branch_never_named_creates_no_chain() {
        // ⛔ Rule 0. Keyed on two strings off the wire, the chain map is an allocation primitive: a
        // stranger asks for a fresh 32 KiB of skipped-key budget per invented device id, and the
        // per-chain cap becomes the attack's multiplier instead of its bound. ⇒ a chain exists only
        // for a sender the branch's own signed member set names, on a key id it lists as live.
        let (mut alice, mut bob, bundle, dev) = talking();
        let real = alice
            .seal_message(&chan(), "chan_epoch_1", &dev, b"hello")
            .unwrap();

        let mut forged_sender = real.clone();
        forged_sender.sender_did = "did:plc:mallory".into();
        assert_eq!(
            bob.open_message(&chan(), &forged_sender).unwrap_err(),
            EngineError::Invalid(
                "this branch's member set does not name that sender on that device"
            )
        );

        // ⓘ And a real member on a device this epoch never listed is the same refusal — coverage is
        // per key id, so a member with one live key does not vouch for a second.
        let mut forged_device = real.clone();
        forged_device.sender_key_id = "a-key-nobody-published".into();
        assert!(bob.open_message(&chan(), &forged_device).is_err());
        assert_eq!(bob.chain_cost(&chan()), (0, 0));

        // The positive control, and it is what makes the length meaningful: the same message from the
        // sender the branch does name allocates exactly one chain.
        assert!(bob.open_message(&chan(), &real).is_ok());
        assert_eq!(bob.chain_cost(&chan()).0, 1);
        assert_eq!(device_of(&bundle, "did:plc:alice"), dev);
    }

    #[test]
    fn a_position_inside_the_gap_is_kept_once_and_a_replay_is_refused() {
        // The other two rules. A message that arrives before the ones under it leaves holes, and the
        // keys for those holes are kept — forward secrecy traded on purpose, bounded by the gap and by
        // the epoch. ⚠ Consuming one is final: a replay and an evicted hole get the SAME refusal,
        // deliberately, because the engine must not tell a sender which of the two it just did.
        let (mut alice, mut bob, _bundle, dev) = talking();
        let msgs: Vec<_> = (0..3)
            .map(|i| {
                alice
                    .seal_message(&chan(), "chan_epoch_1", &dev, format!("m{i}").as_bytes())
                    .unwrap()
            })
            .collect();

        // The last one first: the chain jumps to 3 and keeps the two keys it stepped over.
        assert_eq!(bob.open_message(&chan(), &msgs[2]).unwrap(), b"m2");
        assert_eq!(bob.open_message(&chan(), &msgs[0]).unwrap(), b"m0");
        assert_eq!(
            bob.open_message(&chan(), &msgs[0]).unwrap_err(),
            EngineError::Invalid("this position has already been consumed")
        );
        assert_eq!(bob.open_message(&chan(), &msgs[1]).unwrap(), b"m1");
        assert_eq!(
            bob.open_message(&chan(), &msgs[2]).unwrap_err(),
            EngineError::Invalid("this position has already been consumed")
        );
    }

    #[test]
    fn the_branch_is_chosen_from_the_key_store_and_a_label_cannot_steer_it() {
        // ⚡⚡ D57. The branch feeds a KDF and an AAD, so a caller who names it does not get a wrong
        // answer — they choose the key schedule the message is judged under. ⇒ the engine derives it:
        // `channelTag` is `HKDF(epochRootKey, …)`, so producing one is proof of holding the root, and
        // a message is answered by matching its tag against the tags of the roots this engine HOLDS.
        let (mut alice, mut bob, _bundle, dev) = talking();
        let msg = alice
            .seal_message(&chan(), "chan_epoch_1", &dev, b"hello")
            .unwrap();
        // ⓘ And it is the *branch* tag, not the channel tag the epoch record itself is filed under —
        // two derivations, because a record cannot be filed under a name containing its own address.
        assert_ne!(
            msg.branch_tag,
            bob.channel_tag(&chan(), "chan_epoch_1").unwrap()
        );

        let mut mislabelled = msg.clone();
        mislabelled.branch_tag = "a-tag-nobody-holds-the-root-for".into();
        assert_eq!(
            bob.open_message(&chan(), &mislabelled).unwrap_err(),
            EngineError::Invalid(
                "no epoch key this engine holds for that channel answers the tag this message was filed under"
            )
        );
        assert_eq!(bob.chain_cost(&chan()), (0, 0));
        assert_eq!(bob.open_message(&chan(), &msg).unwrap(), b"hello");
    }

    #[test]
    fn a_restart_keeps_the_send_counter_and_every_position_already_consumed() {
        // ⚠⚠ Corrections 3 and 4 are both undone by a restart that forgets them: the send counter
        // would restart at 0 and spend one key's coordinates twice, and every receive chain would come
        // back at `next = 0` and treat a position it had already consumed as a fresh one. ⇒ the chains
        // are in the sealed checkpoint (format 4).
        let mut alice = engine("did:plc:alice", 1);
        let mut bob = engine("did:plc:bob", 2);
        // ⓘ Both device seeds are kept, because a restart without one restores the acceptance and not
        // the access (D48.2) — and this test is about what the restart carries, not about that rule.
        let a_mint = alice.mint_device_key("dev", NOW).unwrap();
        let am = EngineMember {
            did: alice.did().to_string(),
            is_operator: true,
            identity_cid: format!("bafy-{}", alice.did()),
            identity_seq: 1,
            device_keys: vec![a_mint.key.clone()],
        };
        let mint = bob.mint_device_key("dev", NOW).unwrap();
        let bm = EngineMember {
            did: bob.did().to_string(),
            is_operator: false,
            identity_cid: format!("bafy-{}", bob.did()),
            identity_seq: 1,
            device_keys: vec![mint.key.clone()],
        };
        let readings = vec![reading_of(&alice, &am), reading_of(&bob, &bm)];
        let bundle = provision(&mut alice, vec![am, bm]);
        accept(&mut bob, &bundle, readings.clone()).unwrap();
        sending(&mut alice, &bundle, &readings);
        let dev = device_of(&bundle, "did:plc:alice");

        let first = alice
            .seal_message(&chan(), "chan_epoch_1", &dev, b"one")
            .unwrap();
        assert_eq!(bob.open_message(&chan(), &first).unwrap(), b"one");

        // Alice's own counter survives her restart: the next position is 1, not 0 again.
        let alice_state = alice.export_channel_checkpoint(&chan()).unwrap();
        let mut alice_back = engine("did:plc:alice", 1);
        alice_back
            .load_device_key(&a_mint.key.key_id, &a_mint.seed)
            .unwrap();
        alice_back.import_channel_checkpoint(&alice_state).unwrap();
        assert_eq!(
            alice_back
                .seal_message(&chan(), "chan_epoch_1", &dev, b"two")
                .unwrap()
                .pos,
            1
        );

        // And Bob's consumed position stays consumed across his.
        let bob_state = bob.export_channel_checkpoint(&chan()).unwrap();
        let mut bob_back = engine("did:plc:bob", 2);
        bob_back
            .load_device_key(&mint.key.key_id, &mint.seed)
            .unwrap();
        bob_back.import_channel_checkpoint(&bob_state).unwrap();
        assert_eq!(
            bob_back.open_message(&chan(), &first).unwrap_err(),
            EngineError::Invalid("this position has already been consumed")
        );
    }

    #[test]
    fn a_forged_ciphertext_cannot_burn_the_position_of_a_real_one() {
        // ⚡⚡ **State moved before anything was authenticated.** The chain was advanced and the
        // position consumed to *produce* the key, and only then did AES-GCM say whether the message was
        // a message at all — so anything that could put bytes on the wire could spend every position in
        // advance and the real message behind it arrived as *already consumed*. ⓘ It needs no key: the
        // coordinates are public, and rule 0 only asks that the sender NAMED is a member.
        let (mut alice, mut bob, _bundle, dev) = talking();
        let real = alice
            .seal_message(&chan(), "chan_epoch_1", &dev, b"hello")
            .unwrap();

        let mut forged = real.clone();
        *forged.ciphertext.last_mut().expect("a ciphertext") ^= 1;
        // ⓘ Signed by Alice's own device, because since Q24 that is the only ciphertext that reaches
        // AES-GCM at all. The rule is unchanged and still load-bearing: a device can send bytes that do
        // not open — through a bug, or on purpose — and a position must not be spent on them.
        let forged = re_signed(&alice, forged);
        assert!(bob.open_message(&chan(), &forged).is_err());
        // ⛔ The work was done and **nothing was kept**: no chain exists, so no position was consumed
        // and no skipped key was retained. ⓘ The derivation count rises because the derivation really
        // ran — a counter that pretended otherwise would be measuring the fix rather than the cost.
        assert_eq!(bob.chain_cost(&chan()), (0, 2));
        assert_eq!(bob.open_message(&chan(), &real).unwrap(), b"hello");
        assert_eq!(bob.chain_cost(&chan()), (1, 4));

        // ⇒ And the same holds inside an established chain, where a forgery could otherwise consume a
        // position the chain has already reached and leave the honest message with no key at all.
        let second = alice
            .seal_message(&chan(), "chan_epoch_1", &dev, b"again")
            .unwrap();
        let mut forged_ahead = second.clone();
        forged_ahead.iv[0] ^= 1;
        let forged_ahead = re_signed(&alice, forged_ahead);
        assert!(bob.open_message(&chan(), &forged_ahead).is_err());
        assert_eq!(bob.open_message(&chan(), &second).unwrap(), b"again");
    }

    #[test]
    fn two_branches_that_share_a_root_do_not_share_a_key_schedule() {
        // ⚠⚠ **`channelTag` is `HKDF(root, channel)` and the branch is not in it**, so two records
        // whose minter reused one root answer the same tag — and the engine picked whichever of them a
        // hash map happened to yield first. The message sealed on the other branch is then judged under
        // a key schedule it was never sealed under, and *which* one is not even deterministic.
        let mut alice = engine("did:plc:alice", 1);
        let mut bob = engine("did:plc:bob", 2);
        let (am, bm) = (member_of(&mut alice, true), member_of(&mut bob, false));
        let readings = vec![reading_of(&alice, &am), reading_of(&bob, &bm)];
        let first = provision(&mut alice, vec![am.clone(), bm.clone()]);
        let second = provision_at(&mut alice, 2, Some(&first), vec![am, bm]);
        let dev = device_of(&first, "did:plc:alice");

        // ⓘ Alice writes on each branch **while it is her head**, which is the only time she may —
        // a chain she has moved on from is not one to send on ([`Engine::seal_message`]).
        for reader in [&mut alice, &mut bob] {
            accept(reader, &first, readings.clone()).unwrap();
        }
        let on_first = alice
            .seal_message(&chan(), "chan_epoch_1", &dev, b"older")
            .unwrap();
        for reader in [&mut alice, &mut bob] {
            accept(reader, &second, readings.clone()).unwrap();
            reader.force_shared_root(&chan(), "chan_epoch_1", "chan_epoch_2");
        }
        let on_second = alice
            .seal_message(&chan(), "chan_epoch_2", &dev, b"newer")
            .unwrap();

        // ⇒ Each opens on its own branch's schedule, and neither arrival order changes which.
        assert_eq!(bob.open_message(&chan(), &on_second).unwrap(), b"newer");
        assert_eq!(bob.open_message(&chan(), &on_first).unwrap(), b"older");
        assert_ne!(on_first.branch_tag, on_second.branch_tag);
        // Two chains, because two branches — the coordinate is unique across a channel's whole life
        // rather than inside one honest epoch of it.
        assert_eq!(bob.chain_cost(&chan()).0, 2);
    }

    #[test]
    fn only_the_sender_a_message_names_can_have_sealed_it() {
        // ⚠⚠ **Every member holds the epoch root, and the chain is derived from the root alone.** So a
        // member can derive the chain of a coordinate that names somebody *else* and seal a message
        // that opens correctly and is attributed to them. The AAD does not help: it binds the very
        // coordinates the forger chose. ⇒ what a ratchet alone gives is group authentication, and
        // nothing about which member wrote a message (Q24).
        let (mut alice, bob, _bundle, dev) = talking();
        // Everything below is derived from what **Bob**, an ordinary member, already holds — and the
        // forgery is signed, with Bob's own real device key, so nothing about it is malformed. It is
        // simply not Alice's.
        let root = bob.epoch_key(&chan(), "chan_epoch_1").unwrap().clone();
        let key = wisy_protocol::message::message_key_at(
            root.as_slice(),
            "bafy-chan_epoch_1",
            "did:plc:alice",
            &dev,
            0,
        )
        .unwrap();
        let coord = wisy_protocol::message::RatchetPos {
            branch_cid: "bafy-chan_epoch_1",
            sender_did: "did:plc:alice",
            key_id: &dev,
            pos: 0,
        };
        let iv = [7u8; NONCE_LEN];
        let branch_tag =
            derive_branch_tag(root.as_slice(), &channel_of(&chan()), "bafy-chan_epoch_1");
        let ciphertext =
            wisy_protocol::message::seal_v2(&key, &coord, &iv, b"alice never said this");
        let mallory = bob.device_keys.values().next().expect("Bob's own device");
        let forged = EngineSealedMessage {
            branch_tag: branch_tag.clone(),
            sender_did: "did:plc:alice".into(),
            sender_key_id: dev.clone(),
            pos: 0,
            iv: iv.to_vec(),
            ciphertext: ciphertext.clone(),
            signature: message::sign_message(
                mallory,
                &SealedMessage {
                    protocol_version: PROTOCOL_VERSION,
                    branch_tag: &branch_tag,
                    sender_did: "did:plc:alice",
                    sender_key_id: &dev,
                    pos: 0,
                    iv: &iv,
                    ciphertext: &ciphertext,
                },
            )
            .to_vec(),
        };

        // ⇒ Alice's own engine refuses a message attributed to Alice that Alice never sent, and the
        // refusal names the reason rather than falling through to *it did not decrypt*.
        assert_eq!(
            alice.open_message(&chan(), &forged).unwrap_err(),
            EngineError::Invalid("this message is not signed by the device it says wrote it")
        );
        // ⛔ And nothing was spent: the check runs before a single derivation, so a forgery inside the
        // gap now costs one Ed25519 verification rather than up to `MAX_FORWARD_GAP` HKDF steps —
        // which is the residual D58 left standing.
        assert_eq!(alice.chain_cost(&chan()), (0, 0));
    }

    #[test]
    fn a_tampered_signature_leaves_the_chain_exactly_where_it_was() {
        let (mut alice, mut bob, _bundle, dev) = talking();
        let real = alice
            .seal_message(&chan(), "chan_epoch_1", &dev, b"hello")
            .unwrap();

        let mut tampered = real.clone();
        tampered.signature[0] ^= 1;
        assert_eq!(
            bob.open_message(&chan(), &tampered).unwrap_err(),
            EngineError::Invalid("this message is not signed by the device it says wrote it")
        );
        assert_eq!(bob.chain_cost(&chan()), (0, 0));
        // The positive control, and the proof that the refusal cost the honest message nothing.
        assert_eq!(bob.open_message(&chan(), &real).unwrap(), b"hello");
    }

    #[test]
    fn a_signature_does_not_carry_to_another_branch() {
        // ⚠⚠ The replay this would be without `branchTag` in the transcript: one message, relabelled
        // onto a branch it was never written for, arriving with a signature that still verifies. What
        // stops it is that the signature covers the label — so the refusal is *not signed for here*
        // rather than *it did not decrypt*, and only one of those two is a rule.
        let mut alice = engine("did:plc:alice", 1);
        let mut bob = engine("did:plc:bob", 2);
        let (am, bm) = (member_of(&mut alice, true), member_of(&mut bob, false));
        let readings = vec![reading_of(&alice, &am), reading_of(&bob, &bm)];
        let first = provision(&mut alice, vec![am.clone(), bm.clone()]);
        let second = provision_at(&mut alice, 2, Some(&first), vec![am, bm]);
        let dev = device_of(&first, "did:plc:alice");
        // ⓘ Each message is written while its own epoch is the head — see the note in
        // `two_branches_that_share_a_root_do_not_share_a_key_schedule`.
        for reader in [&mut alice, &mut bob] {
            accept(reader, &first, readings.clone()).unwrap();
        }
        let on_first = alice
            .seal_message(&chan(), "chan_epoch_1", &dev, b"older")
            .unwrap();
        for reader in [&mut alice, &mut bob] {
            accept(reader, &second, readings.clone()).unwrap();
        }
        let on_second = alice
            .seal_message(&chan(), "chan_epoch_2", &dev, b"newer")
            .unwrap();

        // Everything the forger controls is kept: the same author, device, position, nonce and
        // ciphertext. Only the branch it claims to belong to is rewritten.
        let mut moved = on_first.clone();
        moved.branch_tag = on_second.branch_tag.clone();
        assert_eq!(
            bob.open_message(&chan(), &moved).unwrap_err(),
            EngineError::Invalid("this message is not signed by the device it says wrote it")
        );
        assert_eq!(bob.chain_cost(&chan()), (0, 0));

        // Each on its own branch opens, which is what makes the refusal above about the branch.
        assert_eq!(bob.open_message(&chan(), &on_first).unwrap(), b"older");
        assert_eq!(bob.open_message(&chan(), &on_second).unwrap(), b"newer");
    }

    /// Alice's channel with Bob reading it, both members' records resolved, and Alice able to send.
    ///
    /// ⓘ Returns the pieces a rotation test needs: the member descriptors and the readings, so a
    /// second epoch can be minted under a *new* identity for Alice.
    #[allow(clippy::type_complexity)]
    fn talking_with_records() -> (
        Engine,
        Engine,
        EngineBundle,
        (EngineMember, EngineMember),
        Vec<EngineLocatedIdentity>,
        String,
    ) {
        let mut alice = engine("did:plc:alice", 1);
        let mut bob = engine("did:plc:bob", 2);
        let (am, bm) = (member_of(&mut alice, true), member_of(&mut bob, false));
        let readings = vec![reading_of(&alice, &am), reading_of(&bob, &bm)];
        let bundle = provision(&mut alice, vec![am.clone(), bm.clone()]);
        accept(&mut bob, &bundle, readings.clone()).unwrap();
        sending(&mut alice, &bundle, &readings);
        let dev = device_of(&bundle, "did:plc:alice");
        (alice, bob, bundle, (am, bm), readings, dev)
    }

    #[test]
    fn a_message_still_opens_after_its_sender_rotates_their_whole_identity() {
        // ⚠⚠ **A verify key used to live on the identity's *head* link, and a rotation replaces the
        // head.** So the moment Alice re-keyed, every message she had already written became
        // unreadable — not refused as a forgery, refused as *no record names that device key*, which is
        // the same sentence a real impostor gets. ⇒ what a signature was written under is history, and
        // history is not a field the present overwrites.
        let (mut alice, mut bob, first, (_am, bm), readings, dev) = talking_with_records();
        let early = alice
            .seal_message(&chan(), "chan_epoch_1", &dev, b"before the rotation")
            .unwrap();
        let delayed = alice
            .seal_message(&chan(), "chan_epoch_1", &dev, b"delayed in the network")
            .unwrap();
        assert_eq!(
            bob.open_message(&chan(), &early).unwrap(),
            b"before the rotation"
        );

        // Alice re-keys, and the epoch after it carries her new identity and her new device — so what
        // Bob knows about *who Alice is* is now the new record, and the old package is behind him.
        let mut alice2 = engine("did:plc:alice", 9);
        let (am2, alices) = rotate(&alice, &mut alice2, 2, "2026-07-26T00:00:00.000Z");
        let second = provision_at(&mut alice2, 2, Some(&first), vec![am2, bm]);
        accept(&mut bob, &second, vec![alices, readings[1].clone()]).unwrap();

        // ⇒ The message that was still in flight when she re-keyed is still hers, and still opens.
        assert_eq!(
            bob.open_message(&chan(), &delayed).unwrap(),
            b"delayed in the network"
        );
    }

    #[test]
    fn a_message_still_opens_after_its_package_leaves_the_current_record() {
        // ⚡ A package may be pruned from a later identity record once it is past `notAfter`
        // (`device.rs`'s `MAX_DEVICE_KEYS` note), and that is legitimate. What must not follow is that
        // the messages it signed stop being checkable — so the catalog keeps what the record drops.
        let (mut alice, mut bob, _first, _members, _readings, dev) = talking_with_records();
        let mine = alice
            .seal_message(
                &chan(),
                "chan_epoch_1",
                &dev,
                b"signed by a package since pruned",
            )
            .unwrap();
        assert!(bob.open_message(&chan(), &mine).is_ok());

        // Alice publishes a record that no longer lists that package at all.
        let pruned = alice.sign_identity_record(
            "2026-08-26T00:00:00.000Z",
            None,
            EngineDeviceList {
                identity_seq: 7,
                keys: Vec::new(),
            },
        );
        bob.identities
            .get_mut("did:plc:alice")
            .expect("Alice is established")
            .admit(&pruned, &verify_identity_record(&pruned).unwrap(), None)
            .unwrap();

        // ⇒ The key id is gone from who she is now, and the catalog still says what it was.
        assert!(bob
            .devices
            .contains_key(&("did:plc:alice".to_string(), dev.clone())));
        let again = alice
            .seal_message(&chan(), "chan_epoch_1", &dev, b"and this one too")
            .unwrap();
        assert!(bob.open_message(&chan(), &again).is_ok());
    }

    #[test]
    fn the_head_signing_key_cannot_stand_in_for_a_branchs_historical_one() {
        // ⚠⚠ **The catalog answers *what is this key*, and the branch answers *may this key speak*.**
        // Collapse the two — look the verify key up by *person* rather than by key id — and a device
        // Alice minted today verifies a message claiming a key id from a month ago, which is exactly
        // the substitution a signature is supposed to make impossible.
        let (mut alice, mut bob, _bundle, _members, _readings, dev) = talking_with_records();
        let real = alice
            .seal_message(&chan(), "chan_epoch_1", &dev, b"hello")
            .unwrap();

        // Alice's *newer* device, established for her but named by no branch of this epoch.
        let newer = alice.mint_device_key("laptop", NOW + 1).unwrap();
        bob.adopt_devices(vec![(
            ("did:plc:alice".to_string(), newer.key.key_id.clone()),
            to_array::<SIGN_KEY_LEN>(&newer.key.signing_public, "32").unwrap(),
        )])
        .unwrap();

        // The forgery keeps the historical key id — the one the branch admits — and signs with the
        // newer key. It is refused because the key id names the key, not the person.
        let mut moved = real.clone();
        moved.signature = message::sign_message(
            alice
                .device_keys
                .get(&newer.key.key_id)
                .expect("just minted"),
            &signed_view(&moved, PROTOCOL_VERSION),
        )
        .to_vec();
        assert_eq!(
            bob.open_message(&chan(), &moved).unwrap_err(),
            EngineError::Invalid("this message is not signed by the device it says wrote it")
        );
        assert_eq!(bob.chain_cost(&chan()), (0, 0));
        assert_eq!(bob.open_message(&chan(), &real).unwrap(), b"hello");
    }

    #[test]
    fn a_sender_whose_identity_was_never_established_cannot_be_attributed() {
        // ⚡⚡ **The verify key comes from the member's own signed record, never from the epoch's
        // snapshot of it.** A minter writes the snapshot, and a minter is exactly the party a signature
        // has to be safe against — so a reader that never resolved Bob has no key to judge Bob's
        // messages under, and says so instead of guessing. ⚠ The honest cost: a member accepted
        // `unverified` is unreadable until their record is resolved.
        let mut alice = engine("did:plc:alice", 1);
        let mut bob = engine("did:plc:bob", 2);
        let mut carol = engine("did:plc:carol", 3);
        let am = member_of(&mut alice, true);
        let bm = member_of(&mut bob, false);
        let cm = member_of(&mut carol, false);
        let everyone = vec![
            reading_of(&alice, &am),
            reading_of(&bob, &bm),
            reading_of(&carol, &cm),
        ];
        let bundle = provision(&mut alice, vec![am.clone(), bm, cm]);
        accept(&mut bob, &bundle, everyone.clone()).unwrap();
        accept(&mut alice, &bundle, everyone.clone()).unwrap();

        let bob_dev = device_of(&bundle, "did:plc:bob");
        let real = bob
            .seal_message(&chan(), "chan_epoch_1", &bob_dev, b"hello")
            .unwrap();
        assert_eq!(alice.open_message(&chan(), &real).unwrap(), b"hello");

        // ⇒ Carol accepted the same epoch and holds the same root, having resolved only its minter.
        // The root opens the ciphertext; nothing here can say it was Bob who wrote it.
        accept(&mut carol, &bundle, vec![reading_of(&alice, &am)]).unwrap();
        assert!(carol.holds_epoch(&chan(), "chan_epoch_1"));
        assert_eq!(
            carol.open_message(&chan(), &real).unwrap_err(),
            EngineError::Invalid(
                "no identity record this engine has established for that sender names the device key it claims"
            )
        );
    }

    #[test]
    fn evidence_that_arrives_late_makes_a_sender_readable_without_a_new_epoch() {
        // ⚡⚡ **An outage on one member's PDS used to be permanent for the life of the epoch.** Bob
        // accepts a genesis he could not resolve Alice for — legitimate, and recorded as `unverified`.
        // Since [[D60]] her messages then have no verify key, so they are refused by name. Handing the
        // record in afterwards did nothing at all: re-presenting the head returned early, before the
        // evidence beside it was looked at. ⇒ the only ways back were a new epoch or a fresh engine.
        let mut alice = engine("did:plc:alice", 1);
        let mut bob = engine("did:plc:bob", 2);
        let mut carol = engine("did:plc:carol", 3);
        let (am, bm, cm) = (
            member_of(&mut alice, true),
            member_of(&mut bob, false),
            member_of(&mut carol, false),
        );
        let readings = vec![
            reading_of(&alice, &am),
            reading_of(&bob, &bm),
            reading_of(&carol, &cm),
        ];
        let bundle = provision(&mut alice, vec![am, bm, cm]);
        sending(&mut alice, &bundle, &readings);

        // Carol accepts having resolved only the minter's own record — which is all acceptance
        // requires — because Bob's PDS was down when the epoch arrived.
        let accepted = accept(&mut carol, &bundle, vec![readings[0].clone()]).unwrap();
        assert_eq!(
            accepted.unverified,
            vec!["did:plc:bob".to_string(), "did:plc:carol".to_string()]
        );

        accept(&mut bob, &bundle, readings.clone()).unwrap();
        let bobs_dev = device_of(&bundle, "did:plc:bob");
        let his = bob
            .seal_message(&chan(), "chan_epoch_1", &bobs_dev, b"hello from bob")
            .unwrap();
        // Bob's message is unattributable while his record is missing — refused by name, and before a
        // single derivation runs.
        assert_eq!(
            carol.open_message(&chan(), &his).unwrap_err(),
            EngineError::Invalid(
                "no identity record this engine has established for that sender names the device key it claims"
            )
        );
        assert_eq!(carol.chain_cost(&chan()), (0, 0));

        // ⇒ His PDS answers, the caller re-presents **the same record** with the evidence beside it,
        // and that is the whole of the recovery: no new epoch, no restart, no re-walk.
        let before = carol.channel_head(&chan()).unwrap();
        let enriched = accept(&mut carol, &bundle, readings.clone()).unwrap();
        assert!(enriched.unverified.is_empty());
        assert_eq!(
            enriched
                .confirmed
                .iter()
                .map(|c| c.did.as_str())
                .collect::<Vec<_>>(),
            vec!["did:plc:alice", "did:plc:bob", "did:plc:carol"]
        );
        assert_eq!(
            carol.open_message(&chan(), &his).unwrap(),
            b"hello from bob"
        );

        // ⚠⚠ And the chain it accepted did not move: evidence answers *who*, and *which record this
        // channel continued from* was settled by the acceptance.
        let after = carol.channel_head(&chan()).unwrap();
        assert_eq!(
            (after.cid, after.epoch_number),
            (before.cid, before.epoch_number)
        );
        // ⓘ Nor did it forget what it had already heard — a position consumed stays consumed.
        assert_eq!(
            carol.open_message(&chan(), &his).unwrap_err(),
            EngineError::Invalid("this position has already been consumed")
        );
    }

    #[test]
    fn late_evidence_about_somebody_this_epoch_does_not_cite_establishes_nothing() {
        // ⚠ The enrichment path runs the same coverage rule as an acceptance, and for the same reason:
        // a record resolved at some other address than the one the epoch cites answers a different
        // question. ⇒ it is `unverified` there and it is nothing here.
        let (_alice, bob, bundle, (_am, bm), readings, _dev) = talking_with_records();
        let mut carol = engine("did:plc:carol", 3);
        accept(&mut carol, &bundle, vec![readings[0].clone()]).unwrap();

        let mut elsewhere = reading_of(&bob, &bm);
        elsewhere.cid = "bafy-some-other-record".into();
        let answered = accept(&mut carol, &bundle, vec![elsewhere]).unwrap();
        assert_eq!(answered.unverified, vec!["did:plc:bob".to_string()]);
        assert!(!carol.identities.contains_key("did:plc:bob"));
    }

    #[test]
    fn a_device_this_branch_never_named_cannot_send_and_the_counter_does_not_move() {
        // ⚡⚡ **Holding a device key and being admitted on it are two facts, and only one of them was
        // checked.** A key minted after the epoch was cut — or revoked, or expired — is loaded here and
        // named by nothing the branch signed, so every recipient refuses the message by rule 0. Sending
        // it anyway spends a position on the chain that nobody will ever be able to fill.
        let (mut alice, mut bob, _bundle, _members, _readings, dev) = talking_with_records();
        let unlisted = alice.mint_device_key("laptop", NOW + 1).unwrap();

        assert_eq!(
            alice
                .seal_message(
                    &chan(),
                    "chan_epoch_1",
                    &unlisted.key.key_id,
                    b"from a stranger"
                )
                .unwrap_err(),
            EngineError::Invalid(
                "this branch's member set does not name this identity on that device key"
            )
        );
        // ⇒ And the position the honest device would have used is untouched: the next message is 0.
        let real = alice
            .seal_message(&chan(), "chan_epoch_1", &dev, b"from the device it names")
            .unwrap();
        assert_eq!(real.pos, 0);
        assert_eq!(
            bob.open_message(&chan(), &real).unwrap(),
            b"from the device it names"
        );
    }

    #[test]
    fn a_branch_the_chain_has_left_is_not_one_to_send_on() {
        // ⚠⚠ **A chain that restarts writes a second message at a coordinate one key has already
        // used.** Which is exactly what an old branch does once its chain state has been erased — or
        // once its root has come back out of the History Vault, where no chain state comes with it.
        // ⇒ the rule is derived rather than flagged: you send into the epoch the chain arrived at.
        let (mut alice, _bob, first, (am, bm), readings, dev) = talking_with_records();
        assert!(alice
            .seal_message(&chan(), "chan_epoch_1", &dev, b"while it is the head")
            .is_ok());

        let second = provision_at(&mut alice, 2, Some(&first), vec![am, bm]);
        accept(&mut alice, &second, readings).unwrap();
        assert_eq!(
            alice
                .seal_message(&chan(), "chan_epoch_1", &dev, b"after moving on")
                .unwrap_err(),
            EngineError::Invalid(
                "this epoch is not the channel's accepted head, and a chain that has been left is not one to send on"
            )
        );
    }

    #[test]
    fn forgetting_an_epoch_takes_every_key_derived_from_it() {
        // ⚡⚡ **`forget_epoch` reached the root and stopped there.** A receive chain key opens every
        // position from where it stands onwards and the skipped map is a pile of message keys held on
        // purpose — so the erasure left behind precisely the secrets the root was erased to destroy,
        // and sealed them into every checkpoint written afterwards.
        let (mut alice, mut bob, bundle, _members, _readings, dev) = talking_with_records();
        let cid = format!("bafy-{}", bundle.epoch_id);
        for text in [b"one".as_slice(), b"two".as_slice()] {
            let msg = alice
                .seal_message(&chan(), "chan_epoch_1", &dev, text)
                .unwrap();
            bob.open_message(&chan(), &msg).unwrap();
        }
        assert!(bob.channels[&chan()]
            .chains
            .branches()
            .contains(cid.as_str()));

        bob.forget_epoch(&chan(), "chan_epoch_1");
        assert!(!bob.holds_epoch(&chan(), "chan_epoch_1"));
        assert!(bob.channels[&chan()].chains.branches().is_empty());

        // ⚠⚠ And the checkpoint written after it carries nothing of that branch either — asserted on
        // the sealed bytes, because *the field is gone from the struct* is a claim about a struct.
        let sealed = bob.export_channel_checkpoint(&chan()).unwrap();
        let iv = b64_decode(&sealed.iv).unwrap();
        let ciphertext = b64_decode(&sealed.ciphertext).unwrap();
        let bytes = checkpoint::open_checkpoint(
            &bob.identity.ecdh().scalar_bytes(),
            &sealing::SealedField {
                iv: to_array::<12>(&iv, "iv").unwrap(),
                ciphertext,
            },
        )
        .unwrap();
        let text = String::from_utf8_lossy(&bytes);
        assert_eq!(
            text.matches(cid.as_str()).count(),
            1,
            "only the head bundle names the branch; no chain does"
        );
        assert!(!text.contains("\"skipped\""));
    }

    #[test]
    fn a_message_is_checked_under_the_version_its_branch_was_written_at() {
        // ⚠⚠ **A signature covers the protocol version, and the constant is the version this build
        // *reads* at.** They agree today and will not after the next break — at which point every
        // message of every earlier epoch, including the ones a History Vault restore exists to give
        // back, would fail to verify. ⇒ the number travels with the branch, where it was signed.
        let (mut alice, mut bob, _bundle, _members, _readings, dev) = talking_with_records();
        // Both parties pin this branch at a version that is not the compile-time one. Nothing else
        // changes: the same root, the same record, the same device.
        let older = PROTOCOL_VERSION - 1;
        for e in [&mut alice, &mut bob] {
            e.epoch_keys
                .get_mut(&(chan(), "chan_epoch_1".to_string()))
                .and_then(|h| h.branch.as_mut())
                .expect("a branch")
                .protocol_version = older;
        }
        let msg = alice
            .seal_message(
                &chan(),
                "chan_epoch_1",
                &dev,
                b"written under an older rule",
            )
            .unwrap();
        // The signature really is over the older transcript, and not the compile-time one.
        let key = bob.devices[&("did:plc:alice".to_string(), dev.clone())];
        assert!(message::verify_message(
            &key,
            &signed_view(&msg, older),
            &to_array::<64>(&msg.signature, "sig").unwrap()
        )
        .is_ok());
        assert!(message::verify_message(
            &key,
            &signed_view(&msg, PROTOCOL_VERSION),
            &to_array::<64>(&msg.signature, "sig").unwrap()
        )
        .is_err());
        // ⇒ And the engine reads it under the branch's number, so it opens.
        assert_eq!(
            bob.open_message(&chan(), &msg).unwrap(),
            b"written under an older rule"
        );
    }

    #[test]
    fn chains_and_skipped_keys_grow_with_every_admitted_device_and_nothing_caps_them() {
        // ⚠⚠ **This test asserts a FAULT, not a guarantee, and it inverts the day a total bound
        // lands.** Rule 0 bounds the chain map *per branch* by the signed member set — which is a real
        // bound and the right one, because it takes an admission to move it. What it is not is a bound
        // on **memory**: on an `open` channel an adversary admits themselves as many times as they
        // like, and each admitted DID may publish up to `MAX_DEVICE_KEYS` packages. ⇒ chains ×
        // (32 KiB of retained holes each) is a product of two numbers this engine does not choose.
        //
        // ⓘ **Counted, never timed.** An allocator's clock measures the machine; a length measures the
        // claim. See the analysis in `DESIGN_REVIEW` — the honest minimal boundary is a ceiling that
        // **refuses a new chain** rather than an eviction policy, because any eviction an attacker can
        // steer drops an honest chain, and the member limit that keeps the ceiling out of reach is a
        // product decision rather than the engine's.
        const SYBILS: usize = 3;
        const DEVICES_PER_SYBIL: usize = 2;
        const GAP: u64 = 20;

        let mut alice = engine("did:plc:alice", 1);
        let mut sybils: Vec<Engine> = (0..SYBILS)
            .map(|i| engine(&format!("did:plc:sybil{i}"), 40 + i as u8))
            .collect();
        let mut members = vec![member_of(&mut alice, true)];
        for (i, s) in sybils.iter_mut().enumerate() {
            let keys: Vec<EngineDeviceKey> = (0..DEVICES_PER_SYBIL)
                .map(|d| {
                    s.mint_device_key(&format!("dev{d}"), NOW)
                        .unwrap()
                        .key
                        .clone()
                })
                .collect();
            members.push(EngineMember {
                did: format!("did:plc:sybil{i}"),
                is_operator: false,
                identity_cid: format!("bafy-did:plc:sybil{i}"),
                identity_seq: 1,
                device_keys: keys,
            });
        }
        let readings: Vec<EngineLocatedIdentity> =
            core::iter::once(reading_of(&alice, &members[0]))
                .chain(
                    sybils
                        .iter()
                        .zip(&members[1..])
                        .map(|(s, m)| reading_of(s, m)),
                )
                .collect();
        let bundle = provision(&mut alice, members.clone());
        sending(&mut alice, &bundle, &readings);
        for s in sybils.iter_mut() {
            accept(s, &bundle, readings.clone()).unwrap();
        }

        // Every sybil device speaks once, at a position `GAP` ahead of its chain — which is ordinary
        // behaviour for a device catching up, and leaves `GAP` retained keys behind it.
        for (i, s) in sybils.iter_mut().enumerate() {
            for key_id in &members[i + 1].device_keys {
                let mut last = None;
                for _ in 0..=GAP {
                    last = Some(
                        s.seal_message(&chan(), "chan_epoch_1", &key_id.key_id, b"x")
                            .unwrap(),
                    );
                }
                alice
                    .open_message(&chan(), &last.expect("one message"))
                    .unwrap();
            }
        }

        let chains = alice.channels[&chan()].chains.recv_chains();
        let skipped = alice.channels[&chan()].chains.skipped_keys();
        assert_eq!(chains, SYBILS * DEVICES_PER_SYBIL);
        assert_eq!(skipped as u64, chains as u64 * GAP);
        // ⛔ The assertion that is the fault: nothing anywhere refused, and both numbers are a linear
        // function of how many identities a channel admitted. When the bound lands, this becomes a
        // refusal with a name and this test is rewritten to assert it.
        assert!(
            chains > 0 && skipped > 0,
            "no ceiling exists yet — see DESIGN_REVIEW's resource-bound analysis"
        );
    }

    #[test]
    fn a_platform_with_no_randomness_refuses_rather_than_ending_the_process() {
        // ⚠⚠ **`expect("OS randomness is available")` is the assumption, not the fact.** A sandbox with
        // no `getrandom(2)`, a browser with no `crypto` on the global, a container out of descriptors —
        // and in a release build with `panic = "abort"` the answer was the process, gone, mid-mint.
        let mut alice = engine("did:plc:alice", 1);
        wisy_crypto::random::fault::fail_after(0);
        let minted = alice.mint_device_key("phone", NOW);
        let drawn = create_dna("did:plc:alice");
        wisy_crypto::random::fault::restore();
        assert_eq!(minted.err(), Some(EngineError::RandomnessUnavailable));
        assert_eq!(drawn.err(), Some(EngineError::RandomnessUnavailable));
        // ⓘ And nothing was installed by the mint that failed.
        assert!(alice.device_keys.is_empty());
    }

    #[test]
    fn a_nonce_that_could_not_be_drawn_leaves_the_send_counter_where_it_was() {
        // ⚡⚡ **The order inside `seal_message` is the whole assertion.** Drawing the nonce *after*
        // `send_at` would burn a position on a message that was never written — every reader keeps that
        // position as a hole for the life of the epoch, and the sender can never fill it, because the
        // counter only goes forward.
        let (mut alice, mut bob, _bundle, _members, _readings, dev) = talking_with_records();
        wisy_crypto::random::fault::fail_after(0);
        let refused = alice.seal_message(&chan(), "chan_epoch_1", &dev, b"never written");
        wisy_crypto::random::fault::restore();
        assert_eq!(refused.err(), Some(EngineError::RandomnessUnavailable));

        let real = alice
            .seal_message(&chan(), "chan_epoch_1", &dev, b"the first thing said here")
            .unwrap();
        assert_eq!(real.pos, 0);
        assert_eq!(
            bob.open_message(&chan(), &real).unwrap(),
            b"the first thing said here"
        );
    }

    #[test]
    fn message_needs_the_held_key() {
        let mut alice = engine("did:plc:alice", 1);
        // No epoch provisioned/unwrapped yet.
        assert_eq!(
            alice
                .seal_message(&chan(), "chan_epoch_1", "dev", b"x")
                .unwrap_err(),
            EngineError::Invalid("epoch key not held")
        );
    }

    #[test]
    fn epoch_ref_roundtrip_through_engine() {
        let mut alice = engine("did:plc:alice", 1);
        let members = vec![member_of(&mut alice, true)];
        provision(&mut alice, members);
        let reference = EngineEpochRef {
            channel: chan(),
            epoch_id: "chan_epoch_1".into(),
            epoch_number: 1,
            previous_epoch_id: None,
        };
        let env = alice
            .encrypt_epoch_ref(&chan(), "chan_epoch_1", &reference)
            .unwrap();
        assert_eq!(
            alice
                .decrypt_epoch_ref(&chan(), "chan_epoch_1", &env)
                .unwrap(),
            reference
        );
    }

    #[test]
    fn forget_epoch_drops_the_key() {
        let mut alice = engine("did:plc:alice", 1);
        let members = vec![member_of(&mut alice, true)];
        provision(&mut alice, members);
        assert!(alice.holds_epoch(&chan(), "chan_epoch_1"));
        alice.forget_epoch(&chan(), "chan_epoch_1");
        assert!(!alice.holds_epoch(&chan(), "chan_epoch_1"));
        assert_eq!(
            alice
                .seal_message(&chan(), "chan_epoch_1", "dev", b"x")
                .unwrap_err(),
            EngineError::Invalid("epoch key not held")
        );
    }

    #[test]
    fn a_seed_of_the_wrong_length_is_rejected() {
        // ⓘ The only refusal left in the constructor. A 32-byte seed is never out of range — the P-256
        // scalar is drawn from it by rejection sampling rather than handed in — so what a caller can
        // still get wrong is the length, and nothing else.
        assert_eq!(
            Engine::from_identity_seed("did:plc:x", &[0u8; 16]).err(),
            Some(EngineError::Invalid("identity seed must be 32 bytes"))
        );
        assert!(Engine::from_identity_seed("did:plc:x", &[0u8; 32]).is_ok());
    }

    // --- the DNA code --------------------------------------------------------

    #[test]
    fn a_dna_code_restores_the_same_account_and_nothing_else() {
        let dna = create_dna("did:plc:alice").unwrap();
        assert_ne!(
            dna.identity_seed, dna.vault_seed,
            "the two seeds are independent draws"
        );

        let restored = decode_dna(&encode_dna(&dna).unwrap()).unwrap();
        assert_eq!(restored.did, "did:plc:alice");
        assert_eq!(restored.identity_seed, dna.identity_seed);
        assert_eq!(restored.vault_seed, dna.vault_seed);

        // ⚡ The claim the code exists for: an engine built from a restored seed *is* the same person.
        let original = Engine::from_identity_seed(&dna.did, &dna.identity_seed).unwrap();
        let elsewhere = Engine::from_identity_seed(&restored.did, &restored.identity_seed).unwrap();
        assert_eq!(original.fingerprints(), elsewhere.fingerprints());
        assert_eq!(original.shadow_seal().code, elsewhere.shadow_seal().code);

        // ⓘ And a second draw under the same DID is a different account — the DID is not the identity.
        let again = create_dna("did:plc:alice").unwrap();
        assert_ne!(again.identity_seed, dna.identity_seed);
    }

    #[test]
    fn an_old_key_code_is_refused_by_number_and_a_stranger_by_name() {
        // ⚠⚠ Not the same refusal. A `WISY-KEY-1` code is a real backup of a real account in the key
        // model protocol 5 replaced, and a client can only offer the right sentence — *this is an
        // older code, and there is no migration* — if the refusal says which version it was holding.
        assert_eq!(
            decode_dna("WISY-KEY-1.eyJkaWQiOiJkaWQ6cGxjOmFsaWNlIn0").err(),
            Some(EngineError::UnsupportedVersion(1))
        );
        assert_eq!(
            decode_dna("just some text").err(),
            Some(EngineError::Invalid("not a Wisy key code"))
        );
        assert_eq!(
            decode_dna("WISY-KEY-2.!!!!").err(),
            Some(EngineError::Invalid("this key code is damaged"))
        );
    }

    #[test]
    fn a_dna_value_the_host_built_wrong_is_refused_rather_than_written() {
        // ⓘ `EngineDna` crosses the boundary, so its fields are a caller's to get wrong — and a code
        // written over a 31-byte seed is a backup that restores nothing.
        let mut dna = create_dna("did:plc:alice").unwrap();
        dna.identity_seed.pop();
        assert_eq!(
            encode_dna(&dna).err(),
            Some(EngineError::Invalid("identity seed must be 32 bytes"))
        );

        let mut nameless = create_dna("").unwrap();
        nameless.did = String::new();
        assert_eq!(
            encode_dna(&nameless).err(),
            Some(EngineError::Invalid("a DNA code must name a DID"))
        );
    }

    #[test]
    fn the_two_secret_bearing_types_never_print_what_they_carry() {
        // ⚠⚠ A derived `Debug` puts a whole account into any log line, and it takes no mistake to
        // reach one: `unwrap()` on a `Result` holding either of these prints it, and CI output is
        // public. ⓘ These two types are the only ones on this boundary that carry a secret at all.
        let dna = create_dna("did:plc:alice").unwrap();
        let shown = format!("{dna:?}");
        assert!(shown.contains("did:plc:alice"));
        for byte in dna.identity_seed.iter().chain(dna.vault_seed.iter()) {
            // The seeds are random, so this asserts on the rendering rather than on a fixed string:
            // a derived `Debug` writes each byte as a decimal number.
            assert!(!shown.contains(&format!("{byte}, ")), "{shown}");
        }

        let mut alice = engine("did:plc:alice", 1);
        let mint = alice.mint_device_key("phone", NOW).unwrap();
        let shown = format!("{mint:?}");
        assert!(shown.contains(&mint.key.key_id), "the public half prints");
        assert!(!shown.contains(&mint.seed), "{shown}");
    }

    #[test]
    fn a_secret_bearing_value_is_wiped_when_it_goes() {
        // ⓘ Asserted through a clone, because the original is what a caller keeps. What this covers is
        // the engine's own copy — once a seed has crossed into a `Uint8Array` or a Swift `Data` its
        // lifetime belongs to the host, and no Rust type can reach it. That is a reason to leave
        // nothing behind on this side rather than a reason to leave both.
        let dna = create_dna("did:plc:alice").unwrap();
        let mut copy = dna.clone();
        assert_eq!(copy.identity_seed.len(), 32);
        // Exactly what the `Drop` impl runs — called here so the result is observable rather than
        // asserted about a value that has already gone.
        copy.identity_seed.zeroize();
        copy.vault_seed.zeroize();
        assert!(copy.identity_seed.is_empty());
        assert!(copy.vault_seed.is_empty());
        // ⓘ And the original is untouched: wiping a clone is not wiping the value.
        assert_eq!(dna.identity_seed.len(), 32);
        assert_ne!(dna.identity_seed, vec![0u8; 32]);
    }

    // --- sealing a value to yourself ----------------------------------------

    #[test]
    fn a_self_index_value_comes_back_on_a_new_engine_from_the_same_scalar() {
        // The claim the whole primitive exists for: restore the identity somewhere that has never
        // seen this channel, and the address on your own record still reads.
        let sealed = engine("did:plc:a", 1)
            .seal_self_index("at://did:plc:a/coll/rkey")
            .unwrap();
        assert_eq!(
            engine("did:plc:a", 1).open_self_index(&sealed).unwrap(),
            "at://did:plc:a/coll/rkey"
        );
    }

    #[test]
    fn another_identity_cannot_open_a_self_index_value() {
        let sealed = engine("did:plc:a", 1)
            .seal_self_index("at://did:plc:a/coll/rkey")
            .unwrap();
        assert!(engine("did:plc:b", 2).open_self_index(&sealed).is_err());
    }

    #[test]
    fn a_malformed_self_index_envelope_is_refused_rather_than_panicking() {
        let e = engine("did:plc:a", 1);
        let short = EngineSealedField {
            iv: b64(&[0u8; 8]),
            ciphertext: b64(&[0u8; 32]),
        };
        assert_eq!(
            e.open_self_index(&short).err(),
            Some(EngineError::Invalid("sealed field iv must be 12 bytes"))
        );
    }

    // --- identity records ---------------------------------------------------

    #[test]
    fn identity_record_sign_and_verify() {
        let alice = engine("did:plc:alice", 1);
        let record = alice.sign_identity_record(
            "2026-07-25T00:00:00.000Z",
            Some("alice.wisy.network"),
            devices(1, vec![]),
        );
        assert_eq!(
            verify_identity_record(&record).unwrap(),
            alice.fingerprints()
        );
    }

    #[test]
    fn a_minted_device_key_travels_in_the_identity_record_and_verifies_with_it() {
        let mut alice = engine("did:plc:alice", 1);
        let mint = alice.mint_device_key("phone", 1_721_800_000_000).unwrap();
        assert!(!mint.seed.is_empty());
        assert_eq!(mint.key.did, "did:plc:alice");

        let record = alice.sign_identity_record(
            "2026-07-25T00:00:00.000Z",
            None,
            devices(3, vec![mint.key.clone()]),
        );
        assert_eq!(record.identity_seq, 3);
        assert!(verify_identity_record(&record).is_ok());
    }

    #[test]
    fn a_device_key_from_another_account_is_refused_by_the_record() {
        // ⚡ The record signature alone would pass this: Alice really did sign a list saying so. What
        // refuses it is that the package inside carries Bob's identity signature and Bob's DID.
        let alice = engine("did:plc:alice", 1);
        let mut bob = engine("did:plc:bob", 2);
        let borrowed = bob
            .mint_device_key("phone", 1_721_800_000_000)
            .unwrap()
            .key
            .clone();

        let record = alice.sign_identity_record(
            "2026-07-25T00:00:00.000Z",
            None,
            devices(1, vec![borrowed]),
        );
        assert_eq!(
            verify_identity_record(&record).err(),
            Some(EngineError::Invalid(
                "a device key belongs to a different account"
            ))
        );
    }

    #[test]
    fn quietly_dropping_a_device_from_the_list_breaks_the_record_signature() {
        // Revocation is a positive statement, so the record signs the list itself. Removing a line
        // from a published record leaves every package's own signature intact and the record's broken.
        let mut alice = engine("did:plc:alice", 1);
        let phone = alice
            .mint_device_key("phone", 1_721_800_000_000)
            .unwrap()
            .key
            .clone();
        let laptop = alice
            .mint_device_key("laptop", 1_721_800_000_000)
            .unwrap()
            .key
            .clone();
        let mut record = alice.sign_identity_record(
            "2026-07-25T00:00:00.000Z",
            None,
            devices(1, vec![phone.clone(), laptop]),
        );
        assert!(verify_identity_record(&record).is_ok());

        record.device_keys.retain(|d| d.key_id == phone.key_id);
        assert_eq!(
            verify_identity_record(&record).err(),
            Some(EngineError::Crypto("bad signature"))
        );
    }

    #[test]
    fn identity_record_lying_about_a_fingerprint_is_rejected() {
        let alice = engine("did:plc:alice", 1);
        let mut record =
            alice.sign_identity_record("2026-07-25T00:00:00.000Z", None, devices(1, vec![]));
        // Claim a signing fingerprint the keys don't produce (as a key-swap attacker would).
        record.fingerprints.signing = "forged-fingerprint".into();
        assert_eq!(
            verify_identity_record(&record).err(),
            Some(EngineError::Invalid(
                "identity fingerprints do not match keys"
            ))
        );
    }

    #[test]
    fn identity_record_tampered_key_breaks_the_signature() {
        let alice = engine("did:plc:alice", 1);
        let mut record =
            alice.sign_identity_record("2026-07-25T00:00:00.000Z", None, devices(1, vec![]));
        // Flip a signing-public byte AND update its fingerprint so the consistency check passes but the
        // signature (over the original key) no longer verifies.
        record.signing_public[0] ^= 0xff;
        record.fingerprints = to_engine_fp(fingerprints_from_public(
            &record.did,
            &record.ecdh_public,
            &to_array::<32>(&record.signing_public, "32").unwrap(),
        ));
        assert!(verify_identity_record(&record).is_err());
    }

    #[test]
    fn rotation_continuity_chain_verifies() {
        // Same DID, re-keyed (a new scalar). The old identity attests to the new one.
        let old = engine("did:plc:alice", 1);
        let new = engine("did:plc:alice", 5);
        let new_fp = new.fingerprints().identity;
        let rotated_at = "2026-07-25T01:00:00.000Z";

        let proof = old.attest_successor(&new_fp, rotated_at);
        assert_eq!(proof.prev_identity_fp, old.fingerprints().identity);

        let record = new.sign_rotated_identity_record(
            "2026-07-25T01:00:00.000Z",
            Some("alice.wisy.network"),
            rotated_at,
            proof,
            devices(2, vec![]),
        );
        assert_eq!(verify_identity_record(&record).unwrap(), new.fingerprints());
    }

    #[test]
    fn rotation_proof_from_the_wrong_previous_key_fails() {
        let old = engine("did:plc:alice", 1);
        let new = engine("did:plc:alice", 5);
        let rotated_at = "2026-07-25T01:00:00.000Z";
        let mut proof = old.attest_successor(&new.fingerprints().identity, rotated_at);

        // Substitute a different previous key: the proof no longer verifies under it.
        let impostor = engine("did:plc:eve", 9);
        proof.prev_signing_public_key = b64(&impostor.identity.signing_public());

        let record = new.sign_rotated_identity_record(
            "2026-07-25T01:00:00.000Z",
            None,
            rotated_at,
            proof,
            devices(2, vec![]),
        );
        assert_eq!(
            verify_identity_record(&record).err(),
            Some(EngineError::Crypto("bad signature"))
        );
    }

    /// Re-sign a mutated record with `e`'s own key, and refresh the fingerprints to match its keys.
    ///
    /// ⚡ Without this a tampered field is answered by the signature check, which proves nothing about
    /// the field. Every attack below is a record its owner really signed.
    fn resign(e: &Engine, record: &mut EngineIdentityRecord) {
        let ecdh = to_array::<65>(&record.ecdh_public, "65").unwrap_or([4u8; 65]);
        let signing = to_array::<32>(&record.signing_public, "32").unwrap();
        record.fingerprints = to_engine_fp(fingerprints_from_public(&record.did, &ecdh, &signing));
        let fp = from_engine_fp(&record.fingerprints);
        let listed: Vec<DeviceListEntry> = record
            .device_keys
            .iter()
            .map(|d| DeviceListEntry {
                key_id: &d.key_id,
                revoked_at: d.revoked_at,
            })
            .collect();
        let header = IdentityHeader {
            did: &record.did,
            handle: record.handle.as_deref(),
            version: record.version,
            suite: &record.suite,
            ecdh_public: &ecdh,
            signing_public: &signing,
            fingerprints: &fp,
            created_at: &record.created_at,
            rotated_at: record.rotated_at.as_deref(),
            rotation: record.rotation.as_ref().map(|r| RotationHeader {
                prev_identity_fp: &r.prev_identity_fp,
                prev_signing_public_key: &r.prev_signing_public_key,
                proof: &r.proof,
            }),
            identity_seq: record.identity_seq,
            device_keys: &listed,
        };
        record.signature = wire::sign_identity(e.identity.signing(), &header).to_vec();
    }

    #[test]
    fn a_signed_claim_about_the_version_or_the_suite_is_still_checked() {
        // ⚠⚠ The fingerprint is computed with *this build's* constants, so a record naming another
        // version still has fingerprints matching its keys and a signature over its own bytes. Two
        // contradictory statements, both signed — and without an explicit check the one nobody reads
        // is the one a future reader would have believed.
        let alice = engine("did:plc:alice", 1);
        let signed =
            alice.sign_identity_record("2026-07-25T00:00:00.000Z", None, devices(1, vec![]));

        let mut wrong_version = signed.clone();
        wrong_version.version = 999;
        resign(&alice, &mut wrong_version);
        assert_eq!(
            verify_identity_record(&wrong_version).err(),
            Some(EngineError::Invalid(
                "identity record is not this protocol's version"
            ))
        );

        let mut wrong_suite = signed.clone();
        wrong_suite.suite = "anything".into();
        resign(&alice, &mut wrong_suite);
        assert_eq!(
            verify_identity_record(&wrong_suite).err(),
            Some(EngineError::Invalid(
                "identity record names a different crypto suite"
            ))
        );

        // ⓘ The positive control: the same re-signing path over an untouched record still verifies, so
        // the two refusals above are about the fields and not about `resign`.
        let mut untouched = signed;
        resign(&alice, &mut untouched);
        assert!(verify_identity_record(&untouched).is_ok());
    }

    #[test]
    fn a_signed_ecdh_public_that_is_not_on_the_curve_is_refused() {
        // ⚠⚠ 65 bytes beginning `0x04` is a shape, not a point. Published, such a key is one nobody can
        // agree with — and the cost lands on whoever is *obliged* to use it rather than on its owner.
        let alice = engine("did:plc:alice", 1);
        let mut record =
            alice.sign_identity_record("2026-07-25T00:00:00.000Z", None, devices(1, vec![]));
        // Keep the length and the SEC1 tag; move the point off the curve.
        record.ecdh_public = [vec![0x04u8], vec![0xabu8; 64]].concat();
        resign(&alice, &mut record);
        assert_eq!(
            verify_identity_record(&record).err(),
            Some(EngineError::Invalid(
                "identity ecdh public is not a P-256 point"
            ))
        );
    }

    #[test]
    fn a_successor_cannot_move_the_predecessor_a_genuine_proof_named() {
        // ⚠⚠ The attack the proof used to permit. The old key signed `{did, newFp, rotatedAt}` and
        // said nothing about *which* identity it was succeeding — so the successor, who holds a real
        // proof and can re-sign its own record freely, could publish that same proof under any
        // `prevIdentityFp` it liked. A reader who trusts the predecessor by fingerprint would then
        // accept a chain the predecessor never attested to. The proof binds all four values now.
        let old = engine("did:plc:alice", 1);
        let new = engine("did:plc:alice", 5);
        let rotated_at = "2026-07-25T01:00:00.000Z";
        let mut proof = old.attest_successor(&new.fingerprints().identity, rotated_at);

        // Everything about the proof stays genuine except the predecessor it claims.
        proof.prev_identity_fp = "some-other-identity-fingerprint".into();
        let record = new.sign_rotated_identity_record(
            "2026-07-25T01:00:00.000Z",
            None,
            rotated_at,
            proof,
            devices(2, vec![]),
        );
        assert_eq!(
            verify_identity_record(&record).err(),
            Some(EngineError::Crypto("bad signature"))
        );
    }

    #[test]
    fn one_record_cannot_prove_a_succession_and_two_can() {
        // ⚠⚠ The residual, and it is not closable inside one record. Mallory holds her own key, signs
        // a perfectly valid proof with it, and publishes `prevIdentityFp = Alice's`. Every signature
        // checks out: the proof really was made by the key it names. What no single record carries is
        // Alice's *other* public key, so `verify_identity_record` cannot recompute her fingerprint and
        // cannot see that the attesting key is not hers.
        // ⇒ succession is a question about two records, and it gets a function that takes two.
        // ⓘ Mallory's engine carries Alice's DID and her own key — the DID is bound into the proof, so
        // the attack is *a keypair claiming to have been this account's previous identity*, which is
        // exactly the claim nothing yet checks.
        let alice = engine("did:plc:alice", 1);
        let mallory = engine("did:plc:alice", 9);
        let rotated_at = "2026-07-25T01:00:00.000Z";
        let successor = engine("did:plc:alice", 5);

        let alice_record =
            alice.sign_identity_record("2026-07-25T00:00:00.000Z", None, devices(1, vec![]));

        // Mallory signs a proof naming *Alice's* fingerprint as the identity being succeeded. Nothing
        // stops her: the payload is public and the key signing it is her own.
        let alice_fp = alice.fingerprints().identity;
        let proof = EngineRotationProof {
            prev_identity_fp: alice_fp.clone(),
            prev_signing_public_key: b64(&mallory.identity.signing_public()),
            proof: b64(&mallory
                .identity
                .signing()
                .sign(&wire::rotation_proof_payload(
                    "did:plc:alice",
                    &alice_fp,
                    &successor.fingerprints().identity,
                    rotated_at,
                ))),
        };
        let forged = successor.sign_rotated_identity_record(
            "2026-07-25T01:00:00.000Z",
            None,
            rotated_at,
            proof,
            devices(2, vec![]),
        );

        // The record verifies on its own — which is the finding, stated rather than hidden.
        assert!(verify_identity_record(&forged).is_ok());
        assert_eq!(
            verify_identity_successor(&alice_record, &forged).err(),
            Some(EngineError::Invalid(
                "the rotation proof was not made by the previous identity's key"
            ))
        );
    }

    #[test]
    fn a_real_succession_passes_the_two_record_check() {
        // ⓘ The positive control. Without it the test above passes just as well against a verifier
        // that refuses every succession there is.
        let old = engine("did:plc:alice", 1);
        let new = engine("did:plc:alice", 5);
        let rotated_at = "2026-07-25T01:00:00.000Z";

        let previous =
            old.sign_identity_record("2026-07-25T00:00:00.000Z", None, devices(1, vec![]));
        let next = new.sign_rotated_identity_record(
            "2026-07-25T01:00:00.000Z",
            None,
            rotated_at,
            old.attest_successor(&new.fingerprints().identity, rotated_at),
            devices(2, vec![]),
        );
        assert_eq!(
            verify_identity_successor(&previous, &next).unwrap(),
            new.fingerprints()
        );
    }

    #[test]
    fn a_succession_is_refused_across_two_dids_and_across_no_rotation_at_all() {
        let old = engine("did:plc:alice", 1);
        let new = engine("did:plc:alice", 5);
        let rotated_at = "2026-07-25T01:00:00.000Z";
        let previous =
            old.sign_identity_record("2026-07-25T00:00:00.000Z", None, devices(1, vec![]));
        let next = new.sign_rotated_identity_record(
            "2026-07-25T01:00:00.000Z",
            None,
            rotated_at,
            old.attest_successor(&new.fingerprints().identity, rotated_at),
            devices(2, vec![]),
        );

        // ⓘ A rotation is one account re-keying. Two DIDs is two people, whoever signed what.
        let bob = engine("did:plc:bob", 3);
        let bobs = bob.sign_identity_record("2026-07-25T00:00:00.000Z", None, devices(1, vec![]));
        assert_eq!(
            verify_identity_successor(&bobs, &next).err(),
            Some(EngineError::Invalid(
                "a continuing identity record must carry the same DID"
            ))
        );

        // ⚠ A record with no rotation block claims no predecessor, and *claims nothing* must not read
        // as *continues whatever you pass beside it*.
        let unrotated =
            new.sign_identity_record("2026-07-25T01:00:00.000Z", None, devices(2, vec![]));
        assert_eq!(
            verify_identity_successor(&previous, &unrotated).err(),
            Some(EngineError::Invalid(
                "this record is a different identity, and claims no handover from the one it continues"
            ))
        );

        // ⓘ And a record is not its own successor. The continuity rule accepts an identity restating
        // itself — asked *did a handover happen*, the same identity is an answer of no.
        assert_eq!(
            verify_identity_successor(&previous, &previous).err(),
            Some(EngineError::Invalid(
                "a successor identity must not be the identity it continues"
            ))
        );
    }

    #[test]
    fn a_successor_naming_the_wrong_predecessor_key_is_refused() {
        // ⓘ The fourth check, on its own: `prevSigningPublicKey` must be the key the previous record
        // actually published. Without it a chain could name Alice's fingerprint and carry a proof made
        // by a key that is not in her record at all.
        let old = engine("did:plc:alice", 1);
        let new = engine("did:plc:alice", 5);
        let other = engine("did:plc:alice", 7);
        let rotated_at = "2026-07-25T01:00:00.000Z";

        let previous =
            other.sign_identity_record("2026-07-25T00:00:00.000Z", None, devices(1, vec![]));
        let next = new.sign_rotated_identity_record(
            "2026-07-25T01:00:00.000Z",
            None,
            rotated_at,
            old.attest_successor(&new.fingerprints().identity, rotated_at),
            devices(2, vec![]),
        );
        assert_eq!(
            verify_identity_successor(&previous, &next).err(),
            Some(EngineError::Invalid(
                "the successor names a previous identity fingerprint that is not the one it continues"
            ))
        );
    }

    #[test]
    fn a_succession_must_be_a_step_and_not_a_standstill() {
        // ⚠⚠ A handover that does not move `identitySeq` leaves the retired key and its successor at
        // one number, and D43's ratchet — which is a rule about numbers — can then never tell which of
        // the two a later snapshot is citing. ⓘ Both directions are the same rule: a successor below
        // its predecessor is the same claim with the sign flipped.
        let old = engine("did:plc:alice", 1);
        let new = engine("did:plc:alice", 5);
        let rotated_at = "2026-07-25T01:00:00.000Z";
        let previous =
            old.sign_identity_record("2026-07-25T00:00:00.000Z", None, devices(4, vec![]));
        let at = |seq: u64| {
            new.sign_rotated_identity_record(
                "2026-07-25T01:00:00.000Z",
                None,
                rotated_at,
                old.attest_successor(&new.fingerprints().identity, rotated_at),
                devices(seq, vec![]),
            )
        };
        assert_eq!(
            verify_identity_successor(&previous, &at(4)).err(),
            Some(EngineError::Invalid(
                "a successor identity must carry a higher identitySeq than the identity it continues"
            ))
        );
        assert_eq!(
            verify_identity_successor(&previous, &at(3)).err(),
            Some(EngineError::Invalid(
                "a successor identity must carry a higher identitySeq than the identity it continues"
            ))
        );
        // ⓘ The positive control: one higher is a step, and the same records pass.
        verify_identity_successor(&previous, &at(5)).unwrap();
    }

    // --- admission gates ----------------------------------------------------

    #[test]
    fn epoch_code_gate_admits_a_joiner_through_the_engine() {
        let mut alice = engine("did:plc:alice", 1);
        let am = member_of(&mut alice, true);
        let readings = vec![reading_of(&alice, &am)];
        let bundle = provision(&mut alice, vec![am]);

        // Alice mints a one-time code gate from the held epoch; Bob redeems it — and holds nothing
        // yet — the redemption proved the code, and nothing has vouched for the key inside.
        let gate = alice
            .build_epoch_code_gate(&chan(), "chan_epoch_1", "J4K7-Q2ZP")
            .unwrap();
        let mut bob = engine("did:plc:bob", 2);
        assert_eq!(
            bob.redeem_epoch_code_gate(&chan(), "chan_epoch_1", &gate, "J4K7-Q2ZP")
                .err(),
            Some(EngineError::Invalid(
                "this epoch is not the accepted head of that channel, so nothing can vouch for the key"
            ))
        );

        // ⚡ Accepting the epoch first is the whole of it, and it costs a joiner nothing: a non-member
        // accepts every epoch and holds none. Now the epoch's own commitment can vouch, and does.
        assert!(!accept(&mut bob, &bundle, readings.clone()).unwrap().held);
        bob.redeem_epoch_code_gate(&chan(), "chan_epoch_1", &gate, "J4K7-Q2ZP")
            .unwrap();
        assert!(bob.holds_epoch(&chan(), "chan_epoch_1"));

        // Proof the key is right: Alice's message opens for Bob.
        sending(&mut alice, &bundle, &readings);
        let msg = alice
            .seal_message(
                &chan(),
                "chan_epoch_1",
                &device_of(&bundle, "did:plc:alice"),
                b"code-gate hi",
            )
            .unwrap();
        assert_eq!(bob.open_message(&chan(), &msg).unwrap(), b"code-gate hi");

        // A wrong code fails closed — ⓘ before the epoch is even consulted, so a joiner who mistypes
        // learns that and not "accept the chain first".
        let mut mallory = engine("did:plc:mallory", 9);
        assert_eq!(
            mallory
                .redeem_epoch_code_gate(&chan(), "chan_epoch_1", &gate, "WRONG")
                .err(),
            Some(EngineError::Crypto("decryption failed"))
        );
        assert!(!mallory.holds_epoch(&chan(), "chan_epoch_1"));
    }

    #[test]
    fn question_gate_admits_a_joiner_through_the_engine() {
        let mut alice = engine("did:plc:alice", 1);
        let am = member_of(&mut alice, true);
        let readings = vec![reading_of(&alice, &am)];
        let bundle = provision(&mut alice, vec![am]);

        // Channel mints a question-gate; Alice wraps the held epoch for its public key (no answer).
        let q = create_question_gate("favorite color?blue").unwrap();
        let env = alice
            .wrap_epoch_for_gate(&chan(), "chan_epoch_1", &q.gate_public)
            .unwrap();

        // Bob walks the chain first, so the epoch is his accepted head and its commitment can vouch.
        let mut bob = engine("did:plc:bob", 2);
        assert!(!accept(&mut bob, &bundle, readings.clone()).unwrap().held);
        bob.redeem_question_gate(
            &chan(),
            "chan_epoch_1",
            &env,
            &q.wrapped_private,
            "favorite color?blue",
        )
        .unwrap();
        assert!(bob.holds_epoch(&chan(), "chan_epoch_1"));
        sending(&mut alice, &bundle, &readings);
        let msg = alice
            .seal_message(
                &chan(),
                "chan_epoch_1",
                &device_of(&bundle, "did:plc:alice"),
                b"answer-gate hi",
            )
            .unwrap();
        assert_eq!(bob.open_message(&chan(), &msg).unwrap(), b"answer-gate hi");

        // A wrong answer never recovers the gate key.
        let mut mallory = engine("did:plc:mallory", 9);
        assert_eq!(
            mallory
                .redeem_question_gate(&chan(), "chan_epoch_1", &env, &q.wrapped_private, "red")
                .err(),
            Some(EngineError::Crypto("decryption failed"))
        );
        assert!(!mallory.holds_epoch(&chan(), "chan_epoch_1"));
    }

    #[test]
    fn a_forged_gate_key_cannot_bar_the_real_one() {
        // ⚡⚡ The lockout this closes. A gate envelope is signed by nobody, so Mallory wraps a key of
        // her own choosing under a code and points it at Alice's channel and epoch — nothing in the
        // envelope stops her naming them. Held on the redeemer's say-so, her key takes the slot and
        // the one-key rule then refuses the real root **for ever**, for the price of one record.
        let mut alice = engine("did:plc:alice", 1);
        let am = member_of(&mut alice, true);
        let readings = vec![reading_of(&alice, &am)];
        let bundle = provision(&mut alice, vec![am]);
        let real = alice
            .build_epoch_code_gate(&chan(), "chan_epoch_1", "J4K7-Q2ZP")
            .unwrap();

        // Mallory's own channel, her own root, offered under Alice's coordinates.
        let mut mallory = engine("did:plc:mallory", 9);
        let hers = member_of(&mut mallory, true);
        mallory
            .provision_epoch(EngineProvisionParams {
                channel: founded("did:plc:mallory", "hers"),
                epoch_id: "hers_epoch_1".into(),
                bundle_rkey: RKEY.into(),
                epoch_number: 1,
                previous_epoch_id: None,
                previous_member_set_hash: None,
                previous_bundle_cid: None,
                created_at: NOW,
                policy: default_policy(),
                members: vec![hers],
            })
            .unwrap();
        let trap = mallory
            .build_epoch_code_gate(
                &founded("did:plc:mallory", "hers"),
                "hers_epoch_1",
                "COME-ON-IN",
            )
            .unwrap();

        // Bob accepts the honest chain, then falls for the trap. The epoch's own commitment is what
        // answers, so the forgery is refused where it is offered — it never reaches the slot.
        let mut bob = engine("did:plc:bob", 2);
        assert!(!accept(&mut bob, &bundle, readings.clone()).unwrap().held);
        assert_eq!(
            bob.redeem_epoch_code_gate(&chan(), "chan_epoch_1", &trap, "COME-ON-IN")
                .err(),
            Some(EngineError::Invalid(
                "a redeemed gate key does not commit to this epoch"
            ))
        );
        assert!(!bob.holds_epoch(&chan(), "chan_epoch_1"));

        // ⚡⚡ And nothing was barred: the real code still works afterwards. ⓘ The order matters as a
        // test — under hold-on-redemption this line is where the lockout showed itself.
        bob.redeem_epoch_code_gate(&chan(), "chan_epoch_1", &real, "J4K7-Q2ZP")
            .unwrap();
        assert!(bob.holds_epoch(&chan(), "chan_epoch_1"));
        sending(&mut alice, &bundle, &readings);
        let msg = alice
            .seal_message(
                &chan(),
                "chan_epoch_1",
                &device_of(&bundle, "did:plc:alice"),
                b"still here",
            )
            .unwrap();
        assert_eq!(bob.open_message(&chan(), &msg).unwrap(), b"still here");

        // ⚠ And a forgery cannot make an honest epoch's *acceptance* fail either, which an earlier
        // draft allowed: a refused gate is the gate's fault, and the chain never hears about it.
        let mut carol = engine("did:plc:carol", 4);
        assert_eq!(
            carol
                .redeem_epoch_code_gate(&chan(), "chan_epoch_1", &trap, "COME-ON-IN")
                .err(),
            Some(EngineError::Invalid(
                "this epoch is not the accepted head of that channel, so nothing can vouch for the key"
            ))
        );
        let mut alice_again = engine("did:plc:alice", 1);
        let am2 = member_of(&mut alice_again, true);
        let readings2 = vec![reading_of(&alice_again, &am2)];
        let bundle2 = provision(&mut alice_again, vec![am2]);
        assert!(!accept(&mut carol, &bundle2, readings2).unwrap().held);
    }

    // --- verify_epoch_bundle ------------------------------------------------
    //
    // The signature covers two hashes rather than the two lists, so every test here that tampers
    // with a list leaves the signature itself perfectly valid. That is the whole point: without the
    // recomputation, each of these bundles verifies.

    fn signed_bundle() -> EngineBundle {
        let mut alice = engine("did:plc:alice", 1);
        let mut bob = engine("did:plc:bob", 2);
        let members = vec![member_of(&mut alice, true), member_of(&mut bob, false)];
        provision(&mut alice, members)
    }

    #[test]
    fn a_bundle_straight_from_provision_verifies() {
        verify_epoch_bundle(&signed_bundle()).unwrap();
    }

    #[test]
    fn a_swapped_member_set_is_refused() {
        // Mallory writes herself into the set an accepted epoch names, which would let her mint the
        // next one. The signature still checks out; the hash does not.
        let mut bundle = signed_bundle();
        bundle.member_set[1].did = "did:plc:mallory".into();

        assert_eq!(
            verify_epoch_bundle(&bundle).err(),
            Some(EngineError::Invalid(
                "member set does not hash to the signed memberSetHash"
            ))
        );
    }

    #[test]
    fn a_member_set_out_of_canonical_order_is_refused() {
        // ⚡⚡ Resealed, which is the whole test. A reversed list under the *sorted* hash is caught by
        // the recomputation and proves nothing — the minter this rule is about never sorted, so it
        // signs the hash of what it published and every hash in the bundle agrees with itself.
        let mut bundle = signed_bundle();
        bundle.member_set.reverse();

        assert_eq!(
            verify_epoch_bundle(&reseal(bundle)).err(),
            Some(EngineError::Invalid(
                "member set is not in canonical order, or names somebody twice"
            ))
        );
    }

    #[test]
    fn a_member_set_naming_one_did_twice_is_refused() {
        // ⚠ Sorted, and still not canonical: two roles for one person is two answers to a question
        // every admission rule asks once.
        let mut bundle = signed_bundle();
        bundle.member_set.push(EngineMemberSetEntry {
            did: "did:plc:bob".into(),
            is_operator: true,
        });
        bundle.member_set.sort_by(|a, b| a.did.cmp(&b.did));

        assert_eq!(
            verify_epoch_bundle(&reseal(bundle)).err(),
            Some(EngineError::Invalid(
                "member set is not in canonical order, or names somebody twice"
            ))
        );
    }

    #[test]
    fn a_tampered_wrap_is_refused() {
        let mut bundle = signed_bundle();
        bundle.device_wraps[0].encrypted_key[0] ^= 0xff;

        assert_eq!(
            verify_epoch_bundle(&bundle).err(),
            Some(EngineError::Invalid(
                "device wraps do not hash to the signed deviceWrapsDigest"
            ))
        );
    }

    #[test]
    fn an_epoch_above_genesis_that_names_no_predecessor_is_refused() {
        // ⚠ Both fields are `Option` because genesis has no predecessor — never because a writer may
        // decline to state one. Verified by breaking each half separately, so a future change that
        // drops one check is caught by the test that names it.
        let mut alice = engine("did:plc:alice", 1);
        let mut bob = engine("did:plc:bob", 2);
        let alone = vec![member_of(&mut alice, true)];
        let both = vec![member_of(&mut alice, true), member_of(&mut bob, false)];
        let first = provision_at(&mut alice, 1, None, alone);
        let second = provision_at(&mut alice, 2, Some(&first), both);
        verify_epoch_bundle(&second).unwrap();

        for stripped in [
            EngineBundle {
                previous_member_set_hash: None,
                ..second.clone()
            },
            EngineBundle {
                previous_bundle_cid: None,
                ..second.clone()
            },
        ] {
            assert_eq!(
                verify_epoch_bundle(&stripped).err(),
                Some(EngineError::Invalid(
                    "an epoch above genesis must name the epoch it was built on"
                ))
            );
        }

        // And the converse: genesis has nothing to name, so naming something is a different lie.
        assert_eq!(
            verify_epoch_bundle(&EngineBundle {
                previous_bundle_cid: Some("bafy-out-of-nowhere".into()),
                ..first
            })
            .err(),
            Some(EngineError::Invalid(
                "the genesis epoch names a predecessor"
            ))
        );
    }

    #[test]
    fn an_edited_device_claim_is_refused() {
        // ⚡⚡ Why the claims are under the signature at all: without this digest the two lists ride
        // beside it, and a minter could deny ever having claimed anything — an absence speaking for
        // itself, one level up from the one `notWrapped` exists to stop.
        let mut bundle = signed_bundle();
        bundle.device_snapshot[0].identity_seq = 99;

        assert_eq!(
            verify_epoch_bundle(&bundle).err(),
            Some(EngineError::Invalid(
                "device claims do not hash to the signed deviceClaimsDigest"
            ))
        );
    }

    #[test]
    fn a_header_field_moved_after_signing_is_refused() {
        let mut bundle = signed_bundle();
        bundle.created_by = "did:plc:mallory".into();

        assert_eq!(
            verify_epoch_bundle(&bundle).err(),
            Some(EngineError::Crypto("bad signature"))
        );
    }

    #[test]
    fn another_identitys_key_does_not_verify_the_signature() {
        let mut bundle = signed_bundle();
        bundle.signing_public_key = engine("did:plc:mallory", 9).signing_public();

        assert_eq!(
            verify_epoch_bundle(&bundle).err(),
            Some(EngineError::Crypto("bad signature"))
        );
    }

    #[test]
    fn a_protocol_this_build_cannot_reproduce_is_refused_rather_than_guessed_at() {
        // Version 3 signs `JSON.stringify` of the header. Verifying it with the v4 transcript would
        // be a check that always fails; claiming it passed would be worse.
        let mut bundle = signed_bundle();
        bundle.protocol_version = 3;

        assert_eq!(
            verify_epoch_bundle(&bundle).err(),
            Some(EngineError::UnsupportedVersion(3))
        );
    }

    /// Re-sign a bundle after a test has edited it, so the only thing left to catch it is the rule.
    ///
    /// ⚡ Every hash the bundle carries is recomputed too — the digests and the member-set hash. A test
    /// that only re-signed would be caught by the first recomputation and would prove nothing about the
    /// rule it names; the failure has to arrive at the last gate, not the first. ⚠ This is also what a
    /// minter who never sorted actually produces, which is why the order rule needs it to be tested.
    fn reseal(mut bundle: EngineBundle) -> EngineBundle {
        let signer = Ed25519KeyPair::from_seed(&[42u8; 32]);
        let (wraps_digest, claims_digest) = digests(
            &bundle.device_wraps,
            &bundle.device_snapshot,
            &bundle.not_wrapped,
        )
        .unwrap();
        bundle.device_wraps_digest = wraps_digest;
        bundle.device_claims_digest = claims_digest;
        bundle.member_set_hash = member_set_hash(&entries_of(&bundle));

        let policy = to_policy(&bundle.policy).unwrap();
        let header = DeviceBundleHeader {
            protocol_version: bundle.protocol_version,
            channel_id: &bundle.channel_id,
            epoch_id: &bundle.epoch_id,
            epoch_number: bundle.epoch_number,
            previous_epoch_id: bundle.previous_epoch_id.as_deref(),
            created_by: &bundle.created_by,
            created_at: bundle.created_at,
            member_set_hash: &bundle.member_set_hash,
            previous_member_set_hash: bundle.previous_member_set_hash.as_deref(),
            previous_bundle_cid: bundle.previous_bundle_cid.as_deref(),
            epoch_key_commitment: &bundle.epoch_key_commitment,
            policy: &policy,
            device_wraps_digest: &bundle.device_wraps_digest,
            device_claims_digest: &bundle.device_claims_digest,
        };
        let signature = wire::sign_device_bundle(&signer, &header).to_vec();
        EngineBundle {
            signature,
            signing_public_key: signer.public_bytes().to_vec(),
            ..bundle
        }
    }

    #[test]
    fn a_key_wrapped_for_a_device_the_epoch_does_not_list_is_refused() {
        // The case `provision_epoch` cannot produce, because it builds every list from one argument. A
        // minter who wants a passenger has to sign a header whose member set covers two people and
        // whose wrap digest covers three — so it is built by hand, and every earlier check passes.
        let mut base = signed_bundle();
        base.device_wraps.push(EngineWrappedKey {
            member_did: "did:plc:mallory".into(),
            key_id: "mallory-phone".into(),
            ephemeral_public: vec![7u8; 65],
            iv: vec![7u8; NONCE_LEN],
            encrypted_key: vec![7u8; 48],
            kem_ciphertext: Some(vec![7u8; 1088]),
        });

        assert_eq!(
            verify_epoch_bundle(&reseal(base)).err(),
            Some(EngineError::Invalid(
                "a key is wrapped for a device this epoch does not list"
            ))
        );
    }

    #[test]
    fn a_device_the_epoch_calls_live_and_never_wraps_for_is_refused() {
        // ⚡⚡ D43's coverage obligation, from the other side: the minter says Bob's laptop was live and
        // then addresses nothing to it. Per key id, never a per-member boolean — a person whose phone
        // was covered and whose laptop was not is exactly the case a boolean cannot express.
        let mut base = signed_bundle();
        base.device_snapshot[1].key_ids.push("bob-laptop".into());

        assert_eq!(
            verify_epoch_bundle(&reseal(base)).err(),
            Some(EngineError::Invalid(
                "a device this epoch lists as live has no wrapped key"
            ))
        );
    }

    #[test]
    fn an_epoch_claiming_something_about_a_stranger_is_refused() {
        // ⚡ The passenger attack in its other clothes: name a stranger in the snapshot list and their
        // key ids become "listed", which is precisely what the recipient check reads.
        let mut base = signed_bundle();
        base.device_snapshot.push(EngineDeviceSnapshot {
            did: "did:plc:mallory".into(),
            identity_cid: "bafy-mallory".into(),
            identity_seq: 1,
            key_ids: vec!["mallory-phone".into()],
        });

        assert_eq!(
            verify_epoch_bundle(&reseal(base)).err(),
            Some(EngineError::Invalid(
                "the epoch claims something about a non-member"
            ))
        );
    }

    #[test]
    fn a_member_the_epoch_says_nothing_about_is_refused() {
        let mut base = signed_bundle();
        base.device_snapshot.retain(|s| s.did != "did:plc:bob");
        base.device_wraps.retain(|w| w.member_did != "did:plc:bob");

        assert_eq!(
            verify_epoch_bundle(&reseal(base)).err(),
            Some(EngineError::Invalid(
                "a member of the epoch is claimed about in neither list"
            ))
        );
    }

    #[test]
    fn a_member_claimed_about_in_both_lists_is_refused() {
        let mut base = signed_bundle();
        base.not_wrapped.push(EngineNotWrapped {
            did: "did:plc:bob".into(),
            identity_cid: "bafy-did:plc:bob".into(),
            identity_seq: 1,
        });

        assert_eq!(
            verify_epoch_bundle(&reseal(base)).err(),
            Some(EngineError::Invalid("a member is claimed about twice"))
        );
    }

    // --- verify_epoch_transition --------------------------------------------
    //
    // Every bundle in this section is intact: each one passes `verify_epoch_bundle` before the
    // transition is asked about, which is the point. A stranger's epoch is not malformed — it is
    // perfectly well-formed and simply not this chain's next height.

    #[test]
    fn a_real_chain_of_two_epochs_is_accepted_and_names_the_newcomer() {
        let mut alice = engine("did:plc:alice", 1);
        let mut bob = engine("did:plc:bob", 2);

        let alone = vec![member_of(&mut alice, true)];
        let both = vec![member_of(&mut alice, true), member_of(&mut bob, false)];

        let first = provision_at(&mut alice, 1, None, alone);
        let second = provision_at(&mut alice, 2, Some(&first), both);
        verify_epoch_bundle(&first).unwrap();
        verify_epoch_bundle(&second).unwrap();

        verify_epoch_genesis(&first, "did:plc:alice").unwrap();
        let delta = verify_epoch_transition(&first, &second, "did:plc:alice").unwrap();
        assert_eq!(delta.added, vec!["did:plc:bob".to_string()]);
        assert!(delta.removed.is_empty());
    }

    #[test]
    fn a_stranger_mints_a_valid_bundle_that_is_not_this_chains_next_height() {
        let mut alice = engine("did:plc:alice", 1);
        let mut mallory = engine("did:plc:mallory", 9);

        let alone = vec![member_of(&mut alice, true)];
        let with_her = vec![member_of(&mut alice, true), member_of(&mut mallory, false)];

        let first = provision_at(&mut alice, 1, None, alone);
        let hers = provision_at(&mut mallory, 2, Some(&first), with_her);

        // Intact, and that is exactly the problem the transition rule exists for.
        verify_epoch_bundle(&hers).unwrap();
        assert_eq!(
            verify_epoch_transition(&first, &hers, "did:plc:alice").err(),
            Some(EngineError::Invalid(
                "it was minted by somebody the previous epoch did not name"
            ))
        );
    }

    #[test]
    fn a_member_cannot_promote_themselves_in_the_epoch_they_mint() {
        let mut alice = engine("did:plc:alice", 1);
        let mut bob = engine("did:plc:bob", 2);

        let before = vec![member_of(&mut alice, true), member_of(&mut bob, false)];
        let promoted = vec![member_of(&mut alice, true), member_of(&mut bob, true)];

        let first = provision_at(&mut alice, 1, None, before);
        let bobs = provision_at(&mut bob, 2, Some(&first), promoted);

        verify_epoch_bundle(&bobs).unwrap();
        assert_eq!(
            verify_epoch_transition(&first, &bobs, "did:plc:alice").err(),
            Some(EngineError::Invalid("a member's role changed in a mint"))
        );
    }

    #[test]
    fn a_departure_is_reported_rather_than_refused() {
        let mut alice = engine("did:plc:alice", 1);
        let mut bob = engine("did:plc:bob", 2);

        let both = vec![member_of(&mut alice, true), member_of(&mut bob, false)];
        let alone = vec![member_of(&mut alice, true)];

        let first = provision_at(&mut alice, 1, None, both);
        let second = provision_at(&mut alice, 2, Some(&first), alone);

        let delta = verify_epoch_transition(&first, &second, "did:plc:alice").unwrap();
        assert_eq!(delta.removed, vec!["did:plc:bob".to_string()]);
    }

    #[test]
    fn the_previous_epoch_is_verified_here_and_not_taken_on_trust() {
        let mut alice = engine("did:plc:alice", 1);
        let mut mallory = engine("did:plc:mallory", 9);

        let alone = vec![member_of(&mut alice, true)];
        let with_her = vec![member_of(&mut alice, true), member_of(&mut mallory, false)];

        let mut first = provision_at(&mut alice, 1, None, alone);
        let hers = provision_at(&mut mallory, 2, Some(&first), with_her);

        // The attack the caller-verifies-first contract left open: write yourself into the *previous*
        // epoch's member set and you are somebody it named. The hash and the signature over it are
        // untouched and still Alice's, so nothing but checking the predecessor catches this.
        first.member_set.push(EngineMemberSetEntry {
            did: "did:plc:mallory".into(),
            is_operator: false,
        });

        assert_eq!(
            verify_epoch_transition(&first, &hers, "did:plc:alice").err(),
            Some(EngineError::Invalid(
                "member set does not hash to the signed memberSetHash"
            ))
        );
    }

    #[test]
    fn a_forged_genesis_member_set_is_refused_without_a_separate_call() {
        let mut alice = engine("did:plc:alice", 1);
        let alone = vec![member_of(&mut alice, true)];
        let mut first = provision_at(&mut alice, 1, None, alone);

        first.member_set.push(EngineMemberSetEntry {
            did: "did:plc:mallory".into(),
            is_operator: true,
        });

        assert_eq!(
            verify_epoch_genesis(&first, "did:plc:alice").err(),
            Some(EngineError::Invalid(
                "member set does not hash to the signed memberSetHash"
            ))
        );
    }

    #[test]
    fn a_first_epoch_somebody_else_minted_is_not_a_genesis() {
        let mut mallory = engine("did:plc:mallory", 9);
        let hers = vec![member_of(&mut mallory, true)];
        let first = provision_naming(
            &mut mallory,
            founded("did:plc:mallory", "chan"),
            1,
            None,
            None,
            hers,
        );

        verify_epoch_bundle(&first).unwrap();
        assert_eq!(
            verify_epoch_genesis(&first, "did:plc:alice").err(),
            Some(EngineError::Invalid(
                "the first epoch was not minted by the channel's creator"
            ))
        );
    }

    #[test]
    fn two_channels_at_one_rkey_founded_by_two_people_are_two_channels() {
        // ⚡⚡ D10, and the denial it closes. An rkey is unique inside ONE repository, and everything
        // derived from it was global — so Mallory creating a channel of her own at the rkey of yours
        // needed no copying and no attack, just the string. Whichever genesis reached the engine first
        // took the slot and the second was refused as a creator that contradicted the anchor; run the
        // other way round, that is a stranger permanently denying you your own channel.
        let mut alice = engine("did:plc:alice", 1);
        let mut bob = engine("did:plc:bob", 2);
        let mut mallory = engine("did:plc:mallory", 9);
        let (am, bm) = (member_of(&mut alice, true), member_of(&mut bob, false));
        let mm = member_of(&mut mallory, true);
        let real = provision(&mut alice, vec![am.clone(), bm.clone()]);
        let readings = vec![reading_of(&alice, &am), reading_of(&bob, &bm)];
        assert!(accept(&mut bob, &real, readings.clone()).unwrap().held);

        // Mallory's OWN channel, whose record happens to sit at the same rkey in her repository — and
        // naming its genesis with the epoch id of Alice's, which nothing forbids either.
        let hers = provision_naming(
            &mut mallory,
            founded("did:plc:mallory", "chan"),
            1,
            None,
            None,
            vec![mm.clone(), bm.clone()],
        );
        assert!(
            bob.accept_epoch(EngineAcceptParams {
                next: EngineLocatedBundle {
                    bundle: hers,
                    rkey: "3kbundle1".into(),
                    cid: "bafy-hers-1".into(),
                },
                founded_by: "did:plc:mallory".into(),
                resolved: vec![reading_of(&mallory, &mm), reading_of(&bob, &bm)],
            })
            .unwrap()
            .held
        );

        // Two chains, two heads, two roots — and neither can be reached under the other's name.
        let hers_id = founded("did:plc:mallory", "chan");
        assert_eq!(bob.channel_head(&chan()).unwrap().channel, chan());
        assert_eq!(bob.channel_head(&hers_id).unwrap().channel, hers_id);
        assert!(bob.holds_epoch(&chan(), "chan_epoch_1"));
        assert!(bob.holds_epoch(&hers_id, "chan_epoch_1"));
        sending(&mut alice, &real, &readings);
        let msg = alice
            .seal_message(
                &chan(),
                "chan_epoch_1",
                &device_of(&real, "did:plc:alice"),
                b"still reachable",
            )
            .unwrap();
        assert_eq!(bob.open_message(&chan(), &msg).unwrap(), b"still reachable");
        assert!(bob.open_message(&hers_id, &msg).is_err());
    }

    #[test]
    fn a_restored_session_recovers_access_and_never_replays_it() {
        // ⚡⚡ A checkpoint carries what was ACCEPTED, and `held` is a fact about a key store. Replaying
        // the recorded `held: true` told a fresh session it had a root it did not have — and left it no
        // way to get one, though the wrap addressed to its own device was sitting inside the state it
        // had just loaded. ⇒ the answer is derived from the store every time, and the two events that
        // can change it both take the root up.
        let mut alice = engine("did:plc:alice", 1);
        let mut bob = engine("did:plc:bob", 2);
        let am = member_of(&mut alice, true);
        let mint = bob.mint_device_key("dev", NOW).unwrap();
        let bm = EngineMember {
            did: bob.did().to_string(),
            is_operator: false,
            identity_cid: format!("bafy-{}", bob.did()),
            identity_seq: 1,
            device_keys: vec![mint.key.clone()],
        };
        let readings = vec![reading_of(&alice, &am), reading_of(&bob, &bm)];
        let first = provision(&mut alice, vec![am, bm]);
        assert!(accept(&mut bob, &first, readings.clone()).unwrap().held);
        let sealed = bob.export_channel_checkpoint(&chan()).unwrap();
        sending(&mut alice, &first, &readings);
        let msg = alice
            .seal_message(
                &chan(),
                "chan_epoch_1",
                &device_of(&first, "did:plc:alice"),
                b"history",
            )
            .unwrap();

        // Without the device key the acceptance restores and the access does not — and it says so.
        let mut keyless = engine("did:plc:bob", 2);
        keyless.import_channel_checkpoint(&sealed).unwrap();
        assert!(!keyless.holds_epoch(&chan(), "chan_epoch_1"));
        assert!(keyless.open_message(&chan(), &msg).is_err());
        assert!(!accept(&mut keyless, &first, readings.clone()).unwrap().held);

        // ⓘ And in either order, a session with the key ends up able to read what it accepted: the
        // key arriving after the checkpoint...
        keyless
            .load_device_key(&mint.key.key_id, &mint.seed)
            .unwrap();
        assert!(keyless.holds_epoch(&chan(), "chan_epoch_1"));
        assert_eq!(keyless.open_message(&chan(), &msg).unwrap(), b"history");

        // ...and the checkpoint arriving after the key.
        let mut restored = engine("did:plc:bob", 2);
        restored
            .load_device_key(&mint.key.key_id, &mint.seed)
            .unwrap();
        restored.import_channel_checkpoint(&sealed).unwrap();
        assert!(restored.holds_epoch(&chan(), "chan_epoch_1"));
        assert!(accept(&mut restored, &first, readings).unwrap().held);
        assert_eq!(restored.open_message(&chan(), &msg).unwrap(), b"history");
    }

    #[test]
    fn a_gate_of_one_channel_does_not_open_the_same_named_epoch_of_another() {
        // ⚡ The falsifier the head check alone cannot give: Bob has walked BOTH chains, so both
        // epochs are accepted heads under the same epoch id and the ordering rule passes for either.
        // What refuses is the wrap itself — the gate's HKDF context names the channel, and a channel is
        // the pair, so Mallory's envelope is not addressed to Alice's epoch at all.
        let mut alice = engine("did:plc:alice", 1);
        let mut bob = engine("did:plc:bob", 2);
        let mut mallory = engine("did:plc:mallory", 9);
        let (am, bm) = (member_of(&mut alice, true), member_of(&mut bob, false));
        let mm = member_of(&mut mallory, true);
        let hers_id = founded("did:plc:mallory", "chan");

        let real = provision(&mut alice, vec![am.clone(), bm.clone()]);
        let hers = provision_naming(
            &mut mallory,
            hers_id.clone(),
            1,
            None,
            None,
            vec![mm.clone(), bm.clone()],
        );
        let mine_readings = vec![reading_of(&alice, &am), reading_of(&bob, &bm)];
        let her_readings = vec![reading_of(&mallory, &mm), reading_of(&bob, &bm)];
        accept(&mut bob, &real, mine_readings).unwrap();
        bob.accept_epoch(EngineAcceptParams {
            next: EngineLocatedBundle {
                bundle: hers,
                rkey: "3kbundle1".into(),
                cid: "bafy-hers-1".into(),
            },
            founded_by: "did:plc:mallory".into(),
            resolved: her_readings,
        })
        .unwrap();

        let q = create_question_gate("favorite color?blue").unwrap();
        let env = mallory
            .wrap_epoch_for_gate(&hers_id, "chan_epoch_1", &q.gate_public)
            .unwrap();
        let mut carol = engine("did:plc:carol", 5);
        assert_eq!(
            carol
                .redeem_question_gate(
                    &chan(),
                    "chan_epoch_1",
                    &env,
                    &q.wrapped_private,
                    "favorite color?blue"
                )
                .err(),
            Some(EngineError::Crypto("decryption failed"))
        );
    }

    #[test]
    fn two_checkpoints_at_one_rkey_do_not_displace_each_other() {
        // ⓘ The last place the rkey stood alone. One reader, two channels of that name, two sealed
        // states — before the pair, the second import was refused as *already held* and a restart
        // recovered whichever had been written first.
        let mut alice = engine("did:plc:alice", 1);
        let mut bob = engine("did:plc:bob", 2);
        let mut mallory = engine("did:plc:mallory", 9);
        let (am, bm) = (member_of(&mut alice, true), member_of(&mut bob, false));
        let mm = member_of(&mut mallory, true);
        let hers_id = founded("did:plc:mallory", "chan");

        let real = provision(&mut alice, vec![am.clone(), bm.clone()]);
        let hers = provision_naming(
            &mut mallory,
            hers_id.clone(),
            1,
            None,
            None,
            vec![mm.clone(), bm.clone()],
        );
        let mine_readings = vec![reading_of(&alice, &am), reading_of(&bob, &bm)];
        let her_readings = vec![reading_of(&mallory, &mm), reading_of(&bob, &bm)];
        accept(&mut bob, &real, mine_readings).unwrap();
        bob.accept_epoch(EngineAcceptParams {
            next: EngineLocatedBundle {
                bundle: hers,
                rkey: "3kbundle1".into(),
                cid: "bafy-hers-1".into(),
            },
            founded_by: "did:plc:mallory".into(),
            resolved: her_readings,
        })
        .unwrap();

        let mine = bob.export_channel_checkpoint(&chan()).unwrap();
        let theirs = bob.export_channel_checkpoint(&hers_id).unwrap();
        let mut next_session = engine("did:plc:bob", 2);
        assert_eq!(
            next_session
                .import_channel_checkpoint(&mine)
                .unwrap()
                .channel,
            chan()
        );
        assert_eq!(
            next_session
                .import_channel_checkpoint(&theirs)
                .unwrap()
                .channel,
            hers_id
        );
        assert_eq!(
            next_session.channel_head(&chan()).unwrap().cid,
            "bafy-chan_epoch_1"
        );
        assert_eq!(
            next_session.channel_head(&hers_id).unwrap().cid,
            "bafy-hers-1"
        );
    }

    /// A minter who addressed a member and wrote them a ciphertext that decrypts to nothing.
    ///
    /// ⚡ Not tampering after the fact: the digests and the signature are recomputed over the bad wrap
    /// with the minter's **own** signing key, so every check between the record and the unwrap passes.
    /// That is the only shape this fault can take — a wrap edited under an unchanged signature is caught
    /// by the bundle's own digest one gate earlier, and would prove nothing about the gate being tested.
    fn with_a_broken_wrap(
        minter: &Engine,
        mut bundle: EngineBundle,
        mut pick: impl FnMut(&EngineWrappedKey) -> bool,
    ) -> EngineBundle {
        for w in bundle.device_wraps.iter_mut().filter(|w| pick(w)) {
            w.encrypted_key = vec![9u8; w.encrypted_key.len()];
        }
        resigned(minter, bundle)
    }

    /// A minter who addressed one device twice and sealed a **different** root into the second wrap.
    ///
    /// ⚡ Both wraps decrypt perfectly, which is what separates this from [`with_a_broken_wrap`]: it is
    /// the only shape in which *whichever wrap is read first wins* is a decision with a consequence, and
    /// the reader that stops at the first has no way to notice it made one.
    fn with_a_wrap_of_another_root(
        minter: &Engine,
        mut bundle: EngineBundle,
        key: &EngineDeviceKey,
    ) -> EngineBundle {
        let packages = to_device_packages(std::slice::from_ref(key)).unwrap();
        let p = &packages[0];
        let elsewhere = wrap_epoch_key_for_device(
            &generate_epoch_key().unwrap(),
            &p.ecdh_public,
            &p.mlkem_public,
            &DeviceWrapContext {
                bundle_rkey: &format!("3kbundle{}", bundle.epoch_number),
                epoch_number: bundle.epoch_number,
                key_id: &p.key_id,
                created_by: &bundle.created_by,
            },
        )
        .unwrap();
        let at = bundle
            .device_wraps
            .iter()
            .position(|w| w.key_id == key.key_id)
            .unwrap();
        let did = bundle.device_wraps[at].member_did.clone();
        bundle.device_wraps[at] = device_wrap(did, key.key_id.clone(), elsewhere);
        resigned(minter, bundle)
    }

    /// The bundle re-digested and re-signed by its own minter, so that every check between the record
    /// and the unwrap passes and the test is about the gate it names.
    fn resigned(minter: &Engine, mut bundle: EngineBundle) -> EngineBundle {
        let (wraps_digest, claims_digest) = digests(
            &bundle.device_wraps,
            &bundle.device_snapshot,
            &bundle.not_wrapped,
        )
        .unwrap();
        bundle.device_wraps_digest = wraps_digest;
        bundle.device_claims_digest = claims_digest;

        let policy = to_policy(&bundle.policy).unwrap();
        let signature = wire::sign_device_bundle(
            minter.identity.signing(),
            &DeviceBundleHeader {
                protocol_version: bundle.protocol_version,
                channel_id: &bundle.channel_id,
                epoch_id: &bundle.epoch_id,
                epoch_number: bundle.epoch_number,
                previous_epoch_id: bundle.previous_epoch_id.as_deref(),
                created_by: &bundle.created_by,
                created_at: bundle.created_at,
                member_set_hash: &bundle.member_set_hash,
                previous_member_set_hash: bundle.previous_member_set_hash.as_deref(),
                previous_bundle_cid: bundle.previous_bundle_cid.as_deref(),
                epoch_key_commitment: &bundle.epoch_key_commitment,
                policy: &policy,
                device_wraps_digest: &bundle.device_wraps_digest,
                device_claims_digest: &bundle.device_claims_digest,
            },
        )
        .to_vec();
        EngineBundle {
            signature,
            ..bundle
        }
    }

    #[test]
    fn a_wrap_written_for_this_device_that_does_not_open_is_a_fault_and_never_an_absence() {
        // ⚠⚠ The fault with no call of its own to fail. Bob is addressed while his key is elsewhere, so
        // the epoch is accepted keyless and correctly holds nothing; the unwrap only happens later, in a
        // sweep. Answered there as *not held*, a minter who wrote him a ciphertext that decrypts to
        // nothing is indistinguishable from a minter who never listed him — and coverage passes either
        // way, because the wrap is there. So a faulty distribution would be invisible for ever.
        let mut alice = engine("did:plc:alice", 1);
        let mut bob = engine("did:plc:bob", 2);
        let am = member_of(&mut alice, true);
        let mint = bob.mint_device_key("dev", NOW).unwrap();
        let bm = EngineMember {
            did: bob.did().to_string(),
            is_operator: false,
            identity_cid: format!("bafy-{}", bob.did()),
            identity_seq: 1,
            device_keys: vec![mint.key.clone()],
        };
        let readings = vec![reading_of(&alice, &am), reading_of(&bob, &bm)];
        let honest = provision(&mut alice, vec![am, bm]);
        let broken = with_a_broken_wrap(&alice, honest, |w| w.member_did == "did:plc:bob");
        verify_epoch_bundle(&broken).unwrap();

        // Keyless, it is an ordinary acceptance — nothing here can tell yet.
        let mut keyless = engine("did:plc:bob", 2);
        assert!(
            !accept(&mut keyless, &broken, readings.clone())
                .unwrap()
                .held
        );
        let sealed = keyless.export_channel_checkpoint(&chan()).unwrap();

        // The key arrives, and the sweep names the channel, the epoch and the reason.
        let mut restored = engine("did:plc:bob", 2);
        restored.import_channel_checkpoint(&sealed).unwrap();
        let faults = restored
            .load_device_key(&mint.key.key_id, &mint.seed)
            .unwrap();
        assert_eq!(
            faults,
            vec![EngineRecoveryFault {
                channel: chan(),
                epoch_id: "chan_epoch_1".into(),
                reason: "crypto error: decryption failed".into(),
            }]
        );
        assert!(!restored.holds_epoch(&chan(), "chan_epoch_1"));

        // ⓘ And the other three routes to the same head refuse rather than shrug: re-presenting it,
        // importing the checkpoint into a session that already has the key...
        assert_eq!(
            accept(&mut restored, &broken, readings.clone()).err(),
            Some(EngineError::Crypto("decryption failed"))
        );
        let mut with_key = engine("did:plc:bob", 2);
        with_key
            .load_device_key(&mint.key.key_id, &mint.seed)
            .unwrap();
        assert_eq!(
            with_key.import_channel_checkpoint(&sealed).err(),
            Some(EngineError::Crypto("decryption failed"))
        );
        // ...which installs nothing at all, so the same checkpoint can be handed in again once the
        // fault is fixed rather than being answered *already held*.
        assert!(with_key.channel_head(&chan()).is_none());
        // ...and walking the chain from genesis with the key in hand.
        assert_eq!(
            accept(&mut with_key, &broken, readings.clone()).err(),
            Some(EngineError::Crypto("decryption failed"))
        );

        // ⚡ The control that makes the distinction a distinction: a reader the epoch never addressed
        // sweeps the very same bundle and reports nothing, because nothing is wrong.
        let mut carol = engine("did:plc:carol", 5);
        let hers = carol.mint_device_key("dev", NOW).unwrap();
        let mut reader = engine("did:plc:carol", 5);
        accept(&mut reader, &broken, readings).unwrap();
        assert!(reader
            .load_device_key(&hers.key.key_id, &hers.seed)
            .unwrap()
            .is_empty());
        assert!(!reader.holds_epoch(&chan(), "chan_epoch_1"));
    }

    #[test]
    fn a_wrap_that_opens_does_not_answer_for_the_other_wrap_this_device_was_addressed_by() {
        // ⚠⚠ A device rotates by holding two keys at once, and an epoch minted during that window
        // addresses **both**. Stopping at the first wrap that opens makes the second one's fault
        // unobservable for exactly as long as the first key lives — and the whole point of the overlap
        // is that the first key is about to be destroyed. ⓘ Then the root is gone and the record that
        // would have shown why is a signed, coverage-passing epoch.
        let mut alice = engine("did:plc:alice", 1);
        let mut bob = engine("did:plc:bob", 2);
        let am = member_of(&mut alice, true);
        let (old, new) = (
            bob.mint_device_key("laptop", NOW).unwrap(),
            bob.mint_device_key("phone", NOW).unwrap(),
        );
        let bm = EngineMember {
            did: bob.did().to_string(),
            is_operator: false,
            identity_cid: format!("bafy-{}", bob.did()),
            identity_seq: 1,
            device_keys: vec![old.key.clone(), new.key.clone()],
        };
        let readings = vec![reading_of(&alice, &am), reading_of(&bob, &bm)];
        let honest = provision(&mut alice, vec![am, bm]);
        assert_eq!(honest.device_wraps.len(), 3);
        let broken = with_a_broken_wrap(&alice, honest.clone(), |w| w.key_id == new.key.key_id);
        verify_epoch_bundle(&broken).unwrap();

        // The old key alone opens the epoch, and nothing at this point can see anything wrong.
        let mut session = engine("did:plc:bob", 2);
        session.load_device_key(&old.key.key_id, &old.seed).unwrap();
        assert!(
            accept(&mut session, &broken, readings.clone())
                .unwrap()
                .held
        );

        // ⚡⚡ The new key arrives to a root that is already up — and the fault is still the news.
        assert_eq!(
            session.load_device_key(&new.key.key_id, &new.seed).unwrap(),
            vec![EngineRecoveryFault {
                channel: chan(),
                epoch_id: "chan_epoch_1".into(),
                reason: "crypto error: decryption failed".into(),
            }]
        );
        // ⓘ And what the working key opened stays open: one key's fault is not the other's answer.
        assert!(session.holds_epoch(&chan(), "chan_epoch_1"));

        // The same epoch reaching a session that holds both keys already refuses outright, rather than
        // being accepted on the strength of whichever wrap happened to be listed first.
        let mut both = engine("did:plc:bob", 2);
        both.load_device_key(&old.key.key_id, &old.seed).unwrap();
        both.load_device_key(&new.key.key_id, &new.seed).unwrap();
        assert_eq!(
            accept(&mut both, &broken, readings.clone()).err(),
            Some(EngineError::Crypto("decryption failed"))
        );
        assert!(both.channel_head(&chan()).is_none());
        assert!(!both.holds_epoch(&chan(), "chan_epoch_1"));

        // ⚡⚡ And the wrap that opens and is *wrong*: a second root, sealed properly, to the same
        // device. Both wraps decrypt, so nothing downstream would ever contradict whichever one was
        // read first — the epoch's own commitment vouches for the root that arrives, and the second
        // wrap is answered against it rather than against the epoch a second time.
        let two_roots = with_a_wrap_of_another_root(&alice, honest.clone(), &new.key);
        verify_epoch_bundle(&two_roots).unwrap();
        let mut split = engine("did:plc:bob", 2);
        split.load_device_key(&old.key.key_id, &old.seed).unwrap();
        split.load_device_key(&new.key.key_id, &new.seed).unwrap();
        assert_eq!(
            accept(&mut split, &two_roots, readings.clone()).err(),
            Some(EngineError::Invalid(
                "two wraps addressed to this device open to different roots"
            ))
        );
        assert!(split.channel_head(&chan()).is_none());

        // ⚡ The control that keeps the refusals about the faults: the same two keys, the honest bundle,
        // both wraps opened, nothing reported.
        assert!(accept(&mut both, &honest, readings).unwrap().held);
        assert!(both
            .load_device_key(&new.key.key_id, &new.seed)
            .unwrap()
            .is_empty());
    }

    #[test]
    fn a_second_seed_under_one_key_id_is_refused_and_the_key_that_works_stays() {
        // ⚠⚠ A key id names a **published** package: peers wrap to it, the identity record lists it, and
        // every wrap's HKDF context binds it. So the id is not a slot a host may reuse — a restore that
        // hands over the wrong seed under a remembered id would silently evict the only key that opens
        // anything, and the evidence would be an epoch that stopped opening for no stated reason.
        let mut alice = engine("did:plc:alice", 1);
        let mut bob = engine("did:plc:bob", 2);
        let am = member_of(&mut alice, true);
        let mine = bob.mint_device_key("dev", NOW).unwrap();
        let other = bob.mint_device_key("spare", NOW).unwrap();
        let bm = EngineMember {
            did: bob.did().to_string(),
            is_operator: false,
            identity_cid: format!("bafy-{}", bob.did()),
            identity_seq: 1,
            device_keys: vec![mine.key.clone()],
        };
        let readings = vec![reading_of(&alice, &am), reading_of(&bob, &bm)];
        let bundle = provision(&mut alice, vec![am, bm]);

        let mut session = engine("did:plc:bob", 2);
        session
            .load_device_key(&mine.key.key_id, &mine.seed)
            .unwrap();
        assert!(accept(&mut session, &bundle, readings).unwrap().held);

        // ⓘ The same seed twice is a restore running again, not an event.
        assert!(session
            .load_device_key(&mine.key.key_id, &mine.seed)
            .unwrap()
            .is_empty());

        // A different key pair under that id is refused...
        assert_eq!(
            session.load_device_key(&mine.key.key_id, &other.seed).err(),
            Some(EngineError::Invalid(
                "a different device key is already loaded under this key id"
            ))
        );

        // ...and the key that was there is untouched: forget the root, and it opens its own wrap again.
        assert!(session.holds_device_key(&mine.key.key_id));
        session.forget_epoch(&chan(), "chan_epoch_1");
        assert!(session
            .load_device_key(&mine.key.key_id, &mine.seed)
            .unwrap()
            .is_empty());
        assert!(session.holds_epoch(&chan(), "chan_epoch_1"));

        // ⚡ The control: the refusal is about the collision and not about the seed — under its own id
        // the second key loads, and a device carrying two keys is the ordinary case.
        assert!(session
            .load_device_key(&other.key.key_id, &other.seed)
            .unwrap()
            .is_empty());
        assert!(session.holds_device_key(&other.key.key_id));
    }

    #[test]
    fn a_checkpoint_written_in_a_shape_this_engine_does_not_know_is_refused() {
        // ⚠⚠ The seal proves who wrote it and says nothing about what shape they wrote. Without its own
        // number a later host's layout would be decoded as this one — a silently wrong chain position,
        // authenticated. ⓘ `PROTOCOL_VERSION` cannot answer this: it governs the public arithmetic all
        // parties share, not how one host decodes a blob it wrote for itself.
        let (_alice, mut bob, bundle, readings) = genesis();
        accept(&mut bob, &bundle, readings).unwrap();

        // ⚡⚡ And the payload is nothing this build has ever been able to read — which is the whole
        // test. A version field *inside* the payload is read only after the payload parses, so it
        // answers exactly when the shape did not change and goes quiet the moment it does: the later
        // format would come back as *does not parse*, and a host would be told its own checkpoint was
        // corrupt. ⓘ Since format 7 the number is four leading bytes, so it is **looked at**.
        let scalar = bob.identity.ecdh().scalar_bytes();
        let stamped = |version: u32, body: &str| {
            let mut bytes = version.to_le_bytes().to_vec();
            bytes.extend_from_slice(body.as_bytes());
            let sealed = checkpoint::seal_checkpoint(&scalar, &bytes).unwrap();
            EngineSealedField {
                iv: b64(&sealed.iv),
                ciphertext: b64(&sealed.ciphertext),
            }
        };
        let named = Some(EngineError::Invalid(
            "this checkpoint was written in a format this engine does not know",
        ));

        let mut next_session = engine("did:plc:bob", 2);
        // A later host's layout, and a format this engine has retired: refused by number, both ways.
        for version in [CHECKPOINT_FORMAT + 1, CHECKPOINT_FORMAT - 1] {
            assert_eq!(
                next_session
                    .import_channel_checkpoint(&stamped(version, r#"{"anything":true}"#))
                    .err(),
                named
            );
        }
        // ⚠ And a blob too short to carry a number is the same refusal rather than a slice panic —
        // the bytes are authenticated, so this is only reachable by this identity, and it is still not
        // a reason for the engine to index past the end of a buffer.
        let short = checkpoint::seal_checkpoint(&scalar, b"ab").unwrap();
        assert_eq!(
            next_session
                .import_channel_checkpoint(&EngineSealedField {
                    iv: b64(&short.iv),
                    ciphertext: b64(&short.ciphertext),
                })
                .err(),
            named
        );

        // ⓘ The other half of the promise: at a version it does know, the payload is this engine's own
        // business again, and a payload that is not one is a parse failure and says so.
        assert_eq!(
            next_session
                .import_channel_checkpoint(&stamped(
                    CHECKPOINT_FORMAT,
                    r#"{"chain":["a shape this build has never seen"],"at":3}"#
                ))
                .err(),
            Some(EngineError::Invalid("checkpoint does not parse"))
        );
    }

    #[test]
    fn a_checkpoints_bytes_do_not_carry_whether_a_key_was_held() {
        // ⚡⚡ The design statement, checked against the bytes rather than against the doc comment: what
        // is sealed is what was accepted, and `held` is a fact about a key store. Written down it is a
        // claim about a session that has ended, waiting for a later code path to read it — and one did.
        let (_alice, mut bob, bundle, readings) = genesis();
        assert!(accept(&mut bob, &bundle, readings).unwrap().held);

        let sealed = bob.export_channel_checkpoint(&chan()).unwrap();
        let scalar = bob.identity.ecdh().scalar_bytes();
        let bytes = checkpoint::open_checkpoint(
            &scalar,
            &sealing::SealedField {
                iv: to_array::<12>(&b64_decode(&sealed.iv).unwrap(), "iv").unwrap(),
                ciphertext: b64_decode(&sealed.ciphertext).unwrap(),
            },
        )
        .unwrap();

        assert!(!String::from_utf8_lossy(&bytes).contains("held"));
    }
}
