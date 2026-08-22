//! Owned, binding-friendly data types crossing the engine boundary.
//!
//! Every type here is plain owned data — `Vec<u8>`, `String`, `u64`, `Option`, `bool` — with no
//! lifetimes or borrows, so a WASM / UniFFI / napi binding can map them mechanically. Raw public keys
//! and ciphertext are `Vec<u8>`; the caller decides how to encode them for its own transport. No type
//! here carries a private key or a raw epoch key — those never leave the [`crate::Engine`].
//!
//! The types derive `serde` so a binding can marshal them with no duplicate structs. Field names are
//! `camelCase` on the wire (idiomatic for the JS/TS and Swift/Kotlin consumers), and byte fields use
//! `serde_bytes` so they cross as compact bytes (a `Uint8Array` over the WASM boundary) rather than
//! number arrays. This is the marshalling shape only; it does not affect any signed transcript, which
//! is defined byte-for-byte in `wisy_protocol::wire`.
//!
//! ⚠⚠ **Two types here do carry a secret, and they are the exceptions the rule is stated around**:
//! [`EngineDna`] and [`EngineDeviceKeyMint`]. Both exist because a host that cannot be handed its own
//! key material cannot store it. Both hand-write `Debug` so the secret is never printed, and both wipe
//! it on drop. ⇒ **any new field here that holds key material owes the same two impls** — a derived
//! `Debug` is the shortest path from a secret to a log line there is.

use core::fmt;
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

/// The three identity fingerprints (Base64 SHA-256). `identity` is the Shadow Seal source.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EngineFingerprints {
    /// Fingerprint of the self-seal ECDH public key.
    pub ecdh: String,
    /// Fingerprint of the Ed25519 signing public key.
    pub signing: String,
    /// Fingerprint binding both keys, the DID, the suite and the schema version (the Shadow Seal
    /// source).
    pub identity: String,
}

/// The two seeds a DNA code carries, and the DID they belong to.
///
/// ⚠⚠ **Both fields are secrets and this type is the one place they cross the boundary.** A device
/// keeps `identitySeed` (the mobile keychain slot, the browser's sealed vault) and the whole value
/// belongs in exactly one other place: a `WISY-KEY-2.` code a person wrote down. ⓘ It crosses for the
/// same reason a minted device seed does — a host that cannot be handed its own key material is a host
/// that cannot store it.
///
/// ⚠⚠ **No derived `Debug`, and the seeds are wiped on drop.** A derived one prints both seeds in
/// full, and `unwrap()` on a `Result` holding this in a test is enough to put an account into CI
/// output. ⓘ What the wipe covers is the engine's own copy: once a seed has crossed into a JS
/// `Uint8Array` or a Swift `Data` its lifetime is the host's, and no Rust type can reach it. That is a
/// reason to leave nothing behind on this side, not a reason to leave both.
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EngineDna {
    /// The subject DID this account is.
    pub did: String,
    /// Reproduces the Ed25519 signing key and the P-256 self-seal key.
    #[serde(with = "serde_bytes")]
    pub identity_seed: Vec<u8>,
    /// Reproduces the archival key pair and the archive pointer sub-key.
    #[serde(with = "serde_bytes")]
    pub vault_seed: Vec<u8>,
}

impl fmt::Debug for EngineDna {
    /// ⚠ The DID and nothing else — a DNA in a log line is the account in a log line.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EngineDna")
            .field("did", &self.did)
            .finish_non_exhaustive()
    }
}

impl Drop for EngineDna {
    fn drop(&mut self) {
        self.identity_seed.zeroize();
        self.vault_seed.zeroize();
    }
}

/// A human-verifiable identity fingerprint: a readable code and a QR payload.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EngineShadowSeal {
    /// Grouped Crockford-Base32 code for out-of-band comparison.
    pub code: String,
    /// QR payload string.
    pub qr: String,
}

/// A member of the epoch about to be minted, **as the minter read them**.
///
/// ⚡⚡ **Every field but the first two is evidence rather than opinion.** `identityRecordId` is the record
/// the minter actually resolved and `deviceKeys` is what that record listed — which is why a member the
/// minter could not resolve simply cannot be expressed here. That is D35's rule in the shape of a type:
/// there is no `unreachable` reason on `notWrapped` and there must not be, so a minter with no CID to
/// cite stalls instead of publishing an epoch that says somebody was unreachable.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EngineMember {
    /// The member's DID.
    pub did: String,
    /// Whether the member is a channel operator.
    pub is_operator: bool,
    /// Record id ([`crate::identity_record_id`]) of the identity record the minter resolved for them.
    pub identity_record_id: String,
    /// That record's `identitySeq`.
    pub identity_seq: u64,
    /// The device key packages that record listed.
    ///
    /// ⚠ Which of them are *live* is not the caller's call — the engine selects them at the epoch's own
    /// signed `createdAt`, for the same reason a device key's lifetime is computed rather than accepted.
    /// A member with no live key at that instant lands in `notWrapped`, which is a statement, not a gap.
    pub device_keys: Vec<EngineDeviceKey>,
}

/// One device key's wrapped epoch key, as produced by / fed back to the engine.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EngineWrappedKey {
    /// DID of the identity whose device this wrap is addressed to.
    pub member_did: String,
    /// The addressed device key id — the recipient proper.
    pub key_id: String,
    /// Raw uncompressed SEC1 ephemeral ECDH public point (65 bytes).
    #[serde(with = "serde_bytes")]
    pub ephemeral_public: Vec<u8>,
    /// AES-GCM nonce (12 bytes).
    #[serde(with = "serde_bytes")]
    pub iv: Vec<u8>,
    /// AES-GCM `ciphertext || tag` of the raw epoch key.
    #[serde(with = "serde_bytes")]
    pub encrypted_key: Vec<u8>,
    /// ML-KEM ciphertext. ⚠ Always present: a device wrap is always hybrid, so an absent one can only
    /// mean somebody stripped it.
    #[serde(with = "serde_bytes")]
    pub kem_ciphertext: Option<Vec<u8>>,
}

/// What the minter says it read about one member's devices.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EngineDeviceSnapshot {
    /// The member's DID.
    pub did: String,
    /// Record id ([`crate::identity_record_id`]) of the identity record the minter read.
    pub identity_record_id: String,
    /// That record's `identitySeq`.
    pub identity_seq: u64,
    /// The key ids the minter treated as live, and therefore wrapped for.
    pub key_ids: Vec<String>,
}

/// A member the minter could address no live key of.
///
/// ⓘ There is no `reason` field, and the wire writes the one legal reason as a literal. A reason field
/// with one legal value is a field that invites a second one, and the second one is always
/// *unreachable* — which is the claim D35 refuses to let a minter make.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EngineNotWrapped {
    /// The member's DID.
    pub did: String,
    /// Record id ([`crate::identity_record_id`]) of the identity record the minter read.
    pub identity_record_id: String,
    /// That record's `identitySeq`.
    pub identity_seq: u64,
}

/// A channel's admission gate as it crosses the boundary: **an authority that signs, holding no key
/// of the channel's** (D32.1a).
///
/// ⚡⚡ **`verifyKey` is not optional, and that is the whole change.** The old shape wrote a kind and an
/// *optional* `publicKey` — `None` for an epoch-code gate, which had none, because passing that gate
/// meant unwrapping the epoch key itself. ⛔ A gate never holds an epoch key now. It holds an Ed25519
/// **signing** seed, sealed under the code or answer and stored nowhere on the record, and the verify
/// key that matches it is what every capability is checked against. ⇒ every gate has one, so the field
/// half the shapes could not fill is gone and with it the pairing the conversion had to refuse.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EngineGate {
    /// `epoch-code` or `question` — how long the secret was meant to live, and never a verifier rule.
    pub kind: String,
    /// Base64 Ed25519 verify key.
    pub verify_key: String,
    /// The envelopes and window a rotating code gate publishes (D32.1j). Absent for a question gate
    /// and for any channel still on rules version 1.
    ///
    /// ⛔ **Never filled by a caller.** The engine mints these where an epoch is composed, because they
    /// are keyed on that epoch's own root — a caller supplying them would be supplying a seal under a
    /// key it should not have been holding.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub secrets: Option<EngineGateSecrets>,
}

/// A rotating code gate's published halves, as they cross the boundary.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EngineGateSecrets {
    /// The gate's signing seed, sealed under the code.
    pub sealed_seed: EngineSealedGateSeed,
    /// The code, sealed under this epoch's own root — readable by exactly this epoch's members.
    pub code: EngineSealedCode,
    /// The last instant a capability signed by this gate may be spent at. Derived from the epoch's
    /// `createdAt`, so no redeemer can widen it.
    pub not_after: u64,
}

/// A code sealed under an epoch key. ⓘ No salt: the key is derived from drawn bytes, not stretched
/// from something a person typed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EngineSealedCode {
    /// Base64 AES-GCM nonce.
    pub iv: String,
    /// Base64 AES-GCM `ciphertext || tag`.
    pub ciphertext: String,
}

/// A gate's signing seed, sealed under the code or answer that opens it.
///
/// ⚠⚠ **This is the only thing a gate's secret ever unseals**, and the difference from v4 is the whole
/// of D32.1a: what used to ride in an envelope like this was an **epoch key** (or an ECDH private key
/// every epoch was wrapped for), so grinding the secret bought the history. What rides here signs
/// admissions and opens nothing.
///
/// ⓘ Safe to publish beside the channel — PBKDF2 is a cost and not a wall, so the envelope is worth
/// exactly the entropy of the secret. A generated code is entropy; a question gate is a password, and
/// is to be described as one.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EngineSealedGateSeed {
    /// Base64 PBKDF2 salt.
    pub salt: String,
    /// Base64 AES-GCM nonce.
    pub iv: String,
    /// Base64 AES-GCM `ciphertext || tag`.
    pub ciphertext: String,
}

/// What creating a gate produces: the public half for the policy, and the sealed seed for whoever
/// keeps it.
///
/// ⚡ Two halves that go to two places, which is why they are returned together exactly once. The gate
/// goes into a **signed** policy, so rotating it is an act the chain records; the envelope is stored
/// beside the channel and decides nothing.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EngineCreatedGate {
    /// The gate as the policy will carry it.
    pub gate: EngineGate,
    /// The signing seed, sealed under the secret.
    pub sealed_seed: EngineSealedGateSeed,
}

/// A capability and the signature its issuer made over it.
///
/// ⓘ No `capabilityId` here either: it is derived from the capability, and the redemption that spends
/// it derives the same value rather than being told one (D64).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EngineSignedCapability {
    /// Who may enter, through which door, inside which window.
    pub capability: EngineAdmitCapability,
    /// The issuer's Ed25519 signature over it (64 bytes).
    #[serde(with = "serde_bytes")]
    pub signature: Vec<u8>,
}

/// The channel's rules as one epoch states them (D42).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EnginePolicy {
    /// Which admission arithmetic a verifier must apply.
    pub rules_version: u16,
    /// `open` · `invite` · `gated` · `closed`.
    pub join: String,
    /// The channel's admission gate, when it has one.
    pub gate: Option<EngineGate>,
    /// Who may mint at all: `any-member` · `operators` · `creator`.
    pub may_mint: String,
    /// Who may mint an epoch that adds somebody.
    pub may_admit: String,
    /// Who may rewrite this policy — every field of it, including this one.
    ///
    /// ⓘ `selfAdmit` used to follow this field and is gone: it was `invite` with the signature left
    /// off, and what authorises a newcomer to carry their own mint is now their proof.
    pub may_change_policy: String,
}

/// One newcomer's proof of entry as it crosses the engine boundary: the capability that authorised
/// them, and the redemption that spends it at exactly one transition.
///
/// ⚠⚠ **Two documents and two signatures, and none of the four is optional.** A capability alone is a
/// bearer token good at every height for ever; a redemption alone is somebody asserting their own
/// admission. ⓘ The engine verifies both signatures itself — against the gate key in the
/// **predecessor's** signed policy, or the identity keys it resolved for the issuer and the joiner.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EngineAdmission {
    /// Who may enter, through which door, inside which window.
    pub capability: EngineAdmitCapability,
    /// The issuer's Ed25519 signature over the capability (64 bytes).
    #[serde(with = "serde_bytes")]
    pub capability_signature: Vec<u8>,
    /// This one spending of it.
    pub redemption: EngineRedemption,
    /// The **joiner's own** Ed25519 signature over the redemption (64 bytes).
    #[serde(with = "serde_bytes")]
    pub redemption_signature: Vec<u8>,
}

/// An admission capability, as carried on the wire.
///
/// ⓘ No `capabilityId`: it is **derived** from these fields (D64), so carrying one would be a name a
/// caller chose in the one structure whose whole job is to be a proof.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EngineAdmitCapability {
    /// Capability format version.
    pub v: u16,
    /// The founder half of the channel identity (D10).
    pub founded_by: String,
    /// The channel half — an rkey, unique only inside its founder's repository.
    pub channel_id: String,
    /// Who this authorises.
    pub joiner_did: String,
    /// `gate` or `invite`.
    pub mode: String,
    /// The gate's verify key, or the inviting member's DID.
    pub issuer: String,
    /// **Which signing key of the issuer's** signed it — the Base64 SHA-256 of that Ed25519 public
    /// key. ⓘ Empty for a gate capability, because a gate **is** a key.
    pub issuer_signing_fp: String,
    /// Which admission arithmetic it was issued under.
    pub rules_version: u16,
    /// The start of its window, against the bundle's signed instant.
    pub not_before: u64,
    /// The end of its window.
    pub not_after: u64,
    /// Which signing-authority rule the issuer's signature is judged under, or absent for
    /// identity-only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authority_version: Option<u16>,
}

/// One capability spent at exactly one transition.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EngineRedemption {
    /// Redemption format version.
    pub v: u16,
    /// The founder half of the channel identity.
    pub founded_by: String,
    /// The channel half.
    pub channel_id: String,
    /// The joiner — and the signer, by rule rather than by convention.
    pub joiner_did: String,
    /// Which capability is being spent, by its **derived** id.
    pub capability_id: String,
    /// The branch id of the one predecessor this is good for.
    pub previous_branch_id: String,
    /// The height being minted.
    pub epoch_number: u64,
    /// The exact membership the transition results in.
    pub next_member_set_hash: String,
    /// Which signing-authority rule the joiner's signature is judged under, or absent for
    /// identity-only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authority_version: Option<u16>,
}

/// One entry of the deterministic member-set snapshot.
///
/// ⚡⚡ **A DID and a role, and nothing about keys.** The fingerprints this used to carry were the
/// recipient authority, and D33/D43 moved that to the epoch's own `deviceSnapshot` — see
/// [`wisy_protocol::member_set`] for why leaving them would be worse than dropping them.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EngineMemberSetEntry {
    /// The member's DID.
    pub did: String,
    /// Whether the member is a channel operator.
    pub is_operator: bool,
}

/// What one accepted epoch transition changed, from the previous signed member set to the new one.
///
/// ⚠ `removed` is **reported, never validated**: this layer cannot tell a member whose own
/// repository confirms they left from one whose server was unreachable for a second, and the caller
/// is the only party that can have read the difference.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EngineTransitionDelta {
    /// DIDs the new epoch names that the previous one did not, DID-sorted.
    pub added: Vec<String>,
    /// DIDs the previous epoch named that the new one does not, DID-sorted.
    pub removed: Vec<String>,
}

/// One member's identity record, as the reader fetched it.
///
/// ⚡⚡ **Evidence is a record, never a caller's summary of one.** The signing key, the sequence and
/// the live key ids used to cross this boundary as five loose fields, and every one of them was a
/// claim the engine adopted unchecked — a caller could invent a "resolved" identity outright. Now the
/// record itself crosses: the engine verifies it end to end ([`crate::verify_identity_record`]) and
/// *derives* those facts from what survived, so the only way to state them is to hand over something
/// that proves them.
///
/// ⚠⚠ **What the caller still owes, and cannot be relieved of: that this record came from that DID's
/// repository.** A record binds a DID to its keys inside its own signature, but the signature is made
/// by the key the record itself publishes — so a stranger can sign a well-formed record naming any
/// DID. What makes it *the* DID's record is where it was fetched from, because a repository is the
/// signature — and where a thing was fetched from is a fact about the fetch, which an engine with no
/// network can carry but never establish.
///
/// ⚠⚠ **And a storage address was never that kind of fact, though this type used to carry one as if
/// it were (D64).** The equal-sequence rule compared it, so one signed record served at two addresses
/// read as **an equivocation its author never committed** — the mirror of what the same mistake did
/// to bundles, where one signed record at two addresses became two. What identifies a record is
/// [`crate::identity_record_id`], derived from the bytes its author signed, and the address it was
/// fetched at is the host's to keep: nothing in here decides anything from it, so the engine does not
/// ask for it. ⓘ Which is also why the type is no longer called *located*. A name is what a reader
/// takes a field for, and a locator inside a security structure gets read as authority sooner or
/// later.
///
/// ⚡ There is still no *unverifiable* variant, because absence already says it: a member this list
/// does not mention is one the reader did not resolve, and a "could not look" entry is a claim about
/// somebody else's server.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EngineResolvedIdentity {
    /// The identity record as read. Verified by the engine before any fact is taken from it.
    pub record: EngineIdentityRecord,
    /// The records between the identity this engine last established for that DID and `record`,
    /// oldest first — the evidence a rotation the reader was away for actually happened.
    ///
    /// ⚡⚡ **Evidence, and never a verdict.** Empty is the ordinary case and means *nothing has
    /// changed since*; it is not a way to say *take my word for it*, because an unexplained change of
    /// identity is exactly what the acceptance refuses. A caller with no idea what the engine
    /// anchored can simply hand over everything it has: each link is verified against the one before
    /// it, so extra history costs a signature check and proves more, while a missing link refuses.
    ///
    /// ⓘ On **first contact** there is nothing behind the oldest record here, and the engine anchors
    /// on it rather than checking it — see [`EngineAcceptedEpoch::first_contact`].
    #[serde(default)]
    pub chain: Vec<EngineIdentityRecord>,
    /// The device-key successions this account publishes beside its record
    /// ([`wisy_protocol::renewal`]), in whatever order they were listed.
    ///
    /// ⚡⚡ **Beside the record rather than in it, because a renewal is not identity-signed** — that
    /// is the whole of what makes it a renewal and not a device being introduced. The record still
    /// names every key the account authorised directly; these say which of them carried themselves
    /// forward, and each is signed by the two device keys the succession is between.
    ///
    /// ⚠ Empty is not *no successions exist*, it is *this reader was not given any* — and the two
    /// have the same effect, which is the safe direction: a key whose renewal did not arrive reads
    /// as expired rather than as live.
    #[serde(default)]
    pub renewals: Vec<EngineDeviceRenewal>,
}

/// One device this account published **two different futures for**, both of them genuine.
///
/// ⛔⛔ **A state, not a failure, and a surface that renders it as either of the two nearby failures
/// names the wrong party.** Every rival here passed every check, so it is not a bad signature; the
/// device is not offline or missing, so it is not *unavailable* — and *unavailable* invites the one
/// useless response, which is to wait. What is true is that the succession is **unresolved**, and
/// only the account's own identity key can resolve it.
///
/// ⚡ The resolution uses nothing new: withdraw the identity-signed root and every rival dies with it
/// (they inherit its `revokedAt`), then enrol the device again. ⚠ Nothing in the engine picks a
/// winner, and nothing ever will — every local rule for picking one is a rule the party who produced
/// the contest gets to play, because they choose the bytes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EngineDeviceContest {
    /// The key id every rival claims to succeed.
    pub predecessor_key_id: String,
    /// The stable device the contest is about — what a person is shown.
    pub device_id: String,
    /// The rival successors' key ids, ascending, always at least two.
    ///
    /// ⓘ Ordered so two readers' reports can be compared, and for no other reason. Nothing picks
    /// from this list, and a surface that offers the first of them as *the* successor is wrong.
    pub successor_key_ids: Vec<String>,
}

/// Every device key an account's record and successions resolve to, and what did not resolve.
///
/// ⚡⚡ **Three answers rather than one list, because *absent* was carrying four meanings.** A device
/// missing from `keys` might have expired, might have been withdrawn, might be unresolved, or might
/// have arrived as a record this reader could not accept — and a device list that shows all four as
/// a blank row tells a person nothing they can act on. ⇒ each gets its own field, and the surface
/// owes each its own sentence.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EngineResolvedDevices {
    /// The identity-signed keys plus every key they carried themselves forward to, live or not.
    pub keys: Vec<EngineDeviceKey>,
    /// Devices with two or more genuine successors. These carry **no** key here, by construction.
    #[serde(default)]
    pub contested: Vec<EngineDeviceContest>,
    /// Why a succession did not hold, as fixed secret-free sentences.
    ///
    /// ⓘ Only ever populated when **no** candidate at that predecessor held. A junk record beside an
    /// honest succession is not a refusal — it loses on its own merits and is not mentioned.
    #[serde(default)]
    pub refused: Vec<String>,
}

/// One step of a device's own succession, as it is published and read.
///
/// ⚡ Its own record shape rather than a second kind of `EngineDeviceKey`, because the two are signed
/// by different parties over different heads. See [`wisy_protocol::renewal::DeviceRenewal`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EngineDeviceRenewal {
    /// The account this device belongs to.
    pub did: String,
    /// The stable per-device identifier, unchanged across the whole succession.
    pub device_id: String,
    /// The key id of the predecessor being succeeded.
    pub predecessor_key_id: String,
    /// The successor's raw uncompressed SEC1 ECDH public point (65 bytes).
    #[serde(with = "serde_bytes")]
    pub ecdh_public: Vec<u8>,
    /// The successor's raw ML-KEM-768 public key bytes.
    #[serde(with = "serde_bytes")]
    pub mlkem_public: Vec<u8>,
    /// The successor's raw Ed25519 verifying key (32 bytes).
    #[serde(with = "serde_bytes")]
    pub signing_public: Vec<u8>,
    /// When the succession was made (milliseconds since the Unix epoch).
    ///
    /// ⓘ The window is derived from this and is deliberately not a field — a window a publisher
    /// writes is a dial.
    pub created_at: u64,
    /// The predecessor's signature over the succession's transcript (64 bytes).
    #[serde(with = "serde_bytes")]
    pub by_predecessor: Vec<u8>,
    /// The successor's own signature over the same bytes (64 bytes).
    #[serde(with = "serde_bytes")]
    pub by_successor: Vec<u8>,
}

/// A device key this device has just renewed: the seed to store, the succession to publish, and the
/// key it resolves to.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EngineDeviceRenewalMint {
    /// The successor's seed. ⚠⚠ A secret, and the one value the host must store for the reload.
    #[serde(with = "serde_bytes")]
    pub seed: Vec<u8>,
    /// The succession to publish, so every peer can resolve the new key.
    pub renewal: EngineDeviceRenewal,
    /// The id the succession resolves to — what this session acts under, and the name the host
    /// stores the seed against.
    ///
    /// ⓘ Derived here rather than left to the host: a key id is a hash of the key's own contents,
    /// and a second party computing it is a second implementation of the one value every wrap's
    /// context is bound to.
    pub key_id: String,
    /// Start of the successor's window (milliseconds since the Unix epoch).
    pub not_before: u64,
    /// End of it — one device-key lifetime later, derived and never stated.
    pub not_after: u64,
}

/// Which channel, in the only form that identifies one (D10).
///
/// ⚡⚡ **A channel id is an rkey, and an rkey is unique inside one repository.** Everything derived
/// from it was treated as global — an acceptance slot, a held root, a commitment domain, an archive
/// prefix — so a stranger who creates a channel choosing your rkey does not impersonate you, they
/// *collide* with you, and whichever arrives first takes the slot. Naming a channel by the pair costs
/// a caller nothing: whoever is reading a conversation already knows whose repository the channel
/// record was fetched from.
///
/// ⚠ `founded_by` is the DID that minted **epoch 1**, never the current holder. D6's transfer moves who
/// governs a channel and never who founded it; deriving from the holder would turn every transfer into
/// a migration of every derived identifier. Today the two are the same DID, which is why the
/// distinction is in the type rather than in a comment.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EngineChannelIdentity {
    /// The DID that minted the channel's genesis.
    pub founded_by: String,
    /// The channel record's own rkey.
    pub channel_id: String,
}

/// One member's identity-sequence floor: the highest sequence the chain has already cited for them.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EngineSeqFloor {
    /// The member's DID.
    pub did: String,
    /// The sequence established for them.
    pub seq: u64,
}

/// Everything one acceptance decision needs from outside the engine: the epoch, the creator anchor,
/// and what the reader found.
///
/// ⚡⚡ **No predecessor and no floor, because the engine holds both.** They used to be arguments, and
/// an argument is a fact the caller manages: a self-made "epoch 1" could stand in for the genesis this
/// chain actually started from, and an empty `seqFloor` re-passed on every call reset the ratchet to
/// zero. The predecessor of an epoch is the head this engine last accepted for the channel, and the
/// floor is what its acceptances raised — neither is anybody's to state.
///
/// ⚡⚡ **And no address either, which is the last of D64.** The bundle used to arrive wrapped in the
/// rkey and CID it was fetched at, because both were once decided from: the rkey went into every
/// wrap's KDF and the CID was what the next epoch named as its predecessor. Neither is read any more —
/// a record's name is [`crate::branch_id`], a hash of what its minter signed — so the wrapper was a
/// pair of fields a caller had to fill in for nothing, in the one structure where an unread field is
/// most likely to be mistaken for a checked one. ⓘ Where a host found a record stays with the host,
/// which already knows: it performed the fetch.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EngineAcceptParams {
    /// The epoch being accepted, as read.
    pub next: EngineBundle,
    /// The DID whose repository this channel's record was read from — its founder, and what
    /// `mayMint`/`mayAdmit: creator` are measured against.
    ///
    /// ⚠ A trust input exactly once: at genesis, where it is the anchor — the channel id is the rkey
    /// of a record in the founder's own repository, and which repository that was is a fact about the
    /// caller's fetch. After genesis the engine's own state is the authority, and a call that names
    /// anybody else is refused rather than believed.
    ///
    /// ⓘ It is also half the channel's identity ([`EngineChannelIdentity`]), so no second field says
    /// which channel this is: the pair is `founded_by` and the bundle's own `channel_id`.
    pub founded_by: String,
    /// The identity records the reader resolved, each as read. A member absent from this was not
    /// resolved; a record here that does not verify refuses the whole acceptance — a corrupt exhibit
    /// is a fault, not an absence.
    pub resolved: Vec<EngineResolvedIdentity>,
    /// What this reader established about who the channel's creator **excludes** (D3).
    ///
    /// ⚡⚡ **The exclusion list is not on the wire this engine reads.** It lives on the channel
    /// record — a record in the creator's own repository, which is what makes the denial durable —
    /// and fetching it is the host's, exactly as `resolved` is. What the engine will not delegate is
    /// the *judgement*: the set an epoch adds is [`EngineTransitionDelta::added`], computed here from
    /// the two signed member sets, and this constraint is applied to that value and to no other.
    ///
    /// ⚠⚠ **Not an `Option`.** A caller that forgot it would get a silently unenforced security rule,
    /// which is [[D64.1]] again — an unread field is one somebody eventually reports as checked. The
    /// *could not read them* case is a value ([`EngineExclusion::Unreadable`]), and it refuses.
    pub exclusion: EngineExclusion,
}

/// What a reader established about a channel's exclusion rules — see
/// [`wisy_protocol::exclusion`], which holds the rule itself and the two bounds on it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", tag = "standing")]
pub enum EngineExclusion {
    /// The reader read the channel's rules, or holds a pinned copy of them.
    Known {
        /// The DIDs the creator excludes.
        excluded: Vec<String>,
        /// The lowest epoch number this reader will judge. Below it the reader is replaying history
        /// it did not decide about, and refusing there would break the chain rather than the
        /// membership. ⓘ `0` judges everything.
        binds_from: u64,
    },
    /// The reader could not establish them. Any epoch that adds anybody is refused.
    Unreadable,
}

impl EngineExclusion {
    /// Rules read, and they exclude nobody — the protocol exactly as it behaved before D3.
    pub fn nobody() -> Self {
        EngineExclusion::Known {
            excluded: Vec::new(),
            binds_from: 0,
        }
    }
}

/// What accepting one epoch established — and the only value that can have installed its root.
///
/// ⚡⚡ Success is not `()` for [`wisy_protocol::coverage::VerifiedCoverage`]'s reason: an acceptance
/// that resolved nothing must not be indistinguishable from one that resolved everything.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EngineAcceptedEpoch {
    /// The epoch accepted.
    pub epoch_id: String,
    /// What it changed from its predecessor's member set. Empty at genesis.
    pub delta: EngineTransitionDelta,
    /// Members whose cited record the reader fetched and agreed with.
    pub confirmed: Vec<EngineSeqFloor>,
    /// Members the reader could not resolve — accepted on the bundle's own bytes, and outstanding.
    pub unverified: Vec<String>,
    /// The channel's floor after this epoch, DID-sorted. ⚡ Raised and *held* by the engine — a
    /// ratchet a caller can forget to turn is a ratchet that stops for whoever forgets, and one a
    /// caller re-supplies is one it can reset. Reported here so a client can display it, never so it
    /// can hand it back.
    pub seq_floor: Vec<EngineSeqFloor>,
    /// Members whose identity this acceptance anchored for the first time, DID-sorted.
    ///
    /// ⚠⚠ **Anchored is not verified, and the difference is the whole of this field.** The first
    /// record this engine ever sees for a DID has nothing behind it to be checked against — a
    /// verifier's reach is exactly the public values in front of it (D56) — so it is adopted as the
    /// link every later record for that DID must attach to. Everything after it is *checked*: the
    /// same identity, or one the anchored key provably handed over to.
    ///
    /// ⇒ reported rather than silent, for [`Self::unverified`]'s reason: *cannot check* becoming
    /// *checked* needs no lie to happen, only a caller that was never told. This is where a client
    /// shows a Shadow Seal — first contact is the one moment an out-of-band comparison is worth
    /// anything, and the only moment a client can know to ask for it.
    ///
    /// ⚠⚠ **Once per DID, for the whole engine and not for this channel.** The identity layer answers
    /// *who* and a channel answers *where*, so a DID established anywhere is established everywhere:
    /// otherwise an attacker who cannot get past what one channel taught this reader only has to open
    /// a channel of their own and be met as a stranger again.
    ///
    /// ⓘ And only members this epoch's coverage **confirmed** appear here. A record resolved at some
    /// other address than the one the epoch cites, or one about somebody the epoch never names, is an
    /// exhibit for a question nobody asked — it establishes nothing, so there is nothing to report.
    pub first_contact: Vec<String>,
    /// Whether this engine now holds this epoch's root.
    ///
    /// ⚡⚡ **Read off the key store when this value is built, and stored nowhere.** It is a fact about
    /// one session's keys and everything else here is a fact about a chain; recorded alongside them it
    /// became a stale claim that survived a restart. ⓘ So it answers *do I hold it*, not *did this
    /// bundle carry a wrap for me* — a joiner who redeemed a gate holds the root with no wrap addressing
    /// them at all.
    ///
    /// ⓘ `false` is an ordinary outcome, not a fault: a reader walking a chain for a channel it is not
    /// in accepts every epoch and holds none of them. A wrap that *was* addressed to this device and did
    /// not open is not this — that is an error, and [`EngineRecoveryFault`] is where it surfaces late.
    pub held: bool,
    /// Where this join would have to be minted again to be on the canonical chain. `None` in every
    /// ordinary acceptance.
    ///
    /// ⚡⚡ **Advice attached to an ordinary acceptance, and never a third outcome.** The record *was*
    /// accepted: it is in evidence, its root is held, its messages are readable. A newcomer is outside
    /// the parent's `mayMint` set by construction, so nothing anybody signs at that slot speaks about
    /// them, and admission is **portable** — the claim is on the channel rather than on a slot. What
    /// this says is only *the chain is over here now*.
    ///
    /// ⚠⚠ **Revisable.** It is recomputed from the tip, so an argument that resolves the other way
    /// takes it back, and a tip that moves again changes where it points. ⓘ Nothing is ever re-minted
    /// automatically — re-minting is a decision somebody takes, which is why it is a rebase and never
    /// a union.
    #[serde(default)]
    pub rebase_onto: Option<String>,
}

/// One valid join that is off the canonical chain, and the record to mint it again on.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EngineRebase {
    /// The admission-minted record that is off the canonical path.
    pub branch_id: String,
    /// The record to mint the same join again on: this reader's tip.
    pub onto: String,
}

/// One channel where a device key that has just arrived was addressed by the accepted head, and the
/// wrap did not open.
///
/// ⚠⚠ **The one fault nobody would otherwise ever see.** An epoch a key arrives too late for is
/// accepted, keyless, long before the key is loaded — so the unwrap happens with no call of its own to
/// fail, and reported as *not held* it is indistinguishable from an epoch that never addressed this
/// device. A minter can then write one member a ciphertext that decrypts to nothing, pass coverage
/// (the wrap is there), and have it read as an ordinary absence for ever.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EngineRecoveryFault {
    /// The channel whose accepted head could not be taken up.
    pub channel: EngineChannelIdentity,
    /// The head epoch whose root stayed shut.
    pub epoch_id: String,
    /// Why, in the engine's own words — a wrap that would not decrypt, a root that does not commit to
    /// this epoch, or a slot already holding a different key.
    pub reason: String,
}

/// One signed statement about a contested height: a withdrawal, or a vote.
///
/// ⚡⚡ **One type for both, because they are the same shape and differ only in the domain they were
/// signed under** — `wisy|v5|fork-withdrawal` against `wisy|v5|fork-vote`, which is a difference the
/// *transcript* makes and not a field. Two structs would be two places to get the slot wrong, and the
/// slot is the whole of what either statement is about.
///
/// ⚠⚠ **`by` is a name written inside the bytes, and the signature does not prove it.** What binds the
/// two is the identity this engine has established for that DID — see `Engine::accept_withdrawal`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EngineForkStatement {
    /// The channel whose height is being spoken about.
    pub channel: EngineChannelIdentity,
    /// The contested height.
    pub height: u64,
    /// The branch id of the record the rivals at that height were built on. `None` only at genesis.
    pub parent: Option<String>,
    /// The branch id being voted for — and `None` on a withdrawal, which names nothing.
    ///
    /// ⚡⚡ **The asymmetry is D63 and it is checked rather than tolerated.** *Which one to carry* is
    /// the entire content of a vote; *whom I prefer* was never the content of a renunciation, and it
    /// had no reader that decided anything once settlement was gone. ⇒ a withdrawal carrying a target,
    /// or a vote missing one, is refused here rather than read past — an optional field nobody checks
    /// is an optional field somebody eventually writes a meaning into.
    #[serde(default)]
    pub target: Option<String>,
    /// Whose statement it is.
    pub by: String,
    /// The identity signing key it was made with, 32 bytes.
    pub signing_public_key: Vec<u8>,
    /// The signature over the statement's transcript, 64 bytes.
    pub signature: Vec<u8>,
    /// Which signing-authority rule this statement is to be judged under, or absent for
    /// identity-only.
    ///
    /// ⚠⚠ **A fork statement names no instant of its own**, unlike an epoch bundle — so the device
    /// liveness behind a delegated signature here is judged at the instant the **slot's parent
    /// epoch** was signed, which is the one moment every reader of this argument already agrees on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authority_version: Option<u16>,
}

/// Where one channel's accepted chain currently ends, as this engine holds it.
///
/// Returned by [`crate::Engine::channel_head`] and by a checkpoint import, so a caller knows which
/// height to resume reading from. Everything here is a fact the engine established by accepting; none
/// of it is an input anywhere.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EngineChannelHead {
    /// The channel this is the head of, founder and all.
    pub channel: EngineChannelIdentity,
    /// The accepted head's epoch identifier.
    pub epoch_id: String,
    /// The accepted head's height.
    pub epoch_number: u64,
    /// The head's branch id — what the next epoch must name as its predecessor. Empty when the chain
    /// is contested at its lowest open height and has no canonical record.
    ///
    /// ⚡ Since D64 this is derived from the head's own signed bytes rather than being the address it
    /// was fetched at, so two readers holding one chain name its head identically however they got it.
    pub branch_id: String,
    /// The channel's identity-sequence floor after the head, DID-sorted.
    pub seq_floor: Vec<EngineSeqFloor>,
    /// Whether some height of this chain is an argument nobody has resolved.
    ///
    /// ⚠⚠ **This is the field a client owes the person an explanation from — and the explanation is
    /// narrower than it sounds.** Reading and **sending both continue**: the tip falls back to the
    /// highest record reached without an argument, and epoch keys are cumulative so nobody loses
    /// access by the retreat. What stalls is **membership** — join, leave, re-key and device
    /// revocation — until a withdrawal or a quorum lands. That is the whole of what phase 5.1 costs,
    /// and it falls in exactly one place.
    pub contested: bool,
    /// Every live record, address-sorted.
    pub branches: Vec<String>,
    /// Every record a withdrawal killed, address-sorted. ⓘ Reported because *dead* and *never seen*
    /// must not look alike to a caller either.
    pub withdrawn: Vec<String>,
    /// Every live join that is off the canonical chain, and where it would have to be minted again to
    /// be on it. ⚠ Advice, revised whenever the tip moves — see [`EngineRebase`].
    pub rebase: Vec<EngineRebase>,
}

/// One quoted fragment, sealed under the epoch its parent was written in.
///
/// ⚡⚡ **It travels inside a reply that is sealed on the current tip, and that split is the whole
/// design.** The reply body is readable by the channel as it stands now, newcomers included; the
/// fragment of the old message it answers is not, because printing it on the tip would republish, in
/// the clear, exactly the history a newcomer was excluded from. ⇒ a newcomer reads the answer and sees
/// the quotation locked — which is the honest picture rather than a hole in the conversation.
///
/// ⚠⚠ **No branch id, no epoch id and no root travel with it.** The only name here is the parent's
/// `branchTag`, which is proof of holding that epoch's root rather than a fact about it, and the
/// engine selects the key by matching it against the roots it holds — the same rule as
/// [`crate::Engine::open_message`], for the same reason: a caller naming the branch would be a caller
/// choosing the key schedule its own quotation is judged under.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EngineSealedQuote {
    /// The `branchTag` the quoted message itself was filed under.
    pub parent_branch_tag: String,
    /// The quoted message's sender.
    pub parent_sender_did: String,
    /// The device key the quoted message was sent from.
    pub parent_sender_key_id: String,
    /// The quoted message's position on its chain.
    pub parent_pos: u64,
    /// Who wrote the quotation.
    pub author_did: String,
    /// The device key that signed it.
    pub author_key_id: String,
    /// Base64 salt this fragment's one-off key was derived with.
    pub salt: String,
    /// The AES-GCM nonce.
    #[serde(with = "serde_bytes")]
    pub iv: Vec<u8>,
    /// The AES-GCM `ciphertext || tag`.
    #[serde(with = "serde_bytes")]
    pub ciphertext: Vec<u8>,
    /// The author device's Ed25519 signature over the whole of the above, 64 bytes.
    #[serde(with = "serde_bytes")]
    pub signature: Vec<u8>,
}

/// One branch this engine can read, and the two names a host files and finds its messages under.
///
/// ⚡⚡ **The routing half of a held root, and nothing else.** A host has to ask an index for a
/// conversation and then hand what comes back to the engine, and until this existed it could do
/// neither honestly: `channelTag` was reachable only by naming an `epochId`, which two rivals share
/// and which therefore *refuses* at exactly the height a fork makes interesting, and `branchTag` was
/// reachable by nothing at all — [`crate::Engine::open_message`] matched it internally against the
/// roots it holds, so a host could file a message it had sent but could not name a branch to ask
/// about. ⇒ one call, listing what this engine can actually read.
///
/// ⚠⚠ **Both names are derived from a root this engine holds, and no call takes one back.** A tag is
/// proof of possession of the root; handing one *in* would be a caller choosing the key schedule its
/// message is judged under, which is the input D57 deleted. Sealing still reads the canonical tip and
/// opening still selects by matching. Nothing here widens either.
///
/// ⓘ Two rivals at one height appear as two entries, which is the point: they share an `epochId` and
/// have distinct branch ids, so a member's own history on the branch that lost is still findable.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EngineBranchRoute {
    /// The record this root was accepted at — a hash of the bytes its minter signed (D64).
    pub branch_id: String,
    /// The record's own `epochId`. ⓘ Reported for display and correlation only; it is a string its
    /// minter chose and rivals share it, which is why it is not the key of anything here.
    pub epoch_id: String,
    /// The record's height.
    pub epoch_number: u64,
    /// What an index is asked for: the per-epoch channel pseudonym, `HKDF(root, channel)`.
    pub channel_tag: String,
    /// What a message is filed under and what the reader's engine matches it against:
    /// `HKDF(root, channel, branchId)`.
    pub branch_tag: String,
}

/// Inputs to provision a new epoch. The provisioner is always the engine's own identity.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EngineProvisionParams {
    /// Which channel this epoch belongs to (D10).
    ///
    /// ⓘ At genesis the founder is this engine's own DID and the caller states it anyway — the epoch
    /// is refused if it disagrees, which keeps *who founded this* one answer rather than one the engine
    /// supplies for the first epoch and the caller supplies for every later one.
    pub channel: EngineChannelIdentity,
    /// Epoch identifier.
    pub epoch_id: String,
    /// Monotonic epoch number.
    pub epoch_number: u64,
    /// Previous epoch's identifier, or `None` for the genesis epoch.
    pub previous_epoch_id: Option<String>,
    /// The predecessor's member-set hash, or `None` at genesis.
    pub previous_member_set_hash: Option<String>,
    /// Branch id of the predecessor bundle, or `None` at genesis.
    ///
    /// ⚠⚠ Bound into the epoch-key commitment, which is what closes a contested height: two rivals at
    /// height `N` otherwise commit over identical inputs.
    pub previous_branch_id: Option<String>,
    /// Creation timestamp (milliseconds since the Unix epoch). ⚠ Also the instant device liveness is
    /// judged at, which is why it is signed.
    pub created_at: u64,
    /// The channel's rules as this epoch states them.
    pub policy: EnginePolicy,
    /// Every member of the new epoch, as the minter read them (include the minter).
    pub members: Vec<EngineMember>,
    /// One admission exhibit for each DID this epoch adds, and none for a rotation that adds nobody.
    ///
    /// ⚠⚠ **Carried, never manufactured.** The engine signs these into the bundle and refuses them by
    /// the same rules every other reader will — a minter that could produce its own proofs would be
    /// the door checking a document it wrote, which is the bypass this phase exists to close.
    #[serde(default)]
    pub admissions: Vec<EngineAdmission>,
    /// Every device-key succession the minter read for the members above
    /// ([`wisy_protocol::renewal`]), in one list.
    ///
    /// ⚡⚡ **A minter that could not see these would call a member unaddressable while every reader
    /// can see a live key of theirs** — which is the exact shape coverage refuses, so the epoch
    /// would be signed, published and rejected by everybody.
    ///
    /// ⓘ Flat rather than per member because each succession names its own DID, and a second place
    /// to say whose it is is a second place for the two to disagree. ⚠ Empty is the ordinary case.
    #[serde(default)]
    pub renewals: Vec<EngineDeviceRenewal>,
}

/// A fully provisioned, signed epoch bundle ready to upload. The raw epoch key is NOT here — it is held
/// inside the engine and used for message encryption.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EngineBundle {
    /// Channel identifier.
    pub channel_id: String,
    /// Epoch identifier.
    pub epoch_id: String,
    /// Monotonic epoch number.
    pub epoch_number: u64,
    /// Previous epoch's identifier, or `None` for the genesis epoch.
    pub previous_epoch_id: Option<String>,
    /// DID of the provisioner who signed the bundle.
    pub created_by: String,
    /// Creation timestamp (milliseconds since the Unix epoch).
    pub created_at: u64,
    /// The deterministic member-set snapshot.
    pub member_set: Vec<EngineMemberSetEntry>,
    /// Base64 SHA-256 of the member-set snapshot.
    pub member_set_hash: String,
    /// The predecessor's member-set hash, or `None` at genesis.
    pub previous_member_set_hash: Option<String>,
    /// Branch id of the predecessor bundle, or `None` at genesis.
    pub previous_branch_id: Option<String>,
    /// Base64 commitment to this epoch's root key.
    pub epoch_key_commitment: String,
    /// The channel's rules as this epoch states them.
    pub policy: EnginePolicy,
    /// One wrapped key per live device key of every member.
    pub device_wraps: Vec<EngineWrappedKey>,
    /// Base64 SHA-256 of the device wrap list.
    pub device_wraps_digest: String,
    /// What the minter read about each member's devices.
    pub device_snapshot: Vec<EngineDeviceSnapshot>,
    /// The members it could address no live key of.
    pub not_wrapped: Vec<EngineNotWrapped>,
    /// Base64 SHA-256 of the two lists above.
    pub device_claims_digest: String,
    /// One admission exhibit per DID this epoch adds (D32.1a). Empty for a rotation that adds nobody.
    #[serde(default)]
    pub admissions: Vec<EngineAdmission>,
    /// Base64 SHA-256 of the list above.
    ///
    /// ⚠⚠ **Present even when the list is empty**, and signed either way: *absent* and *none* have to
    /// be different bytes, or stripping the exhibits reads as an epoch that admitted nobody.
    pub admissions_digest: String,
    /// Ed25519 signature over the bundle header (64 bytes).
    #[serde(with = "serde_bytes")]
    pub signature: Vec<u8>,
    /// The provisioner's Ed25519 public key (32 bytes).
    #[serde(with = "serde_bytes")]
    pub signing_public_key: Vec<u8>,
    /// Protocol version.
    pub protocol_version: u16,
    /// Which signing-authority rule this bundle is to be judged under, or absent for identity-only.
    ///
    /// ⚡ Set by a device session and by nothing else, so a single-key account keeps publishing
    /// exactly the record it published before — see
    /// [`wisy_protocol::wire::DeviceBundleHeader::authority_version`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authority_version: Option<u16>,
}

/// A sealed message: the ciphertext plus the coordinates needed to open it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EngineSealedMessage {
    /// The per-branch pseudonym this message is filed under — the same `branchTag` its rkey is
    /// prefixed with.
    ///
    /// ⚠⚠ **A selector, and never an instruction.** It replaced `epochId`, which was a string the
    /// epoch's own minter chose and therefore could not tell two of that minter's records apart. A tag
    /// is `HKDF(epochRootKey, …)`: producing one is proof of holding the root, and the engine answers a
    /// message by matching it against the tags of the roots it **holds** rather than by looking
    /// anything up under it (D57). ⇒ a mislabelled message finds no match; it never finds the wrong key
    /// schedule.
    ///
    /// ⚠⚠ **And it names the branch, not the epoch, because the root does not identify the record it
    /// arrived in.** A minter draws the epoch key itself and may reuse one across two records — nothing
    /// outside that minter can prevent it — so a per-epoch tag left an engine holding both to choose a
    /// key schedule by whichever it looked at first.
    pub branch_tag: String,
    /// Sender DID.
    pub sender_did: String,
    /// The sending device **key id**: the hash of the published device package the message is sealed
    /// under, and what the branch's device snapshot lists as live.
    ///
    /// ⚠⚠ **Not the stable `deviceId` a device was minted with**, which is a different value with a
    /// different lifetime: one device keeps its `deviceId` across every key it ever mints. Rule 0 has
    /// always checked this against the snapshot's key ids — the field simply used to be named after the
    /// other one. ⇒ the coordinate is revocation-scoped, so a rotated key starts a chain instead of
    /// continuing one.
    pub sender_key_id: String,
    /// Position within the sender's per-key chain.
    pub pos: u64,
    /// AES-GCM nonce (12 bytes).
    #[serde(with = "serde_bytes")]
    pub iv: Vec<u8>,
    /// AES-GCM `ciphertext || tag`.
    #[serde(with = "serde_bytes")]
    pub ciphertext: Vec<u8>,
    /// The sending device's Ed25519 signature over the whole message (64 bytes).
    ///
    /// ⚡⚡ **What the ciphertext cannot say.** Opening a message proves somebody who holds the epoch
    /// root wrote it, and every member holds the root — so without this, one member sealing at
    /// another's coordinate produced a message that opened correctly and was **attributed to them**
    /// (Q24). The signature is over `protocolVersion · branchTag · senderDid · senderKeyId · pos · iv ·
    /// ciphertext`, and the key it is checked under is the one the branch's own device snapshot binds
    /// to `senderKeyId` — never one travelling with the message.
    ///
    /// ⚠ It is also the end of deniability, and that is a trade rather than an oversight: today's
    /// unsigned seal is deniable *precisely because* any member could have forged it.
    #[serde(with = "serde_bytes")]
    pub signature: Vec<u8>,
}

/// The channel-identifying fields moved off a public record into an encrypted blob (members-only).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EngineEpochRef {
    /// Which channel, founder and all — this blob is what turns an opaque record back into a channel,
    /// and half a name is one a reader has to complete from context (D10).
    pub channel: EngineChannelIdentity,
    /// Epoch identifier.
    pub epoch_id: String,
    /// Monotonic epoch number.
    pub epoch_number: u64,
    /// Previous epoch identifier, or `None` for the genesis epoch.
    pub previous_epoch_id: Option<String>,
}

/// The encrypted channel-reference blob as it sits on a public record.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EngineEncryptedRef {
    /// AES-GCM nonce (12 bytes).
    #[serde(with = "serde_bytes")]
    pub iv: Vec<u8>,
    /// AES-GCM `ciphertext || tag`.
    #[serde(with = "serde_bytes")]
    pub ciphertext: Vec<u8>,
}

/// A sealed display field of a channel record (all Base64), exactly as it is stored.
///
/// The field names are the ones already on deployed records — `iv` and `ciphertext` — because this
/// type *is* the wire shape, not a translation of it. Standard padded Base64, matching what the
/// reference client's `encryptChannelName` writes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EngineSealedField {
    /// Base64 AES-GCM nonce (12 bytes).
    pub iv: String,
    /// Base64 AES-GCM `ciphertext || tag`.
    pub ciphertext: String,
    /// Which account key version opens this, in the clear, beside the ciphertext it selects.
    ///
    /// ⚡⚡ **The field names its own key, because the alternative is a reader guessing.** Every
    /// account-private seal — a self-index, a channel's acceptance checkpoint, a Space authority
    /// floor — is written under one version of [`wisy_protocol::keyring::AccountKey`], and a revoke
    /// draws a new one. Carrying the number here means a reader selects the exact version and either
    /// opens it or says which version it is missing; carrying it nowhere meant a reader tried the
    /// key it happened to hold, and *rotated away from* was indistinguishable from *tampered with*.
    ///
    /// ⛔ A version inside the seal it selects is a version nobody can read, so this is plaintext and
    /// unauthenticated. It cannot lie usefully: naming the wrong version produces a key that fails to
    /// open the ciphertext, which is a refusal, not a forgery.
    ///
    /// ⚠ **Absent has two honest meanings and neither is a version.** A channel display field
    /// ([`crate::engine::naming`]) is keyed on the channel id and has no account key version at all;
    /// and a field written before this number existed names nothing. Both are read under the
    /// session's current key — one candidate, tried once, never a search.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_version: Option<u32>,
}

// ⛔⛔ `EnginePassphraseEnvelope`, `EngineQuestionGate` and `EngineGateEnvelope` stood here — the whole
// v4 gate on the boundary. All three exist to move a key to somebody who typed a secret, which is the
// arrangement D32.1a reversed: **a gate authorises entry and delivers no key.** ⓘ What a gate produces
// now is a signed capability, and the shapes for that are the admission types above.

/// A rotation continuity proof: a PREVIOUS identity attesting, with its old key, to a successor
/// identity fingerprint. Carried on the successor's identity record so a verifier can chain trust.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EngineRotationProof {
    /// Identity fingerprint of the previous identity.
    pub prev_identity_fp: String,
    /// Base64 Ed25519 public key of the previous identity.
    pub prev_signing_public_key: String,
    /// Base64 Ed25519 signature by the PREVIOUS key over the rotation proof payload.
    pub proof: String,
}

/// A signed public crypto-identity record — the client-authored document binding a DID to its keys.
/// Public keys are the raw bytes the engine holds; a binding maps them to whatever the record shape uses.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EngineIdentityRecord {
    /// The subject DID.
    pub did: String,
    /// Optional handle (display-only; never a trust input).
    pub handle: Option<String>,
    /// Record schema version.
    pub version: u16,
    /// Suite tag.
    pub suite: String,
    /// Raw uncompressed SEC1 self-seal ECDH public point (65 bytes).
    #[serde(with = "serde_bytes")]
    pub ecdh_public: Vec<u8>,
    /// Raw Ed25519 signing public key (32 bytes).
    #[serde(with = "serde_bytes")]
    pub signing_public: Vec<u8>,
    /// The three fingerprints (a verifier recomputes these from the keys above).
    pub fingerprints: EngineFingerprints,
    /// Creation timestamp (ISO-8601).
    pub created_at: String,
    /// Rotation timestamp, present only on a rotated record.
    pub rotated_at: Option<String>,
    /// Continuity block, present only on a rotated record.
    pub rotation: Option<EngineRotationProof>,
    /// Monotonic counter over this identity's successive records (D43).
    pub identity_seq: u64,
    /// This identity's device keys — the recipients an epoch key is wrapped to from protocol 5 on.
    pub device_keys: Vec<EngineDeviceKey>,
    /// Which version of the account key this account's private state is currently sealed under, or
    /// absent on an account that has never published a keyring.
    ///
    /// ⚡⚡ **Signed, and it is what makes an unsigned keyring safe to publish.** See
    /// [`wisy_protocol::wire::IdentityHeader::key_version`] — a keyring below this is stale material,
    /// and a host serving one is a host trying to undo a revoke.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_version: Option<u32>,
    /// Which signing-authority rule this record is written under, or absent for identity-only.
    ///
    /// ⛔ Present exactly when [`Self::key_version`] is, and a record carrying one without the other
    /// is refused rather than read past — see
    /// [`wisy_protocol::wire::identity_record_declares_its_contents`]. An identity record is never
    /// device-signed, so this says nothing about who signed it; it says which rule a reader needs in
    /// order to reconstruct the bytes that were signed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authority_version: Option<u16>,
    /// Ed25519 signature over the record header (64 bytes).
    #[serde(with = "serde_bytes")]
    pub signature: Vec<u8>,
}

/// One device key package as it travels across the binding boundary.
///
/// ⚡ Public halves only. The private halves are reproduced inside the engine from the device seed the
/// host stores, and nothing here carries a secret.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct EngineDeviceKey {
    /// Base64 SHA-256 of the package's own signed contents.
    pub key_id: String,
    /// DID of the identity this device belongs to.
    pub did: String,
    /// Stable per-device identifier, the same across that device's successive keys.
    pub device_id: String,
    /// Raw uncompressed SEC1 ECDH public point (65 bytes).
    #[serde(with = "serde_bytes")]
    pub ecdh_public: Vec<u8>,
    /// Raw ML-KEM-768 public key bytes.
    #[serde(with = "serde_bytes")]
    pub mlkem_public: Vec<u8>,
    /// Raw Ed25519 verifying key of this device (32 bytes) — what says who wrote a message.
    ///
    /// ⚡⚡ **The receiving keys above cannot answer that question and never could.** An epoch root is
    /// held by every member and a message chain is derived from the root alone, so the ratchet
    /// authenticates the channel rather than the person. This key does, and it is inside the signed
    /// contents the `keyId` hashes — one id, one device, one verify key (Q24).
    #[serde(with = "serde_bytes")]
    pub signing_public: Vec<u8>,
    /// Start of the validity window (milliseconds since the Unix epoch).
    pub not_before: u64,
    /// End of the validity window (milliseconds since the Unix epoch).
    pub not_after: u64,
    /// When the package was minted (milliseconds since the Unix epoch).
    pub created_at: u64,
    /// When the owner revoked it, if they have.
    pub revoked_at: Option<u64>,
    /// Identity Ed25519 signature over the package's signed fields (64 bytes).
    #[serde(with = "serde_bytes")]
    pub signature: Vec<u8>,
}

/// An identity's device situation at the moment it signs a record: which keys, and which revision.
///
/// ⚡ One value rather than two arguments, because `identitySeq` without the list it counts is
/// meaningless — a sequence number that can be bumped without the list changing, or the list changed
/// without bumping it, is exactly the pair of mistakes D43's monotonicity rule then has to survive.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct EngineDeviceList {
    /// Monotonic counter over this identity's successive records. It only ever climbs.
    pub identity_seq: u64,
    /// The device key packages this identity currently claims.
    pub keys: Vec<EngineDeviceKey>,
    /// The account key version to state on the record, or absent while this account has no keyring.
    ///
    /// ⚠⚠ **It belongs on the same value as the device list because it is the same act.** A revoke
    /// removes a package *and* re-draws the account key; publishing the two from separate arguments
    /// would let a caller do one and not the other, and the half nobody notices is the second.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_version: Option<u32>,
}

/// A freshly minted device key: the seed the host must store, and the package it publishes.
///
/// ⚠⚠ **`seed` is the only secret this engine ever hands out, and it has to.** An identity is
/// re-derived from the DNA every session; a device key cannot be, because being unreachable from the
/// backup is the whole point of it. So the host stores this one value — a keychain entry, an
/// origin-private store, a file the CLI owns — and hands it back as `deviceSeed` next session. What
/// the guarantee rests on is not that the host cannot see it, but that **the DNA cannot reach it** and
/// that **it expires**.
///
/// ⚠⚠ **No derived `Debug`, and the seed is wiped on drop** — for the same reason as [`EngineDna`],
/// and with the same honest limit: the copy the host now owns is beyond this type's reach.
///
/// ⚡⚡ **Bytes, not base64, and that is what makes the host's copy erasable.** A base64 seed reached
/// a JavaScript host as a `String`, which is immutable: every copy of it — the one the boundary made,
/// the one a `JSON.stringify` made on the way into storage, the one `JSON.parse` made coming back —
/// lived in the heap until a collector felt like it, and none could be overwritten. A `Uint8Array`
/// can be. The DNA seeds beside it were already `Vec<u8>` for exactly this reason; this field was
/// the one that was not.
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EngineDeviceKeyMint {
    /// The 32-byte device seed. Store it secretly; it is not recoverable from the DNA backup.
    #[serde(with = "serde_bytes")]
    pub seed: Vec<u8>,
    /// The public, identity-signed package to publish in the identity record.
    pub key: EngineDeviceKey,
}

/// What a device asks with when it wants to be taken into an account.
///
/// ⚡ Entirely public — every byte of it may be photographed, and the only thing a photograph confers
/// is the ability to be endorsed *as the device that made it*, which requires being that device.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct EngineEnrollmentClaim {
    /// The account this device is asking to join.
    pub did: String,
    /// The stable per-device identifier the endorsed package will carry.
    pub device_id: String,
    /// Raw uncompressed SEC1 ECDH public point (65 bytes).
    #[serde(with = "serde_bytes")]
    pub ecdh_public: Vec<u8>,
    /// Raw ML-KEM-768 public key bytes.
    #[serde(with = "serde_bytes")]
    pub mlkem_public: Vec<u8>,
    /// Raw Ed25519 verifying key of the proposing device (32 bytes).
    #[serde(with = "serde_bytes")]
    pub signing_public: Vec<u8>,
    /// Base64 of the claim's own random bytes — what makes an endorsement single-use.
    pub nonce: String,
    /// When the claim was made (milliseconds since the Unix epoch).
    pub created_at: u64,
    /// When it stops being answerable (milliseconds since the Unix epoch).
    pub not_after: u64,
    /// Ed25519 signature by the proposing device's own signing key (64 bytes).
    #[serde(with = "serde_bytes")]
    pub proof: Vec<u8>,
}

/// A staged device key and the request that goes with it.
///
/// ⚠⚠ **`seed` is the secret and the claim is not.** The seed is staged in the host's secret store,
/// exactly as a minted device key's is; the claim is shown on a screen. Nothing derived from the seed
/// beyond its three public halves appears in the claim.
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EngineEnrollmentProposal {
    /// The 32-byte device seed to stage. Not recoverable from any backup.
    #[serde(with = "serde_bytes")]
    pub seed: Vec<u8>,
    /// The public request to carry to an authorised device.
    pub claim: EngineEnrollmentClaim,
}

impl fmt::Debug for EngineEnrollmentProposal {
    /// ⚠ The claim prints; the seed never does.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EngineEnrollmentProposal")
            .field("claim", &self.claim)
            .finish_non_exhaustive()
    }
}

/// What an authorised device answers a claim with.
///
/// ⚡⚡ **Ciphertext and names, and no readable secret.** The identity it carries is sealed to two
/// public keys that never left the proposing device and bound to that claim's own nonce, so this value
/// is worth nothing to anybody else — including to the device that produced it a second time.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct EngineEnrollmentGrant {
    /// Base64 of the answered claim's nonce, echoed back.
    pub nonce: String,
    /// The key id of the package the endorsing device signed and published.
    pub key_id: String,
    /// The identity fingerprint being handed over.
    pub identity_fp: String,
    /// When the endorsement was made (milliseconds since the Unix epoch).
    pub endorsed_at: u64,
    /// Raw uncompressed SEC1 ephemeral ECDH public point (65 bytes).
    #[serde(with = "serde_bytes")]
    pub ephemeral_public: Vec<u8>,
    /// AES-GCM nonce (12 bytes).
    #[serde(with = "serde_bytes")]
    pub iv: Vec<u8>,
    /// Which version of the account key this carries.
    pub key_version: u32,
    /// AES-GCM `ciphertext ‖ tag` of the account key.
    ///
    /// ⛔ **Not a seed.** It was `encryptedIdentity` and carried the account's two seeds, which is the
    /// design the owner refused: see [`wisy_protocol::enrollment`].
    #[serde(with = "serde_bytes")]
    pub encrypted_account_key: Vec<u8>,
    /// ML-KEM ciphertext. ⚠ Never absent — a device key has both halves by construction.
    #[serde(with = "serde_bytes")]
    pub kem_ciphertext: Vec<u8>,
}

/// The account key sealed to one device key, as a keyring publishes it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EngineAccountKeyWrap {
    /// The device key package this is addressed to.
    pub key_id: String,
    /// Raw uncompressed SEC1 ephemeral ECDH public point (65 bytes).
    #[serde(with = "serde_bytes")]
    pub ephemeral_public: Vec<u8>,
    /// AES-GCM nonce (12 bytes).
    #[serde(with = "serde_bytes")]
    pub iv: Vec<u8>,
    /// AES-GCM `ciphertext ‖ tag` of the account key.
    #[serde(with = "serde_bytes")]
    pub ciphertext: Vec<u8>,
    /// ML-KEM ciphertext.
    #[serde(with = "serde_bytes")]
    pub kem_ciphertext: Vec<u8>,
}

/// Every published copy of one version of the account key.
///
/// ⚡⚡ **This is what a revoke moves.** A new version is drawn and addressed to everybody but the
/// withdrawn device, so leaving a device out of `devices` *is* the withdrawal — see
/// [`wisy_protocol::keyring`], including what a rotation does **not** reach.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EngineKeyring {
    /// Which version these wraps carry.
    pub version: u32,
    /// AES-GCM nonce of the copy a DNA restore opens (12 bytes).
    #[serde(with = "serde_bytes")]
    pub owner_iv: Vec<u8>,
    /// AES-GCM `ciphertext ‖ tag` of the copy a DNA restore opens.
    #[serde(with = "serde_bytes")]
    pub owner_ciphertext: Vec<u8>,
    /// One copy per device key that was live when the version was drawn.
    pub devices: Vec<EngineAccountKeyWrap>,
}

/// One branch of a channel whose root this session holds, and could therefore share.
///
/// ⓘ Public metadata only. Whether a person *wants* to share it is the question this list exists to
/// be asked; the answer travels as [`EngineSharedEpoch`].
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct EngineHistoryOffer {
    /// The record's own derived name.
    pub branch_id: String,
    /// The `epochId` its minter chose. ⚠ Display only — two rivals can share one.
    pub epoch_id: String,
    /// How far up the chain it sits.
    pub epoch_number: u64,
}

/// One past epoch root, wrapped to one of this account's own devices.
///
/// ⚡⚡ **Ciphertext, addressed, and useless to anyone else** — including to the account's other
/// devices, because the wrap is bound to the recipient's key id in its HKDF context. ⇒ this may cross
/// any channel a person likes, and a host that keeps a copy has kept a copy of nothing.
///
/// ⛔ It carries no identity seed, no vault seed and no account key. It is one epoch's root and the
/// name of the record that root belongs to.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct EngineSharedEpoch {
    /// Which accepted record this root belongs to.
    pub branch_id: String,
    /// The wrap, in exactly the shape a bundle's own device wraps take.
    pub wrap: EngineWrappedKey,
}

/// The two documents a withdrawal is, built together so neither can ship without the other.
///
/// ⚠⚠ **Publish the keyring first, then the record.** The record states the version, so a record
/// naming material that does not exist yet is a window in which every *remaining* device is locked
/// out of the account's own state.
///
/// ⛔ **And this is two of three.** A successor epoch still has to be minted in every channel the
/// account is in, or the withdrawn device keeps being handed roots — see [`Engine::revoke_device`],
/// which says so rather than implying otherwise by answering.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct EngineRevocation {
    /// The next account key, addressed to every device but the withdrawn one. **Publish first.**
    pub keyring: EngineKeyring,
    /// The identity record marking the device revoked and stating the new key version.
    pub record: EngineIdentityRecord,
}

/// What an endorsement produces: a package to publish, and an answer to carry back.
///
/// ⚠⚠ **In that order, and the caller must keep it.** The grant is worth nothing until the package is
/// published — the proposing device checks the account's own record before it installs anything — so
/// handing the grant over first is handing over a value that will be refused.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct EngineEnrollment {
    /// The public, identity-signed package to merge into the account's device list under CAS.
    pub key: EngineDeviceKey,
    /// The answer to carry back to the proposing device.
    pub grant: EngineEnrollmentGrant,
}

/// What a completed enrollment hands the host to install.
///
/// ⚠⚠ **`account` is the account, and it is an [`EngineDna`] on purpose.** A host that stores it has
/// made this machine the account, on exactly the terms a DNA restore does — same two seeds, same
/// destination, same rule about never logging either. Naming the type the same thing is how the host
/// is told there is no second path to write.
///
/// ⚡ Both seeds, because one of them is not an account: the `identitySeed` signs and seals this
/// account's own state, and the `vaultSeed` is its archive key and this browser's storage secret.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EngineEnrolled {
    /// The stable per-device identifier its package carries.
    pub device_id: String,
    /// The key id to load the staged device seed under.
    pub key_id: String,
    /// Which version of the account key the grant carried.
    ///
    /// ⛔ **The account is not here, and that is the correction.** This used to be an `EngineDna` —
    /// the enrolled device installed the whole account. What it gets now is a device key it already
    /// holds and one version of a scoped key, and the version is the number a later keyring is read
    /// against.
    pub key_version: u32,
}

impl fmt::Debug for EngineDeviceKeyMint {
    /// ⚠ The public package prints; the seed never does.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EngineDeviceKeyMint")
            .field("key", &self.key)
            .finish_non_exhaustive()
    }
}

impl Drop for EngineDeviceKeyMint {
    fn drop(&mut self) {
        self.seed.zeroize();
    }
}

/// A Space's founding record as it travels across the binding boundary.
///
/// ⚡⚡ **Freely copyable, and that is the point rather than a weakness.** These bytes are the whole of
/// what a Space is: whoever holds them derives its id and checks its signature without asking anybody
/// anything, so a copy in a participant's repository is evidence the Space exists rather than a claim
/// that it does. A host writes exactly this record, unchanged, into its own repository.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EngineSpaceGenesis {
    /// Record schema version.
    pub version: u16,
    /// The founder's DID, as they claimed it. ⚠ Display only — authority here is a key, never a DID.
    pub founder_did: String,
    /// When the founder says they founded it (ISO-8601).
    pub created_at: String,
    /// Founding entropy, drawn by the engine.
    #[serde(with = "serde_bytes")]
    pub nonce: Vec<u8>,
    /// The raw Ed25519 key that signed this genesis — the root of the Space's authority.
    #[serde(with = "serde_bytes")]
    pub founder_signing_public: Vec<u8>,
    /// Ed25519 signature over the genesis transcript (64 bytes).
    #[serde(with = "serde_bytes")]
    pub signature: Vec<u8>,
}

/// One key a Space policy authorises to speak for it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EngineSpaceManager {
    /// The manager's DID. ⚠ Display only.
    pub did: String,
    /// The raw Ed25519 key that decides.
    #[serde(with = "serde_bytes")]
    pub signing_public: Vec<u8>,
}

/// A Space's mutable display record.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EngineSpaceProfile {
    /// Record schema version.
    pub version: u16,
    /// Which Space this is about.
    pub space_id: String,
    /// Monotonic revision.
    pub seq: u64,
    /// When the signer says they wrote it (ISO-8601).
    pub updated_at: String,
    /// The Space's name.
    pub name: String,
    /// A short description.
    pub description: Option<String>,
    /// A logo reference (blob CID or URL), opaque to the engine.
    pub logo: Option<String>,
    /// The long text. Version 2 and later.
    ///
    /// ⚠⚠ **Defaulted on the way in and never on the way out.** A version 1 record has no such field,
    /// and its transcript does not contain one either — so the default reaches the struct and stops
    /// there. A default that leaked into a version 1 transcript would break every signature ever
    /// written.
    #[serde(default)]
    pub about: Option<String>,
    /// A cover image reference (blob CID), opaque to the engine. Version 2 and later.
    #[serde(default)]
    pub cover: Option<String>,
    /// A colour as the author wrote it. Version 2 and later.
    #[serde(default)]
    pub accent: Option<String>,
    /// Topics, in the author's own order. Version 2 and later.
    #[serde(default)]
    pub tags: Vec<String>,
    /// The primary language, BCP-47. Version 2 and later.
    #[serde(default)]
    pub language: Option<String>,
    /// Whether readers may offer this Space in a public listing. Version 2 and later.
    ///
    /// ⓘ Defaults to `true`: a record written before the field existed was published into a public
    /// directory by a client that had no way to ask for anything else, and reading it as *unlisted*
    /// would quietly withdraw every Space on the network.
    #[serde(default = "yes")]
    pub listed: bool,
    /// `open` or `managers` — whose channels a reader lists under it. Version 2 and later.
    #[serde(default)]
    pub filing: Option<String>,
    /// Who signed it, as they claimed. Display only.
    pub signer_did: String,
    /// The raw Ed25519 key that signed it.
    #[serde(with = "serde_bytes")]
    pub signer_signing_public: Vec<u8>,
    /// Ed25519 signature over the profile transcript (64 bytes).
    #[serde(with = "serde_bytes")]
    pub signature: Vec<u8>,
}

/// What a host supplies to sign a Space profile. The signer and its key are the engine's own.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EngineSpaceProfileDraft {
    /// Which Space this is about.
    pub space_id: String,
    /// Monotonic revision — one past whatever this client last read.
    pub seq: u64,
    /// When it was written (ISO-8601).
    pub updated_at: String,
    /// The Space's name.
    pub name: String,
    /// A short description.
    pub description: Option<String>,
    /// A logo reference.
    pub logo: Option<String>,
    /// The long text.
    #[serde(default)]
    pub about: Option<String>,
    /// A cover image reference (blob CID).
    #[serde(default)]
    pub cover: Option<String>,
    /// A colour, `#rrggbb`.
    #[serde(default)]
    pub accent: Option<String>,
    /// Topics, in the order they were written.
    #[serde(default)]
    pub tags: Vec<String>,
    /// The primary language, BCP-47.
    #[serde(default)]
    pub language: Option<String>,
    /// Whether readers may offer this Space in a public listing.
    #[serde(default = "yes")]
    pub listed: bool,
    /// `open` or `managers`. Anything else is read as `open` — see `SpaceFiling`.
    #[serde(default)]
    pub filing: Option<String>,
}

/// ⓘ The default for a field whose absence means *the way it has always been*. See
/// [`EngineSpaceProfile::listed`].
fn yes() -> bool {
    true
}

/// A Space's authority record: which keys may speak for it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EngineSpacePolicy {
    /// Record schema version.
    pub version: u16,
    /// Which Space this is about.
    pub space_id: String,
    /// The id of the policy this one succeeds, or absent for the root.
    ///
    /// ⚡⚡ **A link, not a number.** A revision counter says *later*; this says *later than exactly
    /// this record*, which is the only form of the claim a second reader can check without knowing
    /// what the first one had already accepted.
    ///
    /// ⚡ Also the record's **rkey**: every link sits at its own address, or publishing a successor
    /// would overwrite the record it succeeds and the chain would have no root to walk from.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prev: Option<String>,
    /// When the signer says they wrote it (ISO-8601).
    pub updated_at: String,
    /// The keys this policy authorises besides the genesis key.
    pub managers: Vec<EngineSpaceManager>,
    /// Who signed it, as they claimed. Display only.
    pub signer_did: String,
    /// The raw Ed25519 key that signed it.
    #[serde(with = "serde_bytes")]
    pub signer_signing_public: Vec<u8>,
    /// Ed25519 signature over the policy transcript (64 bytes).
    #[serde(with = "serde_bytes")]
    pub signature: Vec<u8>,
}

/// What a host supplies to sign a Space policy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EngineSpacePolicyDraft {
    /// Which Space this is about.
    pub space_id: String,
    /// The id of the policy being succeeded, or absent to found the chain.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prev: Option<String>,
    /// When it was written (ISO-8601).
    pub updated_at: String,
    /// The keys to authorise. The genesis key is authorised by construction and need not be listed.
    pub managers: Vec<EngineSpaceManager>,
}

/// One step of a Space's **founding** authority from one key to the next.
///
/// ⛔⛔ **Not a policy, and a manager can neither sign one nor be created by one.** A policy adds keys
/// beside the founder; this retires the founder's own key in favour of a successor. It exists because
/// an account can move its identity to a new key — channels follow, because they are addressed by DID,
/// and a Space would not have, because it is addressed by key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EngineSpaceFounderTransition {
    /// Record schema version.
    pub version: u16,
    /// Which Space this is about.
    pub space_id: String,
    /// The id of the transition this one succeeds, or absent for the first. Also the record's rkey.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prev: Option<String>,
    /// The authority chain's head when this was signed, or absent if the Space had no policy yet.
    ///
    /// ⛔⛔ **A waypoint the head walk is required to pass through.** Without it the retired key could
    /// fork the policy chain at any node below this point — where it genuinely was authority — and
    /// name itself a manager on the branch it had just made.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub at_policy: Option<String>,
    /// The display revision current when this was signed, or absent if the Space had none.
    ///
    /// ⛔⛔ **The same waypoint for the display chain.** `fromProfileSeq` protects every revision
    /// above the transition and nothing at it — the current one sits one below, still the retired
    /// key's own seq — so without naming it the retired key publishes a rival beside it and the
    /// display tiebreak decides what the Space is called.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub at_profile: Option<String>,
    /// The first display revision the retired key may no longer sign.
    pub from_profile_seq: u64,
    /// When the signer says they signed it (ISO-8601). ⚠ Display only; no rule reads it.
    pub rotated_at: String,
    /// The account this moves **within** — one DID, because this is the Space half of an identity
    /// handover and never a sale.
    pub did: String,
    /// The identity fingerprint being retired.
    pub prev_identity_fp: String,
    /// The identity fingerprint taking over.
    pub next_identity_fp: String,
    /// The raw Ed25519 key that becomes the founder authority.
    #[serde(with = "serde_bytes")]
    pub next_signing_public: Vec<u8>,
    /// The raw Ed25519 key that signed it — the founder authority in force, and nothing else.
    #[serde(with = "serde_bytes")]
    pub signer_signing_public: Vec<u8>,
    /// Ed25519 signature over the transition transcript (64 bytes).
    #[serde(with = "serde_bytes")]
    pub signature: Vec<u8>,
    /// The successor's Ed25519 signature over the same transcript, under its own head (64 bytes).
    ///
    /// ⛔⛔ **Both keys sign, because *which successor* was never the whole of the question.** The
    /// predecessor's signature names a position as well as a person — the pinned policy link, the
    /// pinned revision, the seq floor — and a key that has been retired can sign any number of
    /// positions and grind their ids until one wins a tiebreak. This says *this exact one*, so a
    /// position the successor never accepted is not a transition. ⓘ Zero-filled by
    /// `signSpaceFounderTransition` and filled in by `acceptSpaceFounderTransition` on the receiving
    /// device; a record still carrying zeroes is refused.
    #[serde(with = "serde_bytes")]
    pub next_signature: Vec<u8>,
    /// The identity record being retired, carried with the transition.
    ///
    /// ⛔⛔ **Evidence, not a claim.** The signature above covers the two fingerprints and the two
    /// keys, so swapping these records makes the transition fail rather than lie. They are here
    /// because *one record can never settle a succession*: `prevIdentityFp` is a field of the very
    /// claim making the claim, and only the predecessor's own record carries the keys it is computed
    /// from. ⇒ every reader re-asks the question instead of trusting that the signer asked it.
    pub previous: EngineIdentityRecord,
    /// The identity record taking over. See [`Self::previous`].
    pub next: EngineIdentityRecord,
}

/// A Space's founding succession as it stands, and whether it has caught up with the account.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EngineSpaceSuccession {
    /// The settled transitions, oldest first.
    pub chain: Vec<EngineSpaceFounderTransition>,
    /// `"current"`, `"incomplete"` or `"unknown"`.
    ///
    /// ⛔⛔ **`incomplete` is not a warning to log — it is the answer.** The founder's identity has
    /// moved past what this Space carries, so the key in force is one the account has retired: what
    /// it wrote already stands, and it is entitled to write nothing more. ⓘ `unknown` is the third
    /// sentence: nothing needed weighing and no line was proved, so this says nothing either way.
    pub standing: String,
    /// The founder authority in force at the end of the chain.
    pub founder_signing_public: Vec<u8>,
}

/// What a reader has **proved** about a Space's founding authority and will not un-prove.
///
/// ⚡⚡ **A floor, never a grant.** Every value in here is re-derivable from signed records; none of it
/// authorises anything on its own. What it buys is monotonicity: a repository that simply stops
/// serving a transition it once served cannot walk a reader backwards onto the key that transition
/// retired. ⇒ `cache` is the wrong word for it — the signed history stays the fallback and stays
/// correct, and this is the shortcut that keeps the fallback from being a *downgrade*.
///
/// ⛔ Sealed to the identity (`sealSpaceAuthority`), because a floor a host could **write** would be a
/// host choosing which revisions a retired key gets to have signed. ⓘ Nothing in it is secret.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EngineSpaceAuthorityFloor {
    /// Which Space this was proved about. ⚠ A floor offered for another Space is refused, not ignored.
    pub space_id: String,
    /// The founder key that held the Space when this was proved.
    #[serde(with = "serde_bytes")]
    pub founder_signing_public: Vec<u8>,
    /// The highest display revision that was admissible then.
    pub profile_seq: u64,
    /// The policy head that was in force then, if the Space had one.
    pub policy_id: Option<String>,
}

/// What a host supplies to sign a founder transition.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EngineSpaceFounderTransitionDraft {
    /// Which Space this is about.
    pub space_id: String,
    /// The id of the transition being succeeded, or absent to found the succession.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prev: Option<String>,
    /// The authority chain's head right now, or absent if the Space has no policy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub at_policy: Option<String>,
    /// The display revision current right now, by `spaceProfileRef`, or absent if the Space has none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub at_profile: Option<String>,
    /// One past the highest display revision this Space has, so nothing published stops being
    /// admissible and nothing new can be signed by the key being retired.
    pub from_profile_seq: u64,
    /// When it was written (ISO-8601).
    pub rotated_at: String,
    /// This identity's record as it stands — the one being retired.
    pub previous: EngineIdentityRecord,
    /// The successor's identity record.
    ///
    /// ⛔⛔ **There is no `nextSigningPublic` here, and that is the point.** The successor key is read
    /// off a record whose succession from `previous` the engine has verified, so a founder cannot be
    /// talked into handing a Space to a key that is nobody's, and a stolen signing key cannot name
    /// itself while the account's own identity chain says nothing of the kind.
    pub next: EngineIdentityRecord,
}
