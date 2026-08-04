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

use serde::{Deserialize, Serialize};

/// The four identity fingerprints (Base64 SHA-256). `identity` is the Shadow Seal source.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EngineFingerprints {
    /// Fingerprint of the ECDH public key.
    pub ecdh: String,
    /// Fingerprint of the ML-KEM public key.
    pub mlkem: String,
    /// Fingerprint of the Ed25519 signing public key.
    pub signing: String,
    /// Fingerprint binding all keys, the DID, and the suite (the Shadow Seal source).
    pub identity: String,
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

/// A member to wrap the epoch key for.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EngineMember {
    /// The member's DID.
    pub did: String,
    /// Raw uncompressed SEC1 ECDH public point (65 bytes).
    #[serde(with = "serde_bytes")]
    pub ecdh_public: Vec<u8>,
    /// Raw ML-KEM-768 public key bytes, if the member has published one (enables the hybrid wrap).
    #[serde(with = "serde_bytes")]
    pub mlkem_public: Option<Vec<u8>>,
    /// Whether the member is a channel operator.
    pub is_operator: bool,
}

/// One recipient's wrapped epoch key, as produced by / fed back to the engine.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EngineWrappedKey {
    /// DID of the member this wrapped key is addressed to.
    pub member_did: String,
    /// Raw uncompressed SEC1 ephemeral ECDH public point (65 bytes).
    #[serde(with = "serde_bytes")]
    pub ephemeral_public: Vec<u8>,
    /// AES-GCM nonce (12 bytes).
    #[serde(with = "serde_bytes")]
    pub iv: Vec<u8>,
    /// AES-GCM `ciphertext || tag` of the raw epoch key.
    #[serde(with = "serde_bytes")]
    pub encrypted_key: Vec<u8>,
    /// ML-KEM ciphertext, present on the hybrid path.
    #[serde(with = "serde_bytes")]
    pub kem_ciphertext: Option<Vec<u8>>,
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

/// Inputs to provision a new epoch. The provisioner is always the engine's own identity.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EngineProvisionParams {
    /// Channel identifier.
    pub channel_id: String,
    /// Epoch identifier.
    pub epoch_id: String,
    /// Monotonic epoch number.
    pub epoch_number: u64,
    /// Previous epoch's identifier, or `None` for the genesis epoch.
    pub previous_epoch_id: Option<String>,
    /// Creation timestamp (milliseconds since the Unix epoch).
    pub created_at: u64,
    /// Every member the epoch key must be wrapped for (include the provisioner).
    pub members: Vec<EngineMember>,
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
    /// One wrapped key per member.
    pub wrapped_keys: Vec<EngineWrappedKey>,
    /// Base64 SHA-256 of the wrapped-key list.
    pub wrapped_keys_digest: String,
    /// Ed25519 signature over the bundle header (64 bytes).
    #[serde(with = "serde_bytes")]
    pub signature: Vec<u8>,
    /// The provisioner's Ed25519 public key (32 bytes).
    #[serde(with = "serde_bytes")]
    pub signing_public_key: Vec<u8>,
    /// Protocol version.
    pub protocol_version: u16,
}

/// Inputs to unwrap an epoch key addressed to this engine's identity.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EngineUnwrapParams {
    /// Channel identifier (bound into the wrap context).
    pub channel_id: String,
    /// Epoch identifier (bound into the wrap context; the key is held under it).
    pub epoch_id: String,
    /// Monotonic epoch number (bound into the wrap context).
    pub epoch_number: u64,
    /// DID of the provisioner who produced the wrap (bound into the wrap context).
    pub created_by: String,
    /// The wrapped key addressed to this identity.
    pub wrapped: EngineWrappedKey,
}

/// A sealed message: the ciphertext plus the coordinates needed to open it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EngineSealedMessage {
    /// Epoch the message belongs to.
    pub epoch_id: String,
    /// Sender DID.
    pub sender_did: String,
    /// Sending device identifier.
    pub device_id: String,
    /// Position within the sender's per-device chain.
    pub pos: u64,
    /// AES-GCM nonce (12 bytes).
    #[serde(with = "serde_bytes")]
    pub iv: Vec<u8>,
    /// AES-GCM `ciphertext || tag`.
    #[serde(with = "serde_bytes")]
    pub ciphertext: Vec<u8>,
}

/// The channel-identifying fields moved off a public record into an encrypted blob (members-only).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EngineEpochRef {
    /// Channel identifier.
    pub channel_id: String,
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

/// A passphrase-wrapped payload (all Base64), safe to store on a public record.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EnginePassphraseEnvelope {
    /// Base64 PBKDF2 salt (16 bytes).
    pub salt: String,
    /// Base64 AES-GCM nonce (12 bytes).
    pub iv: String,
    /// Base64 AES-GCM `ciphertext || tag`.
    pub ciphertext: String,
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
}

/// A freshly minted question-gate: the channel's stable pseudo-member public key and its private key
/// wrapped under the human answer. The raw private key is never returned — only its wrapped form.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EngineQuestionGate {
    /// Raw uncompressed SEC1 gate public point (65 bytes) — published on the channel record.
    #[serde(with = "serde_bytes")]
    pub gate_public: Vec<u8>,
    /// The gate private key wrapped under the answer.
    pub wrapped_private: EnginePassphraseEnvelope,
}

/// An epoch key ECDH-wrapped for a channel's question-gate pseudo-member (rides the epoch upload).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EngineGateEnvelope {
    /// Raw uncompressed SEC1 ephemeral ECDH public point (65 bytes).
    #[serde(with = "serde_bytes")]
    pub ephemeral_public: Vec<u8>,
    /// AES-GCM nonce (12 bytes).
    #[serde(with = "serde_bytes")]
    pub iv: Vec<u8>,
    /// AES-GCM `ciphertext || tag` of the raw epoch key.
    #[serde(with = "serde_bytes")]
    pub ciphertext: Vec<u8>,
}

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
    /// Hybrid suite tag.
    pub suite: String,
    /// Raw uncompressed SEC1 ECDH public point (65 bytes).
    #[serde(with = "serde_bytes")]
    pub ecdh_public: Vec<u8>,
    /// Raw ML-KEM-768 public key bytes.
    #[serde(with = "serde_bytes")]
    pub mlkem_public: Vec<u8>,
    /// Raw Ed25519 signing public key (32 bytes).
    #[serde(with = "serde_bytes")]
    pub signing_public: Vec<u8>,
    /// The four fingerprints (a verifier recomputes these from the keys above).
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
}

/// A freshly minted device key: the seed the host must store, and the package it publishes.
///
/// ⚠⚠ **`seed` is the only secret this engine ever hands out, and it has to.** An identity is
/// re-derived from the DNA every session; a device key cannot be, because being unreachable from the
/// backup is the whole point of it. So the host stores this one value — a keychain entry, an
/// origin-private store, a file the CLI owns — and hands it back as `deviceSeed` next session. What
/// the guarantee rests on is not that the host cannot see it, but that **the DNA cannot reach it** and
/// that **it expires**.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EngineDeviceKeyMint {
    /// Base64 device seed. Store it secretly; it is not recoverable from the DNA backup.
    pub seed: String,
    /// The public, identity-signed package to publish in the identity record.
    pub key: EngineDeviceKey,
}
