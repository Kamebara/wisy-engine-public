//! Owned, binding-friendly data types crossing the engine boundary.
//!
//! Every type here is plain owned data — `Vec<u8>`, `String`, `u64`, `Option`, `bool` — with no
//! lifetimes or borrows, so a WASM / UniFFI / napi binding can map them mechanically. Raw public keys
//! and ciphertext are `Vec<u8>`; the caller decides how to encode them for its own transport. No type
//! here carries a private key or a raw epoch key — those never leave the [`crate::Engine`].

/// The four identity fingerprints (Base64 SHA-256). `identity` is the Shadow Seal source.
#[derive(Clone, Debug, PartialEq, Eq)]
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
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EngineShadowSeal {
    /// Grouped Crockford-Base32 code for out-of-band comparison.
    pub code: String,
    /// QR payload string.
    pub qr: String,
}

/// A member to wrap the epoch key for.
#[derive(Clone, Debug)]
pub struct EngineMember {
    /// The member's DID.
    pub did: String,
    /// Raw uncompressed SEC1 ECDH public point (65 bytes).
    pub ecdh_public: Vec<u8>,
    /// Raw ML-KEM-768 public key bytes, if the member has published one (enables the hybrid wrap).
    pub mlkem_public: Option<Vec<u8>>,
    /// Whether the member is a channel operator.
    pub is_operator: bool,
}

/// One recipient's wrapped epoch key, as produced by / fed back to the engine.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EngineWrappedKey {
    /// DID of the member this wrapped key is addressed to.
    pub member_did: String,
    /// Raw uncompressed SEC1 ephemeral ECDH public point (65 bytes).
    pub ephemeral_public: Vec<u8>,
    /// AES-GCM nonce (12 bytes).
    pub iv: Vec<u8>,
    /// AES-GCM `ciphertext || tag` of the raw epoch key.
    pub encrypted_key: Vec<u8>,
    /// ML-KEM ciphertext, present on the hybrid path.
    pub kem_ciphertext: Option<Vec<u8>>,
}

/// One entry of the deterministic member-set snapshot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EngineMemberSetEntry {
    /// The member's DID.
    pub did: String,
    /// Base64 SHA-256 fingerprint of the ECDH public point.
    pub ecdh_fp: String,
    /// Base64 SHA-256 fingerprint of the ML-KEM public key, or empty if none.
    pub mlkem_fp: String,
    /// Whether the member is a channel operator.
    pub is_operator: bool,
}

/// Inputs to provision a new epoch. The provisioner is always the engine's own identity.
#[derive(Clone, Debug)]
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
#[derive(Clone, Debug, PartialEq, Eq)]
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
    pub signature: Vec<u8>,
    /// The provisioner's Ed25519 public key (32 bytes).
    pub signing_public_key: Vec<u8>,
    /// Protocol version.
    pub protocol_version: u16,
}

/// Inputs to unwrap an epoch key addressed to this engine's identity.
#[derive(Clone, Debug)]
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
#[derive(Clone, Debug, PartialEq, Eq)]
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
    pub iv: Vec<u8>,
    /// AES-GCM `ciphertext || tag`.
    pub ciphertext: Vec<u8>,
}

/// The channel-identifying fields moved off a public record into an encrypted blob (members-only).
#[derive(Clone, Debug, PartialEq, Eq)]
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
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EngineEncryptedRef {
    /// AES-GCM nonce (12 bytes).
    pub iv: Vec<u8>,
    /// AES-GCM `ciphertext || tag`.
    pub ciphertext: Vec<u8>,
}
