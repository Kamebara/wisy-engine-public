//! Known-Answer Tests: two files, and the difference between them matters.
//!
//! **`vectors.json` — cross-client, and now PRIMITIVES only.** Asserts the Rust engine reproduces,
//! byte-for-byte, the vectors generated from the reference client (the WEB engine, `WEB/src/engine/*`)
//! — see `tests/kat/generate.mts`. What is left there is Crockford Base32, P-256 scalar→point, and the
//! two third-party keygens this engine re-implements against a different library (ML-KEM-768 vs
//! `@noble`, Ed25519 vs `tweetnacl`), plus AES-GCM: the layer where the frozen client is still a
//! meaningful second author.
//!
//! **`protocol5.json` — the compositions, checked by an independent oracle.** ⚠⚠ Protocol 5's
//! length-prefixed labels moved the bytes of every derivation with an interpolated segment, and the
//! reshaped identity moved the rest — the frozen reference client will never produce any of them. What
//! *this* file asserts is therefore only that the bytes have not changed. ⚡⚡ **The evidence that they
//! are reproducible is `tests/kat/reference.mts`** — a second implementation of the framing that shares
//! no code with the engine, and runs as its own CI job. ⚠⚠ *"wasm, node and uniffi all pass"* is **not**
//! that evidence: all three call this same Rust core, so they prove the binding layer and never the
//! bytes.
//!
//! ⓘ The identity vectors went further than moving: they were **computed by the oracle first** and
//! pinned from there, so the engine is the party agreeing.
//!
//! The vectors are embedded at build time, so editing them forces a recompile of this test.

use serde::Deserialize;

use wisy_crypto::aead;
use wisy_crypto::ecdh::EcdhKeyPair;
use wisy_crypto::encoding::{b64, base32_crockford};
use wisy_crypto::mlkem::MlKemKeyPair;
use wisy_crypto::sign::Ed25519KeyPair;
use wisy_protocol::capability::{
    capability_id, capability_signing_transcript, redemption_signing_transcript, sign_capability,
    sign_redemption, verify_capability, verify_redemption, AdmitCapability, AdmitMode, Redemption,
};
use wisy_protocol::channel::ChannelIdentity;
use wisy_protocol::conformance::{catalog, CatalogEntry};
use wisy_protocol::gate::open_gate_code;
use wisy_protocol::identity::{fingerprints_from_public, Identity};
use wisy_protocol::member_set::{compute_member_set, MemberSetEntry, Role};
use wisy_protocol::message::{
    advance_chain_key, derive_chain_root, message_key_at, message_signing_transcript, seal_v2,
    RatchetPos, SealedMessage,
};
use wisy_protocol::policy::{Authority, Gate, GateKind, Join, Policy, SealedCode};
use wisy_protocol::quote::{open_quote, quote_key, seal_quote, QuotedParent, SealedQuote};
use wisy_protocol::refs::{derive_channel_ref, derive_channel_tag, derive_invitee_ref};
use wisy_protocol::sealing::{open_channel_field, SealedField};
use wisy_protocol::self_index::open_self_index;
use wisy_protocol::transition::Admission;
use wisy_protocol::wire::{
    admissions_digest, branch_id, device_bundle_signing_transcript, sign_device_bundle,
    DeviceBundleHeader,
};

const VECTORS_JSON: &str = include_str!("../../../tests/kat/vectors.json");
const PROTOCOL5_JSON: &str = include_str!("../../../tests/kat/protocol5.json");
const CATALOG_JSON: &str = include_str!("../../../tests/kat/catalog.json");

/// ⚡⚡ **The vector that is per-string rather than per-operation.** Everything else here pins what a
/// *composition* produces, and a composition is answered by several strings at once: a message seal
/// covers `msg-chain`, `msg-key` and `msg-aad` together, so any one of them could move and be masked
/// by another moving back. The catalog is one line per registry row, and nothing masks anything.
///
/// ⓘ Checked here and again in the Node, WASM and UniFFI suites, over this same file. Those three call
/// the same Rust core, so what they add is that the catalog **crosses their ABI unchanged** — not that
/// the bytes are right, which is `reference.mts`'s job and only its.
#[test]
fn the_conformance_catalog_is_pinned() {
    let want: Vec<CatalogEntry> = serde_json::from_str(CATALOG_JSON).expect("catalog.json parses");
    let got = catalog();
    assert_eq!(got.len(), want.len(), "the catalog changed size");
    for (g, w) in got.iter().zip(&want) {
        assert_eq!(g, w, "catalog row {} moved", w.name);
    }
}

#[derive(Deserialize)]
struct Vectors {
    #[serde(rename = "base32Crockford")]
    base32_crockford: Vec<Base32Vec>,
    #[serde(rename = "ecdhPointFromScalar")]
    ecdh_point_from_scalar: Vec<EcdhPointVec>,
    #[serde(rename = "mlkemKeygen")]
    mlkem_keygen: Vec<KeygenVec>,
    #[serde(rename = "ed25519Keygen")]
    ed25519_keygen: Vec<KeygenVec>,
    #[serde(rename = "aeadGcm")]
    aead_gcm: Vec<AeadVec>,
}

/// The engine-defined half: the derivations protocol 5's label framing moved.
#[derive(Deserialize)]
struct Protocol5 {
    #[serde(rename = "channelRef")]
    channel_ref: Vec<ChannelRefVec>,
    #[serde(rename = "inviteeRef")]
    invitee_ref: Vec<InviteeRefVec>,
    #[serde(rename = "channelTag")]
    channel_tag: Vec<ChannelTagVec>,
    #[serde(rename = "memberSet")]
    member_set: MemberSetVec,
    #[serde(rename = "ratchetChain")]
    ratchet_chain: Vec<RatchetChainVec>,
    #[serde(rename = "ratchetSeal")]
    ratchet_seal: Vec<RatchetSealVec>,
    #[serde(rename = "quoteSeal")]
    quote_seal: Vec<QuoteSealVec>,
    identity: Vec<IdentityVec>,
    #[serde(rename = "messageSignature")]
    message_signature: Vec<MessageSignatureVec>,
    #[serde(rename = "forkEvidence")]
    fork_evidence: Vec<ForkEvidenceVec>,
    #[serde(rename = "derivedIds")]
    derived_ids: Vec<DerivedIdVec>,
    #[serde(rename = "deviceSignature")]
    device_signature: Vec<DeviceSignatureVec>,
    #[serde(rename = "sealedField")]
    sealed_field: Vec<SealedFieldVec>,
    #[serde(rename = "gateCode")]
    gate_code: Vec<GateCodeVec>,
    #[serde(rename = "admissionCapability")]
    admission_capability: Vec<CapabilityVec>,
    #[serde(rename = "admissionRedemption")]
    admission_redemption: Vec<RedemptionVec>,
    #[serde(rename = "admissionsDigest")]
    admissions_digest: Vec<AdmissionsDigestVec>,
    #[serde(rename = "epochBundle")]
    epoch_bundle: Vec<EpochBundleVec>,
    #[serde(rename = "spaceGenesis")]
    space_genesis: Vec<SpaceGenesisVec>,
    #[serde(rename = "spaceChain")]
    space_chain: SpaceChainVec,
}

/// What a Space is allowed to say about itself, and the link that says who decided.
#[derive(Deserialize)]
struct SpaceChainVec {
    #[serde(rename = "spaceId")]
    space_id: String,
    profile: SpaceProfileVec,
    #[serde(rename = "policyRoot")]
    policy_root: SpacePolicyVec,
    #[serde(rename = "policyChild")]
    policy_child: SpacePolicyVec,
}

#[derive(Deserialize)]
struct SpaceProfileVec {
    version: u16,
    seq: u64,
    #[serde(rename = "updatedAt")]
    updated_at: String,
    name: String,
    description: Option<String>,
    logo: Option<String>,
    #[serde(rename = "signerDid")]
    signer_did: String,
    #[serde(rename = "signingSeedHex")]
    signing_seed_hex: String,
    #[serde(rename = "transcriptHex")]
    transcript_hex: String,
    #[serde(rename = "signatureHex")]
    signature_hex: String,
    #[serde(rename = "idHex")]
    id_hex: String,
}

#[derive(Deserialize)]
struct SpacePolicyVec {
    version: u16,
    #[serde(rename = "updatedAt")]
    updated_at: String,
    #[serde(rename = "signerDid")]
    signer_did: String,
    #[serde(rename = "signingSeedHex")]
    signing_seed_hex: String,
    managers: Vec<SpaceManagerVec>,
    prev: Option<String>,
    #[serde(rename = "transcriptHex")]
    transcript_hex: String,
    #[serde(rename = "signatureHex")]
    signature_hex: String,
    id: String,
}

#[derive(Deserialize)]
struct SpaceManagerVec {
    did: String,
    #[serde(rename = "signingSeedHex")]
    signing_seed_hex: String,
}

/// A Space's founding bytes, its signature, and the id every replica of it re-derives.
#[derive(Deserialize)]
struct SpaceGenesisVec {
    version: u16,
    #[serde(rename = "founderDid")]
    founder_did: String,
    #[serde(rename = "createdAt")]
    created_at: String,
    #[serde(rename = "nonceHex")]
    nonce_hex: String,
    #[serde(rename = "signingSeedHex")]
    signing_seed_hex: String,
    #[serde(rename = "transcriptHex")]
    transcript_hex: String,
    #[serde(rename = "signatureHex")]
    signature_hex: String,
    #[serde(rename = "spaceId")]
    space_id: String,
}

#[derive(Deserialize)]
struct Base32Vec {
    #[serde(rename = "bytesHex")]
    bytes_hex: String,
    out: String,
}

/// The two strings that name a channel, in every vector that names one (D10).
#[derive(Deserialize)]
struct ChannelVec {
    #[serde(rename = "foundedBy")]
    founded_by: String,
    #[serde(rename = "channelId")]
    channel_id: String,
}

impl ChannelVec {
    fn id(&self) -> ChannelIdentity<'_> {
        ChannelIdentity::new(&self.founded_by, &self.channel_id)
    }
}

#[derive(Deserialize)]
struct ChannelRefVec {
    #[serde(flatten)]
    channel: ChannelVec,
    #[serde(rename = "ref")]
    reference: String,
}

#[derive(Deserialize)]
struct InviteeRefVec {
    #[serde(flatten)]
    channel: ChannelVec,
    #[serde(rename = "inviteeDid")]
    invitee_did: String,
    #[serde(rename = "ref")]
    reference: String,
}

#[derive(Deserialize)]
struct ChannelTagVec {
    #[serde(rename = "epochKeyHex")]
    epoch_key_hex: String,
    #[serde(flatten)]
    channel: ChannelVec,
    tag: String,
}

#[derive(Deserialize)]
struct EcdhPointVec {
    #[serde(rename = "scalarHex")]
    scalar_hex: String,
    #[serde(rename = "publicRawHex")]
    public_raw_hex: String,
}

#[derive(Deserialize)]
struct KeygenVec {
    #[serde(rename = "seedHex")]
    seed_hex: String,
    #[serde(rename = "publicHex")]
    public_hex: String,
}

/// The bytes a sending device signs. ⚡ Pinned as a **transcript** rather than as a signature: what a
/// second author can disagree about is the field order and the framing, and Ed25519 over those bytes is
/// RFC 8032 and pinned already.
#[derive(Deserialize)]
struct MessageSignatureVec {
    #[serde(rename = "protocolVersion")]
    protocol_version: u16,
    #[serde(rename = "branchTag")]
    branch_tag: String,
    #[serde(rename = "senderDid")]
    sender_did: String,
    #[serde(rename = "senderKeyId")]
    sender_key_id: String,
    pos: u64,
    #[serde(rename = "ivHex")]
    iv_hex: String,
    #[serde(rename = "ciphertextHex")]
    ciphertext_hex: String,
    #[serde(rename = "transcriptHex")]
    transcript_hex: String,
}

/// The whole chain from a stored device seed to a signature over one message.
///
/// ⚡⚡ **The first vector here that pins a SIGNATURE and not a transcript.** Everything above proves
/// two implementations agree on *what to hash*, which says nothing about the scheme underneath. This
/// one is produced by OpenSSL in `reference.mts` and reproduced by `ed25519-dalek` here — two
/// independent implementations of RFC 8032, over bytes both of them derived from the same seed.
#[derive(Deserialize)]
struct ForkEvidenceVec {
    #[serde(rename = "foundedBy")]
    founded_by: String,
    #[serde(rename = "channelId")]
    channel_id: String,
    height: u64,
    parent: Option<String>,
    target: String,
    #[serde(rename = "authorityVersion", default)]
    authority_version: Option<u16>,
    #[serde(rename = "withdrawalHex")]
    withdrawal_hex: String,
    #[serde(rename = "voteHex")]
    vote_hex: String,
}

/// A record's derived name, pinned over the transcript rather than over a whole record.
///
/// ⚡ What a second author can get wrong here is the **framing** — hashing the transcript raw,
/// re-listing the fields, or dropping the head — and that is what these bytes catch. Whether the
/// engine builds the right transcript in the first place is what every other vector here is for.
#[derive(Deserialize)]
struct DerivedIdVec {
    kind: String,
    #[serde(rename = "transcriptHex")]
    transcript_hex: String,
    id: String,
}

#[derive(Deserialize)]
struct DeviceSignatureVec {
    #[serde(rename = "deviceSeedHex")]
    device_seed_hex: String,
    #[serde(rename = "signingPublicHex")]
    signing_public_hex: String,
    #[serde(rename = "protocolVersion")]
    protocol_version: u16,
    #[serde(rename = "branchTag")]
    branch_tag: String,
    #[serde(rename = "senderDid")]
    sender_did: String,
    #[serde(rename = "senderKeyId")]
    sender_key_id: String,
    pos: u64,
    #[serde(rename = "ivHex")]
    iv_hex: String,
    #[serde(rename = "ciphertextHex")]
    ciphertext_hex: String,
    #[serde(rename = "transcriptHex")]
    transcript_hex: String,
    #[serde(rename = "signatureHex")]
    signature_hex: String,
}

#[derive(Deserialize)]
struct SealedFieldVec {
    purpose: String,
    #[serde(rename = "ikmHex")]
    ikm_hex: String,
    #[serde(rename = "nonceHex")]
    nonce_hex: String,
    plaintext: String,
    #[serde(rename = "ciphertextHex")]
    ciphertext_hex: String,
}

#[derive(Deserialize)]
struct GateCodeVec {
    #[serde(rename = "epochKeyHex")]
    epoch_key_hex: String,
    #[serde(rename = "epochKeyCommitment")]
    epoch_key_commitment: String,
    #[serde(rename = "createdBy")]
    created_by: String,
    #[serde(rename = "nonceHex")]
    nonce_hex: String,
    code: String,
    #[serde(rename = "ciphertextHex")]
    ciphertext_hex: String,
}

#[derive(Deserialize)]
struct IdentityVec {
    did: String,
    #[serde(rename = "identitySeedHex")]
    identity_seed_hex: String,
    #[serde(rename = "ecdhPublicHex")]
    ecdh_public_hex: String,
    #[serde(rename = "signingPublicHex")]
    signing_public_hex: String,
    #[serde(rename = "ecdhFp")]
    ecdh_fp: String,
    #[serde(rename = "signingFp")]
    signing_fp: String,
    #[serde(rename = "identityFp")]
    identity_fp: String,
    #[serde(rename = "sealCode")]
    seal_code: String,
    #[serde(rename = "sealQr")]
    seal_qr: String,
}

#[derive(Deserialize)]
struct MemberSetVec {
    members: Vec<MemberEntryVec>,
    /// The same members, in the canonical DID order.
    entries: Vec<MemberEntryVec>,
    hash: String,
}

#[derive(Deserialize)]
struct MemberEntryVec {
    did: String,
    role: String,
}

#[derive(Deserialize)]
struct AeadVec {
    #[serde(rename = "keyHex")]
    key_hex: String,
    #[serde(rename = "nonceHex")]
    nonce_hex: String,
    #[serde(rename = "aadHex")]
    aad_hex: String,
    #[serde(rename = "plaintextHex")]
    plaintext_hex: String,
    #[serde(rename = "ciphertextHex")]
    ciphertext_hex: String,
}

#[derive(Deserialize)]
struct RatchetChainVec {
    #[serde(rename = "rawEpochKeyHex")]
    raw_epoch_key_hex: String,
    #[serde(rename = "branchId")]
    branch_id: String,
    #[serde(rename = "senderDid")]
    sender_did: String,
    #[serde(rename = "keyId")]
    key_id: String,
    #[serde(rename = "chainKeysHex")]
    chain_keys_hex: Vec<String>,
}

#[derive(Deserialize)]
struct QuoteParentVec {
    #[serde(rename = "branchTag")]
    branch_tag: String,
    #[serde(rename = "senderDid")]
    sender_did: String,
    #[serde(rename = "senderKeyId")]
    sender_key_id: String,
    pos: u64,
}

#[derive(Deserialize)]
struct QuoteSealVec {
    #[serde(rename = "rawEpochKeyHex")]
    raw_epoch_key_hex: String,
    #[serde(rename = "branchId")]
    branch_id: String,
    salt: String,
    #[serde(rename = "protocolVersion")]
    protocol_version: u16,
    parent: QuoteParentVec,
    #[serde(rename = "authorDid")]
    author_did: String,
    #[serde(rename = "authorKeyId")]
    author_key_id: String,
    #[serde(rename = "nonceHex")]
    nonce_hex: String,
    #[serde(rename = "plaintextHex")]
    plaintext_hex: String,
    #[serde(rename = "quoteKeyHex")]
    quote_key_hex: String,
    #[serde(rename = "ciphertextHex")]
    ciphertext_hex: String,
}

#[derive(Deserialize)]
struct RatchetSealVec {
    #[serde(rename = "rawEpochKeyHex")]
    raw_epoch_key_hex: String,
    #[serde(rename = "branchId")]
    branch_id: String,
    #[serde(rename = "senderDid")]
    sender_did: String,
    #[serde(rename = "keyId")]
    key_id: String,
    pos: u64,
    #[serde(rename = "nonceHex")]
    nonce_hex: String,
    #[serde(rename = "plaintextHex")]
    plaintext_hex: String,
    #[serde(rename = "ciphertextHex")]
    ciphertext_hex: String,
}

// --- the door's documents ---------------------------------------------------------------------
//
// ⚡⚡ **Four claims, and each is a place two implementations could quietly differ**: what a
// capability's signature covers, what a redemption's does, what an epoch's header commits to about
// both — signatures included — and the bundle transcript carrying that commitment. ⓘ Every value
// below was **computed by `reference.mts` first** and pinned from there, so the engine is the party
// agreeing rather than the party being agreed with.

#[derive(Deserialize)]
struct CapabilityFieldsVec {
    v: u16,
    #[serde(rename = "foundedBy")]
    founded_by: String,
    #[serde(rename = "channelId")]
    channel_id: String,
    #[serde(rename = "joinerDid")]
    joiner_did: String,
    mode: String,
    issuer: String,
    #[serde(rename = "issuerSigningFp")]
    issuer_signing_fp: String,
    #[serde(rename = "rulesVersion")]
    rules_version: u16,
    #[serde(rename = "notBefore")]
    not_before: u64,
    #[serde(rename = "notAfter")]
    not_after: u64,
    /// ⓘ Absent in every vector written before the field existed, and absent is a **rule** rather
    /// than a placeholder — see [`wisy_protocol::delegation::rule_for`]. That is what makes the old
    /// vectors' pinned hex the compatibility proof: they still reproduce byte for byte.
    #[serde(rename = "authorityVersion", default)]
    authority_version: Option<u16>,
}

#[derive(Deserialize)]
struct CapabilityVec {
    #[serde(rename = "issuerSeedHex")]
    issuer_seed_hex: String,
    #[serde(rename = "issuerPublicHex")]
    issuer_public_hex: String,
    capability: CapabilityFieldsVec,
    #[serde(rename = "transcriptHex")]
    transcript_hex: String,
    #[serde(rename = "capabilityId")]
    capability_id: String,
    #[serde(rename = "signatureHex")]
    signature_hex: String,
}

#[derive(Deserialize)]
struct RedemptionFieldsVec {
    v: u16,
    #[serde(rename = "foundedBy")]
    founded_by: String,
    #[serde(rename = "channelId")]
    channel_id: String,
    #[serde(rename = "joinerDid")]
    joiner_did: String,
    #[serde(rename = "capabilityId")]
    capability_id: String,
    #[serde(rename = "previousBranchId")]
    previous_branch_id: String,
    #[serde(rename = "epochNumber")]
    epoch_number: u64,
    #[serde(rename = "nextMemberSetHash")]
    next_member_set_hash: String,
    #[serde(rename = "authorityVersion", default)]
    authority_version: Option<u16>,
}

#[derive(Deserialize)]
struct RedemptionVec {
    #[serde(rename = "joinerSeedHex")]
    joiner_seed_hex: String,
    #[serde(rename = "joinerPublicHex")]
    joiner_public_hex: String,
    redemption: RedemptionFieldsVec,
    #[serde(rename = "transcriptHex")]
    transcript_hex: String,
    #[serde(rename = "signatureHex")]
    signature_hex: String,
}

/// Which of the exhibits above this digest is over, by index — and the vectors hand them over in the
/// **wrong** order on purpose, so the joiner sort has work to do.
#[derive(Deserialize)]
struct AdmissionsDigestVec {
    exhibits: Vec<usize>,
    digest: String,
}

#[derive(Deserialize)]
struct GateVec {
    kind: String,
    #[serde(rename = "verifyKey")]
    verify_key: String,
}

#[derive(Deserialize)]
struct PolicyVec {
    #[serde(rename = "rulesVersion")]
    rules_version: u16,
    join: String,
    gate: Option<GateVec>,
    #[serde(rename = "mayMint")]
    may_mint: String,
    #[serde(rename = "mayAdmit")]
    may_admit: String,
    #[serde(rename = "mayChangePolicy")]
    may_change_policy: String,
    /// ⓘ Absent in every vector written before the field existed, which is exactly what it means:
    /// those bundles are at a `rulesVersion` where the list is outside the transcript.
    #[serde(default)]
    excluded: Vec<String>,
}

#[derive(Deserialize)]
struct BundleHeaderVec {
    #[serde(rename = "protocolVersion")]
    protocol_version: u16,
    #[serde(rename = "channelId")]
    channel_id: String,
    #[serde(rename = "epochId")]
    epoch_id: String,
    #[serde(rename = "epochNumber")]
    epoch_number: u64,
    #[serde(rename = "previousEpochId")]
    previous_epoch_id: Option<String>,
    #[serde(rename = "createdBy")]
    created_by: String,
    #[serde(rename = "createdAt")]
    created_at: u64,
    #[serde(rename = "memberSetHash")]
    member_set_hash: String,
    #[serde(rename = "previousMemberSetHash")]
    previous_member_set_hash: Option<String>,
    #[serde(rename = "previousBranchId")]
    previous_branch_id: Option<String>,
    #[serde(rename = "epochKeyCommitment")]
    epoch_key_commitment: String,
    policy: PolicyVec,
    #[serde(rename = "deviceWrapsDigest")]
    device_wraps_digest: String,
    #[serde(rename = "deviceClaimsDigest")]
    device_claims_digest: String,
    #[serde(rename = "admissionsDigest")]
    admissions_digest: String,
    #[serde(rename = "authorityVersion", default)]
    authority_version: Option<u16>,
}

#[derive(Deserialize)]
struct EpochBundleVec {
    #[serde(rename = "minterSeedHex")]
    minter_seed_hex: String,
    #[serde(rename = "minterPublicHex")]
    minter_public_hex: String,
    header: BundleHeaderVec,
    #[serde(rename = "transcriptHex")]
    transcript_hex: String,
    #[serde(rename = "branchId")]
    branch_id: String,
    #[serde(rename = "signatureHex")]
    signature_hex: String,
}

/// Decode a lowercase-hex string into bytes (test-local, no hex crate dependency).
fn from_hex(h: &str) -> Vec<u8> {
    assert!(h.len() % 2 == 0, "hex string must have even length: {h:?}");
    (0..h.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&h[i..i + 2], 16).expect("valid hex"))
        .collect()
}

fn arr<const N: usize>(h: &str) -> [u8; N] {
    from_hex(h).try_into().expect("hex decodes to fixed length")
}

/// The other direction, for a vector that pins a derived key as well as a ciphertext.
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn role_of(s: &str) -> Role {
    match s {
        "operator" => Role::Operator,
        "member" => Role::Member,
        other => panic!("unknown role {other:?}"),
    }
}

fn role_str(r: Role) -> &'static str {
    match r {
        Role::Operator => "operator",
        Role::Member => "member",
    }
}

fn vectors() -> Vectors {
    serde_json::from_str(VECTORS_JSON).expect("vectors.json parses")
}

fn protocol5() -> Protocol5 {
    serde_json::from_str(PROTOCOL5_JSON).expect("protocol5.json parses")
}

// --- increment 1: deterministic, keypair-free ------------------------------------------------------

#[test]
fn base32_crockford_matches_reference() {
    let v = vectors();
    assert!(!v.base32_crockford.is_empty());
    for c in &v.base32_crockford {
        assert_eq!(
            base32_crockford(&from_hex(&c.bytes_hex)),
            c.out,
            "base32 of {}",
            c.bytes_hex
        );
    }
}

/// ⚡ These three moved out of the frozen client's `vectors.json` when D10 gave a channel its founder:
/// the reference client will never produce them again, so they are pinned here and reproduced by the
/// independent oracle instead — which is a stronger check than the parity they left behind.
#[test]
fn channel_ref_is_pinned() {
    let v = protocol5();
    assert!(!v.channel_ref.is_empty());
    for c in &v.channel_ref {
        assert_eq!(
            derive_channel_ref(&c.channel.id()),
            c.reference,
            "channelRef of {:?}",
            c.channel.channel_id
        );
    }
}

#[test]
fn invitee_ref_is_pinned() {
    let v = protocol5();
    assert!(!v.invitee_ref.is_empty());
    for c in &v.invitee_ref {
        assert_eq!(
            derive_invitee_ref(&c.channel.id(), &c.invitee_did),
            c.reference,
            "inviteeRef of {:?}/{:?}",
            c.channel.channel_id,
            c.invitee_did,
        );
    }
}

#[test]
fn channel_tag_is_pinned() {
    let v = protocol5();
    assert!(!v.channel_tag.is_empty());
    for c in &v.channel_tag {
        assert_eq!(
            derive_channel_tag(&from_hex(&c.epoch_key_hex), &c.channel.id()),
            c.tag,
            "channelTag of {:?}",
            c.channel.channel_id,
        );
    }
}

// --- increment 2: identity keygen + compositions ---------------------------------------------------

#[test]
fn ecdh_point_from_scalar_matches_openssl() {
    // The reference has no scalar->point; OpenSSL is the independent standard oracle (see generate.mts).
    let v = vectors();
    assert!(!v.ecdh_point_from_scalar.is_empty());
    for c in &v.ecdh_point_from_scalar {
        let kp = EcdhKeyPair::from_scalar(&arr::<32>(&c.scalar_hex)).expect("valid P-256 scalar");
        assert_eq!(
            kp.public_raw().as_slice(),
            from_hex(&c.public_raw_hex).as_slice(),
            "ecdh point for scalar {}",
            c.scalar_hex
        );
    }
}

#[test]
fn mlkem_keygen_matches_noble() {
    let v = vectors();
    assert!(!v.mlkem_keygen.is_empty());
    for c in &v.mlkem_keygen {
        let kp = MlKemKeyPair::from_seed(&arr::<64>(&c.seed_hex));
        assert_eq!(
            kp.public_bytes().as_slice(),
            from_hex(&c.public_hex).as_slice(),
            "ml-kem public for seed {}",
            c.seed_hex
        );
    }
}

#[test]
fn ed25519_keygen_matches_tweetnacl() {
    let v = vectors();
    assert!(!v.ed25519_keygen.is_empty());
    for c in &v.ed25519_keygen {
        let kp = Ed25519KeyPair::from_seed(&arr::<32>(&c.seed_hex));
        assert_eq!(
            kp.public_bytes().as_slice(),
            from_hex(&c.public_hex).as_slice(),
            "ed25519 public for seed {}",
            c.seed_hex
        );
    }
}

/// ⚠⚠ **This vector's provenance is the other way round from every other one here.** The protocol-5
/// identity has no form the frozen WEB client ever produced — it lost its ML-KEM key, changed its
/// derivation input from a stored scalar to a seed, and moved its fingerprint source to a framed
/// transcript. So these values were **computed by `reference.mts` first** and pinned from there; this
/// test is the engine agreeing with a second author, not a second author agreeing with the engine.
///
/// ⓘ One vector's DID contains a `|` on purpose. Under the retired `did|signing|ecdh|mlkem|suite`
/// source that DID moved every boundary after it; here it is simply a longer first field.
/// ⚠⚠ **These replaced two ciphertexts pinned from the frozen client**, in `sealing.rs` and
/// `self_index.rs`. The sealing did not change — the KDF, the empty salt and the nonce placement are
/// untouched — but the `channel-name` and `self-index` labels moved to `wisy|v5|`, so nothing that
/// client wrote opens under these keys. What the old pins proved is proved here instead, and by a
/// second author rather than a frozen one.
///
/// ⓘ Asserted through `open`, not `seal`: the nonce is drawn fresh on every seal, so the direction
/// that can be pinned at all is the one a reader actually runs.
#[test]
fn a_sealed_field_matches_the_independent_oracle() {
    let v = protocol5();
    assert!(!v.sealed_field.is_empty());
    for c in &v.sealed_field {
        let iv: [u8; 12] = arr::<12>(&c.nonce_hex);
        let field = SealedField {
            iv,
            ciphertext: from_hex(&c.ciphertext_hex),
        };
        let opened = match c.purpose.as_str() {
            "channel-name" => {
                open_channel_field(std::str::from_utf8(&from_hex(&c.ikm_hex)).unwrap(), &field)
            }
            "self-index" => open_self_index(&arr::<32>(&c.ikm_hex), &field),
            other => panic!("unknown sealed-field purpose {other:?}"),
        };
        assert_eq!(opened.expect("the oracle's ciphertext opens"), c.plaintext);
    }
}

/// The gate code an epoch publishes for its own members, against bytes a second author sealed.
///
/// ⚡⚡ **The whole of *the losing fork's code does not open* is in this vector.** The key is derived
/// from the epoch root and bound to that epoch's commitment and minter, so a rival at the same height
/// — a different root, a different commitment — produces an envelope these bytes cannot be read from.
/// ⓘ Asserted through `open`, like every other sealed field here: the nonce is drawn on seal, so the
/// pinnable direction is the one a reader runs.
#[test]
fn a_gate_code_matches_the_independent_oracle() {
    let v = protocol5();
    assert!(!v.gate_code.is_empty());
    for c in &v.gate_code {
        let sealed = SealedCode {
            iv: b64(&from_hex(&c.nonce_hex)),
            ciphertext: b64(&from_hex(&c.ciphertext_hex)),
        };
        let opened = open_gate_code(
            &from_hex(&c.epoch_key_hex),
            &c.epoch_key_commitment,
            &c.created_by,
            &sealed,
        );
        assert_eq!(*opened.expect("the oracle's ciphertext opens"), c.code);

        // ⛔ And the binding, in the direction that matters: another epoch's minter reads nothing.
        assert!(open_gate_code(
            &from_hex(&c.epoch_key_hex),
            &c.epoch_key_commitment,
            "did:plc:somebody-else",
            &sealed,
        )
        .is_err());
    }
}

#[test]
fn identity_from_seed_matches_the_independent_oracle() {
    let v = protocol5();
    assert!(!v.identity.is_empty());
    for c in &v.identity {
        let id = Identity::from_seed(&arr::<32>(&c.identity_seed_hex)).unwrap();
        assert_eq!(
            id.ecdh_public_raw().as_slice(),
            from_hex(&c.ecdh_public_hex).as_slice(),
            "self-seal ecdh public for {}",
            c.did
        );
        assert_eq!(
            id.signing_public().as_slice(),
            from_hex(&c.signing_public_hex).as_slice(),
            "signing public for {}",
            c.did
        );

        let fp = id.fingerprints(&c.did);
        assert_eq!(fp.ecdh, c.ecdh_fp, "ecdh fp for {}", c.did);
        assert_eq!(fp.signing, c.signing_fp, "signing fp for {}", c.did);
        assert_eq!(fp.identity, c.identity_fp, "identity fp for {}", c.did);

        // ⓘ And the public-key-only path reaches the same fingerprints — what a verifier runs, having
        // never seen the seed.
        assert_eq!(
            fingerprints_from_public(&c.did, &id.ecdh_public_raw(), &id.signing_public()),
            fp
        );

        let seal = id.shadow_seal(&c.did);
        assert_eq!(seal.code, c.seal_code, "shadow seal code for {}", c.did);
        assert_eq!(seal.qr, c.seal_qr, "shadow seal qr for {}", c.did);
    }
}

/// ⚠⚠ This vector crossed the provenance boundary in protocol 5, and the reason is the reason the two
/// files exist. A member-set entry stopped binding the member's identity key fingerprints — D33 moved
/// the wrap recipient to a device key and D43 moved the authority with it — and the canonical form
/// became a framed transcript rather than a pipe-joined string. Both changes move the hash, and the
/// frozen WEB client will never produce the new one. ⇒ it left `vectors.json` for `protocol5.json`, and
/// what vouches for it is `reference.mts`, not this test.
#[test]
fn member_set_matches_the_pinned_bytes() {
    let v = protocol5();
    let members: Vec<MemberSetEntry> = v
        .member_set
        .members
        .iter()
        .map(|m| MemberSetEntry {
            did: m.did.clone(),
            role: role_of(&m.role),
        })
        .collect();

    let (entries, hash) = compute_member_set(&members);
    assert_eq!(hash, v.member_set.hash, "member set hash");
    assert_eq!(entries.len(), v.member_set.entries.len());
    for (got, want) in entries.iter().zip(&v.member_set.entries) {
        assert_eq!(got.did, want.did, "entry did (order)");
        assert_eq!(role_str(got.role), want.role, "entry role for {}", want.did);
    }
}

#[test]
fn aead_gcm_matches_webcrypto() {
    let v = vectors();
    assert!(!v.aead_gcm.is_empty());
    for c in &v.aead_gcm {
        let ct = aead::seal(
            &arr::<32>(&c.key_hex),
            &arr::<12>(&c.nonce_hex),
            &from_hex(&c.plaintext_hex),
            &from_hex(&c.aad_hex),
        );
        assert_eq!(
            ct.as_slice(),
            from_hex(&c.ciphertext_hex).as_slice(),
            "aes-gcm ct for key {}",
            c.key_hex
        );
    }
}

#[test]
fn ratchet_chain_keys_are_pinned() {
    let v = protocol5();
    assert!(!v.ratchet_chain.is_empty());
    for c in &v.ratchet_chain {
        let raw = from_hex(&c.raw_epoch_key_hex);
        let mut chain = derive_chain_root(&raw, &c.branch_id, &c.sender_did, &c.key_id);
        for (i, want) in c.chain_keys_hex.iter().enumerate() {
            assert_eq!(
                chain.as_slice(),
                from_hex(want).as_slice(),
                "chain key pos {i} for {}",
                c.branch_id
            );
            chain = advance_chain_key(&chain);
        }
    }
}

/// ⚡⚡ **The bytes that say who wrote a message, pinned as bytes.** Nothing else in this file covers
/// them: the AAD is a different transcript over different values, and a signature verifying is not
/// evidence that two implementations built the same statement — one field in a different order verifies
/// perfectly against itself and against nobody else.
#[test]
fn the_message_signature_transcript_is_pinned() {
    let v = protocol5();
    assert!(!v.message_signature.is_empty());
    for c in &v.message_signature {
        let iv = from_hex(&c.iv_hex);
        let ciphertext = from_hex(&c.ciphertext_hex);
        let got = message_signing_transcript(&SealedMessage {
            protocol_version: c.protocol_version,
            branch_tag: &c.branch_tag,
            sender_did: &c.sender_did,
            sender_key_id: &c.sender_key_id,
            pos: c.pos,
            iv: &iv,
            ciphertext: &ciphertext,
        });
        assert_eq!(
            got.as_slice(),
            from_hex(&c.transcript_hex).as_slice(),
            "message signature transcript for {} pos {}",
            c.branch_tag,
            c.pos
        );
    }
}

/// The two transcripts a contested height is argued with, pinned per byte and against each other.
///
/// ⚠⚠ **The second assertion is the one that matters, and D63 did not make it cheaper.** A withdrawal
/// is targetless now, so the two transcripts also differ in length — but the separation must not rest
/// on that: a shape is a fact about today's fields, and a **head** is a statement about meaning. Under
/// one head, a future field that made the lengths agree would silently make either signature serve as
/// the other, about statements that say opposite things.
#[test]
fn fork_evidence_transcripts_are_pinned_and_are_two_transcripts() {
    use wisy_protocol::wire::{fork_vote_transcript, withdrawal_transcript, ForkSlot};

    let v = protocol5();
    assert!(!v.fork_evidence.is_empty());
    for c in &v.fork_evidence {
        let slot = ForkSlot {
            founded_by: &c.founded_by,
            channel_id: &c.channel_id,
            height: c.height,
            parent: c.parent.as_deref(),
        };
        assert_eq!(
            withdrawal_transcript(&slot, c.authority_version).as_slice(),
            from_hex(&c.withdrawal_hex).as_slice(),
            "withdrawal transcript at height {}",
            c.height
        );
        assert_eq!(
            fork_vote_transcript(&slot, &c.target, c.authority_version).as_slice(),
            from_hex(&c.vote_hex).as_slice(),
            "vote transcript at height {}",
            c.height
        );
        assert_ne!(c.withdrawal_hex, c.vote_hex);
    }
}

/// ⚡⚡ **Seed → signing key → transcript → signature, end to end, against a second implementation.**
/// The reference file produces the signature with Node's OpenSSL; this reproduces it with
/// `ed25519-dalek`. ⓘ A signature *can* be a fixed vector because RFC 8032 is deterministic — there is
/// no nonce to differ on, which is the property that makes this pinnable at all.
#[test]
fn a_device_signature_is_pinned_end_to_end() {
    use wisy_protocol::device::DeviceKeyPair;
    use wisy_protocol::message::sign_message;

    let v = protocol5();
    assert!(!v.device_signature.is_empty());
    for c in &v.device_signature {
        let seed: [u8; 32] = from_hex(&c.device_seed_hex)
            .try_into()
            .expect("32-byte seed");
        let device = DeviceKeyPair::from_seed(&seed).unwrap();
        assert_eq!(
            device.signing_public().as_slice(),
            from_hex(&c.signing_public_hex).as_slice(),
            "device signing public for {}",
            c.sender_key_id
        );

        let iv = from_hex(&c.iv_hex);
        let ciphertext = from_hex(&c.ciphertext_hex);
        let message = SealedMessage {
            protocol_version: c.protocol_version,
            branch_tag: &c.branch_tag,
            sender_did: &c.sender_did,
            sender_key_id: &c.sender_key_id,
            pos: c.pos,
            iv: &iv,
            ciphertext: &ciphertext,
        };
        assert_eq!(
            message_signing_transcript(&message).as_slice(),
            from_hex(&c.transcript_hex).as_slice(),
            "device signature transcript for {}",
            c.sender_key_id
        );
        assert_eq!(
            sign_message(&device, &message).as_slice(),
            from_hex(&c.signature_hex).as_slice(),
            "device signature for {}",
            c.sender_key_id
        );
    }
}

#[test]
fn ratchet_seal_is_pinned() {
    let v = protocol5();
    assert!(!v.ratchet_seal.is_empty());
    for c in &v.ratchet_seal {
        let coord = RatchetPos {
            branch_id: &c.branch_id,
            sender_did: &c.sender_did,
            key_id: &c.key_id,
            pos: c.pos,
        };
        // ⓘ The stateless derivation is what a vector pins: it states what position `n`'s key **is**,
        // independently of any chain state, which is exactly what a second implementation has to
        // reproduce. The live path steps a chain instead, and both must agree.
        let key = message_key_at(
            &from_hex(&c.raw_epoch_key_hex),
            coord.branch_id,
            coord.sender_did,
            coord.key_id,
            coord.pos,
        )
        .expect("position within the epoch's life");
        let ct = seal_v2(
            &key,
            &coord,
            &arr::<12>(&c.nonce_hex),
            &from_hex(&c.plaintext_hex),
        );
        assert_eq!(
            ct.as_slice(),
            from_hex(&c.ciphertext_hex).as_slice(),
            "ratchet seal ct for {} pos {}",
            c.branch_id,
            c.pos
        );
    }
}

/// The one ciphertext in this protocol sealed under an epoch the conversation has **left**.
///
/// ⚡⚡ **Which is why it is pinned separately from a message seal, although both are AES-GCM under a
/// key off the same root.** Getting a message's derivation wrong breaks a conversation and is noticed
/// in a second; getting *this* one wrong breaks only the case where old members can read something new
/// members cannot — the entire reason the shape exists — and a reader would see a quotation appear or
/// stay locked without ever being told which was meant.
///
/// ⓘ Computed by `reference.mts` first and pinned from there, like the door's documents above.
#[test]
fn quote_seal_is_pinned() {
    let v = protocol5();
    assert!(!v.quote_seal.is_empty());
    for c in &v.quote_seal {
        let key = quote_key(&from_hex(&c.raw_epoch_key_hex), &c.branch_id, &c.salt);
        assert_eq!(
            hex(key.as_slice()),
            c.quote_key_hex,
            "quote key for {}/{}",
            c.branch_id,
            c.salt
        );
        let ciphertext = from_hex(&c.ciphertext_hex);
        let q = SealedQuote {
            protocol_version: c.protocol_version,
            parent: QuotedParent {
                branch_tag: &c.parent.branch_tag,
                sender_did: &c.parent.sender_did,
                sender_key_id: &c.parent.sender_key_id,
                pos: c.parent.pos,
            },
            author_did: &c.author_did,
            author_key_id: &c.author_key_id,
            salt: &c.salt,
            iv: &from_hex(&c.nonce_hex),
            ciphertext: &ciphertext,
        };
        let nonce = arr::<12>(&c.nonce_hex);
        assert_eq!(
            hex(&seal_quote(&key, &q, &nonce, &from_hex(&c.plaintext_hex))),
            c.ciphertext_hex,
            "quote seal for {}/{}",
            c.branch_id,
            c.salt
        );
        // ⓘ And it opens back to the fragment, so the vector pins a shape that round-trips rather
        // than a ciphertext nobody has read.
        assert_eq!(
            open_quote(&key, &q, &nonce).unwrap(),
            from_hex(&c.plaintext_hex)
        );
    }
}

/// The name a record derives from what its author signed, pinned per byte (D64).
///
/// ⚡⚡ **This is the value that replaced a storage address**, so it is worth saying what it buys: a
/// name nobody can choose. An address is picked by whoever serves the bytes, which is how one signed
/// record offered twice became two records nobody minted; a derived id cannot be duplicated without
/// duplicating the signature's subject, and any party can recompute it from public bytes.
///
/// ⓘ The empty transcript is in here on purpose: it is the case where a raw hash and a framed one
/// differ by exactly the framing, so an implementation that forgot the length prefix passes every
/// other vector and fails this one.
#[test]
fn a_records_derived_name_is_pinned() {
    use wisy_protocol::info::{branch_id_domain, identity_record_id_domain};
    use wisy_protocol::wire::derived_id;

    let v = protocol5();
    assert!(!v.derived_ids.is_empty());
    for c in &v.derived_ids {
        let domain = match c.kind.as_str() {
            "branch" => branch_id_domain(),
            "identityRecord" => identity_record_id_domain(),
            other => panic!("unknown derived id kind {other}"),
        };
        assert_eq!(
            derived_id(domain, &from_hex(&c.transcript_hex)),
            c.id,
            "{} id over {}",
            c.kind,
            c.transcript_hex
        );
    }
    // ⚠ And the two heads produce different names for the same bytes, which is the whole reason a
    // domain is there: a bundle transcript and an identity transcript could otherwise collide into
    // one name across two collections.
    let same = from_hex("0500000068656c6c6f");
    assert_ne!(
        derived_id(branch_id_domain(), &same),
        derived_id(identity_record_id_domain(), &same)
    );
}

/// A Space's whole identity, pinned against a second author.
///
/// ⚡⚡ **The disagreement this catches does not look like a failure.** A wrong field order here still
/// signs, still verifies and still yields a stable id — it simply yields a *different* Space, so two
/// clients would each be internally consistent while the network held two places where it has one.
/// Every other vector in this file pins a value; this one pins a name that nothing else can correct.
#[test]
fn a_spaces_genesis_transcript_signature_and_id_are_pinned() {
    use wisy_crypto::sign::Ed25519KeyPair;
    use wisy_protocol::space::{
        sign_space_genesis, space_genesis_transcript, space_id, SPACE_NONCE_LEN,
    };

    let v = protocol5();
    assert!(!v.space_genesis.is_empty());
    for c in &v.space_genesis {
        let seed: [u8; 32] = from_hex(&c.signing_seed_hex)
            .try_into()
            .expect("32-byte seed");
        let signing = Ed25519KeyPair::from_seed(&seed);
        let nonce: [u8; SPACE_NONCE_LEN] =
            from_hex(&c.nonce_hex).try_into().expect("16-byte nonce");

        let transcript = space_genesis_transcript(
            c.version,
            &c.founder_did,
            &c.created_at,
            &nonce,
            &signing.public_bytes(),
        );
        assert_eq!(hex(&transcript), c.transcript_hex, "genesis transcript");
        assert_eq!(
            hex(&sign_space_genesis(
                &signing,
                c.version,
                &c.founder_did,
                &c.created_at,
                &nonce
            )),
            c.signature_hex,
            "genesis signature"
        );
        assert_eq!(space_id(&transcript), c.space_id, "spaceId");
    }
}

/// A Space's display record, its authority chain, and the link between two policies.
///
/// ⚡⚡ **The two things a second author gets wrong here are both about absence and identity.** An
/// absent parent is a tag byte and not an empty field — collapse those and a root policy and a policy
/// succeeding a nameless one sign the same bytes. And a record's id covers its transcript *and* its
/// signature: without the second field two authorised keys signing identical content produce one id,
/// and a chain that forks onto a link nobody wrote.
#[test]
fn a_spaces_profile_and_policy_chain_are_pinned() {
    use wisy_crypto::sign::Ed25519KeyPair;
    use wisy_protocol::space::{
        sign_space_policy, sign_space_profile, space_policy_id, space_policy_transcript,
        space_profile_id, space_profile_transcript, SpaceManager, SpacePolicy, SpaceProfile,
    };

    let v = protocol5();
    let c = &v.space_chain;
    let key = |seed_hex: &str| {
        let seed: [u8; 32] = from_hex(seed_hex).try_into().expect("32-byte seed");
        Ed25519KeyPair::from_seed(&seed)
    };

    let signing = key(&c.profile.signing_seed_hex);
    let mut profile = SpaceProfile {
        version: c.profile.version,
        space_id: c.space_id.clone(),
        seq: c.profile.seq,
        updated_at: c.profile.updated_at.clone(),
        name: c.profile.name.clone(),
        description: c.profile.description.clone(),
        logo: c.profile.logo.clone(),
        // ⚡⚡ The pinned vector is a **version 1** profile, and these are the fields version 2 added.
        // They are set here to prove they cannot reach a version 1 transcript: the hex below is the
        // one pinned before they existed, and it still has to match.
        about: None,
        cover: None,
        accent: None,
        tags: Vec::new(),
        language: None,
        listed: true,
        filing: wisy_protocol::space::SpaceFiling::Open,
        signer_did: c.profile.signer_did.clone(),
        signer_signing_public: signing.public_bytes(),
        signature: [0u8; 64],
    };
    assert_eq!(
        hex(&space_profile_transcript(&profile)),
        c.profile.transcript_hex,
        "profile transcript"
    );
    profile.signature = sign_space_profile(&signing, &profile);
    assert_eq!(
        hex(&profile.signature),
        c.profile.signature_hex,
        "profile signature"
    );
    assert_eq!(
        hex(&space_profile_id(&profile)),
        c.profile.id_hex,
        "profile id"
    );

    let build = |p: &SpacePolicyVec, prev: Option<String>| {
        let signing = key(&p.signing_seed_hex);
        let mut policy = SpacePolicy {
            version: p.version,
            space_id: c.space_id.clone(),
            prev,
            updated_at: p.updated_at.clone(),
            managers: p
                .managers
                .iter()
                .map(|m| SpaceManager {
                    did: m.did.clone(),
                    signing_public: key(&m.signing_seed_hex).public_bytes(),
                })
                .collect(),
            signer_did: p.signer_did.clone(),
            signer_signing_public: signing.public_bytes(),
            signature: [0u8; 64],
        };
        assert_eq!(
            hex(&space_policy_transcript(&policy)),
            p.transcript_hex,
            "policy transcript"
        );
        policy.signature = sign_space_policy(&signing, &policy);
        assert_eq!(hex(&policy.signature), p.signature_hex, "policy signature");
        assert_eq!(space_policy_id(&policy), p.id, "policy id");
        policy
    };

    let root = build(&c.policy_root, None);
    // ⚡ Recomputed rather than read: the vector's `prevHex` and the engine's own id of the root must
    // be the same value, which is the whole of what a chain claims.
    assert_eq!(
        Some(space_policy_id(&root)),
        c.policy_child.prev,
        "the successor names the root it succeeds"
    );
    build(&c.policy_child, Some(space_policy_id(&root)));
}

fn mode_of(s: &str) -> AdmitMode {
    match s {
        "gate" => AdmitMode::Gate,
        "invite" => AdmitMode::Invite,
        other => panic!("unknown admit mode {other}"),
    }
}

fn cap_of(c: &CapabilityFieldsVec) -> AdmitCapability<'_> {
    AdmitCapability {
        v: c.v,
        founded_by: &c.founded_by,
        channel_id: &c.channel_id,
        joiner_did: &c.joiner_did,
        mode: mode_of(&c.mode),
        issuer: &c.issuer,
        issuer_signing_fp: &c.issuer_signing_fp,
        rules_version: c.rules_version,
        not_before: c.not_before,
        not_after: c.not_after,
        authority_version: c.authority_version,
    }
}

fn redeem_of(r: &RedemptionFieldsVec) -> Redemption<'_> {
    Redemption {
        v: r.v,
        founded_by: &r.founded_by,
        channel_id: &r.channel_id,
        joiner_did: &r.joiner_did,
        capability_id: &r.capability_id,
        previous_branch_id: &r.previous_branch_id,
        epoch_number: r.epoch_number,
        next_member_set_hash: &r.next_member_set_hash,
        authority_version: r.authority_version,
    }
}

fn join_of(s: &str) -> Join {
    match s {
        "open" => Join::Open,
        "invite" => Join::Invite,
        "gated" => Join::Gated,
        "closed" => Join::Closed,
        other => panic!("unknown join mode {other}"),
    }
}

fn authority_of(s: &str) -> Authority {
    match s {
        "any-member" => Authority::AnyMember,
        "operators" => Authority::Operators,
        "creator" => Authority::Creator,
        other => panic!("unknown authority {other}"),
    }
}

fn policy_of(p: &PolicyVec) -> Policy {
    Policy {
        rules_version: p.rules_version,
        join: join_of(&p.join),
        gate: p.gate.as_ref().map(|g| Gate {
            kind: match g.kind.as_str() {
                "epoch-code" => GateKind::EpochCode,
                "question" => GateKind::Question,
                other => panic!("unknown gate kind {other}"),
            },
            verify_key: g.verify_key.clone(),
            // ⓘ The pinned vectors are all at rules version 1, where the rotating gate's fields are
            // outside the transcript. A vector that exercised them would have to carry them.
            secrets: None,
        }),
        may_mint: authority_of(&p.may_mint),
        may_admit: authority_of(&p.may_admit),
        may_change_policy: authority_of(&p.may_change_policy),
        excluded: p.excluded.clone(),
    }
}

/// Seed → issuer key → transcript → derived id → signature, for both doors.
///
/// ⚡⚡ **The id is derived from the very bytes the signature covers**, so this vector is what catches an
/// implementation that hashed a re-listing of the fields instead: every field-by-field value would still
/// agree and the name would not.
#[test]
fn an_admission_capability_is_pinned_end_to_end() {
    let v = protocol5();
    assert!(!v.admission_capability.is_empty());
    for c in &v.admission_capability {
        let key = Ed25519KeyPair::from_seed(&arr::<32>(&c.issuer_seed_hex));
        assert_eq!(
            key.public_bytes().as_slice(),
            from_hex(&c.issuer_public_hex).as_slice(),
            "issuer public key"
        );
        let cap = cap_of(&c.capability);
        assert_eq!(
            capability_signing_transcript(&cap).as_slice(),
            from_hex(&c.transcript_hex).as_slice(),
            "capability transcript for {}",
            c.capability.joiner_did
        );
        assert_eq!(capability_id(&cap), c.capability_id);
        let signature = sign_capability(&key, &cap);
        assert_eq!(
            signature.as_slice(),
            from_hex(&c.signature_hex).as_slice(),
            "capability signature for {}",
            c.capability.joiner_did
        );
        // ⓘ And the engine's own verifier accepts what the oracle's signer produced, which is the two
        // RFC 8032 implementations meeting rather than each agreeing with itself.
        verify_capability(&key.public_bytes(), &cap, &arr::<64>(&c.signature_hex)).unwrap();
    }
}

/// The same for the document the **joiner** signs, and the fixture's own coherence with it.
#[test]
fn an_admission_redemption_is_pinned_end_to_end() {
    let v = protocol5();
    assert_eq!(v.admission_redemption.len(), v.admission_capability.len());
    for (i, r) in v.admission_redemption.iter().enumerate() {
        let key = Ed25519KeyPair::from_seed(&arr::<32>(&r.joiner_seed_hex));
        assert_eq!(
            key.public_bytes().as_slice(),
            from_hex(&r.joiner_public_hex).as_slice(),
            "joiner public key"
        );
        let redeem = redeem_of(&r.redemption);
        assert_eq!(
            redemption_signing_transcript(&redeem).as_slice(),
            from_hex(&r.transcript_hex).as_slice(),
            "redemption transcript for {}",
            r.redemption.joiner_did
        );
        assert_eq!(
            sign_redemption(&key, &redeem).as_slice(),
            from_hex(&r.signature_hex).as_slice(),
            "redemption signature for {}",
            r.redemption.joiner_did
        );
        verify_redemption(&key.public_bytes(), &redeem, &arr::<64>(&r.signature_hex)).unwrap();
        // ⚡ Each redemption spends the capability beside it — asserted, so the fixture cannot drift
        // into being internally false while every individual vector still matches.
        assert_eq!(
            r.redemption.capability_id, v.admission_capability[i].capability_id,
            "redemption {i} spends capability {i}"
        );
    }
}

/// What an epoch's header commits to about the exhibits it carries — **including their signatures**.
///
/// ⚠⚠ **And the same set in the other order is the same digest.** The vectors hand the exhibits over
/// reversed, which is what makes the joiner sort a rule rather than a habit of whoever built the list.
#[test]
fn the_admissions_digest_is_pinned_and_does_not_depend_on_arrival_order() {
    let v = protocol5();
    assert!(!v.admissions_digest.is_empty());

    let cap_sigs: Vec<[u8; 64]> = v
        .admission_capability
        .iter()
        .map(|c| arr::<64>(&c.signature_hex))
        .collect();
    let redeem_sigs: Vec<[u8; 64]> = v
        .admission_redemption
        .iter()
        .map(|r| arr::<64>(&r.signature_hex))
        .collect();

    for d in &v.admissions_digest {
        let mut exhibits: Vec<Admission> = d
            .exhibits
            .iter()
            .map(|&i| Admission {
                capability: cap_of(&v.admission_capability[i].capability),
                capability_signature: &cap_sigs[i],
                redemption: redeem_of(&v.admission_redemption[i].redemption),
                redemption_signature: &redeem_sigs[i],
            })
            .collect();
        assert_eq!(
            admissions_digest(&exhibits),
            d.digest,
            "digest over exhibits {:?}",
            d.exhibits
        );
        exhibits.reverse();
        assert_eq!(
            admissions_digest(&exhibits),
            d.digest,
            "the arrival order changed the digest for exhibits {:?}",
            d.exhibits
        );
    }
}

/// The whole signed header, with the new `admissionsDigest` field in it — transcript, derived name and
/// signature, against a second implementation.
///
/// ⓘ Two shapes: a height-2 bundle under a gate that carries both exhibits, and a genesis-shaped one
/// with no predecessor, no gate and the digest of the **empty list** — which is a value and not an
/// omission, so stripping the exhibits cannot read as an epoch that honestly admitted nobody.
#[test]
fn an_epoch_bundle_transcript_is_pinned_with_its_admissions() {
    let v = protocol5();
    assert!(!v.epoch_bundle.is_empty());
    for (i, b) in v.epoch_bundle.iter().enumerate() {
        let key = Ed25519KeyPair::from_seed(&arr::<32>(&b.minter_seed_hex));
        assert_eq!(
            key.public_bytes().as_slice(),
            from_hex(&b.minter_public_hex).as_slice(),
            "minter public key"
        );
        let policy = policy_of(&b.header.policy);
        let header = DeviceBundleHeader {
            protocol_version: b.header.protocol_version,
            channel_id: &b.header.channel_id,
            epoch_id: &b.header.epoch_id,
            epoch_number: b.header.epoch_number,
            previous_epoch_id: b.header.previous_epoch_id.as_deref(),
            created_by: &b.header.created_by,
            created_at: b.header.created_at,
            member_set_hash: &b.header.member_set_hash,
            previous_member_set_hash: b.header.previous_member_set_hash.as_deref(),
            previous_branch_id: b.header.previous_branch_id.as_deref(),
            epoch_key_commitment: &b.header.epoch_key_commitment,
            policy: &policy,
            device_wraps_digest: &b.header.device_wraps_digest,
            device_claims_digest: &b.header.device_claims_digest,
            admissions_digest: &b.header.admissions_digest,
            authority_version: b.header.authority_version,
        };
        assert_eq!(
            device_bundle_signing_transcript(&header).as_slice(),
            from_hex(&b.transcript_hex).as_slice(),
            "epoch bundle transcript {i}"
        );
        assert_eq!(branch_id(&header), b.branch_id, "branch id {i}");
        assert_eq!(
            sign_device_bundle(&key, &header).as_slice(),
            from_hex(&b.signature_hex).as_slice(),
            "epoch bundle signature {i}"
        );
    }

    // ⚡ The fixture's coherence again: the bundle that carries the exhibits commits to exactly their
    // digest, and the one that carries none commits to the empty list's.
    assert_eq!(
        v.epoch_bundle[0].header.admissions_digest, v.admissions_digest[0].digest,
        "the carried exhibits are the ones the header names"
    );
    assert_eq!(
        v.epoch_bundle[1].header.admissions_digest, v.admissions_digest[1].digest,
        "a bundle admitting nobody commits to the empty list"
    );
}

/// Regenerate `tests/kat/catalog.json` after adding a registry row:
/// `cargo test -p wisy-protocol --test kat emit_catalog -- --ignored --nocapture`
///
/// ⚠ **Not a check — a printer**, and it is `#[ignore]`d so nothing mistakes it for one. What checks
/// the bytes is `tests/kat/reference.mts`, which shares no code with this engine; regenerating the
/// pin from the engine and then verifying it against the engine would be the engine agreeing with
/// itself. ⓘ It lives here rather than in `tools/` so it cannot drift from the type it renders.
#[test]
#[ignore]
fn emit_catalog() {
    println!(
        "{}",
        serde_json::to_string_pretty(&wisy_protocol::conformance::catalog()).unwrap()
    );
}
