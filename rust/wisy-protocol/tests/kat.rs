//! Known-Answer Tests: two files, and the difference between them matters.
//!
//! **`vectors.json` — cross-client.** Asserts the Rust engine reproduces, byte-for-byte, the vectors
//! generated from the reference client (the WEB engine, `WEB/src/engine/*`) — see
//! `tests/kat/generate.mts`.
//!
//! **`protocol5.json` — re-pinned from the engine, and checked by an independent oracle.** ⚠⚠ Protocol
//! 5's length-prefixed labels moved the bytes of every derivation with an interpolated segment, and the
//! frozen reference client will never produce them. What *this* file asserts is therefore only that the
//! bytes have not changed. ⚡⚡ **The evidence that they are reproducible is `tests/kat/reference.mts`**
//! — a second implementation of the framing that shares no code with the engine, and runs as its own CI
//! job. ⚠⚠ *"wasm, node and uniffi all pass"* is **not** that evidence: all three call this same Rust
//! core, so they prove the binding layer and never the bytes.
//! The pure primitives are already checked against public standard KATs; this pins the reference's
//! specific COMPOSITIONS (domain-bound HKDF info strings, base64url ref encoding, Crockford base32,
//! the identity fingerprint layout, the member-set canonicalization, the message ratchet) AND the two
//! third-party keygens the engine re-implements against a different library (ML-KEM-768 vs `@noble`,
//! Ed25519 vs `tweetnacl`), so a subtle divergence between the JS reference and this engine is caught.
//!
//! The vectors are embedded at build time, so editing them forces a recompile of this test.

use serde::Deserialize;

use wisy_crypto::aead;
use wisy_crypto::ecdh::EcdhKeyPair;
use wisy_crypto::encoding::base32_crockford;
use wisy_crypto::kdf::hkdf_sha256;
use wisy_crypto::mlkem::MlKemKeyPair;
use wisy_crypto::sign::Ed25519KeyPair;
use wisy_protocol::channel::ChannelIdentity;
use wisy_protocol::identity::{fingerprints_from_public, shadow_seal, Identity};
use wisy_protocol::info::mlkem_independent_seed_info;
use wisy_protocol::member_set::{compute_member_set, MemberSetEntry, Role};
use wisy_protocol::message::{advance_chain_key, derive_chain_root, seal_v2, RatchetPos};
use wisy_protocol::refs::{derive_channel_ref, derive_channel_tag, derive_invitee_ref};

const VECTORS_JSON: &str = include_str!("../../../tests/kat/vectors.json");
const PROTOCOL5_JSON: &str = include_str!("../../../tests/kat/protocol5.json");

#[derive(Deserialize)]
struct Vectors {
    #[serde(rename = "base32Crockford")]
    base32_crockford: Vec<Base32Vec>,
    #[serde(rename = "mlkemSeedFromRoot")]
    mlkem_seed_from_root: Vec<MlkemSeedVec>,
    #[serde(rename = "ecdhPointFromScalar")]
    ecdh_point_from_scalar: Vec<EcdhPointVec>,
    #[serde(rename = "mlkemKeygen")]
    mlkem_keygen: Vec<KeygenVec>,
    #[serde(rename = "ed25519Keygen")]
    ed25519_keygen: Vec<KeygenVec>,
    #[serde(rename = "identityFingerprints")]
    identity_fingerprints: Vec<IdentityVec>,
    #[serde(rename = "identityV2")]
    identity_v2: Vec<IdentityV2Vec>,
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
struct MlkemSeedVec {
    #[serde(rename = "rootSeedHex")]
    root_seed_hex: String,
    #[serde(rename = "seedHex")]
    seed_hex: String,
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

#[derive(Deserialize)]
struct IdentityVec {
    did: String,
    #[serde(rename = "ecdhRawHex")]
    ecdh_raw_hex: String,
    #[serde(rename = "mlkemPublicHex")]
    mlkem_public_hex: String,
    #[serde(rename = "signingPublicHex")]
    signing_public_hex: String,
    #[serde(rename = "ecdhFp")]
    ecdh_fp: String,
    #[serde(rename = "mlkemFp")]
    mlkem_fp: String,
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
struct IdentityV2Vec {
    did: String,
    #[serde(rename = "ecdhScalarHex")]
    ecdh_scalar_hex: String,
    #[serde(rename = "pqRootHex")]
    pq_root_hex: String,
    #[serde(rename = "ecdhRawHex")]
    ecdh_raw_hex: String,
    #[serde(rename = "mlkemPublicHex")]
    mlkem_public_hex: String,
    #[serde(rename = "signingPublicHex")]
    signing_public_hex: String,
    #[serde(rename = "ecdhFp")]
    ecdh_fp: String,
    #[serde(rename = "mlkemFp")]
    mlkem_fp: String,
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
    #[serde(rename = "epochId")]
    epoch_id: String,
    #[serde(rename = "senderDid")]
    sender_did: String,
    #[serde(rename = "deviceId")]
    device_id: String,
    #[serde(rename = "chainKeysHex")]
    chain_keys_hex: Vec<String>,
}

#[derive(Deserialize)]
struct RatchetSealVec {
    #[serde(rename = "rawEpochKeyHex")]
    raw_epoch_key_hex: String,
    #[serde(rename = "epochId")]
    epoch_id: String,
    #[serde(rename = "senderDid")]
    sender_did: String,
    #[serde(rename = "deviceId")]
    device_id: String,
    pos: u64,
    #[serde(rename = "nonceHex")]
    nonce_hex: String,
    #[serde(rename = "plaintextHex")]
    plaintext_hex: String,
    #[serde(rename = "ciphertextHex")]
    ciphertext_hex: String,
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

#[test]
fn mlkem_independent_seed_matches_reference() {
    let v = vectors();
    assert!(!v.mlkem_seed_from_root.is_empty());
    for c in &v.mlkem_seed_from_root {
        let seed = hkdf_sha256(
            &from_hex(&c.root_seed_hex),
            &[],
            &mlkem_independent_seed_info(),
            64,
        );
        assert_eq!(
            seed.as_slice(),
            from_hex(&c.seed_hex).as_slice(),
            "mlkemSeed from {}",
            c.root_seed_hex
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

#[test]
fn identity_fingerprints_and_shadow_seal_match_reference() {
    let v = vectors();
    assert!(!v.identity_fingerprints.is_empty());
    for c in &v.identity_fingerprints {
        let fp = fingerprints_from_public(
            &c.did,
            &from_hex(&c.ecdh_raw_hex),
            &from_hex(&c.mlkem_public_hex),
            &arr::<32>(&c.signing_public_hex),
        );
        assert_eq!(fp.ecdh, c.ecdh_fp, "ecdh fp for {}", c.did);
        assert_eq!(fp.mlkem, c.mlkem_fp, "mlkem fp for {}", c.did);
        assert_eq!(fp.signing, c.signing_fp, "signing fp for {}", c.did);
        assert_eq!(fp.identity, c.identity_fp, "identity fp for {}", c.did);

        let seal = shadow_seal(&fp.identity, &c.did).expect("valid base64 identity fp");
        assert_eq!(seal.code, c.seal_code, "shadow seal code for {}", c.did);
        assert_eq!(seal.qr, c.seal_qr, "shadow seal qr for {}", c.did);
    }
}

#[test]
fn identity_v2_from_independent_seed_matches_reference() {
    // The FLIPPED default: `Identity::from_scalar_with_pq_root` — ML-KEM keyed on an independent root,
    // ECDH + Ed25519 on the scalar — must reproduce the reference's full v2 identity byte-for-byte.
    let v = vectors();
    assert!(!v.identity_v2.is_empty());
    for c in &v.identity_v2 {
        let id = Identity::from_scalar_with_pq_root(
            &arr::<32>(&c.ecdh_scalar_hex),
            &from_hex(&c.pq_root_hex),
        )
        .expect("valid P-256 scalar");

        assert_eq!(
            id.ecdh_public_raw().as_slice(),
            from_hex(&c.ecdh_raw_hex).as_slice(),
            "ecdh public for {}",
            c.did
        );
        assert_eq!(
            id.mlkem_public().as_slice(),
            from_hex(&c.mlkem_public_hex).as_slice(),
            "independent ml-kem public for {}",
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
        assert_eq!(fp.mlkem, c.mlkem_fp, "mlkem fp for {}", c.did);
        assert_eq!(fp.signing, c.signing_fp, "signing fp for {}", c.did);
        assert_eq!(fp.identity, c.identity_fp, "identity fp for {}", c.did);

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
        let mut chain = derive_chain_root(&raw, &c.epoch_id, &c.sender_did, &c.device_id);
        for (i, want) in c.chain_keys_hex.iter().enumerate() {
            assert_eq!(
                chain.as_slice(),
                from_hex(want).as_slice(),
                "chain key pos {i} for {}",
                c.epoch_id
            );
            chain = advance_chain_key(&chain);
        }
    }
}

#[test]
fn ratchet_seal_is_pinned() {
    let v = protocol5();
    assert!(!v.ratchet_seal.is_empty());
    for c in &v.ratchet_seal {
        let coord = RatchetPos {
            epoch_id: &c.epoch_id,
            sender_did: &c.sender_did,
            device_id: &c.device_id,
            pos: c.pos,
        };
        let ct = seal_v2(
            &from_hex(&c.raw_epoch_key_hex),
            &coord,
            &arr::<12>(&c.nonce_hex),
            &from_hex(&c.plaintext_hex),
        )
        .expect("seal within position cap");
        assert_eq!(
            ct.as_slice(),
            from_hex(&c.ciphertext_hex).as_slice(),
            "ratchet seal ct for {} pos {}",
            c.epoch_id,
            c.pos
        );
    }
}
