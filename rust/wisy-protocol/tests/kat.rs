//! Cross-client Known-Answer Tests (protocol v4).
//!
//! Asserts the Rust engine reproduces, byte-for-byte, the vectors generated from the reference client
//! (`WEB/src/engine/cryptoPrimitives.ts`) — see `tests/kat/vectors.json` and `tests/kat/generate.mts`.
//! The pure primitives are already checked against public standard KATs; this pins the reference's
//! specific COMPOSITIONS (domain-bound HKDF info strings, base64url ref encoding, Crockford base32) so a
//! subtle encoding/ordering divergence between the JS reference and this engine is caught.
//!
//! The vectors are embedded at build time, so editing them forces a recompile of this test.

use serde::Deserialize;

use wisy_crypto::encoding::base32_crockford;
use wisy_crypto::kdf::hkdf_sha256;
use wisy_protocol::info::mlkem_independent_seed_info;
use wisy_protocol::refs::{derive_channel_ref, derive_channel_tag, derive_invitee_ref};

const VECTORS_JSON: &str = include_str!("../../../tests/kat/vectors.json");

#[derive(Deserialize)]
struct Vectors {
    #[serde(rename = "base32Crockford")]
    base32_crockford: Vec<Base32Vec>,
    #[serde(rename = "channelRef")]
    channel_ref: Vec<ChannelRefVec>,
    #[serde(rename = "inviteeRef")]
    invitee_ref: Vec<InviteeRefVec>,
    #[serde(rename = "channelTag")]
    channel_tag: Vec<ChannelTagVec>,
    #[serde(rename = "mlkemSeedFromRoot")]
    mlkem_seed_from_root: Vec<MlkemSeedVec>,
}

#[derive(Deserialize)]
struct Base32Vec {
    #[serde(rename = "bytesHex")]
    bytes_hex: String,
    out: String,
}

#[derive(Deserialize)]
struct ChannelRefVec {
    #[serde(rename = "channelId")]
    channel_id: String,
    #[serde(rename = "ref")]
    reference: String,
}

#[derive(Deserialize)]
struct InviteeRefVec {
    #[serde(rename = "channelId")]
    channel_id: String,
    #[serde(rename = "inviteeDid")]
    invitee_did: String,
    #[serde(rename = "ref")]
    reference: String,
}

#[derive(Deserialize)]
struct ChannelTagVec {
    #[serde(rename = "epochKeyHex")]
    epoch_key_hex: String,
    #[serde(rename = "channelId")]
    channel_id: String,
    tag: String,
}

#[derive(Deserialize)]
struct MlkemSeedVec {
    #[serde(rename = "rootSeedHex")]
    root_seed_hex: String,
    #[serde(rename = "seedHex")]
    seed_hex: String,
}

/// Decode a lowercase-hex string into bytes (test-local, no hex crate dependency).
fn from_hex(h: &str) -> Vec<u8> {
    assert!(h.len() % 2 == 0, "hex string must have even length: {h:?}");
    (0..h.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&h[i..i + 2], 16).expect("valid hex"))
        .collect()
}

fn vectors() -> Vectors {
    serde_json::from_str(VECTORS_JSON).expect("vectors.json parses")
}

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

#[test]
fn channel_ref_matches_reference() {
    let v = vectors();
    assert!(!v.channel_ref.is_empty());
    for c in &v.channel_ref {
        assert_eq!(
            derive_channel_ref(&c.channel_id),
            c.reference,
            "channelRef of {:?}",
            c.channel_id
        );
    }
}

#[test]
fn invitee_ref_matches_reference() {
    let v = vectors();
    assert!(!v.invitee_ref.is_empty());
    for c in &v.invitee_ref {
        assert_eq!(
            derive_invitee_ref(&c.channel_id, &c.invitee_did),
            c.reference,
            "inviteeRef of {:?}/{:?}",
            c.channel_id,
            c.invitee_did,
        );
    }
}

#[test]
fn channel_tag_matches_reference() {
    let v = vectors();
    assert!(!v.channel_tag.is_empty());
    for c in &v.channel_tag {
        assert_eq!(
            derive_channel_tag(&from_hex(&c.epoch_key_hex), &c.channel_id),
            c.tag,
            "channelTag of {:?}",
            c.channel_id,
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
