//! Message sealing under an epoch key: the per-(sender, key) message ratchet.
//!
//! One shape, decryptable by any holder of the epoch root key (so forward secrecy on join is
//! unchanged — no root, no read): each message uses a unique key from an HKDF chain hung off the
//! epoch root, and the epoch key never encrypts a message directly. Chains are deterministic by
//! `(branchId, senderDid, keyId, pos)`, so any member holding the root can derive any position, and
//! the wire coordinates are bound as AAD to prevent mix-and-match splicing.
//!
//! ⚠⚠ **The third coordinate is a device *key* id and was called `deviceId` until it was read closely.**
//! It is the hash of a published device package, not the stable string a device is minted under — the
//! rule that admits a sender has always checked it against the snapshot's key ids, so the name was the
//! only thing that disagreed. ⇒ the coordinate is revocation-scoped: rotating a device key starts a
//! chain rather than continuing one.
//!
//! ⚠⚠ **The first coordinate is the record's branch id, not the `epochId` it used to be** (D57). An
//! epoch id is a string its minter chooses, so it cannot separate two of that minter's own records; a
//! branch id is a hash of the whole signed record, so two records that differ anywhere at all differ
//! here. ⇒ two rivals at one height are two chains by construction.
//!
//! ⚠⚠ **And the positions are the engine's, in both directions** ([`wisy_engine`'s `chains` module]).
//! The send counter is engine state because a counter that restarts writes two messages at one
//! coordinate under one key; the receive side keeps a chain per sender-key because deriving from
//! position 0 on every open let a sender ask for [`MAX_CHAIN_POSITION`] HKDF invocations per message,
//! and it is bounded by [`MAX_FORWARD_GAP`] because stored state alone does not close that.
//!
//! ⓘ **v1 is gone with protocol 5.** It sealed directly under the epoch key with no associated data —
//! always readable, and a second way to say the same thing. A shape kept "for legacy" past a clean
//! break is a shape a sender can choose, and the weaker of the two is the one an attacker would pick.
//!
//! Ported from `messageRatchet.ts` + `encryptMessage`/`decryptMessage` in the reference client:
//!
//! ```text
//! chainKey0     = HKDF(rawEpochKey, msg-chain(branchId, senderDid, keyId))
//! msgKey[i]     = HKDF(chainKey[i], msg-key)    -> AES-256-GCM key
//! chainKey[i+1] = HKDF(chainKey[i], msg-next)
//! AAD           = transcript(msg-aad) ‖ branchId ‖ senderDid ‖ keyId ‖ pos
//! ```
//!
//! ⚠ All four strings are registry rows ([`crate::info`]), not text written here, and since protocol 5
//! every one of them is a **length-prefixed transcript** rather than `head|seg|seg`.
//!
//! ⓘ **The AAD was the last pipe-joined interpolation in the protocol**, `sc|v2|…`, and it went with
//! the rest. It was not exploitable: `("a|b", "c")` and `("a", "b|c")` did render one AAD, but the
//! message key is derived from `msg-chain` over the same coordinates and that label has been framed
//! since D39.1 — so the two cases already had different keys and neither could open the other's
//! ciphertext. What is gone is the second rule: *the AAD is unambiguous because the key beside it is*.

use crate::device::DeviceKeyPair;
use crate::framing::transcript;
use crate::info::{
    message_aad_domain, message_chain_info, message_key_info, message_next_info,
    message_signature_domain,
};
use wisy_crypto::aead::{self, KEY_LEN, NONCE_LEN};
use wisy_crypto::error::{CryptoError, Result};
use wisy_crypto::kdf::hkdf_sha256;
use wisy_crypto::sign::{verify, KEY_LEN as SIGN_KEY_LEN, SIG_LEN};
use zeroize::Zeroizing;

/// The last position an epoch's chain may reach — an **epoch-lifetime** ceiling, and nothing else.
///
/// ⓘ It used to be the denial-of-service bound as well, which is the one job it was doing badly: a
/// sender chooses `pos`, so a cap of a hundred thousand is a licence to ask for a hundred thousand
/// HKDF invocations. That bound is [`MAX_FORWARD_GAP`], checked against the chain rather than against
/// a constant.
pub const MAX_CHAIN_POSITION: u64 = 100_000;

/// How far ahead of a chain's own position one message may be.
///
/// ⚡ **A memory budget rather than a guess about behaviour**: a retained key is 32 bytes, so 1024 is
/// 32 KiB of holes per sender-key chain, and that is the honest way to state it.
///
/// ⓘ A small gap does not hurt an honest device, because catch-up is **ordered** — a repository
/// listing is walked in order, so a device returning from a week offline fills `next, next+1, …` and
/// never leaps. The gap bites only on the realtime path, where 1024 outstanding messages from one
/// device inside one epoch is far beyond anything a channel produces before its next membership change
/// ends the epoch.
pub const MAX_FORWARD_GAP: u64 = 1024;

/// AAD binding the wire coordinates to a ciphertext (splice protection).
pub fn ratchet_aad(branch_id: &str, sender_did: &str, key_id: &str, pos: u64) -> Vec<u8> {
    transcript(message_aad_domain())
        .text(branch_id)
        .text(sender_did)
        .text(key_id)
        .u64(pos)
        .into_bytes()
}

fn hkdf32(ikm: &[u8], info: &[u8]) -> Zeroizing<[u8; KEY_LEN]> {
    let okm = hkdf_sha256(ikm, &[], info, KEY_LEN);
    let mut out = Zeroizing::new([0u8; KEY_LEN]);
    out.copy_from_slice(&okm);
    out
}

/// `chainKey[0]` for a `(branch, sender, key)` chain, from the raw 32-byte epoch root key.
///
/// ⚠⚠ **The branch is the branch id of the record the epoch was accepted at, never its `epochId`**
/// (D57). An `epochId` is a string its minter chooses, so it cannot tell two of that minter's own
/// records apart; a branch id is derived from the record's whole signed transcript, so a minter
/// cannot make two records share one. ⇒ two rivals at one height derive different chains by
/// construction, and the coordinate `(branch, sender, key, pos)` is globally unique rather than
/// unique-per-honest-channel.
pub fn derive_chain_root(
    raw_epoch_key: &[u8],
    branch_id: &str,
    sender_did: &str,
    key_id: &str,
) -> Zeroizing<[u8; KEY_LEN]> {
    let info = message_chain_info(branch_id, sender_did, key_id);
    hkdf32(raw_epoch_key, &info)
}

/// One ratchet step: `chainKey[i]` -> `chainKey[i+1]`.
pub fn advance_chain_key(chain_key: &[u8; KEY_LEN]) -> Zeroizing<[u8; KEY_LEN]> {
    hkdf32(chain_key, &message_next_info())
}

/// `chainKey[i]` -> the AES-256-GCM message key for position `i`.
pub fn message_key_from_chain(chain_key: &[u8; KEY_LEN]) -> Zeroizing<[u8; KEY_LEN]> {
    hkdf32(chain_key, &message_key_info())
}

/// The AES-256-GCM message key for `pos` of the given chain, derived from the epoch root.
///
/// ⚠⚠ **The stateless derivation, and it is not a path a message ever takes.** It walks the chain from
/// position 0, so its cost is the position it was asked for — which is a sender's choice, and was
/// therefore a live denial of service for as long as opening a message went through it. A live chain
/// is stepped incrementally and bounded by [`MAX_FORWARD_GAP`]; this exists so a conformance vector can
/// state what position `n`'s key **is**, independently of any state.
pub fn message_key_at(
    raw_epoch_key: &[u8],
    branch_id: &str,
    sender_did: &str,
    key_id: &str,
    pos: u64,
) -> Result<Zeroizing<[u8; KEY_LEN]>> {
    if pos > MAX_CHAIN_POSITION {
        return Err(CryptoError::InvalidInput);
    }
    let mut chain_key = derive_chain_root(raw_epoch_key, branch_id, sender_did, key_id);
    for _ in 0..pos {
        chain_key = advance_chain_key(&chain_key);
    }
    Ok(message_key_from_chain(&chain_key))
}

/// Coordinates identifying a v2 message on its per-(sender, key) chain.
pub struct RatchetPos<'a> {
    /// Branch id of the record the epoch was accepted at (D57).
    pub branch_id: &'a str,
    /// Sender DID.
    pub sender_did: &'a str,
    /// The sending device **key id** — the hash of the published package, not the stable `deviceId`.
    pub key_id: &'a str,
    /// Position within the chain.
    pub pos: u64,
}

/// Seal a message under the v2 ratchet with a message key the caller derived, binding the coordinates
/// as AAD.
///
/// ⓘ **The key is an argument because the chain that produced it is state**, and the state belongs to
/// the engine ([`crate::message`]'s module doc). A function that took the root would have to walk the
/// chain, which is the walk this protocol just stopped taking.
pub fn seal_v2(
    message_key: &[u8; KEY_LEN],
    coord: &RatchetPos,
    nonce: &[u8; NONCE_LEN],
    plaintext: &[u8],
) -> Vec<u8> {
    let aad = ratchet_aad(coord.branch_id, coord.sender_did, coord.key_id, coord.pos);
    aead::seal(message_key, nonce, plaintext, &aad)
}

/// One sealed message exactly as it travels — and exactly what its sending device signs.
///
/// ⚡⚡ **The AEAD authenticates the group and this authenticates the person.** Every member of a
/// channel holds the epoch root, and a chain is `HKDF(root, branch, sender, key)` — so any member can
/// derive any *other* member's chain, seal at their coordinate, and produce a ciphertext that opens
/// correctly and is credited to them. The AAD does not help: it binds precisely the coordinates the
/// forger chose. ⇒ Q24, and the answer is a second key with a second job.
pub struct SealedMessage<'a> {
    /// The protocol version the message was written under.
    ///
    /// ⚡ Signed although it is not on the wire beside the ciphertext: a signature is only as narrow as
    /// the statement it covers, and *the same bytes under a later version's rules* is a different
    /// statement. A reader supplies the version it is reading as, so a message cannot be carried across
    /// a version boundary by anybody but its author.
    pub protocol_version: u16,
    /// The per-branch pseudonym the message is filed under.
    ///
    /// ⚠ **The tag rather than the CID, and both are bound, at the two ends.** The AAD binds the
    /// branch the *key* was derived from ([`ratchet_aad`]); this binds the branch the *wire* claims. A
    /// message therefore cannot be moved between branches in either direction: relabelled, its
    /// signature fails; re-sealed, its ciphertext does.
    pub branch_tag: &'a str,
    /// Sender DID.
    pub sender_did: &'a str,
    /// The sending device's key id.
    pub sender_key_id: &'a str,
    /// Position within the sender's per-key chain.
    pub pos: u64,
    /// The AES-GCM nonce.
    pub iv: &'a [u8],
    /// The AES-GCM `ciphertext || tag`.
    pub ciphertext: &'a [u8],
}

/// The canonical bytes a message's device signature covers.
pub fn message_signing_transcript(m: &SealedMessage) -> Vec<u8> {
    transcript(message_signature_domain())
        .u64(m.protocol_version as u64)
        .text(m.branch_tag)
        .text(m.sender_did)
        .text(m.sender_key_id)
        .u64(m.pos)
        .field(m.iv)
        .field(m.ciphertext)
        .into_bytes()
}

/// Sign a sealed message with the sending device's own key.
pub fn sign_message(device: &DeviceKeyPair, m: &SealedMessage) -> [u8; SIG_LEN] {
    device.sign(&message_signing_transcript(m))
}

/// Verify a message's device signature. [`CryptoError::BadSignature`] on any failure.
///
/// ⚠⚠ **`signing_public` must come from the package the message's `senderKeyId` names**, resolved
/// through the branch's own pinned device snapshot — never from anything travelling beside the
/// message. A verify key a sender supplies verifies whatever that sender wrote.
pub fn verify_message(
    signing_public: &[u8; SIGN_KEY_LEN],
    m: &SealedMessage,
    signature: &[u8; SIG_LEN],
) -> Result<()> {
    verify(signing_public, &message_signing_transcript(m), signature)
}

/// Open a v2 message. [`CryptoError::Decryption`] if the coordinates or key don't match.
pub fn open_v2(
    message_key: &[u8; KEY_LEN],
    coord: &RatchetPos,
    nonce: &[u8; NONCE_LEN],
    ciphertext: &[u8],
) -> Result<Vec<u8>> {
    let aad = ratchet_aad(coord.branch_id, coord.sender_did, coord.key_id, coord.pos);
    aead::open(message_key, nonce, ciphertext, &aad)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aad_is_byte_exact() {
        let f = |s: &str| {
            let mut out = (s.len() as u32).to_le_bytes().to_vec();
            out.extend_from_slice(s.as_bytes());
            out
        };
        assert_eq!(
            ratchet_aad("ep", "did:bob", "dev1", 3),
            [
                f("wisy|v5|msg-aad"),
                f("ep"),
                f("did:bob"),
                f("dev1"),
                3u64.to_le_bytes().to_vec(),
            ]
            .concat()
        );
    }

    #[test]
    fn an_aad_boundary_can_no_longer_be_moved() {
        // ⓘ Under `sc|v2|<epochId>|<sdid>|<dev>|<pos>` these two produced one AAD. It was never
        // exploitable — `msg-chain` has been framed since D39.1, so the two cases had different keys
        // and neither could open the other's ciphertext — but it left the AAD relying on the label
        // beside it rather than on its own bytes.
        assert_ne!(
            ratchet_aad("a|b", "c", "dev1", 0),
            ratchet_aad("a", "b|c", "dev1", 0)
        );
    }

    #[test]
    fn v2_roundtrip_and_position_isolation() {
        let root = [8u8; KEY_LEN];
        let nonce = [2u8; NONCE_LEN];
        let coord = RatchetPos {
            branch_id: "bafy-one",
            sender_did: "did:bob",
            key_id: "dev1",
            pos: 5,
        };
        let key =
            message_key_at(&root, coord.branch_id, coord.sender_did, coord.key_id, 5).unwrap();
        let ct = seal_v2(&key, &coord, &nonce, b"secret");
        assert_eq!(open_v2(&key, &coord, &nonce, &ct).unwrap(), b"secret");

        // The coordinates are bound: the same key at another stated position does not open it.
        let other = RatchetPos { pos: 6, ..coord };
        assert_eq!(
            open_v2(&key, &other, &nonce, &ct),
            Err(CryptoError::Decryption)
        );
    }

    #[test]
    fn two_rivals_at_one_height_derive_different_chains() {
        // ⚡⚡ D57's whole point, at the level it is true: the branch is a hash of the whole signed
        // record, so two records a minter could name identically cannot share a chain. Under
        // `epochId` — a string its minter chooses — these two were one chain and one key schedule.
        let root = [4u8; KEY_LEN];
        assert_ne!(
            *derive_chain_root(&root, "bafy-left", "did:a", "dev"),
            *derive_chain_root(&root, "bafy-right", "did:a", "dev")
        );
    }

    #[test]
    fn message_key_at_matches_manual_chain() {
        let root = [3u8; KEY_LEN];
        let k0 = message_key_at(&root, "ep", "did:a", "dev", 0).unwrap();
        let chain0 = derive_chain_root(&root, "ep", "did:a", "dev");
        assert_eq!(*k0, *message_key_from_chain(&chain0));

        let k1 = message_key_at(&root, "ep", "did:a", "dev", 1).unwrap();
        let chain1 = advance_chain_key(&chain0);
        assert_eq!(*k1, *message_key_from_chain(&chain1));
        assert_ne!(*k0, *k1);
    }

    #[test]
    fn position_over_cap_errs() {
        let root = [1u8; KEY_LEN];
        assert_eq!(
            message_key_at(&root, "ep", "did:a", "dev", MAX_CHAIN_POSITION + 1).err(),
            Some(CryptoError::InvalidInput)
        );
    }
}
