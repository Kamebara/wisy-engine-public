//! Message sealing under an epoch key: the per-(sender, device) message ratchet.
//!
//! One shape, decryptable by any holder of the epoch root key (so forward secrecy on join is
//! unchanged — no root, no read): each message uses a unique key from an HKDF chain hung off the
//! epoch root, and the epoch key never encrypts a message directly. Chains are deterministic by
//! `(epochId, senderDid, deviceId, pos)`, so any member holding the root can derive any position, and
//! the wire coordinates are bound as AAD to prevent mix-and-match splicing.
//!
//! ⓘ **v1 is gone with protocol 5.** It sealed directly under the epoch key with no associated data —
//! always readable, and a second way to say the same thing. A shape kept "for legacy" past a clean
//! break is a shape a sender can choose, and the weaker of the two is the one an attacker would pick.
//!
//! Ported from `messageRatchet.ts` + `encryptMessage`/`decryptMessage` in the reference client:
//!
//! ```text
//! chainKey0     = HKDF(rawEpochKey, msg-chain(epochId, senderDid, deviceId))
//! msgKey[i]     = HKDF(chainKey[i], msg-key)    -> AES-256-GCM key
//! chainKey[i+1] = HKDF(chainKey[i], msg-next)
//! AAD           = transcript(msg-aad) ‖ epochId ‖ senderDid ‖ deviceId ‖ pos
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

use crate::framing::transcript;
use crate::info::{message_aad_domain, message_chain_info, message_key_info, message_next_info};
use wisy_crypto::aead::{self, KEY_LEN, NONCE_LEN};
use wisy_crypto::error::{CryptoError, Result};
use wisy_crypto::kdf::hkdf_sha256;
use zeroize::Zeroizing;

/// Hard cap on how far a chain may be advanced for one message (hostile-position DoS bound).
pub const MAX_CHAIN_POSITION: u64 = 100_000;

/// AAD binding the wire coordinates to a ciphertext (splice protection).
pub fn ratchet_aad(epoch_id: &str, sender_did: &str, device_id: &str, pos: u64) -> Vec<u8> {
    transcript(message_aad_domain())
        .text(epoch_id)
        .text(sender_did)
        .text(device_id)
        .u64(pos)
        .into_bytes()
}

fn hkdf32(ikm: &[u8], info: &[u8]) -> Zeroizing<[u8; KEY_LEN]> {
    let okm = hkdf_sha256(ikm, &[], info, KEY_LEN);
    let mut out = Zeroizing::new([0u8; KEY_LEN]);
    out.copy_from_slice(&okm);
    out
}

/// `chainKey[0]` for a `(epoch, sender, device)` chain, from the raw 32-byte epoch root key.
pub fn derive_chain_root(
    raw_epoch_key: &[u8],
    epoch_id: &str,
    sender_did: &str,
    device_id: &str,
) -> Zeroizing<[u8; KEY_LEN]> {
    let info = message_chain_info(epoch_id, sender_did, device_id);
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
/// Deterministic by position; errors if `pos` exceeds [`MAX_CHAIN_POSITION`].
pub fn message_key_at(
    raw_epoch_key: &[u8],
    epoch_id: &str,
    sender_did: &str,
    device_id: &str,
    pos: u64,
) -> Result<Zeroizing<[u8; KEY_LEN]>> {
    if pos > MAX_CHAIN_POSITION {
        return Err(CryptoError::InvalidInput);
    }
    let mut chain_key = derive_chain_root(raw_epoch_key, epoch_id, sender_did, device_id);
    for _ in 0..pos {
        chain_key = advance_chain_key(&chain_key);
    }
    Ok(message_key_from_chain(&chain_key))
}

/// Coordinates identifying a v2 message on its per-(sender, device) chain.
pub struct RatchetPos<'a> {
    /// Epoch the message belongs to.
    pub epoch_id: &'a str,
    /// Sender DID.
    pub sender_did: &'a str,
    /// Sending device identifier.
    pub device_id: &'a str,
    /// Position within the chain.
    pub pos: u64,
}

/// Seal a message under the v2 ratchet: a per-position key with the coordinates bound as AAD.
pub fn seal_v2(
    raw_epoch_key: &[u8],
    coord: &RatchetPos,
    nonce: &[u8; NONCE_LEN],
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    let key = message_key_at(
        raw_epoch_key,
        coord.epoch_id,
        coord.sender_did,
        coord.device_id,
        coord.pos,
    )?;
    let aad = ratchet_aad(coord.epoch_id, coord.sender_did, coord.device_id, coord.pos);
    Ok(aead::seal(&key, nonce, plaintext, &aad))
}

/// Open a v2 message. [`CryptoError::Decryption`] if the coordinates or key don't match.
pub fn open_v2(
    raw_epoch_key: &[u8],
    coord: &RatchetPos,
    nonce: &[u8; NONCE_LEN],
    ciphertext: &[u8],
) -> Result<Vec<u8>> {
    let key = message_key_at(
        raw_epoch_key,
        coord.epoch_id,
        coord.sender_did,
        coord.device_id,
        coord.pos,
    )?;
    let aad = ratchet_aad(coord.epoch_id, coord.sender_did, coord.device_id, coord.pos);
    aead::open(&key, nonce, ciphertext, &aad)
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
            epoch_id: "ep",
            sender_did: "did:bob",
            device_id: "dev1",
            pos: 5,
        };
        let ct = seal_v2(&root, &coord, &nonce, b"secret").unwrap();
        assert_eq!(open_v2(&root, &coord, &nonce, &ct).unwrap(), b"secret");

        // A different position (same everything else) must not open it.
        let other = RatchetPos { pos: 6, ..coord };
        assert_eq!(
            open_v2(&root, &other, &nonce, &ct),
            Err(CryptoError::Decryption)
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
