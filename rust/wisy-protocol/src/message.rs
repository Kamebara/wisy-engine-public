//! Message sealing under an epoch key, and the P4 per-(sender, device) message ratchet.
//!
//! Two shapes, both decryptable by any holder of the epoch root key (so forward secrecy on join is
//! unchanged — no root, no read):
//!
//! - **v1** — AES-256-GCM directly under the epoch key, no associated data. Legacy, always readable.
//! - **v2** — each message uses a unique key from an HKDF chain hung off the epoch root; the epoch
//!   key never encrypts a message directly. Chains are deterministic by `(epochId, senderDid,
//!   deviceId, pos)`, so any member holding the epoch root can derive any position. The wire
//!   coordinates are bound as AAD to prevent mix-and-match splicing.
//!
//! Ported from `messageRatchet.ts` + `encryptMessage`/`decryptMessage` in the reference client:
//!
//! ```text
//! chainKey0     = HKDF(rawEpochKey, msg-chain(epochId, senderDid, deviceId))
//! msgKey[i]     = HKDF(chainKey[i], msg-key)    -> AES-256-GCM key
//! chainKey[i+1] = HKDF(chainKey[i], msg-next)
//! AAD           = utf8("sc|v2|<epochId>|<sdid>|<dev>|<pos>")
//! ```
//!
//! ⚠ The three labels are registry rows ([`crate::info`]), not strings written here — and since
//! protocol 5 the parameterised one is a **length-prefixed transcript**, not `head|seg|seg`. ⓘ The AAD
//! above is still a pipe-joined string: it is not a label, it is bound by AES-GCM rather than
//! separating fields for a KDF, and its coordinates are the same ones the chain already derives from.

use crate::info::{message_chain_info, message_key_info, message_next_info};
use wisy_crypto::aead::{self, KEY_LEN, NONCE_LEN};
use wisy_crypto::error::{CryptoError, Result};
use wisy_crypto::kdf::hkdf_sha256;
use zeroize::Zeroizing;

/// Hard cap on how far a chain may be advanced for one message (hostile-position DoS bound).
pub const MAX_CHAIN_POSITION: u64 = 100_000;

/// AAD binding the wire coordinates to a v2 ciphertext (splice protection).
pub fn ratchet_aad(epoch_id: &str, sender_did: &str, device_id: &str, pos: u64) -> Vec<u8> {
    format!("sc|v2|{epoch_id}|{sender_did}|{device_id}|{pos}").into_bytes()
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

/// Seal a message directly under the epoch key (v1 shape). Returns `ciphertext || tag`.
pub fn seal_v1(epoch_key: &[u8; KEY_LEN], nonce: &[u8; NONCE_LEN], plaintext: &[u8]) -> Vec<u8> {
    aead::seal(epoch_key, nonce, plaintext, &[])
}

/// Open a v1 message. [`CryptoError::Decryption`] on any authentication failure.
pub fn open_v1(
    epoch_key: &[u8; KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    ciphertext: &[u8],
) -> Result<Vec<u8>> {
    aead::open(epoch_key, nonce, ciphertext, &[])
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
        assert_eq!(
            String::from_utf8(ratchet_aad("ep", "did:bob", "dev1", 3)).unwrap(),
            "sc|v2|ep|did:bob|dev1|3"
        );
    }

    #[test]
    fn v1_roundtrip() {
        let key = [4u8; KEY_LEN];
        let nonce = [1u8; NONCE_LEN];
        let ct = seal_v1(&key, &nonce, b"hello epoch");
        assert_eq!(open_v1(&key, &nonce, &ct).unwrap(), b"hello epoch");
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
