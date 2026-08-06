//! Sealing a channel's acceptance state to yourself, so a chain walked once stays walked (D48).
//!
//! Acceptance is stateful: which genesis a channel started from, which record its head was read at,
//! and how high each member's identity sequence has ratcheted are facts the engine *established*, and
//! a restart that forgot them would hand every one of those decisions back to the caller — the
//! divergence the single acceptance path exists to end. The alternative to remembering is re-walking
//! the whole chain from genesis, which stays correct and stays the fallback; this module is what makes
//! the other option honest.
//!
//! ⚡⚡ **A checkpoint is authenticated, never fresh.** The seal proves two things — this identity
//! sealed it, and nobody has altered it since — and cannot prove there is no *newer* one, because no
//! artefact can prove the absence of a later artefact (the same limit D43 states for identity
//! snapshots). A host that replays an old checkpoint rewinds its own view of the chain; it gains
//! nothing it could not have had by discarding state and re-walking from genesis, which is always in
//! its power. What the seal removes is everyone else: nobody but the identity can *craft* a state and
//! have the engine adopt it.
//!
//! Keyed on the identity scalar, like [`crate::self_index`], and for the same reason: the person who
//! restores their DNA on a new machine is the person whose channels these are, and the checkpoint must
//! come back with them. The label is its own ([`acceptance_checkpoint_info`]), so a sealed checkpoint
//! and a sealed self-index field can never open as each other.

use crate::info::acceptance_checkpoint_info;
use crate::sealing::SealedField;
use wisy_crypto::aead::{self, KEY_LEN, NONCE_LEN};
use wisy_crypto::error::Result;
use wisy_crypto::kdf::hkdf_sha256;
use wisy_crypto::random;
use zeroize::Zeroizing;

/// AES-256-GCM key for a channel checkpoint, derived from the ECDH private scalar alone.
fn checkpoint_key(scalar: &[u8; 32]) -> Zeroizing<[u8; KEY_LEN]> {
    let derived = hkdf_sha256(scalar, &[], &acceptance_checkpoint_info(), KEY_LEN);
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    key.copy_from_slice(derived.as_slice());
    key
}

/// Seal a serialized acceptance state so that only this identity can load it back.
pub fn seal_checkpoint(scalar: &[u8; 32], payload: &[u8]) -> Result<SealedField> {
    let key = checkpoint_key(scalar);
    let mut iv = [0u8; NONCE_LEN];
    random::fill(&mut iv)?;
    let ciphertext = aead::seal(&key, &iv, payload, &[]);
    Ok(SealedField { iv, ciphertext })
}

/// Recover a sealed acceptance state. Fails closed on another identity's checkpoint and on any
/// altered byte — the two refusals D48 buys, and the same refusal for both on purpose: which one it
/// was is not something an attacker gets told.
///
/// ⚠⚠ **The plaintext comes back zeroizing, because of what is inside it.** A checkpoint carries the
/// message chain keys in both directions and the wrap the head's root is opened from — so a caller that
/// dropped this buffer without wiping it would leave every one of those in freed memory, on every
/// restore, for the lifetime of the process.
pub fn open_checkpoint(scalar: &[u8; 32], field: &SealedField) -> Result<Zeroizing<Vec<u8>>> {
    let key = checkpoint_key(scalar);
    Ok(Zeroizing::new(aead::open(
        &key,
        &field.iv,
        &field.ciphertext,
        &[],
    )?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use wisy_crypto::error::CryptoError;

    fn scalar(seed: u8) -> [u8; 32] {
        let mut s = [0u8; 32];
        for (i, b) in s.iter_mut().enumerate() {
            *b = (i as u8).wrapping_add(seed);
        }
        s
    }

    #[test]
    fn a_checkpoint_comes_back_under_the_same_scalar() {
        let sealed = seal_checkpoint(&scalar(1), b"{\"channelId\":\"chan\"}").unwrap();
        assert_eq!(
            open_checkpoint(&scalar(1), &sealed).unwrap().as_slice(),
            b"{\"channelId\":\"chan\"}"
        );
    }

    #[test]
    fn another_identity_cannot_load_it() {
        let sealed = seal_checkpoint(&scalar(1), b"state").unwrap();
        assert_eq!(
            open_checkpoint(&scalar(2), &sealed).err(),
            Some(CryptoError::Decryption)
        );
    }

    #[test]
    fn an_altered_checkpoint_fails_closed() {
        let mut sealed = seal_checkpoint(&scalar(1), b"state").unwrap();
        sealed.ciphertext[0] ^= 0x01;
        assert_eq!(
            open_checkpoint(&scalar(1), &sealed).err(),
            Some(CryptoError::Decryption)
        );
    }

    #[test]
    fn the_label_separates_it_from_the_self_index_key() {
        // Same scalar, same construction — the label is the only thing keeping these two keys two.
        let sealed = seal_checkpoint(&scalar(1), b"state").unwrap();
        assert!(crate::self_index::open_self_index(&scalar(1), &sealed).is_err());
    }

    #[test]
    fn a_platform_with_no_randomness_refuses_rather_than_ending_the_process() {
        // ⚡ The nonce is the only draw here, and a checkpoint sealed under a nonce that was never
        // drawn would be a checkpoint sealed under twelve zero bytes — twice, under one key.
        wisy_crypto::random::fault::fail_after(0);
        let sealed = seal_checkpoint(&scalar(1), b"state");
        wisy_crypto::random::fault::restore();
        assert_eq!(sealed.err(), Some(CryptoError::RandomnessUnavailable));
    }
}
