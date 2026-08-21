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

use crate::info::{acceptance_checkpoint_info, space_authority_checkpoint_info};
use crate::sealing::SealedField;
use wisy_crypto::aead::{self, KEY_LEN, NONCE_LEN};
use wisy_crypto::error::Result;
use wisy_crypto::kdf::hkdf_sha256;
use wisy_crypto::random;
use zeroize::{Zeroize, Zeroizing};

/// A buffer for bytes that must not be left behind in freed memory.
///
/// ⚡⚡ **`Zeroizing<Vec<u8>>` wipes the allocation it is holding, and says nothing about the ones it
/// grew out of.** A `Vec` that runs out of capacity allocates a larger block, **copies the old bytes
/// into it**, and frees the old block untouched — so serializing a checkpoint into a growing
/// `Zeroizing<Vec<u8>>` left a copy of every prefix of the payload, chain keys and all, in released
/// memory. The wrapper was doing exactly what it promises; the promise was about one allocation and
/// the payload had lived in several.
///
/// ⇒ the growth is **ours**: a fresh buffer, an explicit copy, and the abandoned one wiped before it
/// is released. `Vec` is never given the chance to reallocate, because a reallocation is the one move
/// whose old block nothing can reach afterwards.
///
/// ⓘ Dropping the wrapper zeroizes what it still holds, which stays true and is now the second line
/// rather than the only one.
pub struct SecretBuffer {
    bytes: Zeroizing<Vec<u8>>,
    /// Every abandoned allocation as it looked **after** being wiped. ⓘ Test-only: *the bytes were
    /// zero before the block was released* is the whole property, and it cannot be read from a block
    /// that has already been freed.
    #[cfg(test)]
    abandoned: Vec<Vec<u8>>,
    /// How many times this buffer has moved to a larger allocation.
    #[cfg(test)]
    grows: usize,
}

impl SecretBuffer {
    /// A buffer that starts with `prefix` — the checkpoint's format number, which is not secret and is
    /// written first so that it can be read without parsing anything after it.
    pub fn with_prefix(prefix: &[u8]) -> Self {
        let mut bytes = Zeroizing::new(Vec::with_capacity(INITIAL_CAPACITY.max(prefix.len())));
        bytes.extend_from_slice(prefix);
        Self {
            bytes,
            #[cfg(test)]
            abandoned: Vec::new(),
            #[cfg(test)]
            grows: 0,
        }
    }

    /// The bytes written so far.
    pub fn as_slice(&self) -> &[u8] {
        &self.bytes
    }

    /// Make room for `extra` more bytes without letting `Vec` do it.
    fn reserve(&mut self, extra: usize) {
        let needed = self.bytes.len() + extra;
        if needed <= self.bytes.capacity() {
            return;
        }
        let mut next = Zeroizing::new(Vec::with_capacity(needed.next_power_of_two()));
        next.extend_from_slice(&self.bytes);
        let mut old = core::mem::replace(&mut self.bytes, next);
        // ⚠ The slice and not the `Vec`: zeroizing a `Vec` also sets its length to zero, and the
        // length is what says how much of it was ever written.
        old.as_mut_slice().zeroize();
        #[cfg(test)]
        {
            self.abandoned.push(old.to_vec());
            self.grows += 1;
        }
    }

    #[cfg(test)]
    fn abandoned(&self) -> &[Vec<u8>] {
        &self.abandoned
    }

    #[cfg(test)]
    fn grows(&self) -> usize {
        self.grows
    }
}

/// Enough for an ordinary channel's checkpoint without a single move. ⓘ A performance number, not a
/// bound: the buffer grows correctly past it, and the growth is what the wiping rule is about.
const INITIAL_CAPACITY: usize = 8 * 1024;

impl std::io::Write for SecretBuffer {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        self.reserve(data.len());
        self.bytes.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// AES-256-GCM key for a channel checkpoint, derived from the ECDH private scalar alone.
fn key_for(scalar: &[u8; 32], info: &[u8]) -> Zeroizing<[u8; KEY_LEN]> {
    let derived = hkdf_sha256(scalar, &[], info, KEY_LEN);
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    key.copy_from_slice(derived.as_slice());
    key
}

fn checkpoint_key(scalar: &[u8; 32]) -> Zeroizing<[u8; KEY_LEN]> {
    key_for(scalar, &acceptance_checkpoint_info())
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

/// Seal what a reader has **proved** about a Space's founding authority, so a later read cannot
/// un-prove it.
///
/// ⚡⚡ **A floor, and never a grant.** What goes in here is which key held the Space, up to which
/// display revision and at which policy link — all of it re-derivable from signed records, none of it
/// authority in its own right. ⇒ a reader that discards this is a fresh reader, which is always in its
/// power and costs it only the monotonicity; a reader that keeps it cannot be walked backwards onto a
/// key the account has retired by a repository that simply stops serving the transition.
///
/// ⚠ Sealed for the same reason [`seal_checkpoint`] is, and it matters more here: a floor a host could
/// **write** would be a host choosing which revisions a retired key gets to have signed. Nothing in it
/// is secret; the seal is about authorship, not confidentiality.
pub fn seal_space_authority(scalar: &[u8; 32], payload: &[u8]) -> Result<SealedField> {
    let key = key_for(scalar, &space_authority_checkpoint_info());
    let mut iv = [0u8; NONCE_LEN];
    random::fill(&mut iv)?;
    let ciphertext = aead::seal(&key, &iv, payload, &[]);
    Ok(SealedField { iv, ciphertext })
}

/// Recover a sealed Space authority floor. Fails closed on another identity's and on any altered byte.
pub fn open_space_authority(scalar: &[u8; 32], field: &SealedField) -> Result<Vec<u8>> {
    let key = key_for(scalar, &space_authority_checkpoint_info());
    aead::open(&key, &field.iv, &field.ciphertext, &[])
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
    fn an_authority_floor_and_an_acceptance_state_never_open_as_each_other() {
        // ⛔⛔ Two states of one identity, sealed under one scalar, and only the label keeps them
        // apart. A channel's acceptance state read as an authority floor would raise a floor nobody
        // established — which is the one thing this artefact must never be able to do.
        let floor = seal_space_authority(&scalar(1), b"floor").unwrap();
        assert_eq!(
            open_checkpoint(&scalar(1), &floor).err(),
            Some(CryptoError::Decryption)
        );
        let state = seal_checkpoint(&scalar(1), b"state").unwrap();
        assert_eq!(
            open_space_authority(&scalar(1), &state).err(),
            Some(CryptoError::Decryption)
        );

        assert_eq!(
            open_space_authority(&scalar(1), &floor).unwrap().as_slice(),
            b"floor"
        );
        assert_eq!(
            open_space_authority(&scalar(2), &floor).err(),
            Some(CryptoError::Decryption)
        );
    }

    #[test]
    fn a_growing_secret_buffer_wipes_every_allocation_it_leaves_behind() {
        // ⚠⚠ The fault this type exists for: a payload larger than one allocation used to leave a
        // copy of each prefix — chain keys included — in freed memory, on every export.
        use std::io::Write;
        let mut buf = SecretBuffer::with_prefix(&7u32.to_le_bytes());
        for _ in 0..512 {
            buf.write_all(&[0xAB; 64]).unwrap();
        }
        assert!(buf.grows() > 0, "the buffer outgrew its first allocation");
        for old in buf.abandoned() {
            assert!(!old.is_empty(), "an abandoned allocation had bytes in it");
            assert!(
                old.iter().all(|b| *b == 0),
                "an abandoned allocation was released unwiped"
            );
        }
        // ⓘ And it is still the buffer it was: the prefix is readable without parsing, and every
        // byte written is there.
        assert_eq!(&buf.as_slice()[..4], &7u32.to_le_bytes());
        assert_eq!(buf.as_slice().len(), 4 + 512 * 64);
        assert!(buf.as_slice()[4..].iter().all(|b| *b == 0xAB));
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
