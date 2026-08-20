//! The rotating code gate: drawing a code, and sealing it for the epoch it belongs to (D32.1j).
//!
//! ⚡⚡ **One code, one entry, as arithmetic a verifier applies.** *Was this code used somewhere else*
//! needs agreement about the set of redemptions and there is no such agreement to have. *Does this
//! code open the door the canonical epoch publishes* needs none at all — so every epoch of a code-gated
//! channel draws a fresh gate, and the code that opened height N verifies against nothing at N+1.
//!
//! **The three things that ride on a signed policy, and why each is where it is.**
//!
//! - the gate's Ed25519 **verify key**, so a capability can be checked against a signed statement;
//! - its signing **seed, sealed under the code** — published, and worth exactly the code's entropy,
//!   which is why this door is a drawn code and never a typed answer;
//! - the **code, sealed under this epoch's own root**, so every member of this epoch can read it and
//!   hand it to the next person.
//!
//! ⚡⚡ **The third is what takes the creator out of the loop, and it grants nobody anything new.** Any
//! member may already vouch somebody in; what the code adds is that they can do it while the channel's
//! founder is asleep. ⓘ Including the newcomer that just arrived — they are a member now, and a
//! membership that could not pass the door on is a membership with an asterisk nobody wrote down.
//!
//! ⚠⚠ **And it binds the code to its branch without a branch id.** Two rivals at one height draw two
//! roots, so the losing branch's code is sealed under a key the surviving members never hold: it does
//! not merely go unshown, it does not open. ⓘ Which is the property the branch id could not have
//! provided — these bytes sit inside the transcript a branch id is hashed over.

use crate::info::gate_code_info;
use crate::policy::SealedCode;
use wisy_crypto::aead::{self, KEY_LEN, NONCE_LEN};
use wisy_crypto::encoding::{b64, b64_decode};
use wisy_crypto::error::{CryptoError, Result};
use wisy_crypto::kdf::hkdf_sha256;
use wisy_crypto::random;
use zeroize::Zeroizing;

/// Crockford base32 without `I`, `L`, `O` and `U` — the alphabet a code is drawn from.
///
/// ⚠ The three letters people type for `0` and `1` are absent by construction, so a reader's client
/// may fold them in and can never merge two different codes by doing it.
const ALPHABET: &[u8] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// How many characters a drawn code carries: sixteen, which is eighty bits.
///
/// ⚠⚠ **The sealed seed is published and nothing can rate-limit a grind against it**, so this number
/// *is* the door. Shortening it is not a smaller inconvenience for the person typing.
pub const CODE_LEN: usize = 16;

/// Draw a fresh code: sixteen characters of the unambiguous alphabet, from the system CSPRNG.
///
/// ⚡ Drawn here rather than in each client for the reason every other invariant is: four clients
/// drawing their own is four alphabets, four lengths and four opinions about what eighty bits was for.
///
/// ⓘ Rejection-free because the alphabet is exactly 32 long — five bits per character, no modulo bias
/// to reason about and no retry loop whose exit a reviewer has to trust.
pub fn draw_code() -> Result<Zeroizing<String>> {
    let mut bytes = Zeroizing::new([0u8; CODE_LEN]);
    random::fill(bytes.as_mut())?;
    let mut code = String::with_capacity(CODE_LEN);
    for b in bytes.iter() {
        code.push(ALPHABET[(b & 0x1f) as usize] as char);
    }
    Ok(Zeroizing::new(code))
}

/// The AES-256-GCM key one epoch's code is sealed under, keyed on that epoch's root.
fn code_key(
    epoch_key: &[u8],
    epoch_key_commitment: &str,
    created_by: &str,
) -> Zeroizing<[u8; KEY_LEN]> {
    let derived = hkdf_sha256(
        epoch_key,
        &[],
        &gate_code_info(epoch_key_commitment, created_by),
        KEY_LEN,
    );
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    key.copy_from_slice(derived.as_slice());
    key
}

/// Seal an epoch's gate code for the members that epoch's root was wrapped for.
pub fn seal_gate_code(
    epoch_key: &[u8],
    epoch_key_commitment: &str,
    created_by: &str,
    code: &str,
) -> Result<SealedCode> {
    let key = code_key(epoch_key, epoch_key_commitment, created_by);
    let mut iv = [0u8; NONCE_LEN];
    random::fill(&mut iv)?;
    let ciphertext = aead::seal(&key, &iv, code.as_bytes(), &[]);
    Ok(SealedCode {
        iv: b64(&iv),
        ciphertext: b64(&ciphertext),
    })
}

/// Recover an epoch's gate code. Needs the epoch's root, which is exactly the membership test.
///
/// [`CryptoError::Decryption`] on a root from another branch or another height — the same answer as a
/// tampered envelope, which is what lets a client holding several roots try them and say nothing.
pub fn open_gate_code(
    epoch_key: &[u8],
    epoch_key_commitment: &str,
    created_by: &str,
    sealed: &SealedCode,
) -> Result<Zeroizing<String>> {
    let iv_bytes = b64_decode(&sealed.iv)?;
    let iv: [u8; NONCE_LEN] = iv_bytes
        .as_slice()
        .try_into()
        .map_err(|_| CryptoError::InvalidInput)?;
    let ciphertext = b64_decode(&sealed.ciphertext)?;
    let key = code_key(epoch_key, epoch_key_commitment, created_by);
    let plaintext = Zeroizing::new(aead::open(&key, &iv, &ciphertext, &[])?);
    let text = String::from_utf8(plaintext.to_vec()).map_err(|_| CryptoError::InvalidEncoding)?;
    Ok(Zeroizing::new(text))
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROOT: [u8; 32] = [7u8; 32];

    #[test]
    fn a_drawn_code_is_sixteen_characters_of_the_unambiguous_alphabet() {
        let code = draw_code().unwrap();
        assert_eq!(code.len(), CODE_LEN);
        assert!(code.bytes().all(|b| ALPHABET.contains(&b)));
        // ⚠ The security argument in one line: eighty bits against an offline grind nothing can
        // rate-limit. A change that shortened the code would fail here rather than in the field.
        assert_eq!(CODE_LEN * 5, 80);
    }

    #[test]
    fn every_draw_is_a_different_code() {
        let drawn: std::collections::BTreeSet<String> =
            (0..64).map(|_| draw_code().unwrap().to_string()).collect();
        assert_eq!(drawn.len(), 64);
    }

    #[test]
    fn seals_and_opens_under_the_epochs_own_root() {
        let sealed = seal_gate_code(&ROOT, "commit", "did:plc:minter", "ABCD1234").unwrap();
        assert_eq!(
            *open_gate_code(&ROOT, "commit", "did:plc:minter", &sealed).unwrap(),
            "ABCD1234"
        );
    }

    /// ⚠⚠ **The branch binding, asserted as decryption and not as a display rule.** A rival at the same
    /// height drew a different root, so its members cannot open this envelope at all — which is what
    /// makes *the losing fork's code is not valid* a fact about the bytes rather than about the UI.
    #[test]
    fn a_rival_branchs_root_does_not_open_it() {
        let sealed = seal_gate_code(&ROOT, "commit", "did:plc:minter", "ABCD1234").unwrap();
        assert_eq!(
            open_gate_code(&[9u8; 32], "commit", "did:plc:minter", &sealed).err(),
            Some(CryptoError::Decryption)
        );
    }

    #[test]
    fn the_commitment_and_the_minter_are_both_bound() {
        let sealed = seal_gate_code(&ROOT, "commit", "did:plc:minter", "ABCD1234").unwrap();
        assert_eq!(
            open_gate_code(&ROOT, "another-commit", "did:plc:minter", &sealed).err(),
            Some(CryptoError::Decryption)
        );
        assert_eq!(
            open_gate_code(&ROOT, "commit", "did:plc:someone-else", &sealed).err(),
            Some(CryptoError::Decryption)
        );
    }

    #[test]
    fn the_nonce_is_fresh_every_time() {
        let a = seal_gate_code(&ROOT, "commit", "did:plc:minter", "SAME").unwrap();
        let b = seal_gate_code(&ROOT, "commit", "did:plc:minter", "SAME").unwrap();
        assert_ne!(a.iv, b.iv);
        assert_ne!(a.ciphertext, b.ciphertext);
    }
}
