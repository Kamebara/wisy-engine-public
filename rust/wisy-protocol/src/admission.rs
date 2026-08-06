//! Join-policy admission gates.
//!
//! Two ways to admit a joiner to the current epoch without an interactive provisioner:
//!
//! - **epoch-code** — the raw epoch key is passphrase-wrapped under a one-time code. The joiner types
//!   the code and recovers the key. Low-entropy secret on a world-readable record, so the wrap uses
//!   PBKDF2 at [`PASSPHRASE_KDF_ITERATIONS`] to make offline guessing costly.
//! - **question-gate** — the channel has a stable ECDH "pseudo-member". Its private key is
//!   passphrase-wrapped under the human answer (once, on the channel record); every epoch is
//!   ECDH-wrapped for its public key at provision time (no answer needed then), so rotation keeps the
//!   gate live and the answer persists. The joiner recovers the gate private key with the answer,
//!   then ECDH-unwraps the active epoch key.
//!
//! Ported from `wrapBytesWithPassphrase` / `buildEpochCodeGate` / `admitWithEpochCode` /
//! `wrapEpochForGate` / `unwrapEpochWithGate` in the reference client. A wrong code/answer fails
//! closed (AES-GCM authentication failure), never partial access; the secret is never stored.
//!
//! **Cross-client note.** The gate private key is wrapped here as its raw 32-byte scalar (the v4
//! canonical form). The current reference client wraps a JWK-JSON serialization instead; reconciling
//! the two is part of the `wire` / KAT step, and both sides must agree before a web-created gate can
//! be redeemed by this engine.

use crate::channel::ChannelIdentity;
use crate::info::gate_wrap_info;
use crate::wrap::hybrid_wrapping_key;
use wisy_crypto::aead::{self, NONCE_LEN};
use wisy_crypto::ecdh::EcdhKeyPair;
use wisy_crypto::encoding::{b64, b64_decode};
use wisy_crypto::error::{CryptoError, Result};
use wisy_crypto::kdf::pbkdf2_passphrase_sha256;
use wisy_crypto::random;
use zeroize::Zeroizing;

/// PBKDF2 iteration count for passphrase gates (OWASP 2023 floor for a world-readable envelope).
pub const PASSPHRASE_KDF_ITERATIONS: u32 = 600_000;

/// Length of an epoch key.
pub const EPOCH_KEY_LEN: usize = 32;

const SALT_LEN: usize = 16;

/// A passphrase-wrapped payload (all Base64), safe to store on a public record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PassphraseEnvelope {
    /// Base64 PBKDF2 salt (16 bytes).
    pub salt: String,
    /// Base64 AES-GCM nonce (12 bytes).
    pub iv: String,
    /// Base64 AES-GCM `ciphertext || tag`.
    pub ciphertext: String,
}

/// Wrap arbitrary bytes under a passphrase (fresh salt + nonce; PBKDF2 then AES-256-GCM).
pub fn wrap_with_passphrase(raw: &[u8], passphrase: &str) -> Result<PassphraseEnvelope> {
    let mut salt = [0u8; SALT_LEN];
    let mut iv = [0u8; NONCE_LEN];
    random::fill(&mut salt)?;
    random::fill(&mut iv)?;

    let key = pbkdf2_passphrase_sha256(passphrase, &salt, PASSPHRASE_KDF_ITERATIONS);
    let ciphertext = aead::seal(&key, &iv, raw, &[]);

    Ok(PassphraseEnvelope {
        salt: b64(&salt),
        iv: b64(&iv),
        ciphertext: b64(&ciphertext),
    })
}

/// Unwrap a passphrase envelope. [`CryptoError::Decryption`] on a wrong passphrase (fail-closed);
/// [`CryptoError::InvalidEncoding`] / [`CryptoError::InvalidInput`] on a malformed envelope.
pub fn unwrap_with_passphrase(
    env: &PassphraseEnvelope,
    passphrase: &str,
) -> Result<Zeroizing<Vec<u8>>> {
    let salt = b64_decode(&env.salt)?;
    let iv_bytes = b64_decode(&env.iv)?;
    let iv: [u8; NONCE_LEN] = iv_bytes
        .as_slice()
        .try_into()
        .map_err(|_| CryptoError::InvalidInput)?;
    let ciphertext = b64_decode(&env.ciphertext)?;

    let key = pbkdf2_passphrase_sha256(passphrase, &salt, PASSPHRASE_KDF_ITERATIONS);
    let plaintext = aead::open(&key, &iv, &ciphertext, &[])?;
    Ok(Zeroizing::new(plaintext))
}

// --- epoch-code gate --------------------------------------------------------

/// Provisioner side: wrap the current epoch key under a one-time code.
pub fn build_epoch_code_gate(
    epoch_key: &[u8; EPOCH_KEY_LEN],
    code: &str,
) -> Result<PassphraseEnvelope> {
    wrap_with_passphrase(epoch_key, code)
}

/// Joiner side: recover the epoch key from an epoch-code gate. Errors on a wrong code.
pub fn redeem_epoch_code_gate(
    env: &PassphraseEnvelope,
    code: &str,
) -> Result<Zeroizing<[u8; EPOCH_KEY_LEN]>> {
    let raw = unwrap_with_passphrase(env, code)?;
    into_epoch_key(&raw)
}

// --- question-gate ----------------------------------------------------------

/// The ECDH-wrapped epoch key for a channel's gate pseudo-member (rides the epoch upload).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GateEnvelope {
    /// Raw uncompressed SEC1 ephemeral ECDH public point (65 bytes).
    pub ephemeral_public: [u8; 65],
    /// AES-GCM nonce.
    pub iv: [u8; NONCE_LEN],
    /// AES-GCM `ciphertext || tag` of the raw epoch key.
    pub ciphertext: Vec<u8>,
}

/// Mint a fresh gate keypair (the channel's stable ECDH pseudo-member).
pub fn generate_gate_keypair() -> Result<EcdhKeyPair> {
    EcdhKeyPair::generate()
}

/// Store a gate's private key under the answer (v4 canonical form: the raw 32-byte scalar).
pub fn wrap_gate_private(gate: &EcdhKeyPair, answer: &str) -> Result<PassphraseEnvelope> {
    wrap_with_passphrase(gate.scalar_bytes().as_slice(), answer)
}

/// Recover a gate's private key from its wrapped form using the answer. Errors on a wrong answer.
pub fn recover_gate_private(wrapped: &PassphraseEnvelope, answer: &str) -> Result<EcdhKeyPair> {
    let raw = unwrap_with_passphrase(wrapped, answer)?;
    let scalar: [u8; 32] = raw
        .as_slice()
        .try_into()
        .map_err(|_| CryptoError::InvalidInput)?;
    EcdhKeyPair::from_scalar(&scalar)
}

/// Provisioner side: ECDH-wrap the current epoch key for a gate public key. Needs no answer.
pub fn wrap_epoch_for_gate(
    epoch_key: &[u8; EPOCH_KEY_LEN],
    gate_public: &[u8],
    channel: &ChannelIdentity,
    epoch_id: &str,
) -> Result<GateEnvelope> {
    let ephemeral = EcdhKeyPair::generate()?;
    let ecdh_shared = ephemeral.diffie_hellman(gate_public)?;
    let info = gate_wrap_info(channel, epoch_id);
    let wrapping_key = hybrid_wrapping_key(ecdh_shared.as_slice(), None, &info);

    let mut iv = [0u8; NONCE_LEN];
    random::fill(&mut iv)?;
    let ciphertext = aead::seal(&wrapping_key, &iv, epoch_key, &[]);

    Ok(GateEnvelope {
        ephemeral_public: ephemeral.public_raw(),
        iv,
        ciphertext,
    })
}

/// Joiner side: ECDH-unwrap the epoch key from a gate envelope using the recovered gate private key.
/// Errors on a mismatched channel/epoch context or a wrong gate key (fail-closed).
pub fn unwrap_epoch_with_gate(
    env: &GateEnvelope,
    gate: &EcdhKeyPair,
    channel: &ChannelIdentity,
    epoch_id: &str,
) -> Result<Zeroizing<[u8; EPOCH_KEY_LEN]>> {
    let ecdh_shared = gate.diffie_hellman(&env.ephemeral_public)?;
    let info = gate_wrap_info(channel, epoch_id);
    let wrapping_key = hybrid_wrapping_key(ecdh_shared.as_slice(), None, &info);
    let raw = aead::open(&wrapping_key, &env.iv, &env.ciphertext, &[])?;
    into_epoch_key(&raw)
}

fn into_epoch_key(raw: &[u8]) -> Result<Zeroizing<[u8; EPOCH_KEY_LEN]>> {
    let arr: [u8; EPOCH_KEY_LEN] = raw.try_into().map_err(|_| CryptoError::InvalidInput)?;
    Ok(Zeroizing::new(arr))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn passphrase_wrap_roundtrip_and_wrong_passphrase() {
        let env = wrap_with_passphrase(b"secret bytes", "correct horse").unwrap();
        assert_eq!(
            unwrap_with_passphrase(&env, "correct horse")
                .unwrap()
                .as_slice(),
            b"secret bytes"
        );
        assert_eq!(
            unwrap_with_passphrase(&env, "wrong").err(),
            Some(CryptoError::Decryption)
        );
    }

    #[test]
    fn epoch_code_gate_roundtrip_and_wrong_code() {
        let key = [0x42u8; EPOCH_KEY_LEN];
        let gate = build_epoch_code_gate(&key, "J4K7-Q2ZP").unwrap();
        assert_eq!(*redeem_epoch_code_gate(&gate, "J4K7-Q2ZP").unwrap(), key);
        assert_eq!(
            redeem_epoch_code_gate(&gate, "WRONG").err(),
            Some(CryptoError::Decryption)
        );
    }

    #[test]
    fn question_gate_ecdh_roundtrip_and_context_binding() {
        let mine = ChannelIdentity::new("did:plc:alice", "chan");
        let gate = generate_gate_keypair().unwrap();
        let key = [0x7u8; EPOCH_KEY_LEN];
        let env = wrap_epoch_for_gate(&key, &gate.public_raw(), &mine, "ep1").unwrap();
        assert_eq!(
            *unwrap_epoch_with_gate(&env, &gate, &mine, "ep1").unwrap(),
            key
        );
        // A different channel/epoch changes the HKDF info -> auth failure.
        assert_eq!(
            unwrap_epoch_with_gate(&env, &gate, &mine, "ep2").err(),
            Some(CryptoError::Decryption)
        );
        // ⚡ Including a channel that differs only in who founded it (D10) — the same rkey in another
        // repository is another channel, and the wrap says so.
        let hers = ChannelIdentity::new("did:plc:mallory", "chan");
        assert_eq!(
            unwrap_epoch_with_gate(&env, &gate, &hers, "ep1").err(),
            Some(CryptoError::Decryption)
        );
    }

    #[test]
    fn full_question_gate_flow() {
        // Setup: mint the gate, store its private key under the answer.
        let gate = generate_gate_keypair().unwrap();
        let wrapped_priv = wrap_gate_private(&gate, "favorite color?blue").unwrap();

        // Provision: wrap the epoch key for the gate public key (no answer needed).
        let mine = ChannelIdentity::new("did:plc:alice", "chan");
        let key = [0x9u8; EPOCH_KEY_LEN];
        let env = wrap_epoch_for_gate(&key, &gate.public_raw(), &mine, "ep1").unwrap();

        // Join: recover the gate private key with the answer, then unwrap the epoch key.
        let recovered = recover_gate_private(&wrapped_priv, "favorite color?blue").unwrap();
        assert_eq!(
            *unwrap_epoch_with_gate(&env, &recovered, &mine, "ep1").unwrap(),
            key
        );
        // A wrong answer never recovers the gate private key.
        assert_eq!(
            recover_gate_private(&wrapped_priv, "red").err(),
            Some(CryptoError::Decryption)
        );
    }
}
