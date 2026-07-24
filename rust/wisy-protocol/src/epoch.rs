//! Epoch key lifecycle: generation, per-recipient wrap, and unwrap.
//!
//! Each membership change starts a fresh AES-256-GCM epoch key. The provisioner generates one
//! ephemeral ECDH keypair for the epoch (its private half is discarded) and wraps the epoch key once
//! per member: a hybrid ECDH + ML-KEM shared secret is run through a domain-bound HKDF to an
//! AES-256-GCM wrapping key, which encrypts the raw epoch key. Only the addressed member — holding
//! the matching ECDH private key and (for the hybrid path) the ML-KEM secret — can unwrap it.
//!
//! Ported from `createEpochBundle` / `decryptAndStoreEpochKey` in the reference client. This module
//! covers the wrap/unwrap cryptography; the signed-bundle envelope (member-set snapshot, wrapped-keys
//! digest, Ed25519 signature, canonical JSON) lives in `wire`.

use crate::identity::Identity;
use crate::info::{epoch_wrap_info_v3, EpochWrapCtx};
use crate::wrap::hybrid_wrapping_key;
use wisy_crypto::aead::{self, NONCE_LEN};
use wisy_crypto::ecdh::EcdhKeyPair;
use wisy_crypto::error::{CryptoError, Result};
use wisy_crypto::mlkem;
use zeroize::Zeroizing;

/// Length of an epoch key.
pub const EPOCH_KEY_LEN: usize = 32;

/// Generate a fresh random AES-256 epoch key.
pub fn generate_epoch_key() -> Zeroizing<[u8; EPOCH_KEY_LEN]> {
    let mut key = Zeroizing::new([0u8; EPOCH_KEY_LEN]);
    getrandom::fill(key.as_mut_slice()).expect("OS randomness is available");
    key
}

/// The context that binds a wrap to its channel, epoch, recipient, and provisioner (v3 scheme).
pub struct WrapContext<'a> {
    /// Channel identifier.
    pub channel_id: &'a str,
    /// Epoch identifier.
    pub epoch_id: &'a str,
    /// Monotonic epoch number.
    pub epoch_number: u64,
    /// DID of the recipient this wrap is addressed to.
    pub member_did: &'a str,
    /// DID of the provisioner producing the wrap.
    pub created_by: &'a str,
}

/// One recipient's wrapped epoch key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WrappedEpochKey {
    /// Raw uncompressed SEC1 ephemeral ECDH public point (65 bytes).
    pub ephemeral_public: [u8; 65],
    /// AES-GCM nonce.
    pub iv: [u8; NONCE_LEN],
    /// AES-GCM `ciphertext || tag` of the raw epoch key (48 bytes).
    pub encrypted_key: Vec<u8>,
    /// ML-KEM ciphertext, present when the recipient has a published ML-KEM key (hybrid path).
    pub kem_ciphertext: Option<Vec<u8>>,
}

fn wrap_info(ctx: &WrapContext, hybrid: bool) -> Vec<u8> {
    epoch_wrap_info_v3(&EpochWrapCtx {
        channel_id: ctx.channel_id,
        epoch_id: ctx.epoch_id,
        epoch_number: ctx.epoch_number,
        member_did: ctx.member_did,
        created_by: ctx.created_by,
        hybrid,
    })
}

/// Wrap `epoch_key` for one member. A fresh ephemeral ECDH keypair is used; if the member has a
/// published ML-KEM key the wrap is hybrid (ECDH + ML-KEM), otherwise ECDH-only.
pub fn wrap_epoch_key(
    epoch_key: &[u8; EPOCH_KEY_LEN],
    member_ecdh_public: &[u8],
    member_mlkem_public: Option<&[u8]>,
    ctx: &WrapContext,
) -> Result<WrappedEpochKey> {
    let ephemeral = EcdhKeyPair::generate();
    let ecdh_shared = ephemeral.diffie_hellman(member_ecdh_public)?;

    let (kem_ciphertext, kem_shared) = match member_mlkem_public {
        Some(pk) => {
            let (ct, ss) = mlkem::encapsulate(pk)?;
            (Some(ct), Some(ss))
        }
        None => (None, None),
    };

    let hybrid = kem_shared.is_some();
    let info = wrap_info(ctx, hybrid);
    let kem_ref = kem_shared.as_ref().map(|z| z.as_slice());
    let wrapping_key = hybrid_wrapping_key(ecdh_shared.as_slice(), kem_ref, &info);

    let mut iv = [0u8; NONCE_LEN];
    getrandom::fill(&mut iv).expect("OS randomness is available");
    let encrypted_key = aead::seal(&wrapping_key, &iv, epoch_key, &[]);

    Ok(WrappedEpochKey {
        ephemeral_public: ephemeral.public_raw(),
        iv,
        encrypted_key,
        kem_ciphertext,
    })
}

/// Unwrap an epoch key addressed to `me`. `ctx.member_did` must be `me`'s DID (it is bound into the
/// HKDF context), and `ctx` must otherwise match what the provisioner used. Returns the epoch key, or
/// [`CryptoError::Decryption`] if any of the bound context, keys, or ciphertext don't match.
pub fn unwrap_epoch_key(
    me: &Identity,
    wrapped: &WrappedEpochKey,
    ctx: &WrapContext,
) -> Result<Zeroizing<[u8; EPOCH_KEY_LEN]>> {
    let ecdh_shared = me.ecdh().diffie_hellman(&wrapped.ephemeral_public)?;

    let kem_shared = match &wrapped.kem_ciphertext {
        Some(ct) => Some(me.mlkem().decapsulate(ct)?),
        None => None,
    };

    let hybrid = kem_shared.is_some();
    let info = wrap_info(ctx, hybrid);
    let kem_ref = kem_shared.as_ref().map(|z| z.as_slice());
    let wrapping_key = hybrid_wrapping_key(ecdh_shared.as_slice(), kem_ref, &info);

    let raw = aead::open(&wrapping_key, &wrapped.iv, &wrapped.encrypted_key, &[])?;
    if raw.len() != EPOCH_KEY_LEN {
        return Err(CryptoError::InvalidInput);
    }
    let mut out = Zeroizing::new([0u8; EPOCH_KEY_LEN]);
    out.copy_from_slice(&raw);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn identity(seed: u8) -> Identity {
        let mut scalar = [0u8; 32];
        for (i, b) in scalar.iter_mut().enumerate() {
            *b = (i as u8).wrapping_add(seed);
        }
        Identity::from_scalar_with_pq_root(&scalar, &[seed; 16]).unwrap()
    }

    fn ctx<'a>(member_did: &'a str) -> WrapContext<'a> {
        WrapContext {
            channel_id: "chan",
            epoch_id: "ep1",
            epoch_number: 1,
            member_did,
            created_by: "did:plc:alice",
        }
    }

    #[test]
    fn hybrid_wrap_unwrap_roundtrip() {
        let bob = identity(1);
        let key = generate_epoch_key();
        let ctx = ctx("did:plc:bob");
        let wrapped = wrap_epoch_key(
            &key,
            &bob.ecdh_public_raw(),
            Some(&bob.mlkem_public()),
            &ctx,
        )
        .unwrap();
        assert!(wrapped.kem_ciphertext.is_some());
        assert_eq!(wrapped.encrypted_key.len(), EPOCH_KEY_LEN + 16);
        let recovered = unwrap_epoch_key(&bob, &wrapped, &ctx).unwrap();
        assert_eq!(*recovered, *key);
    }

    #[test]
    fn ecdh_only_wrap_unwrap_roundtrip() {
        let bob = identity(2);
        let key = generate_epoch_key();
        let ctx = ctx("did:plc:bob");
        let wrapped = wrap_epoch_key(&key, &bob.ecdh_public_raw(), None, &ctx).unwrap();
        assert!(wrapped.kem_ciphertext.is_none());
        let recovered = unwrap_epoch_key(&bob, &wrapped, &ctx).unwrap();
        assert_eq!(*recovered, *key);
    }

    #[test]
    fn wrong_recipient_cannot_unwrap() {
        let bob = identity(3);
        let carol = identity(4);
        let key = generate_epoch_key();
        let ctx = ctx("did:plc:bob");
        let wrapped = wrap_epoch_key(&key, &bob.ecdh_public_raw(), None, &ctx).unwrap();
        // Carol's ECDH key yields a different shared secret -> AES-GCM auth failure.
        assert_eq!(
            unwrap_epoch_key(&carol, &wrapped, &ctx).err(),
            Some(CryptoError::Decryption)
        );
    }

    #[test]
    fn context_binding_is_enforced() {
        let bob = identity(5);
        let key = generate_epoch_key();
        let wrapped =
            wrap_epoch_key(&key, &bob.ecdh_public_raw(), None, &ctx("did:plc:bob")).unwrap();
        // Same keys, but a different bound member_did -> different HKDF info -> auth failure.
        let mut wrong = ctx("did:plc:bob");
        wrong.member_did = "did:plc:mallory";
        assert_eq!(
            unwrap_epoch_key(&bob, &wrapped, &wrong).err(),
            Some(CryptoError::Decryption)
        );
    }
}
