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

use crate::device::DeviceKeyPair;
use crate::identity::Identity;
use crate::info::{
    epoch_key_commit_info, epoch_wrap_info_v3, epoch_wrap_info_v5, EpochKeyCommitCtx, EpochWrapCtx,
    EpochWrapCtxV5,
};
use crate::wrap::hybrid_wrapping_key;
use wisy_crypto::aead::{self, NONCE_LEN};
use wisy_crypto::ecdh::EcdhKeyPair;
use wisy_crypto::error::{CryptoError, Result};
use wisy_crypto::kdf::hkdf_sha256;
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
    ///
    /// ⓘ Longer in the one place this type is reused for something other than a bare key: an archive
    /// entry ([`crate::archive`]) seals the root **together with the name of the epoch it is**, so the
    /// hybrid wrap shape is written once and every binding encodes it once.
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

// --- protocol 5: the recipient is a device key ------------------------------

/// The context that binds a wrap to its bundle, its epoch, its **device key**, and its minter.
pub struct DeviceWrapContext<'a> {
    /// Opaque record rkey of the signed bundle this wrap belongs to.
    pub bundle_rkey: &'a str,
    /// Monotonic epoch number.
    pub epoch_number: u64,
    /// The addressed device key id.
    pub key_id: &'a str,
    /// DID of the provisioner producing the wrap.
    pub created_by: &'a str,
}

fn device_wrap_info(ctx: &DeviceWrapContext) -> Vec<u8> {
    epoch_wrap_info_v5(&EpochWrapCtxV5 {
        bundle_rkey: ctx.bundle_rkey,
        epoch_number: ctx.epoch_number,
        key_id: ctx.key_id,
        created_by: ctx.created_by,
    })
}

/// Wrap `epoch_key` for one device key. Always hybrid: a device key has both halves by construction.
///
/// ⚡ No `Option` on the ML-KEM public key, and that is the point. The optional post-quantum half was a
/// property of the old recipient — an identity that might predate ML-KEM — never of the wrap. A device
/// key package carries both keys and [`crate::device::verify_device_set`] parses both before it is
/// admissible, so there is no state in which half of one is available.
pub fn wrap_epoch_key_for_device(
    epoch_key: &[u8; EPOCH_KEY_LEN],
    device_ecdh_public: &[u8],
    device_mlkem_public: &[u8],
    ctx: &DeviceWrapContext,
) -> Result<WrappedEpochKey> {
    let ephemeral = EcdhKeyPair::generate();
    let ecdh_shared = ephemeral.diffie_hellman(device_ecdh_public)?;
    let (kem_ciphertext, kem_shared) = mlkem::encapsulate(device_mlkem_public)?;

    let info = device_wrap_info(ctx);
    let wrapping_key =
        hybrid_wrapping_key(ecdh_shared.as_slice(), Some(kem_shared.as_slice()), &info);

    let mut iv = [0u8; NONCE_LEN];
    getrandom::fill(&mut iv).expect("OS randomness is available");
    let encrypted_key = aead::seal(&wrapping_key, &iv, epoch_key, &[]);

    Ok(WrappedEpochKey {
        ephemeral_public: ephemeral.public_raw(),
        iv,
        encrypted_key,
        kem_ciphertext: Some(kem_ciphertext),
    })
}

/// Unwrap an epoch key addressed to one of this device's keys.
///
/// ⚠⚠ **A missing ML-KEM ciphertext is refused, not tolerated.** In v3 its absence meant *"this
/// recipient published no post-quantum key"*; addressed to a device key it can only mean somebody
/// stripped it, and accepting the wrap anyway would make the hybrid a suggestion. [`ctx.key_id`] must
/// be the key `me` actually is — it is bound into the HKDF context, so a wrap for another device of the
/// same person fails to open rather than opening under the wrong name.
pub fn unwrap_epoch_key_for_device(
    me: &DeviceKeyPair,
    wrapped: &WrappedEpochKey,
    ctx: &DeviceWrapContext,
) -> Result<Zeroizing<[u8; EPOCH_KEY_LEN]>> {
    let Some(kem_ciphertext) = wrapped.kem_ciphertext.as_deref() else {
        return Err(CryptoError::InvalidInput);
    };
    let ecdh_shared = me.agree(&wrapped.ephemeral_public)?;
    let kem_shared = me.decapsulate(kem_ciphertext)?;

    let info = device_wrap_info(ctx);
    let wrapping_key =
        hybrid_wrapping_key(ecdh_shared.as_slice(), Some(kem_shared.as_slice()), &info);

    let raw = aead::open(&wrapping_key, &wrapped.iv, &wrapped.encrypted_key, &[])?;
    if raw.len() != EPOCH_KEY_LEN {
        return Err(CryptoError::InvalidInput);
    }
    let mut out = Zeroizing::new([0u8; EPOCH_KEY_LEN]);
    out.copy_from_slice(&raw);
    Ok(out)
}

/// The epoch's public commitment to its own root key (manifest item 11, D44).
///
/// ⚡⚡ **This is what makes a re-share checkable, and it cannot be added after the break.** Without it
/// the only test available to a recipient is *"do messages exist under this tag"* — vacuous for an
/// epoch nobody wrote in, and a re-sharer who hands over the wrong root would be discovered by nobody.
/// With it the security of D44 is one line: **the delivered root must open the epoch it claims to
/// be.** ⇒ the recipient trusts the sender for nothing.
///
/// ⓘ It also makes the ordinary unwrap self-checking, at no cost: a key that decrypts and then does
/// not commit is a key for a different epoch.
///
/// See [`epoch_key_commit_info`] for what is bound and what is refused outright.
pub fn epoch_key_commitment(
    root: &[u8; EPOCH_KEY_LEN],
    ctx: &EpochKeyCommitCtx,
) -> Result<[u8; 32]> {
    let info = epoch_key_commit_info(ctx)?;
    let out = hkdf_sha256(root, &[], &info, 32);
    let mut commitment = [0u8; 32];
    commitment.copy_from_slice(&out);
    Ok(commitment)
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

    fn device_ctx<'a>(key_id: &'a str) -> DeviceWrapContext<'a> {
        DeviceWrapContext {
            bundle_rkey: "3kabcdefghij",
            epoch_number: 4,
            key_id,
            created_by: "did:plc:alice",
        }
    }

    fn wrap_to(device: &DeviceKeyPair, key: &[u8; EPOCH_KEY_LEN], key_id: &str) -> WrappedEpochKey {
        wrap_epoch_key_for_device(
            key,
            &device.ecdh_public(),
            &device.mlkem_public(),
            &device_ctx(key_id),
        )
        .unwrap()
    }

    #[test]
    fn a_device_wrap_roundtrips_and_is_always_hybrid() {
        let device = DeviceKeyPair::from_seed(&[11u8; 32]);
        let key = generate_epoch_key();
        let wrapped = wrap_to(&device, &key, "bobs-phone-key");
        assert!(wrapped.kem_ciphertext.is_some());
        let recovered =
            unwrap_epoch_key_for_device(&device, &wrapped, &device_ctx("bobs-phone-key")).unwrap();
        assert_eq!(*recovered, *key);
    }

    #[test]
    fn one_device_of_a_person_cannot_open_another_devices_wrap() {
        // ⚡ The property that makes per-key coverage mean anything: two devices of one person are two
        // recipients, and a wrap for the phone is not a wrap for the laptop.
        let phone = DeviceKeyPair::from_seed(&[12u8; 32]);
        let laptop = DeviceKeyPair::from_seed(&[13u8; 32]);
        let key = generate_epoch_key();
        let for_phone = wrap_to(&phone, &key, "phone-key");
        assert_eq!(
            unwrap_epoch_key_for_device(&laptop, &for_phone, &device_ctx("phone-key")).err(),
            Some(CryptoError::Decryption)
        );
    }

    #[test]
    fn the_key_id_is_bound_so_a_wrap_cannot_be_relabelled() {
        let device = DeviceKeyPair::from_seed(&[14u8; 32]);
        let key = generate_epoch_key();
        let wrapped = wrap_to(&device, &key, "phone-key");
        // Same device, same bytes, a different claimed key id -> different HKDF info -> auth failure.
        assert_eq!(
            unwrap_epoch_key_for_device(&device, &wrapped, &device_ctx("laptop-key")).err(),
            Some(CryptoError::Decryption)
        );
    }

    #[test]
    fn stripping_the_post_quantum_half_is_refused_rather_than_tolerated() {
        // ⚠⚠ In v3 an absent KEM ciphertext meant "this recipient has no ML-KEM key". Addressed to a
        // device key it can only mean somebody removed it, and opening anyway would make the hybrid a
        // suggestion. The positive control is the untouched wrap, which opens.
        let device = DeviceKeyPair::from_seed(&[15u8; 32]);
        let key = generate_epoch_key();
        let wrapped = wrap_to(&device, &key, "phone-key");
        assert!(unwrap_epoch_key_for_device(&device, &wrapped, &device_ctx("phone-key")).is_ok());

        let mut stripped = wrapped;
        stripped.kem_ciphertext = None;
        assert_eq!(
            unwrap_epoch_key_for_device(&device, &stripped, &device_ctx("phone-key")).err(),
            Some(CryptoError::InvalidInput)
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

    fn commit_ctx<'a>(number: u64, previous: Option<&'a str>) -> EpochKeyCommitCtx<'a> {
        EpochKeyCommitCtx {
            channel_id: "chan",
            epoch_number: number,
            previous_bundle_cid: previous,
            member_set_hash: "hash-of-the-members",
        }
    }

    #[test]
    fn a_commitment_moves_with_every_input_it_binds() {
        let root = [7u8; EPOCH_KEY_LEN];
        let base = epoch_key_commitment(&root, &commit_ctx(4, Some("bafy-three"))).unwrap();
        assert_eq!(
            base,
            epoch_key_commitment(&root, &commit_ctx(4, Some("bafy-three"))).unwrap()
        );

        // ⚡⚡ The contested height: two rivals at the same number, same channel, same member set —
        // and only the predecessor they were built on differs.
        assert_ne!(
            base,
            epoch_key_commitment(&root, &commit_ctx(4, Some("bafy-the-other-three"))).unwrap()
        );
        assert_ne!(
            base,
            epoch_key_commitment(&root, &commit_ctx(5, Some("bafy-three"))).unwrap()
        );

        let mut elsewhere = commit_ctx(4, Some("bafy-three"));
        elsewhere.channel_id = "another-channel";
        assert_ne!(base, epoch_key_commitment(&root, &elsewhere).unwrap());

        let mut other_members = commit_ctx(4, Some("bafy-three"));
        other_members.member_set_hash = "hash-of-somebody-else";
        assert_ne!(base, epoch_key_commitment(&root, &other_members).unwrap());

        // And a different root, which is the thing it is a commitment to.
        assert_ne!(
            base,
            epoch_key_commitment(&[8u8; EPOCH_KEY_LEN], &commit_ctx(4, Some("bafy-three")))
                .unwrap()
        );
    }

    #[test]
    fn genesis_is_a_stated_case_and_an_empty_predecessor_is_a_different_one() {
        let root = [7u8; EPOCH_KEY_LEN];
        // Genesis may cite no predecessor, and nothing else may. This is the rule about *heights*, and
        // no encoding can supply a statement that was not made.
        assert!(epoch_key_commitment(&root, &commit_ctx(1, None)).is_ok());
        assert_eq!(
            epoch_key_commitment(&root, &commit_ctx(2, None)).err(),
            Some(CryptoError::InvalidInput)
        );

        // ⚠ An *empty* CID used to be refused as well, and only ever because it rendered exactly like
        // an absent one. Since the label became a length-prefixed transcript the two are different
        // bytes by construction, so the refusal has lost its reason — what it was protecting is now a
        // property rather than a check.
        assert_ne!(
            epoch_key_commitment(&root, &commit_ctx(1, None)).unwrap(),
            epoch_key_commitment(&root, &commit_ctx(1, Some(""))).unwrap()
        );
    }

    #[test]
    fn a_separator_inside_a_segment_can_no_longer_shift_the_label() {
        // ⚡⚡ This was a refusal: `channel_id = "chan|4|bafy-three"` at height 1 rendered the same
        // string as an honest channel `chan` at height 4, so one input was impersonating three. The
        // framing makes the two different bytes, so nothing is refused and nothing collides.
        let root = [7u8; EPOCH_KEY_LEN];
        let honest = epoch_key_commitment(&root, &commit_ctx(4, Some("bafy-three"))).unwrap();

        let mut piped = commit_ctx(1, Some("bafy-three"));
        piped.channel_id = "chan|4|bafy-three";
        assert_ne!(honest, epoch_key_commitment(&root, &piped).unwrap());

        let mut piped_cid = commit_ctx(4, Some("bafy|three"));
        piped_cid.member_set_hash = "hash-of-the-members";
        assert_ne!(honest, epoch_key_commitment(&root, &piped_cid).unwrap());

        let mut piped_hash = commit_ctx(4, Some("bafy-three"));
        piped_hash.member_set_hash = "hash|of|the|members";
        assert_ne!(honest, epoch_key_commitment(&root, &piped_hash).unwrap());
    }
}
