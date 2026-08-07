//! Epoch key lifecycle: generation, per-**device** wrap, and unwrap.
//!
//! Each membership change starts a fresh AES-256-GCM epoch key. The minter generates one ephemeral
//! ECDH keypair per wrap (its private half is discarded) and wraps the epoch key once per live device
//! key of every member: a hybrid ECDH + ML-KEM shared secret is run through a domain-bound HKDF to an
//! AES-256-GCM wrapping key, which encrypts the raw epoch key.
//!
//! ⚡⚡ **The recipient is a key, not a person** (D33). Until protocol 5 a wrap was addressed to the
//! member's long-term identity key — which meant every epoch key that had ever existed was a pure
//! function of one DNA backup and of records anyone can fetch, and `forget_epoch` was a `HashMap`
//! removal the next sweep undid. A device key is drawn from the device's own randomness, is
//! unreachable from the backup, and expires; that is what makes forgetting mean something.
//!
//! This module covers the wrap/unwrap cryptography; the signed-bundle envelope (member-set snapshot,
//! the two digests, the policy, the Ed25519 signature) lives in `wire`.

use crate::device::DeviceKeyPair;
use crate::info::{epoch_key_commit_info, epoch_wrap_info_v5, EpochKeyCommitCtx, EpochWrapCtxV5};
use crate::wrap::hybrid_wrapping_key;
use wisy_crypto::aead::{self, NONCE_LEN};
use wisy_crypto::ecdh::EcdhKeyPair;
use wisy_crypto::error::{CryptoError, Result};
use wisy_crypto::kdf::hkdf_sha256;
use wisy_crypto::mlkem;
use wisy_crypto::random;
use zeroize::Zeroizing;

/// Length of an epoch key.
pub const EPOCH_KEY_LEN: usize = 32;

/// Generate a fresh random AES-256 epoch key.
///
/// ⚠⚠ **Drawn, never derived** — the epoch-key commitment is published, and publishing a commitment to
/// a secret is safe only because that secret is 32 CSPRNG bytes. ⇒ a failed draw has to be a refusal
/// and can never be a fallback.
pub fn generate_epoch_key() -> Result<Zeroizing<[u8; EPOCH_KEY_LEN]>> {
    let mut key = Zeroizing::new([0u8; EPOCH_KEY_LEN]);
    random::fill(key.as_mut_slice())?;
    Ok(key)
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

/// The context that binds a wrap to its epoch root, its epoch, its **device key**, and its minter.
///
/// ⚡⚡ **No storage name reaches this derivation any more (D64).** It took the bundle's record rkey
/// until protocol 5 v1 — a name chosen by whoever writes the record, inside the key that opens the
/// epoch. What stands in its place is the **commitment to the root itself**, which already binds the
/// channel, the height, the predecessor branch and the member set
/// ([`crate::info::epoch_key_commit_info`]), so this context inherits four bindings without listing
/// one of them.
///
/// ⚠⚠ **The obvious substitute was `branchId` and it is impossible.** These wraps feed
/// `deviceWrapsDigest`, which is a field of the transcript a branch id hashes ⇒ the id cannot exist
/// until the wraps do. The order this uses has no cycle in it:
/// `root → commitment → wraps → digest → signed transcript → branchId`.
pub struct DeviceWrapContext<'a> {
    /// Base64 commitment to the epoch root being wrapped.
    pub epoch_key_commitment: &'a str,
    /// The epoch's own identifier, as the bundle signs it.
    pub epoch_id: &'a str,
    /// The addressed device key id.
    pub key_id: &'a str,
    /// DID of the provisioner producing the wrap.
    pub created_by: &'a str,
}

fn device_wrap_info(ctx: &DeviceWrapContext) -> Vec<u8> {
    epoch_wrap_info_v5(&EpochWrapCtxV5 {
        epoch_key_commitment: ctx.epoch_key_commitment,
        epoch_id: ctx.epoch_id,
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
    let ephemeral = EcdhKeyPair::generate()?;
    let ecdh_shared = ephemeral.diffie_hellman(device_ecdh_public)?;
    let (kem_ciphertext, kem_shared) = mlkem::encapsulate(device_mlkem_public)?;

    let info = device_wrap_info(ctx);
    let wrapping_key =
        hybrid_wrapping_key(ecdh_shared.as_slice(), Some(kem_shared.as_slice()), &info);

    let mut iv = [0u8; NONCE_LEN];
    random::fill(&mut iv)?;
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

    fn device_ctx<'a>(key_id: &'a str) -> DeviceWrapContext<'a> {
        DeviceWrapContext {
            epoch_key_commitment: "commit-of-the-root",
            epoch_id: "chan_epoch_4",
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
        let device = DeviceKeyPair::from_seed(&[11u8; 32]).unwrap();
        let key = generate_epoch_key().unwrap();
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
        let phone = DeviceKeyPair::from_seed(&[12u8; 32]).unwrap();
        let laptop = DeviceKeyPair::from_seed(&[13u8; 32]).unwrap();
        let key = generate_epoch_key().unwrap();
        let for_phone = wrap_to(&phone, &key, "phone-key");
        assert_eq!(
            unwrap_epoch_key_for_device(&laptop, &for_phone, &device_ctx("phone-key")).err(),
            Some(CryptoError::Decryption)
        );
    }

    #[test]
    fn the_key_id_is_bound_so_a_wrap_cannot_be_relabelled() {
        let device = DeviceKeyPair::from_seed(&[14u8; 32]).unwrap();
        let key = generate_epoch_key().unwrap();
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
        let device = DeviceKeyPair::from_seed(&[15u8; 32]).unwrap();
        let key = generate_epoch_key().unwrap();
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
    fn the_whole_wrap_context_is_bound() {
        // ⓘ The key id has its own test above; this covers the other three, one at a time, so a
        // failure names which binding was lost rather than only that one was.
        //
        // ⚡⚡ **And the four are the whole context since D64** — commitment, epoch id, key id,
        // minter. The bundle's storage rkey used to be in here, which meant *where a record is filed*
        // decided whether an epoch key opened: a repository that moved a record locked every member
        // out of it. What replaced it binds more, not less — the commitment is a fact about the root
        // itself and already carries the channel, the height, the predecessor branch and the member
        // set, so removing the storage name cost the wrap none of its bindings.
        let device = DeviceKeyPair::from_seed(&[16u8; 32]).unwrap();
        let key = generate_epoch_key().unwrap();
        let wrapped = wrap_to(&device, &key, "phone-key");
        assert!(unwrap_epoch_key_for_device(&device, &wrapped, &device_ctx("phone-key")).is_ok());

        for wrong in [
            DeviceWrapContext {
                epoch_key_commitment: "commit-of-another-root",
                ..device_ctx("phone-key")
            },
            DeviceWrapContext {
                epoch_id: "chan_epoch_5",
                ..device_ctx("phone-key")
            },
            DeviceWrapContext {
                created_by: "did:plc:mallory",
                ..device_ctx("phone-key")
            },
        ] {
            assert_eq!(
                unwrap_epoch_key_for_device(&device, &wrapped, &wrong).err(),
                Some(CryptoError::Decryption)
            );
        }
    }

    fn commit_ctx<'a>(number: u64, previous: Option<&'a str>) -> EpochKeyCommitCtx<'a> {
        EpochKeyCommitCtx {
            channel: crate::channel::ChannelIdentity::new("did:plc:alice", "chan"),
            epoch_number: number,
            previous_branch_id: previous,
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
        elsewhere.channel.channel_id = "another-channel";
        assert_ne!(base, epoch_key_commitment(&root, &elsewhere).unwrap());

        // ⚡⚡ D10: the same rkey in somebody else's repository is a different channel, and a
        // commitment that could not tell them apart is one that is valid in both.
        let mut hers = commit_ctx(4, Some("bafy-three"));
        hers.channel.founded_by = "did:plc:mallory";
        assert_ne!(base, epoch_key_commitment(&root, &hers).unwrap());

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
        piped.channel.channel_id = "chan|4|bafy-three";
        assert_ne!(honest, epoch_key_commitment(&root, &piped).unwrap());

        let mut piped_cid = commit_ctx(4, Some("bafy|three"));
        piped_cid.member_set_hash = "hash-of-the-members";
        assert_ne!(honest, epoch_key_commitment(&root, &piped_cid).unwrap());

        let mut piped_hash = commit_ctx(4, Some("bafy-three"));
        piped_hash.member_set_hash = "hash|of|the|members";
        assert_ne!(honest, epoch_key_commitment(&root, &piped_hash).unwrap());
    }
}
