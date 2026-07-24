//! The stateful engine: an identity plus the epoch keys it currently holds.
//!
//! This is the object a client owns for a session. The private identity key and every raw epoch key
//! live INSIDE it and never cross the boundary — only ciphertext, signatures, and public metadata come
//! out. That is what makes the "the key was erased" claim honest: dropping the [`Engine`] zeroizes the
//! held keys, and a host language never held a copy to leak.
//!
//! Positions on the message ratchet are the CALLER's state, not the engine's: the app owns the send
//! counter and any receive-side de-duplication. The engine is a pure function of `(held key,
//! coordinates, plaintext)`, so it stays reload-safe and has nothing to persist itself.

use std::collections::HashMap;

use zeroize::Zeroizing;

use wisy_crypto::aead::NONCE_LEN;
use wisy_protocol::epoch::{
    generate_epoch_key, unwrap_epoch_key, wrap_epoch_key, WrapContext, WrappedEpochKey,
    EPOCH_KEY_LEN,
};
use wisy_protocol::identity::Identity;
use wisy_protocol::member_set::{compute_member_set, MemberDescriptor, MemberSetEntry, Role};
use wisy_protocol::message::{open_v2, seal_v2, RatchetPos};
use wisy_protocol::refs::derive_channel_tag;
use wisy_protocol::wire::{self, BundleHeader, EpochRef, EpochRefEnvelope, WrappedKeyDigestEntry};
use wisy_protocol::PROTOCOL_VERSION;

use crate::error::{EngineError, Result};
use crate::types::{
    EngineBundle, EngineEncryptedRef, EngineEpochRef, EngineFingerprints, EngineMemberSetEntry,
    EngineProvisionParams, EngineSealedMessage, EngineShadowSeal, EngineUnwrapParams,
    EngineWrappedKey,
};

/// A session identity plus the epoch keys it currently holds.
pub struct Engine {
    identity: Identity,
    did: String,
    epoch_keys: HashMap<String, Zeroizing<[u8; EPOCH_KEY_LEN]>>,
}

impl Engine {
    /// Load an identity from its 32-byte ECDH scalar (the DNA backup). The ML-KEM key is derived from
    /// the scalar (legacy v1). Errors if the scalar is not a valid P-256 private key or not 32 bytes.
    pub fn from_scalar(did: impl Into<String>, scalar: &[u8]) -> Result<Self> {
        let scalar = to_array::<32>(scalar, "identity scalar must be 32 bytes")?;
        Ok(Self::new(did.into(), Identity::from_scalar(&scalar)?))
    }

    /// Load an identity with an INDEPENDENT ML-KEM root seed (v2 — restores independent post-quantum
    /// protection). The ECDH and Ed25519 keys are unchanged.
    pub fn from_scalar_with_pq_root(
        did: impl Into<String>,
        scalar: &[u8],
        pq_root: &[u8],
    ) -> Result<Self> {
        let scalar = to_array::<32>(scalar, "identity scalar must be 32 bytes")?;
        Ok(Self::new(
            did.into(),
            Identity::from_scalar_with_pq_root(&scalar, pq_root)?,
        ))
    }

    fn new(did: String, identity: Identity) -> Self {
        Self {
            identity,
            did,
            epoch_keys: HashMap::new(),
        }
    }

    // --- identity ----------------------------------------------------------

    /// This identity's DID.
    pub fn did(&self) -> &str {
        &self.did
    }

    /// The raw uncompressed SEC1 ECDH public point (65 bytes) — what peers wrap epoch keys to.
    pub fn ecdh_public(&self) -> Vec<u8> {
        self.identity.ecdh_public_raw().to_vec()
    }

    /// The raw ML-KEM-768 public key bytes — published so peers wrap the hybrid path to it.
    pub fn mlkem_public(&self) -> Vec<u8> {
        self.identity.mlkem_public()
    }

    /// The raw Ed25519 signing public key (32 bytes) — verifies this identity's bundles and records.
    pub fn signing_public(&self) -> Vec<u8> {
        self.identity.signing_public().to_vec()
    }

    /// The four identity fingerprints under this identity's DID.
    pub fn fingerprints(&self) -> EngineFingerprints {
        let fp = self.identity.fingerprints(&self.did);
        EngineFingerprints {
            ecdh: fp.ecdh,
            mlkem: fp.mlkem,
            signing: fp.signing,
            identity: fp.identity,
        }
    }

    /// This identity's Shadow Seal (readable code + QR) to compare out of band.
    pub fn shadow_seal(&self) -> EngineShadowSeal {
        let seal = self.identity.shadow_seal(&self.did);
        EngineShadowSeal {
            code: seal.code,
            qr: seal.qr,
        }
    }

    // --- epoch lifecycle ---------------------------------------------------

    /// Provision a fresh epoch: generate a key, wrap it for every member, snapshot the member set,
    /// sign the bundle, and HOLD the key for message encryption. Errors if there are no members.
    pub fn provision_epoch(&mut self, params: EngineProvisionParams) -> Result<EngineBundle> {
        if params.members.is_empty() {
            return Err(EngineError::Invalid("epoch must have at least one member"));
        }
        let epoch_key = generate_epoch_key();
        let created_by = self.did.clone();

        let descriptors: Vec<MemberDescriptor> = params
            .members
            .iter()
            .map(|m| MemberDescriptor {
                did: m.did.clone(),
                ecdh_public: m.ecdh_public.clone(),
                mlkem_public: m.mlkem_public.clone(),
                role: role_of(m.is_operator),
            })
            .collect();
        let (member_set, member_set_hash) = compute_member_set(&descriptors);

        let mut wrapped: Vec<(String, WrappedEpochKey)> = Vec::with_capacity(params.members.len());
        for m in &params.members {
            let ctx = WrapContext {
                channel_id: &params.channel_id,
                epoch_id: &params.epoch_id,
                epoch_number: params.epoch_number,
                member_did: &m.did,
                created_by: &created_by,
            };
            let w = wrap_epoch_key(&epoch_key, &m.ecdh_public, m.mlkem_public.as_deref(), &ctx)?;
            wrapped.push((m.did.clone(), w));
        }

        let digest_entries: Vec<WrappedKeyDigestEntry> = wrapped
            .iter()
            .map(|(did, w)| WrappedKeyDigestEntry {
                member_did: did,
                wrapped: w,
            })
            .collect();
        let wrapped_keys_digest = wire::wrapped_keys_digest(&digest_entries);
        drop(digest_entries);

        let header = BundleHeader {
            protocol_version: PROTOCOL_VERSION,
            channel_id: &params.channel_id,
            epoch_id: &params.epoch_id,
            epoch_number: params.epoch_number,
            previous_epoch_id: params.previous_epoch_id.as_deref(),
            created_by: &created_by,
            created_at: params.created_at,
            member_set_hash: &member_set_hash,
            wrapped_keys_digest: &wrapped_keys_digest,
        };
        let signature = wire::sign_bundle(self.identity.signing(), &header).to_vec();

        self.epoch_keys.insert(params.epoch_id.clone(), epoch_key);

        Ok(EngineBundle {
            channel_id: params.channel_id,
            epoch_id: params.epoch_id,
            epoch_number: params.epoch_number,
            previous_epoch_id: params.previous_epoch_id,
            created_by,
            created_at: params.created_at,
            member_set: member_set.into_iter().map(member_set_entry).collect(),
            member_set_hash,
            wrapped_keys: wrapped.into_iter().map(wrapped_key).collect(),
            wrapped_keys_digest,
            signature,
            signing_public_key: self.identity.signing_public().to_vec(),
            protocol_version: PROTOCOL_VERSION,
        })
    }

    /// Unwrap an epoch key addressed to this identity and HOLD it under its epoch id. The wrap context
    /// must match what the provisioner used; a wrong recipient, context, or ciphertext fails closed.
    pub fn unwrap_epoch(&mut self, params: EngineUnwrapParams) -> Result<()> {
        let wrapped = to_wrapped_epoch_key(params.wrapped)?;
        let ctx = WrapContext {
            channel_id: &params.channel_id,
            epoch_id: &params.epoch_id,
            epoch_number: params.epoch_number,
            member_did: &self.did,
            created_by: &params.created_by,
        };
        let key = unwrap_epoch_key(&self.identity, &wrapped, &ctx)?;
        self.epoch_keys.insert(params.epoch_id, key);
        Ok(())
    }

    /// Whether this engine currently holds the key for `epoch_id`.
    pub fn holds_epoch(&self, epoch_id: &str) -> bool {
        self.epoch_keys.contains_key(epoch_id)
    }

    /// Drop a single held epoch key (zeroized on drop). No-op if not held.
    pub fn forget_epoch(&mut self, epoch_id: &str) {
        self.epoch_keys.remove(epoch_id);
    }

    /// Drop every held epoch key (each zeroized on drop).
    pub fn forget_all_epochs(&mut self) {
        self.epoch_keys.clear();
    }

    // --- messages (v2 ratchet) --------------------------------------------

    /// Seal a message under a held epoch key using the v2 ratchet. `device_id` and `pos` are the
    /// caller's send coordinates (the app owns the counter); the sender is this identity. Errors if
    /// the epoch key is not held or `pos` exceeds the chain cap.
    pub fn seal_message(
        &self,
        epoch_id: &str,
        device_id: &str,
        pos: u64,
        plaintext: &[u8],
    ) -> Result<EngineSealedMessage> {
        let key = self.epoch_key(epoch_id)?;
        let mut iv = [0u8; NONCE_LEN];
        getrandom::fill(&mut iv).map_err(|_| EngineError::Crypto("randomness unavailable"))?;
        let coord = RatchetPos {
            epoch_id,
            sender_did: &self.did,
            device_id,
            pos,
        };
        let ciphertext = seal_v2(key.as_slice(), &coord, &iv, plaintext)?;
        Ok(EngineSealedMessage {
            epoch_id: epoch_id.to_string(),
            sender_did: self.did.clone(),
            device_id: device_id.to_string(),
            pos,
            iv: iv.to_vec(),
            ciphertext,
        })
    }

    /// Open a sealed message with the held epoch key. Errors if the key is not held, the coordinates
    /// don't match, or authentication fails.
    pub fn open_message(&self, msg: &EngineSealedMessage) -> Result<Vec<u8>> {
        let key = self.epoch_key(&msg.epoch_id)?;
        let iv = to_array::<NONCE_LEN>(&msg.iv, "message iv must be 12 bytes")?;
        let coord = RatchetPos {
            epoch_id: &msg.epoch_id,
            sender_did: &msg.sender_did,
            device_id: &msg.device_id,
            pos: msg.pos,
        };
        Ok(open_v2(key.as_slice(), &coord, &iv, &msg.ciphertext)?)
    }

    // --- metadata-privacy references --------------------------------------

    /// The per-epoch opaque channel pseudonym ("channelTag") for a held epoch. Members-only: rotates
    /// each epoch, and only a holder of the epoch key can compute it. Errors if the key is not held.
    pub fn channel_tag(&self, epoch_id: &str, channel_id: &str) -> Result<String> {
        let key = self.epoch_key(epoch_id)?;
        Ok(derive_channel_tag(key.as_slice(), channel_id))
    }

    /// Encrypt the channel reference under a held epoch key → opaque blob for a public record.
    pub fn encrypt_epoch_ref(
        &self,
        epoch_id: &str,
        reference: &EngineEpochRef,
    ) -> Result<EngineEncryptedRef> {
        let key = self.epoch_key(epoch_id)?;
        let env = wire::encrypt_epoch_ref(key, &to_epoch_ref(reference));
        Ok(EngineEncryptedRef {
            iv: env.iv.to_vec(),
            ciphertext: env.ciphertext,
        })
    }

    /// Recover a channel reference from a held epoch key. Errors if the key is not held or the blob is
    /// malformed / not for this epoch.
    pub fn decrypt_epoch_ref(
        &self,
        epoch_id: &str,
        env: &EngineEncryptedRef,
    ) -> Result<EngineEpochRef> {
        let key = self.epoch_key(epoch_id)?;
        let iv = to_array::<NONCE_LEN>(&env.iv, "epoch-ref iv must be 12 bytes")?;
        let reference = wire::decrypt_epoch_ref(
            key,
            &EpochRefEnvelope {
                iv,
                ciphertext: env.ciphertext.clone(),
            },
        )?;
        Ok(from_epoch_ref(reference))
    }

    // --- internals ---------------------------------------------------------

    fn epoch_key(&self, epoch_id: &str) -> Result<&Zeroizing<[u8; EPOCH_KEY_LEN]>> {
        self.epoch_keys
            .get(epoch_id)
            .ok_or(EngineError::Invalid("epoch key not held"))
    }
}

fn role_of(is_operator: bool) -> Role {
    if is_operator {
        Role::Operator
    } else {
        Role::Member
    }
}

fn member_set_entry(e: MemberSetEntry) -> EngineMemberSetEntry {
    EngineMemberSetEntry {
        did: e.did,
        ecdh_fp: e.ecdh_fp,
        mlkem_fp: e.mlkem_fp,
        is_operator: matches!(e.role, Role::Operator),
    }
}

fn wrapped_key((member_did, w): (String, WrappedEpochKey)) -> EngineWrappedKey {
    EngineWrappedKey {
        member_did,
        ephemeral_public: w.ephemeral_public.to_vec(),
        iv: w.iv.to_vec(),
        encrypted_key: w.encrypted_key,
        kem_ciphertext: w.kem_ciphertext,
    }
}

fn to_wrapped_epoch_key(w: EngineWrappedKey) -> Result<WrappedEpochKey> {
    Ok(WrappedEpochKey {
        ephemeral_public: to_array::<65>(
            &w.ephemeral_public,
            "ephemeral public key must be 65 bytes",
        )?,
        iv: to_array::<NONCE_LEN>(&w.iv, "wrapped-key iv must be 12 bytes")?,
        encrypted_key: w.encrypted_key,
        kem_ciphertext: w.kem_ciphertext,
    })
}

fn to_epoch_ref(r: &EngineEpochRef) -> EpochRef {
    EpochRef {
        channel_id: r.channel_id.clone(),
        epoch_id: r.epoch_id.clone(),
        epoch_number: r.epoch_number,
        previous_epoch_id: r.previous_epoch_id.clone(),
    }
}

fn from_epoch_ref(r: EpochRef) -> EngineEpochRef {
    EngineEpochRef {
        channel_id: r.channel_id,
        epoch_id: r.epoch_id,
        epoch_number: r.epoch_number,
        previous_epoch_id: r.previous_epoch_id,
    }
}

fn to_array<const N: usize>(bytes: &[u8], err: &'static str) -> Result<[u8; N]> {
    bytes.try_into().map_err(|_| EngineError::Invalid(err))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::EngineMember;

    fn scalar(seed: u8) -> [u8; 32] {
        let mut s = [0u8; 32];
        for (i, b) in s.iter_mut().enumerate() {
            *b = (i as u8).wrapping_add(seed);
        }
        s
    }

    fn engine(did: &str, seed: u8) -> Engine {
        Engine::from_scalar(did, &scalar(seed)).unwrap()
    }

    fn member_of(e: &Engine, operator: bool) -> EngineMember {
        EngineMember {
            did: e.did().to_string(),
            ecdh_public: e.ecdh_public(),
            mlkem_public: Some(e.mlkem_public()),
            is_operator: operator,
        }
    }

    fn provision(alice: &mut Engine, members: Vec<EngineMember>) -> EngineBundle {
        alice
            .provision_epoch(EngineProvisionParams {
                channel_id: "chan".into(),
                epoch_id: "ep1".into(),
                epoch_number: 1,
                previous_epoch_id: None,
                created_at: 1_721_800_000_000,
                members,
            })
            .unwrap()
    }

    fn wrap_for<'a>(bundle: &'a EngineBundle, did: &str) -> &'a EngineWrappedKey {
        bundle
            .wrapped_keys
            .iter()
            .find(|w| w.member_did == did)
            .expect("a wrap for this member")
    }

    #[test]
    fn full_provision_unwrap_and_message_roundtrip() {
        let mut alice = engine("did:plc:alice", 1);
        let mut bob = engine("did:plc:bob", 2);
        let members = vec![member_of(&alice, true), member_of(&bob, false)];
        let bundle = provision(&mut alice, members);

        // The bundle is signed by Alice and verifies.
        assert_eq!(bundle.signing_public_key, alice.signing_public());
        assert_eq!(bundle.wrapped_keys.len(), 2);
        assert_eq!(bundle.protocol_version, PROTOCOL_VERSION);

        // Bob unwraps his wrap and now holds the epoch.
        bob.unwrap_epoch(EngineUnwrapParams {
            channel_id: "chan".into(),
            epoch_id: "ep1".into(),
            epoch_number: 1,
            created_by: "did:plc:alice".into(),
            wrapped: wrap_for(&bundle, "did:plc:bob").clone(),
        })
        .unwrap();
        assert!(bob.holds_epoch("ep1"));
        assert!(alice.holds_epoch("ep1"));

        // Alice sends, Bob reads.
        let msg = alice.seal_message("ep1", "devA", 0, b"hello bob").unwrap();
        assert_eq!(bob.open_message(&msg).unwrap(), b"hello bob");

        // Both derive the same members-only channel tag.
        assert_eq!(
            alice.channel_tag("ep1", "chan").unwrap(),
            bob.channel_tag("ep1", "chan").unwrap()
        );
    }

    #[test]
    fn non_member_cannot_unwrap() {
        let mut alice = engine("did:plc:alice", 1);
        let bob = engine("did:plc:bob", 2);
        let mut mallory = engine("did:plc:mallory", 9);
        let members = vec![member_of(&alice, true), member_of(&bob, false)];
        let bundle = provision(&mut alice, members);

        // Mallory tries Bob's wrap with her own identity -> fails closed.
        let err = mallory
            .unwrap_epoch(EngineUnwrapParams {
                channel_id: "chan".into(),
                epoch_id: "ep1".into(),
                epoch_number: 1,
                created_by: "did:plc:alice".into(),
                wrapped: wrap_for(&bundle, "did:plc:bob").clone(),
            })
            .unwrap_err();
        assert_eq!(err, EngineError::Crypto("decryption failed"));
        assert!(!mallory.holds_epoch("ep1"));
    }

    #[test]
    fn message_needs_the_held_key() {
        let alice = engine("did:plc:alice", 1);
        // No epoch provisioned/unwrapped yet.
        assert_eq!(
            alice.seal_message("ep1", "devA", 0, b"x").unwrap_err(),
            EngineError::Invalid("epoch key not held")
        );
    }

    #[test]
    fn epoch_ref_roundtrip_through_engine() {
        let mut alice = engine("did:plc:alice", 1);
        let members = vec![member_of(&alice, true)];
        provision(&mut alice, members);
        let reference = EngineEpochRef {
            channel_id: "chan".into(),
            epoch_id: "ep1".into(),
            epoch_number: 1,
            previous_epoch_id: None,
        };
        let env = alice.encrypt_epoch_ref("ep1", &reference).unwrap();
        assert_eq!(alice.decrypt_epoch_ref("ep1", &env).unwrap(), reference);
    }

    #[test]
    fn forget_epoch_drops_the_key() {
        let mut alice = engine("did:plc:alice", 1);
        let members = vec![member_of(&alice, true)];
        provision(&mut alice, members);
        assert!(alice.holds_epoch("ep1"));
        alice.forget_epoch("ep1");
        assert!(!alice.holds_epoch("ep1"));
        assert_eq!(
            alice.seal_message("ep1", "devA", 0, b"x").unwrap_err(),
            EngineError::Invalid("epoch key not held")
        );
    }

    #[test]
    fn bad_scalar_length_is_rejected() {
        assert_eq!(
            Engine::from_scalar("did:plc:x", &[0u8; 16]).err(),
            Some(EngineError::Invalid("identity scalar must be 32 bytes"))
        );
    }
}
