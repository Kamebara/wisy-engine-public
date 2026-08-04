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
use wisy_crypto::encoding::{b64, b64_decode};
use wisy_crypto::sign::verify;
use wisy_protocol::admission;
use wisy_protocol::coverage::{
    self, CoverageRefusal, CoverageView, DeviceRecipient, DeviceSnapshot, NotWrapped,
};
use wisy_protocol::device::{self, DeviceKeyPackage, DeviceKeyPair};
use wisy_protocol::epoch::{
    epoch_key_commitment, generate_epoch_key, unwrap_epoch_key_for_device,
    wrap_epoch_key_for_device, DeviceWrapContext, WrappedEpochKey, EPOCH_KEY_LEN,
};
use wisy_protocol::identity::{
    fingerprints_from_public, Fingerprints, Identity, CRYPTO_IDENTITY_VERSION, CRYPTO_SUITE,
};
use wisy_protocol::info::EpochKeyCommitCtx;
use wisy_protocol::member_set::{compute_member_set, member_set_hash, MemberSetEntry, Role};
use wisy_protocol::message::{open_v2, seal_v2, RatchetPos};
use wisy_protocol::policy::{Authority, Gate, Join, Policy};
use wisy_protocol::refs::derive_channel_tag;
use wisy_protocol::sealing;
use wisy_protocol::self_index;
use wisy_protocol::transition::{self, EpochView, Refusal, TransitionDelta};
use wisy_protocol::wire::{
    self, DeviceBundleHeader, DeviceListEntry, DeviceWrapDigestEntry, EpochRef, EpochRefEnvelope,
    IdentityHeader, RotationHeader,
};
use wisy_protocol::PROTOCOL_VERSION;

use crate::error::{EngineError, Result};
use crate::types::{
    EngineBundle, EngineDeviceKey, EngineDeviceKeyMint, EngineDeviceList, EngineDeviceSnapshot,
    EngineEncryptedRef, EngineEpochRef, EngineFingerprints, EngineGateEnvelope,
    EngineIdentityRecord, EngineMemberSetEntry, EngineNotWrapped, EnginePassphraseEnvelope,
    EnginePolicy, EngineProvisionParams, EngineQuestionGate, EngineRotationProof,
    EngineSealedField, EngineSealedMessage, EngineShadowSeal, EngineTransitionDelta,
    EngineWrappedKey,
};

/// A session identity, the device keys it can open wraps with, and the epoch keys it holds.
pub struct Engine {
    identity: Identity,
    did: String,
    /// This device's key pairs, by key id.
    ///
    /// ⚡⚡ **More than one, and that is the design rather than a convenience.** A rotation does not
    /// retire the old key: it stays `superseded`, a required recipient until `notAfter`, because a
    /// minter working from a snapshot that predates the rotation must still be able to reach this
    /// device. ⇒ a device that dropped its predecessor the moment it minted a successor would lock
    /// itself out of exactly the epochs handshake-free delivery exists to deliver.
    device_keys: HashMap<String, DeviceKeyPair>,
    epoch_keys: HashMap<String, Zeroizing<[u8; EPOCH_KEY_LEN]>>,
}

impl Engine {
    /// Load an identity from its DNA backup: the 32-byte ECDH scalar and an INDEPENDENT ML-KEM root
    /// seed. The ECDH agreement key and the Ed25519 signing key come from the scalar; the ML-KEM key
    /// comes from `pq_root`, so a quantum adversary who recovers the scalar learns nothing about the
    /// post-quantum secret. Errors if the scalar is not a valid P-256 private key or not 32 bytes.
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
            device_keys: HashMap::new(),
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
        to_engine_fp(self.identity.fingerprints(&self.did))
    }

    /// This identity's Shadow Seal (readable code + QR) to compare out of band.
    pub fn shadow_seal(&self) -> EngineShadowSeal {
        let seal = self.identity.shadow_seal(&self.did);
        EngineShadowSeal {
            code: seal.code,
            qr: seal.qr,
        }
    }

    // --- signed identity record --------------------------------------------

    /// Mint a device key for this identity: the seed the host must store, and the signed package it
    /// publishes.
    ///
    /// ⚠⚠ **The seed is the one secret that leaves the engine, and it has to.** See
    /// [`EngineDeviceKeyMint`]. `created_at` is milliseconds since the Unix epoch, and the validity
    /// window is the protocol's rather than the caller's.
    /// ⓘ The minted pair is **installed** as well as returned. A device that had to hand its own seed
    /// back to itself before it could open anything would be a device with one more chance to lose it.
    pub fn mint_device_key(&mut self, device_id: &str, created_at: u64) -> EngineDeviceKeyMint {
        let (pair, seed) = DeviceKeyPair::generate();
        let package = pair.package(self.identity.signing(), &self.did, device_id, created_at);
        let key = to_engine_device_key(&package);
        self.device_keys.insert(package.key_id.clone(), pair);
        EngineDeviceKeyMint {
            seed: b64(seed.as_slice()),
            key,
        }
    }

    /// Reproduce a device key from the seed the host stored, and hold it under `key_id`.
    ///
    /// ⚠ The engine cannot check that `key_id` is this seed's own: a key id hashes the **package**, and
    /// a package names a `createdAt` the seed does not carry. A mismatch is not a hole — the key id is
    /// bound into every wrap's HKDF context, so a mislabelled key opens nothing — but it does mean the
    /// failure surfaces at the first unwrap rather than here.
    pub fn load_device_key(&mut self, key_id: &str, seed: &str) -> Result<()> {
        let raw = b64_decode(seed).map_err(EngineError::from)?;
        let seed = to_array::<{ device::DEVICE_SEED_LEN }>(&raw, "device seed must be 32 bytes")?;
        self.device_keys
            .insert(key_id.to_string(), DeviceKeyPair::from_seed(&seed));
        Ok(())
    }

    /// Whether this engine can open a wrap addressed to `key_id`.
    pub fn holds_device_key(&self, key_id: &str) -> bool {
        self.device_keys.contains_key(key_id)
    }

    /// Drop one device key pair. What D37's erasure schedule is made of: past `notAfter + grace` a
    /// device destroys the private half, and every epoch wrapped only to it becomes unreadable here.
    pub fn forget_device_key(&mut self, key_id: &str) {
        self.device_keys.remove(key_id);
    }

    /// Build and sign this identity's public crypto-identity record (a fresh, un-rotated identity).
    /// `created_at` is an ISO-8601 string; `handle` is display-only and never a trust input.
    ///
    /// `identity_seq` must be higher than the one on the record this replaces — a verifier reading an
    /// epoch that cites an older copy uses it to refuse a stale snapshot (D43), and it only ever
    /// climbs.
    pub fn sign_identity_record(
        &self,
        created_at: &str,
        handle: Option<&str>,
        devices: EngineDeviceList,
    ) -> EngineIdentityRecord {
        self.build_identity_record(created_at, handle, None, None, devices)
    }

    /// Build and sign a rotated identity record that continues from a previous identity. `rotation` is
    /// the [`EngineRotationProof`] produced by the previous identity via [`Engine::attest_successor`].
    pub fn sign_rotated_identity_record(
        &self,
        created_at: &str,
        handle: Option<&str>,
        rotated_at: &str,
        rotation: EngineRotationProof,
        devices: EngineDeviceList,
    ) -> EngineIdentityRecord {
        self.build_identity_record(
            created_at,
            handle,
            Some(rotated_at),
            Some(rotation),
            devices,
        )
    }

    /// As the PREVIOUS identity, attest to a successor identity fingerprint: sign the rotation proof so
    /// a verifier can chain trust from this identity to the new one. `new_identity_fp` is the successor's
    /// `fingerprints().identity`; `rotated_at` is an ISO-8601 string.
    pub fn attest_successor(&self, new_identity_fp: &str, rotated_at: &str) -> EngineRotationProof {
        let payload = wire::rotation_proof_payload(&self.did, new_identity_fp, rotated_at);
        let sig = self.identity.signing().sign(&payload);
        let fp = self.identity.fingerprints(&self.did);
        EngineRotationProof {
            prev_identity_fp: fp.identity,
            prev_signing_public_key: b64(&self.identity.signing_public()),
            proof: b64(&sig),
        }
    }

    /// Seal a short value so that only this identity can read it back — a channel address on the
    /// member's own participation record, which is otherwise addressed opaquely.
    ///
    /// ⚡ Keyed on the identity scalar and on nothing about the machine, so the same person recovers
    /// the value after restoring their DNA backup somewhere else. See [`wisy_protocol::self_index`]
    /// for what this does and does not hide.
    ///
    /// ⚠ A fresh nonce per call: the bytes differ every time over identical input, so a caller
    /// deciding whether a record needs rewriting must compare this field's presence, not its value.
    pub fn seal_self_index(&self, plaintext: &str) -> EngineSealedField {
        let scalar = self.identity.ecdh().scalar_bytes();
        let sealed = self_index::seal_self_index(&scalar, plaintext);
        EngineSealedField {
            iv: b64(&sealed.iv),
            ciphertext: b64(&sealed.ciphertext),
        }
    }

    /// Recover a value this identity sealed to itself.
    ///
    /// Fails on a value sealed by another identity, on tampered bytes and on a malformed envelope —
    /// the same answer to a caller in each case, and an ordinary one: a repository swept after a
    /// re-key holds fields the current scalar cannot open, and refusing them one at a time is what
    /// lets the rest of the sweep succeed.
    pub fn open_self_index(&self, field: &EngineSealedField) -> Result<String> {
        let iv = b64_decode(&field.iv).map_err(EngineError::from)?;
        let ciphertext = b64_decode(&field.ciphertext).map_err(EngineError::from)?;
        let sealed = sealing::SealedField {
            iv: to_array::<12>(&iv, "sealed field iv must be 12 bytes")?,
            ciphertext,
        };
        let scalar = self.identity.ecdh().scalar_bytes();
        Ok(self_index::open_self_index(&scalar, &sealed)?)
    }

    fn build_identity_record(
        &self,
        created_at: &str,
        handle: Option<&str>,
        rotated_at: Option<&str>,
        rotation: Option<EngineRotationProof>,
        devices: EngineDeviceList,
    ) -> EngineIdentityRecord {
        let fp = self.identity.fingerprints(&self.did);
        let ecdh = self.identity.ecdh_public_raw();
        let mlkem = self.identity.mlkem_public();
        let signing = self.identity.signing_public();

        let rotation_header = rotation.as_ref().map(|r| RotationHeader {
            prev_identity_fp: &r.prev_identity_fp,
            prev_signing_public_key: &r.prev_signing_public_key,
            proof: &r.proof,
        });
        let listed: Vec<DeviceListEntry> = devices
            .keys
            .iter()
            .map(|d| DeviceListEntry {
                key_id: &d.key_id,
                revoked_at: d.revoked_at,
            })
            .collect();
        let header = IdentityHeader {
            did: &self.did,
            handle,
            version: CRYPTO_IDENTITY_VERSION,
            suite: CRYPTO_SUITE,
            ecdh_public: &ecdh,
            mlkem_public: &mlkem,
            signing_public: &signing,
            fingerprints: &fp,
            created_at,
            rotated_at,
            rotation: rotation_header,
            identity_seq: devices.identity_seq,
            device_keys: &listed,
        };
        let signature = wire::sign_identity(self.identity.signing(), &header).to_vec();
        drop(listed);

        EngineIdentityRecord {
            did: self.did.clone(),
            handle: handle.map(str::to_string),
            version: CRYPTO_IDENTITY_VERSION,
            suite: CRYPTO_SUITE.to_string(),
            ecdh_public: ecdh.to_vec(),
            mlkem_public: mlkem,
            signing_public: signing.to_vec(),
            fingerprints: to_engine_fp(fp),
            created_at: created_at.to_string(),
            rotated_at: rotated_at.map(str::to_string),
            rotation,
            identity_seq: devices.identity_seq,
            device_keys: devices.keys,
            signature,
        }
    }

    // --- epoch lifecycle ---------------------------------------------------

    /// Provision a fresh epoch: generate a root, wrap it for every live device key of every member,
    /// state what was read about each of them, sign the bundle, and HOLD the root for message
    /// encryption.
    ///
    /// ⚠⚠ **Liveness is judged at the epoch's own signed `createdAt`, not at the caller's now.** A
    /// minter who could pick the instant could make a recipient `pending` or `expired` and leave them
    /// out while looking honest; a reader who judged at *its* now would answer differently on every
    /// re-read of the same chain. ⇒ the engine selects from each member's packages here, and the
    /// caller's only say is the timestamp it signs.
    ///
    /// ⓘ A member with no live key is not an error: they go into `notWrapped`, which is a signed
    /// statement that this epoch could address nobody of theirs. What *is* an error is an epoch with no
    /// members at all, and one whose minter is not among them — a minter who cannot open the epoch it
    /// just made has produced something nobody can continue.
    pub fn provision_epoch(&mut self, params: EngineProvisionParams) -> Result<EngineBundle> {
        if params.members.is_empty() {
            return Err(EngineError::Invalid("epoch must have at least one member"));
        }
        if !params.members.iter().any(|m| m.did == self.did) {
            return Err(EngineError::Invalid(
                "an epoch's minter must be one of its members",
            ));
        }
        names_its_predecessor(
            params.epoch_number,
            params.previous_member_set_hash.as_deref(),
            params.previous_bundle_cid.as_deref(),
        )?;
        let policy = to_policy(&params.policy)?;
        let epoch_key = generate_epoch_key();
        let created_by = self.did.clone();

        let descriptors: Vec<MemberSetEntry> = params
            .members
            .iter()
            .map(|m| MemberSetEntry {
                did: m.did.clone(),
                role: role_of(m.is_operator),
            })
            .collect();
        let (member_set, member_set_hash) = compute_member_set(&descriptors);

        let commitment = b64(&epoch_key_commitment(
            &epoch_key,
            &EpochKeyCommitCtx {
                channel_id: &params.channel_id,
                epoch_number: params.epoch_number,
                previous_bundle_cid: params.previous_bundle_cid.as_deref(),
                member_set_hash: &member_set_hash,
            },
        )?);

        let mut wraps: Vec<EngineWrappedKey> = Vec::new();
        let mut snapshot: Vec<EngineDeviceSnapshot> = Vec::new();
        let mut not_wrapped: Vec<EngineNotWrapped> = Vec::new();

        for m in &params.members {
            let packages = to_device_packages(&m.device_keys)?;
            let live: Vec<&DeviceKeyPackage> = packages
                .iter()
                .filter(|p| p.is_live_at(params.created_at))
                .collect();
            if live.is_empty() {
                not_wrapped.push(EngineNotWrapped {
                    did: m.did.clone(),
                    identity_cid: m.identity_cid.clone(),
                    identity_seq: m.identity_seq,
                });
                continue;
            }
            for p in &live {
                let w = wrap_epoch_key_for_device(
                    &epoch_key,
                    &p.ecdh_public,
                    &p.mlkem_public,
                    &DeviceWrapContext {
                        bundle_rkey: &params.bundle_rkey,
                        epoch_number: params.epoch_number,
                        key_id: &p.key_id,
                        created_by: &created_by,
                    },
                )?;
                wraps.push(device_wrap(m.did.clone(), p.key_id.clone(), w));
            }
            snapshot.push(EngineDeviceSnapshot {
                did: m.did.clone(),
                identity_cid: m.identity_cid.clone(),
                identity_seq: m.identity_seq,
                key_ids: live.iter().map(|p| p.key_id.clone()).collect(),
            });
        }

        let (device_wraps_digest, device_claims_digest) = digests(&wraps, &snapshot, &not_wrapped)?;

        let header = DeviceBundleHeader {
            protocol_version: PROTOCOL_VERSION,
            channel_id: &params.channel_id,
            epoch_id: &params.epoch_id,
            epoch_number: params.epoch_number,
            previous_epoch_id: params.previous_epoch_id.as_deref(),
            created_by: &created_by,
            created_at: params.created_at,
            member_set_hash: &member_set_hash,
            previous_member_set_hash: params.previous_member_set_hash.as_deref(),
            previous_bundle_cid: params.previous_bundle_cid.as_deref(),
            epoch_key_commitment: &commitment,
            policy: &policy,
            device_wraps_digest: &device_wraps_digest,
            device_claims_digest: &device_claims_digest,
        };
        let signature = wire::sign_device_bundle(self.identity.signing(), &header).to_vec();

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
            previous_member_set_hash: params.previous_member_set_hash,
            previous_bundle_cid: params.previous_bundle_cid,
            epoch_key_commitment: commitment,
            policy: params.policy,
            device_wraps: wraps,
            device_wraps_digest,
            device_snapshot: snapshot,
            not_wrapped,
            device_claims_digest,
            signature,
            signing_public_key: self.identity.signing_public().to_vec(),
            protocol_version: PROTOCOL_VERSION,
        })
    }

    /// Open the wrap this device is addressed by, and HOLD the root under the epoch's id.
    ///
    /// ⚡ The whole wrap context comes out of the bundle and the rkey it was read from, so there is no
    /// second copy of it for a caller to get wrong — which is what the old parameter block was. The
    /// device key is chosen the same way: the engine looks for a wrap addressed to a key id it holds,
    /// rather than being told which of its own keys to try.
    ///
    /// ⚡⚡ **And the root is checked against the epoch's published commitment before it is held.** A key
    /// that decrypts and then does not commit is a key for a different epoch — the ordinary unwrap is
    /// self-checking at the cost of one HKDF, which is what manifest item 11 bought beyond D44.
    ///
    /// ⚠ This does not verify the bundle. [`verify_epoch_bundle`] is a separate call and both are
    /// needed: opening proves somebody wrapped a key to this device, never that the epoch is one the
    /// chain accepts.
    pub fn unwrap_epoch(&mut self, bundle: &EngineBundle, bundle_rkey: &str) -> Result<()> {
        let mine = bundle
            .device_wraps
            .iter()
            .find(|w| self.device_keys.contains_key(&w.key_id))
            .ok_or(EngineError::Invalid(
                "no wrap in this epoch is addressed to a device key this engine holds",
            ))?;
        let pair = &self.device_keys[&mine.key_id];
        let wrapped = to_wrapped_epoch_key(mine.clone())?;
        let key = unwrap_epoch_key_for_device(
            pair,
            &wrapped,
            &DeviceWrapContext {
                bundle_rkey,
                epoch_number: bundle.epoch_number,
                key_id: &mine.key_id,
                created_by: &bundle.created_by,
            },
        )?;

        let commitment = epoch_key_commitment(
            &key,
            &EpochKeyCommitCtx {
                channel_id: &bundle.channel_id,
                epoch_number: bundle.epoch_number,
                previous_bundle_cid: bundle.previous_bundle_cid.as_deref(),
                member_set_hash: &bundle.member_set_hash,
            },
        )?;
        if b64(&commitment) != bundle.epoch_key_commitment {
            return Err(EngineError::Invalid(
                "the unwrapped root does not commit to this epoch",
            ));
        }

        self.epoch_keys.insert(bundle.epoch_id.clone(), key);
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

    // --- admission gates ---------------------------------------------------

    /// Provisioner side: wrap a held epoch key under a one-time code (an epoch-code gate). The wrap uses
    /// PBKDF2, so the low-entropy code stays costly to guess offline. Errors if the key is not held.
    pub fn build_epoch_code_gate(
        &self,
        epoch_id: &str,
        code: &str,
    ) -> Result<EnginePassphraseEnvelope> {
        let key = self.epoch_key(epoch_id)?;
        Ok(to_engine_env(admission::build_epoch_code_gate(key, code)))
    }

    /// Joiner side: recover an epoch key from an epoch-code gate and HOLD it under `epoch_id`. A wrong
    /// code fails closed.
    pub fn redeem_epoch_code_gate(
        &mut self,
        epoch_id: &str,
        env: &EnginePassphraseEnvelope,
        code: &str,
    ) -> Result<()> {
        let key = admission::redeem_epoch_code_gate(&from_engine_env(env), code)?;
        self.epoch_keys.insert(epoch_id.to_string(), key);
        Ok(())
    }

    /// Provisioner side: ECDH-wrap a held epoch key for a channel's question-gate public key (needs no
    /// answer). Rides the epoch upload so rotation keeps the gate live. Errors if the key is not held.
    pub fn wrap_epoch_for_gate(
        &self,
        epoch_id: &str,
        channel_id: &str,
        gate_public: &[u8],
    ) -> Result<EngineGateEnvelope> {
        let key = self.epoch_key(epoch_id)?;
        let env = admission::wrap_epoch_for_gate(key, gate_public, channel_id, epoch_id)?;
        Ok(EngineGateEnvelope {
            ephemeral_public: env.ephemeral_public.to_vec(),
            iv: env.iv.to_vec(),
            ciphertext: env.ciphertext,
        })
    }

    /// Joiner side: recover the gate private key with the answer, ECDH-unwrap the epoch key, and HOLD it
    /// under `epoch_id`. A wrong answer or a mismatched channel/epoch context fails closed.
    pub fn redeem_question_gate(
        &mut self,
        epoch_id: &str,
        channel_id: &str,
        env: &EngineGateEnvelope,
        wrapped_private: &EnginePassphraseEnvelope,
        answer: &str,
    ) -> Result<()> {
        let gate = admission::recover_gate_private(&from_engine_env(wrapped_private), answer)?;
        let gate_env = admission::GateEnvelope {
            ephemeral_public: to_array::<65>(
                &env.ephemeral_public,
                "gate ephemeral public must be 65 bytes",
            )?,
            iv: to_array::<NONCE_LEN>(&env.iv, "gate iv must be 12 bytes")?,
            ciphertext: env.ciphertext.clone(),
        };
        let key = admission::unwrap_epoch_with_gate(&gate_env, &gate, channel_id, epoch_id)?;
        self.epoch_keys.insert(epoch_id.to_string(), key);
        Ok(())
    }

    // --- internals ---------------------------------------------------------

    fn epoch_key(&self, epoch_id: &str) -> Result<&Zeroizing<[u8; EPOCH_KEY_LEN]>> {
        self.epoch_keys
            .get(epoch_id)
            .ok_or(EngineError::Invalid("epoch key not held"))
    }
}

/// Mint a fresh question-gate: a stable ECDH pseudo-member for a channel whose private key is wrapped
/// under the human answer. The raw private key is generated, wrapped, and dropped — never returned. The
/// provisioner publishes [`EngineQuestionGate::gate_public`] on the channel record and wraps each epoch
/// for it with [`Engine::wrap_epoch_for_gate`]; a joiner redeems with [`Engine::redeem_question_gate`].
pub fn create_question_gate(answer: &str) -> EngineQuestionGate {
    let gate = admission::generate_gate_keypair();
    let wrapped_private = admission::wrap_gate_private(&gate, answer);
    EngineQuestionGate {
        gate_public: gate.public_raw().to_vec(),
        wrapped_private: to_engine_env(wrapped_private),
    }
}

/// Seal one display field of a channel record — its name, description, tags or note.
///
/// Keyed on the `channel_id` alone (the record's own rkey), so every participant can open it and a
/// later joiner is not locked out by forward secrecy. Each field is sealed separately.
///
/// ⚠ This is metadata privacy, **not** message secrecy: it keeps the field out of an index, a log or
/// a relay, and anyone holding the record can open it. See [`wisy_protocol::sealing`].
pub fn seal_channel_field(channel_id: &str, plaintext: &str) -> EngineSealedField {
    let sealed = sealing::seal_channel_field(channel_id, plaintext);
    EngineSealedField {
        iv: b64(&sealed.iv),
        ciphertext: b64(&sealed.ciphertext),
    }
}

/// Recover one sealed display field. Needs only the `channel_id`.
///
/// Fails on a wrong channelId, tampered bytes, or a malformed envelope — all of which mean the same
/// thing to a caller: this record belongs to a channel it cannot name. Show the reader that honestly
/// rather than a blank.
pub fn open_channel_field(channel_id: &str, field: &EngineSealedField) -> Result<String> {
    let iv = b64_decode(&field.iv).map_err(EngineError::from)?;
    let ciphertext = b64_decode(&field.ciphertext).map_err(EngineError::from)?;
    let sealed = sealing::SealedField {
        iv: to_array::<12>(&iv, "sealed field iv must be 12 bytes")?,
        ciphertext,
    };
    Ok(sealing::open_channel_field(channel_id, &sealed)?)
}

/// Verify a public crypto-identity record end to end: its fingerprints match its keys, its own signature
/// is valid, and (if it claims to continue a previous identity) the previous key attested to it. Returns
/// the verified fingerprints. This is pure cryptography — deciding whether the DID or the previous
/// identity is TRUSTED (via a Shadow Seal or a prior contact) is a separate, out-of-band decision.
pub fn verify_identity_record(record: &EngineIdentityRecord) -> Result<EngineFingerprints> {
    let ecdh = to_array::<65>(&record.ecdh_public, "identity ecdh public must be 65 bytes")?;
    let signing = to_array::<32>(
        &record.signing_public,
        "identity signing public must be 32 bytes",
    )?;
    let signature = to_array::<64>(&record.signature, "identity signature must be 64 bytes")?;

    // A signer cannot claim a fingerprint it did not derive from its own keys.
    let expected = fingerprints_from_public(&record.did, &ecdh, &record.mlkem_public, &signing);
    let claimed = from_engine_fp(&record.fingerprints);
    if expected != claimed {
        return Err(EngineError::Invalid(
            "identity fingerprints do not match keys",
        ));
    }

    let rotation_header = record.rotation.as_ref().map(|r| RotationHeader {
        prev_identity_fp: &r.prev_identity_fp,
        prev_signing_public_key: &r.prev_signing_public_key,
        proof: &r.proof,
    });
    let listed: Vec<DeviceListEntry> = record
        .device_keys
        .iter()
        .map(|d| DeviceListEntry {
            key_id: &d.key_id,
            revoked_at: d.revoked_at,
        })
        .collect();
    let header = IdentityHeader {
        did: &record.did,
        handle: record.handle.as_deref(),
        version: record.version,
        suite: &record.suite,
        ecdh_public: &ecdh,
        mlkem_public: &record.mlkem_public,
        signing_public: &signing,
        fingerprints: &claimed,
        created_at: &record.created_at,
        rotated_at: record.rotated_at.as_deref(),
        rotation: rotation_header,
        identity_seq: record.identity_seq,
        device_keys: &listed,
    };
    wire::verify_identity(&signing, &header, &signature)?;

    // ⚡ The record signature says *this is my device list*. It does not say the packages in it are
    // well-formed, and a caller that stopped here would be trusting a signed list of anything. Each
    // package is checked against its own contents and its own identity signature, and a set that fails
    // takes the record down with it — a device list nobody could use is not a detail of a valid record.
    let packages = to_device_packages(&record.device_keys)?;
    device::verify_device_set(&packages, &record.did, &signing).map_err(device_refused)?;

    // If it continues a previous identity, the PREVIOUS key must have signed this identity's fingerprint.
    if let Some(r) = &record.rotation {
        let rotated_at = record
            .rotated_at
            .as_deref()
            .ok_or(EngineError::Invalid("rotated record missing rotatedAt"))?;
        let prev_pub = to_array::<32>(
            &b64_decode(&r.prev_signing_public_key)?,
            "previous signing public must be 32 bytes",
        )?;
        let proof = to_array::<64>(&b64_decode(&r.proof)?, "rotation proof must be 64 bytes")?;
        let payload = wire::rotation_proof_payload(&record.did, &claimed.identity, rotated_at);
        verify(&prev_pub, &payload, &proof)?;
    }

    Ok(record.fingerprints.clone())
}

/// Verify a signed epoch bundle end to end: its member set and its wrap list hash to the values the
/// header claims, and the provisioner's signature covers that header.
///
/// The signature covers two *hashes*, not the two lists themselves — which means a signature that
/// checks out proves nothing on its own about the member set attached beside it. Both are recomputed
/// here first, so a swapped member set is a failure rather than a bundle that still verifies. That
/// member set is the thing a reader acts on: it decides who is allowed to mint the next epoch.
///
/// ⚠ This is cryptography, not authorization. It proves the bundle is intact and that whoever holds
/// `signing_public_key` produced it. Whether that key belongs to `created_by`, and whether
/// `created_by` was entitled to mint this epoch, are decisions a trust layer makes with the previous
/// epoch's member set — the engine has no opinion on either.
///
/// Refuses any protocol version other than the current one. Versions 3 and 4 exist in pre-release data
/// and sign different bytes; this build cannot reproduce them, and pretending otherwise would turn
/// "cannot check" into "checked".
///
/// ⚡⚡ **The coverage rule runs here as far as it can go offline, and no further.** Steps that need the
/// network — did the member's cited identity record really list these keys — need what the *reader*
/// fetched, which this function is not given and must not invent. Everything checkable from the
/// bundle's own bytes runs: each member claimed exactly once and in exactly one list, no claim about a
/// non-member, every wrap addressed to a key the epoch itself lists, and every listed key wrapped for.
/// ⓘ That ordering is deliberate — a client offline on a train refuses a malformed epoch instead of
/// deferring the whole verdict.
pub fn verify_epoch_bundle(bundle: &EngineBundle) -> Result<()> {
    if bundle.protocol_version != PROTOCOL_VERSION {
        return Err(EngineError::UnsupportedVersion(bundle.protocol_version));
    }

    let signing = to_array::<32>(
        &bundle.signing_public_key,
        "bundle signing public must be 32 bytes",
    )?;
    let signature = to_array::<64>(&bundle.signature, "bundle signature must be 64 bytes")?;

    names_its_predecessor(
        bundle.epoch_number,
        bundle.previous_member_set_hash.as_deref(),
        bundle.previous_bundle_cid.as_deref(),
    )?;

    let entries = entries_of(bundle);
    if member_set_hash(&entries) != bundle.member_set_hash {
        return Err(EngineError::Invalid(
            "member set does not hash to the signed memberSetHash",
        ));
    }

    let (wraps_digest, claims_digest) = digests(
        &bundle.device_wraps,
        &bundle.device_snapshot,
        &bundle.not_wrapped,
    )?;
    if wraps_digest != bundle.device_wraps_digest {
        return Err(EngineError::Invalid(
            "device wraps do not hash to the signed deviceWrapsDigest",
        ));
    }
    if claims_digest != bundle.device_claims_digest {
        return Err(EngineError::Invalid(
            "device claims do not hash to the signed deviceClaimsDigest",
        ));
    }

    let policy = to_policy(&bundle.policy)?;
    let header = DeviceBundleHeader {
        protocol_version: bundle.protocol_version,
        channel_id: &bundle.channel_id,
        epoch_id: &bundle.epoch_id,
        epoch_number: bundle.epoch_number,
        previous_epoch_id: bundle.previous_epoch_id.as_deref(),
        created_by: &bundle.created_by,
        created_at: bundle.created_at,
        member_set_hash: &bundle.member_set_hash,
        previous_member_set_hash: bundle.previous_member_set_hash.as_deref(),
        previous_bundle_cid: bundle.previous_bundle_cid.as_deref(),
        epoch_key_commitment: &bundle.epoch_key_commitment,
        policy: &policy,
        device_wraps_digest: &bundle.device_wraps_digest,
        device_claims_digest: &bundle.device_claims_digest,
    };
    wire::verify_device_bundle(&signing, &header, &signature)?;

    // ⚡⚡ **And the lists must be the same list.** Everything above proves the bundle is intact — and
    // intact is exactly what a bundle wrapping a key for a device its own snapshot never mentions would
    // be, because the signature covers the digests and every one of them would be correct. Every roster
    // in the system is drawn from the member set, so a passenger admitted this way reads the channel
    // while appearing in no list of who can.
    let recipients: Vec<DeviceRecipient> = bundle
        .device_wraps
        .iter()
        .map(|w| DeviceRecipient {
            did: &w.member_did,
            key_id: &w.key_id,
        })
        .collect();
    let key_ids: Vec<Vec<&str>> = bundle
        .device_snapshot
        .iter()
        .map(|s| s.key_ids.iter().map(String::as_str).collect())
        .collect();
    let snapshots: Vec<DeviceSnapshot> = bundle
        .device_snapshot
        .iter()
        .zip(&key_ids)
        .map(|(s, ids)| DeviceSnapshot {
            did: &s.did,
            identity_cid: &s.identity_cid,
            identity_seq: s.identity_seq,
            key_ids: ids,
        })
        .collect();
    let missed: Vec<NotWrapped> = bundle
        .not_wrapped
        .iter()
        .map(|n| NotWrapped {
            did: &n.did,
            identity_cid: &n.identity_cid,
            identity_seq: n.identity_seq,
        })
        .collect();
    coverage::verify_device_coverage(
        &CoverageView {
            members: &entries,
            recipients: &recipients,
            snapshots: &snapshots,
            not_wrapped: &missed,
        },
        &Default::default(),
        &Default::default(),
    )
    .map_err(coverage_refused)?;
    Ok(())
}

/// Whether `next` is the chain's height after `previous`, and what it changed.
///
/// ⚡ **The other half of [`verify_epoch_bundle`], and neither is the other.** That one proves a
/// bundle is intact and self-consistent; a stranger can produce one of those for a channel they have
/// never been in, because an ECDH wrap is addressed to a *published* public key. This one says
/// whether the chain accepts it: the right height, a minter the previous signed set names, and roles
/// nobody restated on the way through.
///
/// ⚡⚡ **It verifies both bundles itself, and that is the point.** This reads two member sets, and a
/// member set nobody checked is a list its own author chose — so an earlier draft asked the caller to
/// verify first. A rule whose safety depends on four callers each remembering a second call is the
/// same divergence this function exists to end, one indirection further along. The cost is one extra
/// signature check per step of a sweep, which is nothing beside the fetch that produced the record.
///
/// ⚠ It is not an identity check. That the signing key belongs to `createdBy` is the identity
/// record's job and is out of band by design.
///
/// `creator_did` is the channel's creator, which a caller walking a chain already established with
/// [`verify_epoch_genesis`]. It is what `mayMint`/`mayAdmit: creator` are measured against.
pub fn verify_epoch_transition(
    previous: &EngineBundle,
    next: &EngineBundle,
    creator_did: &str,
) -> Result<EngineTransitionDelta> {
    verify_epoch_bundle(previous)?;
    verify_epoch_bundle(next)?;
    let before = entries_of(previous);
    let after = entries_of(next);
    let (before_policy, after_policy) = (to_policy(&previous.policy)?, to_policy(&next.policy)?);
    let delta = transition::verify_epoch_transition(
        &view(previous, &before, &before_policy),
        &view(next, &after, &after_policy),
        creator_did,
    )
    .map_err(refused)?;
    Ok(delta_of(delta))
}

/// Whether a channel's first epoch is one a chain may start from: minted by the channel's creator,
/// and naming them.
///
/// A channel's identifier is the rkey of a record in its creator's own repository, so who the creator
/// is cannot be moved by an index. That anchor is the whole of the genesis rule.
///
/// Verifies the bundle itself first, for the reason given on [`verify_epoch_transition`].
pub fn verify_epoch_genesis(first: &EngineBundle, creator_did: &str) -> Result<()> {
    verify_epoch_bundle(first)?;
    let entries = entries_of(first);
    let policy = to_policy(&first.policy)?;
    transition::verify_epoch_genesis(&view(first, &entries, &policy), creator_did).map_err(refused)
}

fn view<'a>(
    bundle: &'a EngineBundle,
    entries: &'a [MemberSetEntry],
    policy: &'a Policy,
) -> EpochView<'a> {
    EpochView {
        channel_id: &bundle.channel_id,
        epoch_id: &bundle.epoch_id,
        epoch_number: bundle.epoch_number,
        previous_epoch_id: bundle.previous_epoch_id.as_deref(),
        created_by: &bundle.created_by,
        created_at: bundle.created_at,
        member_set: entries,
        member_set_hash: &bundle.member_set_hash,
        previous_member_set_hash: bundle.previous_member_set_hash.as_deref(),
        policy,
    }
}

fn entries_of(bundle: &EngineBundle) -> Vec<MemberSetEntry> {
    bundle
        .member_set
        .iter()
        .map(|e| MemberSetEntry {
            did: e.did.clone(),
            role: role_of(e.is_operator),
        })
        .collect()
}

fn delta_of(delta: TransitionDelta) -> EngineTransitionDelta {
    EngineTransitionDelta {
        added: delta.added,
        removed: delta.removed,
    }
}

/// A refusal as an engine error.
///
/// ⓘ The DID inside a refusal is dropped here on purpose: [`EngineError`] carries `&'static str` by
/// design, so nothing it returns can be a channel for data. The message names *what* was wrong, and a
/// caller that needs *who* has both member sets in hand already.
fn refused(refusal: Refusal) -> EngineError {
    EngineError::Invalid(match refusal {
        Refusal::NotThisChannel => "the two epochs are not about the same channel",
        Refusal::NotTheNextNumber { .. } => "it is not the next epoch number",
        Refusal::DoesNotFollowThePredecessor => "it does not name the epoch before it",
        Refusal::MinterNotNamed => "it was minted by somebody the previous epoch did not name",
        Refusal::GenesisNotByTheCreator => {
            "the first epoch was not minted by the channel's creator"
        }
        Refusal::CreatorNotInGenesis => "the first epoch does not name its own creator",
        Refusal::MintedBeforeItsPredecessor { .. } => "it is dated before the epoch it follows",
        Refusal::BuiltOnADifferentPredecessor { .. } => {
            "it was built on a different member set from the epoch before it"
        }
        Refusal::RulesVersionUnsupported { .. } => {
            "it is judged by a rules version this build does not implement"
        }
        Refusal::RulesVersionWentBackwards { .. } => "it moves the channel's rules backwards",
        Refusal::NotPermittedToMint(_) => "its minter is not allowed to mint in this channel",
        Refusal::NotPermittedToChangeTheRules(_) => {
            "its minter is not allowed to change this channel's rules"
        }
        Refusal::NotPermittedToAdmit(_) => "its minter is not allowed to admit anybody here",
        Refusal::ChannelIsClosed => "the channel is closed and this epoch adds someone",
        Refusal::SelfAdmissionIsNotJustThemselves(_) => {
            "a newcomer's own admission changed something besides admitting them"
        }
        Refusal::DuplicateMember(_) => "a member set names somebody twice",
        Refusal::RoleChanged(_) => "a member's role changed in a mint",
        Refusal::NewcomerIsOperator(_) => "a newcomer arrived as an operator",
        Refusal::RecipientNotNamed(_) => {
            "a key is wrapped for somebody the member set does not name"
        }
        Refusal::MemberNotWrappedFor(_) => "a named member has no wrapped key",
        Refusal::DuplicateRecipient(_) => "somebody is wrapped for more than once",
        _ => "the epoch was refused",
    })
}

/// A device refusal as an engine error. The key id is dropped for the same reason a DID is above.
fn device_refused(refusal: device::DeviceRefusal) -> EngineError {
    use device::DeviceRefusal as D;
    EngineError::Invalid(match refusal {
        D::NotSignedByTheIdentity(_) => "a device key is not signed by this identity",
        D::KeyIdIsNotItsContents { .. } => "a device key does not match its own id",
        D::WrongSubject(_) => "a device key belongs to a different account",
        D::ImpossibleWindow(_) => "a device key expires no later than it begins",
        D::LifetimeTooLong { .. } => "a device key claims a longer life than the protocol allows",
        D::BackdatedWindow(_) => "a device key is valid from before it was made",
        D::MalformedPublicKey(_) => "a device key carries a public key nobody can wrap to",
        D::TooManyDeviceKeys { .. } => {
            "this identity lists more device keys than the protocol allows"
        }
        D::DuplicateKeyId(_) => "a device key is listed twice",
        D::RevokedBeforeIssued(_) => "a device key was revoked before it was made",
        _ => "a device key was refused",
    })
}

/// Rebuild the protocol-layer packages from the record's own device list.
fn to_device_packages(keys: &[EngineDeviceKey]) -> Result<Vec<DeviceKeyPackage>> {
    keys.iter()
        .map(|d| {
            Ok(DeviceKeyPackage {
                key_id: d.key_id.clone(),
                did: d.did.clone(),
                device_id: d.device_id.clone(),
                ecdh_public: to_array::<65>(&d.ecdh_public, "device ecdh public must be 65 bytes")?,
                mlkem_public: d.mlkem_public.clone(),
                not_before: d.not_before,
                not_after: d.not_after,
                created_at: d.created_at,
                revoked_at: d.revoked_at,
                signature: to_array::<64>(&d.signature, "device signature must be 64 bytes")?,
            })
        })
        .collect()
}

fn to_engine_device_key(pkg: &DeviceKeyPackage) -> EngineDeviceKey {
    EngineDeviceKey {
        key_id: pkg.key_id.clone(),
        did: pkg.did.clone(),
        device_id: pkg.device_id.clone(),
        ecdh_public: pkg.ecdh_public.to_vec(),
        mlkem_public: pkg.mlkem_public.clone(),
        not_before: pkg.not_before,
        not_after: pkg.not_after,
        created_at: pkg.created_at,
        revoked_at: pkg.revoked_at,
        signature: pkg.signature.to_vec(),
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
        is_operator: matches!(e.role, Role::Operator),
    }
}

fn device_wrap(member_did: String, key_id: String, w: WrappedEpochKey) -> EngineWrappedKey {
    EngineWrappedKey {
        member_did,
        key_id,
        ephemeral_public: w.ephemeral_public.to_vec(),
        iv: w.iv.to_vec(),
        encrypted_key: w.encrypted_key,
        kem_ciphertext: w.kem_ciphertext,
    }
}

/// The two digests a protocol-5 bundle signs, computed from the boundary types.
///
/// ⓘ One function, used by the minter and by the verifier. Two copies of a canonicalisation are two
/// canonicalisations, and the second one is discovered by a signature that stops checking out.
fn digests(
    wraps: &[EngineWrappedKey],
    snapshot: &[EngineDeviceSnapshot],
    not_wrapped: &[EngineNotWrapped],
) -> Result<(String, String)> {
    let recipients: Vec<DeviceRecipient> = wraps
        .iter()
        .map(|w| DeviceRecipient {
            did: &w.member_did,
            key_id: &w.key_id,
        })
        .collect();
    let converted: Vec<WrappedEpochKey> = wraps
        .iter()
        .cloned()
        .map(to_wrapped_epoch_key)
        .collect::<Result<_>>()?;
    let entries: Vec<DeviceWrapDigestEntry> = recipients
        .iter()
        .zip(&converted)
        .map(|(recipient, wrapped)| DeviceWrapDigestEntry { recipient, wrapped })
        .collect();
    let wraps_digest = wire::device_wraps_digest(&entries);

    let key_ids: Vec<Vec<&str>> = snapshot
        .iter()
        .map(|s| s.key_ids.iter().map(String::as_str).collect())
        .collect();
    let snapshots: Vec<DeviceSnapshot> = snapshot
        .iter()
        .zip(&key_ids)
        .map(|(s, ids)| DeviceSnapshot {
            did: &s.did,
            identity_cid: &s.identity_cid,
            identity_seq: s.identity_seq,
            key_ids: ids,
        })
        .collect();
    let missed: Vec<NotWrapped> = not_wrapped
        .iter()
        .map(|n| NotWrapped {
            did: &n.did,
            identity_cid: &n.identity_cid,
            identity_seq: n.identity_seq,
        })
        .collect();
    Ok((
        wraps_digest,
        wire::device_claims_digest(&snapshots, &missed),
    ))
}

/// Read the boundary policy into the protocol's own type.
///
/// ⚠ Every token is refused rather than defaulted. A policy field that fell back to a value when it
/// could not be read would be the *"no field ⇒ no check"* failure with an extra step: the epoch would
/// verify under rules nobody wrote.
fn to_policy(p: &EnginePolicy) -> Result<Policy> {
    Ok(Policy {
        rules_version: p.rules_version,
        join: match p.join.as_str() {
            "open" => Join::Open,
            "invite" => Join::Invite,
            "gated" => Join::Gated,
            "closed" => Join::Closed,
            _ => return Err(EngineError::Invalid("unknown join policy")),
        },
        gate: match &p.gate {
            None => None,
            // ⚡ The pairing is checked here because the protocol type cannot express a wrong one: an
            // epoch-code gate has no public key and a question gate is nothing without one.
            Some(g) => Some(match (g.kind.as_str(), g.public_key.as_deref()) {
                ("epoch-code", None) => Gate::EpochCode,
                ("question", Some(key)) => Gate::Question {
                    public_key: key.to_string(),
                },
                _ => return Err(EngineError::Invalid("unknown or malformed gate")),
            }),
        },
        may_mint: to_authority(&p.may_mint)?,
        may_admit: to_authority(&p.may_admit)?,
        may_change_policy: to_authority(&p.may_change_policy)?,
        self_admit: p.self_admit,
    })
}

/// A protocol-5 bundle above genesis names the predecessor it was built on, both ways.
///
/// ⚡⚡ **`Option` is genesis's, not a writer's.** Both fields exist as options because height 1 has no
/// predecessor and no encoding can supply a statement nobody made — the same rule the epoch-key
/// commitment applies to `previousBundleCid`. What they must never be is *optional to state*: an
/// optional field is a check a writer can decline, and the rule checks a claim rather than deciding
/// whether the claim was worth making.
///
/// ⓘ The two are not duplicates of each other. The member-set hash is what a verifier can check
/// offline against a predecessor already in hand; the CID is what pins *which* of two rivals at that
/// height — and the engine can only carry it, because computing a record's address is the host's.
fn names_its_predecessor(
    epoch_number: u64,
    previous_member_set_hash: Option<&str>,
    previous_bundle_cid: Option<&str>,
) -> Result<()> {
    let genesis = epoch_number == 1;
    let named = previous_member_set_hash.is_some() && previous_bundle_cid.is_some();
    let silent = previous_member_set_hash.is_none() && previous_bundle_cid.is_none();
    match (genesis, named, silent) {
        (true, _, true) => Ok(()),
        (true, _, _) => Err(EngineError::Invalid(
            "the genesis epoch names a predecessor",
        )),
        (false, true, _) => Ok(()),
        (false, _, _) => Err(EngineError::Invalid(
            "an epoch above genesis must name the epoch it was built on",
        )),
    }
}

fn to_authority(token: &str) -> Result<Authority> {
    match token {
        "any-member" => Ok(Authority::AnyMember),
        "operators" => Ok(Authority::Operators),
        "creator" => Ok(Authority::Creator),
        _ => Err(EngineError::Invalid("unknown authority")),
    }
}

/// The rules a new channel is created with, so a caller does not have to spell out seven fields to say
/// *the ordinary thing*. ⓘ `mayChangePolicy: creator` is D42.3's default, and the one value here that
/// is a decision rather than a convenience.
pub fn default_policy() -> EnginePolicy {
    EnginePolicy {
        rules_version: wisy_protocol::policy::RULES_VERSION_FLOOR,
        join: Join::Open.as_wire().to_string(),
        gate: None,
        may_mint: Authority::AnyMember.as_wire().to_string(),
        may_admit: Authority::AnyMember.as_wire().to_string(),
        may_change_policy: Authority::Creator.as_wire().to_string(),
        self_admit: false,
    }
}

/// A coverage refusal as an engine error. The DID and key id are dropped for the reason [`refused`]
/// gives: [`EngineError`] carries `&'static str` so nothing it returns can be a channel for data.
fn coverage_refused(refusal: CoverageRefusal) -> EngineError {
    use CoverageRefusal as C;
    EngineError::Invalid(match refusal {
        C::RecipientDeviceNotNamed { .. } => {
            "a key is wrapped for a device this epoch does not list"
        }
        C::DeviceNotWrappedFor { .. } => "a device this epoch lists as live has no wrapped key",
        C::DuplicateDeviceRecipient { .. } => "a device key is wrapped for more than once",
        C::ContradictoryDeviceClaim { .. } => "a member is claimed about twice",
        C::ClaimAboutANonMember { .. } => "the epoch claims something about a non-member",
        C::IncompleteDeviceCoverage { .. } => {
            "a member of the epoch is claimed about in neither list"
        }
        C::RevokedDeviceWrapped { .. } => "a key is wrapped for a device that was not live",
        C::UnjustifiedNotWrapped { .. } => {
            "a member was called unaddressable while their record had a live key"
        }
        C::SequenceIsNotTheRecords { .. } => {
            "a cited identity sequence is not the one that record carries"
        }
        C::StaleIdentitySnapshot { .. } => {
            "it cites an identity record older than one the chain already cited"
        }
        C::MinterKeyIsNotTheirs { .. } => {
            "the bundle's signing key is not the one its minter publishes"
        }
        _ => "the epoch's device coverage was refused",
    })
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

fn to_engine_fp(fp: Fingerprints) -> EngineFingerprints {
    EngineFingerprints {
        ecdh: fp.ecdh,
        mlkem: fp.mlkem,
        signing: fp.signing,
        identity: fp.identity,
    }
}

fn from_engine_fp(fp: &EngineFingerprints) -> Fingerprints {
    Fingerprints {
        ecdh: fp.ecdh.clone(),
        mlkem: fp.mlkem.clone(),
        signing: fp.signing.clone(),
        identity: fp.identity.clone(),
    }
}

fn to_engine_env(env: admission::PassphraseEnvelope) -> EnginePassphraseEnvelope {
    EnginePassphraseEnvelope {
        salt: env.salt,
        iv: env.iv,
        ciphertext: env.ciphertext,
    }
}

fn from_engine_env(env: &EnginePassphraseEnvelope) -> admission::PassphraseEnvelope {
    admission::PassphraseEnvelope {
        salt: env.salt.clone(),
        iv: env.iv.clone(),
        ciphertext: env.ciphertext.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::EngineMember;
    use wisy_crypto::sign::Ed25519KeyPair;

    fn scalar(seed: u8) -> [u8; 32] {
        let mut s = [0u8; 32];
        for (i, b) in s.iter_mut().enumerate() {
            *b = (i as u8).wrapping_add(seed);
        }
        s
    }

    fn engine(did: &str, seed: u8) -> Engine {
        Engine::from_scalar_with_pq_root(did, &scalar(seed), &[seed; 16]).unwrap()
    }

    fn devices(identity_seq: u64, keys: Vec<EngineDeviceKey>) -> EngineDeviceList {
        EngineDeviceList { identity_seq, keys }
    }

    const NOW: u64 = 1_721_800_000_000;
    const RKEY: &str = "3kbundlerkeyone";

    /// A member with one live device key, as a minter would have read them.
    ///
    /// ⓘ `&mut` because minting installs: the engine that owns the key is the engine that can open a
    /// wrap addressed to it, and a test that had to hand the seed back would be testing the host.
    fn member_of(e: &mut Engine, operator: bool) -> EngineMember {
        let mint = e.mint_device_key("dev", NOW);
        EngineMember {
            did: e.did().to_string(),
            is_operator: operator,
            identity_cid: format!("bafy-{}", e.did()),
            identity_seq: 1,
            device_keys: vec![mint.key],
        }
    }

    fn provision(alice: &mut Engine, members: Vec<EngineMember>) -> EngineBundle {
        provision_at(alice, 1, None, members)
    }

    /// ⓘ The predecessor is passed whole rather than as a number, because protocol 5 binds *which* of
    /// two rivals at that height this epoch was built on — a test that could only name the height
    /// would be one that cannot express the contested case at all.
    fn provision_at(
        minter: &mut Engine,
        number: u64,
        previous: Option<&EngineBundle>,
        members: Vec<EngineMember>,
    ) -> EngineBundle {
        minter
            .provision_epoch(EngineProvisionParams {
                channel_id: "chan".into(),
                epoch_id: format!("chan_epoch_{number}"),
                bundle_rkey: format!("3kbundle{number}"),
                epoch_number: number,
                previous_epoch_id: previous.map(|p| p.epoch_id.clone()),
                previous_member_set_hash: previous.map(|p| p.member_set_hash.clone()),
                previous_bundle_cid: previous.map(|p| format!("bafy-{}", p.epoch_id)),
                created_at: NOW,
                policy: default_policy(),
                members,
            })
            .unwrap()
    }

    #[test]
    fn full_provision_unwrap_and_message_roundtrip() {
        let mut alice = engine("did:plc:alice", 1);
        let mut bob = engine("did:plc:bob", 2);
        let members = vec![member_of(&mut alice, true), member_of(&mut bob, false)];
        let bundle = provision(&mut alice, members);

        // The bundle is signed by Alice and verifies.
        assert_eq!(bundle.signing_public_key, alice.signing_public());
        assert_eq!(bundle.device_wraps.len(), 2);
        assert!(bundle.not_wrapped.is_empty());
        assert_eq!(bundle.protocol_version, PROTOCOL_VERSION);
        verify_epoch_bundle(&bundle).unwrap();

        // Bob opens the wrap addressed to his device and now holds the epoch.
        bob.unwrap_epoch(&bundle, "3kbundle1").unwrap();
        assert!(bob.holds_epoch("chan_epoch_1"));
        assert!(alice.holds_epoch("chan_epoch_1"));

        // Alice sends, Bob reads.
        let msg = alice
            .seal_message("chan_epoch_1", "devA", 0, b"hello bob")
            .unwrap();
        assert_eq!(bob.open_message(&msg).unwrap(), b"hello bob");

        // Both derive the same members-only channel tag.
        assert_eq!(
            alice.channel_tag("chan_epoch_1", "chan").unwrap(),
            bob.channel_tag("chan_epoch_1", "chan").unwrap()
        );
    }

    #[test]
    fn a_non_member_has_no_wrap_to_try() {
        let mut alice = engine("did:plc:alice", 1);
        let mut bob = engine("did:plc:bob", 2);
        let mut mallory = engine("did:plc:mallory", 9);
        let members = vec![member_of(&mut alice, true), member_of(&mut bob, false)];
        let bundle = provision(&mut alice, members);

        // ⚡ Mallory holds device keys of her own — she simply is not addressed. The refusal names that
        // rather than a decryption failure, because it is a fact about the epoch and not about a key.
        mallory.mint_device_key("hers", NOW);
        assert_eq!(
            mallory.unwrap_epoch(&bundle, "3kbundle1").err(),
            Some(EngineError::Invalid(
                "no wrap in this epoch is addressed to a device key this engine holds"
            ))
        );
        assert!(!mallory.holds_epoch("chan_epoch_1"));
    }

    #[test]
    fn a_wrap_read_from_the_wrong_record_does_not_open() {
        // ⚠ The rkey is not in the bundle — a record cannot state its own address — so it is the one
        // piece of the wrap context the caller supplies, and it fails closed.
        let mut alice = engine("did:plc:alice", 1);
        let mut bob = engine("did:plc:bob", 2);
        let members = vec![member_of(&mut alice, true), member_of(&mut bob, false)];
        let bundle = provision(&mut alice, members);

        assert_eq!(
            bob.unwrap_epoch(&bundle, "3ksomeotherrkey").err(),
            Some(EngineError::Crypto("decryption failed"))
        );
        assert!(bob.unwrap_epoch(&bundle, "3kbundle1").is_ok());
    }

    #[test]
    fn a_root_that_does_not_commit_to_this_epoch_is_refused_after_it_decrypts() {
        // ⚡⚡ What manifest item 11 buys on the ordinary path: the wrap opens — it really is a wrap for
        // Bob's device, minted by Alice, at this rkey — and the epoch it belongs to is still checked.
        // Here the bundle's stated predecessor is edited after signing, so the root no longer commits.
        let mut alice = engine("did:plc:alice", 1);
        let mut bob = engine("did:plc:bob", 2);
        let members = vec![member_of(&mut alice, true), member_of(&mut bob, false)];
        let mut bundle = provision(&mut alice, members);
        bundle.previous_bundle_cid = Some("bafy-a-different-predecessor".into());

        assert_eq!(
            bob.unwrap_epoch(&bundle, "3kbundle1").err(),
            Some(EngineError::Invalid(
                "the unwrapped root does not commit to this epoch"
            ))
        );
    }

    #[test]
    fn a_member_with_no_live_device_key_is_stated_rather_than_skipped() {
        // ⚡⚡ The difference D35 rests on. Bob published a key that expired before this epoch: he is
        // not wrapped for, and the epoch *says so* under its own signature. A minter that quietly
        // omitted him would be indistinguishable from one that never read his record.
        let mut alice = engine("did:plc:alice", 1);
        let mut bob = engine("did:plc:bob", 2);
        let stale = bob.mint_device_key("old", NOW - 60 * 24 * 60 * 60 * 1000);

        let members = vec![
            member_of(&mut alice, true),
            EngineMember {
                did: bob.did().to_string(),
                is_operator: false,
                identity_cid: "bafy-bob".into(),
                identity_seq: 1,
                device_keys: vec![stale.key],
            },
        ];
        let bundle = provision(&mut alice, members);

        assert_eq!(bundle.device_wraps.len(), 1);
        assert_eq!(bundle.not_wrapped.len(), 1);
        assert_eq!(bundle.not_wrapped[0].did, "did:plc:bob");
        assert_eq!(bundle.member_set.len(), 2);
        verify_epoch_bundle(&bundle).unwrap();
        assert!(bob.unwrap_epoch(&bundle, "3kbundle1").is_err());
    }

    #[test]
    fn an_epoch_its_minter_is_not_a_member_of_is_refused() {
        let mut alice = engine("did:plc:alice", 1);
        let mut bob = engine("did:plc:bob", 2);
        let members = vec![member_of(&mut bob, false)];
        assert_eq!(
            alice
                .provision_epoch(EngineProvisionParams {
                    channel_id: "chan".into(),
                    epoch_id: "chan_epoch_1".into(),
                    bundle_rkey: RKEY.into(),
                    epoch_number: 1,
                    previous_epoch_id: None,
                    previous_member_set_hash: None,
                    previous_bundle_cid: None,
                    created_at: NOW,
                    policy: default_policy(),
                    members,
                })
                .err(),
            Some(EngineError::Invalid(
                "an epoch's minter must be one of its members"
            ))
        );
    }

    #[test]
    fn a_device_key_reloaded_from_its_stored_seed_opens_the_same_wrap() {
        // ⚡ The lifecycle D45 describes, end to end: the host keeps one value, hands it back next
        // session, and the same wraps open. Nothing else about the device is persisted.
        let mut alice = engine("did:plc:alice", 1);
        let mut bob = engine("did:plc:bob", 2);
        let mint = bob.mint_device_key("phone", NOW);
        let members = vec![
            member_of(&mut alice, true),
            EngineMember {
                did: bob.did().to_string(),
                is_operator: false,
                identity_cid: "bafy-bob".into(),
                identity_seq: 1,
                device_keys: vec![mint.key.clone()],
            },
        ];
        let bundle = provision(&mut alice, members);

        let mut next_session = engine("did:plc:bob", 2);
        assert!(!next_session.holds_device_key(&mint.key.key_id));
        next_session
            .load_device_key(&mint.key.key_id, &mint.seed)
            .unwrap();
        next_session.unwrap_epoch(&bundle, "3kbundle1").unwrap();
        assert!(next_session.holds_epoch("chan_epoch_1"));

        // And forgetting the device key is what makes the epoch unreachable again.
        next_session.forget_device_key(&mint.key.key_id);
        let mut third = engine("did:plc:bob", 2);
        assert!(third.unwrap_epoch(&bundle, "3kbundle1").is_err());
    }

    #[test]
    fn message_needs_the_held_key() {
        let alice = engine("did:plc:alice", 1);
        // No epoch provisioned/unwrapped yet.
        assert_eq!(
            alice
                .seal_message("chan_epoch_1", "devA", 0, b"x")
                .unwrap_err(),
            EngineError::Invalid("epoch key not held")
        );
    }

    #[test]
    fn epoch_ref_roundtrip_through_engine() {
        let mut alice = engine("did:plc:alice", 1);
        let members = vec![member_of(&mut alice, true)];
        provision(&mut alice, members);
        let reference = EngineEpochRef {
            channel_id: "chan".into(),
            epoch_id: "chan_epoch_1".into(),
            epoch_number: 1,
            previous_epoch_id: None,
        };
        let env = alice.encrypt_epoch_ref("chan_epoch_1", &reference).unwrap();
        assert_eq!(
            alice.decrypt_epoch_ref("chan_epoch_1", &env).unwrap(),
            reference
        );
    }

    #[test]
    fn forget_epoch_drops_the_key() {
        let mut alice = engine("did:plc:alice", 1);
        let members = vec![member_of(&mut alice, true)];
        provision(&mut alice, members);
        assert!(alice.holds_epoch("chan_epoch_1"));
        alice.forget_epoch("chan_epoch_1");
        assert!(!alice.holds_epoch("chan_epoch_1"));
        assert_eq!(
            alice
                .seal_message("chan_epoch_1", "devA", 0, b"x")
                .unwrap_err(),
            EngineError::Invalid("epoch key not held")
        );
    }

    #[test]
    fn bad_scalar_length_is_rejected() {
        assert_eq!(
            Engine::from_scalar_with_pq_root("did:plc:x", &[0u8; 16], b"pq").err(),
            Some(EngineError::Invalid("identity scalar must be 32 bytes"))
        );
    }

    // --- sealing a value to yourself ----------------------------------------

    #[test]
    fn a_self_index_value_comes_back_on_a_new_engine_from_the_same_scalar() {
        // The claim the whole primitive exists for: restore the identity somewhere that has never
        // seen this channel, and the address on your own record still reads.
        let sealed = engine("did:plc:a", 1).seal_self_index("at://did:plc:a/coll/rkey");
        assert_eq!(
            engine("did:plc:a", 1).open_self_index(&sealed).unwrap(),
            "at://did:plc:a/coll/rkey"
        );
    }

    #[test]
    fn another_identity_cannot_open_a_self_index_value() {
        let sealed = engine("did:plc:a", 1).seal_self_index("at://did:plc:a/coll/rkey");
        assert!(engine("did:plc:b", 2).open_self_index(&sealed).is_err());
    }

    #[test]
    fn a_malformed_self_index_envelope_is_refused_rather_than_panicking() {
        let e = engine("did:plc:a", 1);
        let short = EngineSealedField {
            iv: b64(&[0u8; 8]),
            ciphertext: b64(&[0u8; 32]),
        };
        assert_eq!(
            e.open_self_index(&short).err(),
            Some(EngineError::Invalid("sealed field iv must be 12 bytes"))
        );
    }

    // --- identity records ---------------------------------------------------

    #[test]
    fn identity_record_sign_and_verify() {
        let alice = engine("did:plc:alice", 1);
        let record = alice.sign_identity_record(
            "2026-07-25T00:00:00.000Z",
            Some("alice.wisy.network"),
            devices(1, vec![]),
        );
        assert_eq!(
            verify_identity_record(&record).unwrap(),
            alice.fingerprints()
        );
    }

    #[test]
    fn a_minted_device_key_travels_in_the_identity_record_and_verifies_with_it() {
        let mut alice = engine("did:plc:alice", 1);
        let mint = alice.mint_device_key("phone", 1_721_800_000_000);
        assert!(!mint.seed.is_empty());
        assert_eq!(mint.key.did, "did:plc:alice");

        let record = alice.sign_identity_record(
            "2026-07-25T00:00:00.000Z",
            None,
            devices(3, vec![mint.key]),
        );
        assert_eq!(record.identity_seq, 3);
        assert!(verify_identity_record(&record).is_ok());
    }

    #[test]
    fn a_device_key_from_another_account_is_refused_by_the_record() {
        // ⚡ The record signature alone would pass this: Alice really did sign a list saying so. What
        // refuses it is that the package inside carries Bob's identity signature and Bob's DID.
        let alice = engine("did:plc:alice", 1);
        let mut bob = engine("did:plc:bob", 2);
        let borrowed = bob.mint_device_key("phone", 1_721_800_000_000).key;

        let record = alice.sign_identity_record(
            "2026-07-25T00:00:00.000Z",
            None,
            devices(1, vec![borrowed]),
        );
        assert_eq!(
            verify_identity_record(&record).err(),
            Some(EngineError::Invalid(
                "a device key belongs to a different account"
            ))
        );
    }

    #[test]
    fn quietly_dropping_a_device_from_the_list_breaks_the_record_signature() {
        // Revocation is a positive statement, so the record signs the list itself. Removing a line
        // from a published record leaves every package's own signature intact and the record's broken.
        let mut alice = engine("did:plc:alice", 1);
        let phone = alice.mint_device_key("phone", 1_721_800_000_000).key;
        let laptop = alice.mint_device_key("laptop", 1_721_800_000_000).key;
        let mut record = alice.sign_identity_record(
            "2026-07-25T00:00:00.000Z",
            None,
            devices(1, vec![phone.clone(), laptop]),
        );
        assert!(verify_identity_record(&record).is_ok());

        record.device_keys.retain(|d| d.key_id == phone.key_id);
        assert_eq!(
            verify_identity_record(&record).err(),
            Some(EngineError::Crypto("bad signature"))
        );
    }

    #[test]
    fn identity_record_lying_about_a_fingerprint_is_rejected() {
        let alice = engine("did:plc:alice", 1);
        let mut record =
            alice.sign_identity_record("2026-07-25T00:00:00.000Z", None, devices(1, vec![]));
        // Claim a signing fingerprint the keys don't produce (as a key-swap attacker would).
        record.fingerprints.signing = "forged-fingerprint".into();
        assert_eq!(
            verify_identity_record(&record).err(),
            Some(EngineError::Invalid(
                "identity fingerprints do not match keys"
            ))
        );
    }

    #[test]
    fn identity_record_tampered_key_breaks_the_signature() {
        let alice = engine("did:plc:alice", 1);
        let mut record =
            alice.sign_identity_record("2026-07-25T00:00:00.000Z", None, devices(1, vec![]));
        // Flip a signing-public byte AND update its fingerprint so the consistency check passes but the
        // signature (over the original key) no longer verifies.
        record.signing_public[0] ^= 0xff;
        record.fingerprints = to_engine_fp(fingerprints_from_public(
            &record.did,
            &record.ecdh_public,
            &record.mlkem_public,
            &to_array::<32>(&record.signing_public, "32").unwrap(),
        ));
        assert!(verify_identity_record(&record).is_err());
    }

    #[test]
    fn rotation_continuity_chain_verifies() {
        // Same DID, re-keyed (a new scalar). The old identity attests to the new one.
        let old = engine("did:plc:alice", 1);
        let new = engine("did:plc:alice", 5);
        let new_fp = new.fingerprints().identity;
        let rotated_at = "2026-07-25T01:00:00.000Z";

        let proof = old.attest_successor(&new_fp, rotated_at);
        assert_eq!(proof.prev_identity_fp, old.fingerprints().identity);

        let record = new.sign_rotated_identity_record(
            "2026-07-25T01:00:00.000Z",
            Some("alice.wisy.network"),
            rotated_at,
            proof,
            devices(2, vec![]),
        );
        assert_eq!(verify_identity_record(&record).unwrap(), new.fingerprints());
    }

    #[test]
    fn rotation_proof_from_the_wrong_previous_key_fails() {
        let old = engine("did:plc:alice", 1);
        let new = engine("did:plc:alice", 5);
        let rotated_at = "2026-07-25T01:00:00.000Z";
        let mut proof = old.attest_successor(&new.fingerprints().identity, rotated_at);

        // Substitute a different previous key: the proof no longer verifies under it.
        let impostor = engine("did:plc:eve", 9);
        proof.prev_signing_public_key = b64(&impostor.identity.signing_public());

        let record = new.sign_rotated_identity_record(
            "2026-07-25T01:00:00.000Z",
            None,
            rotated_at,
            proof,
            devices(2, vec![]),
        );
        assert_eq!(
            verify_identity_record(&record).err(),
            Some(EngineError::Crypto("bad signature"))
        );
    }

    // --- admission gates ----------------------------------------------------

    #[test]
    fn epoch_code_gate_admits_a_joiner_through_the_engine() {
        let mut alice = engine("did:plc:alice", 1);
        let members = vec![member_of(&mut alice, true)];
        provision(&mut alice, members);

        // Alice mints a one-time code gate from the held epoch; Bob redeems it and holds the key.
        let gate = alice
            .build_epoch_code_gate("chan_epoch_1", "J4K7-Q2ZP")
            .unwrap();
        let mut bob = engine("did:plc:bob", 2);
        bob.redeem_epoch_code_gate("chan_epoch_1", &gate, "J4K7-Q2ZP")
            .unwrap();
        assert!(bob.holds_epoch("chan_epoch_1"));

        // Proof the key is right: Alice's message opens for Bob.
        let msg = alice
            .seal_message("chan_epoch_1", "devA", 0, b"code-gate hi")
            .unwrap();
        assert_eq!(bob.open_message(&msg).unwrap(), b"code-gate hi");

        // A wrong code fails closed.
        let mut mallory = engine("did:plc:mallory", 9);
        assert_eq!(
            mallory
                .redeem_epoch_code_gate("chan_epoch_1", &gate, "WRONG")
                .err(),
            Some(EngineError::Crypto("decryption failed"))
        );
        assert!(!mallory.holds_epoch("chan_epoch_1"));
    }

    #[test]
    fn question_gate_admits_a_joiner_through_the_engine() {
        let mut alice = engine("did:plc:alice", 1);
        let members = vec![member_of(&mut alice, true)];
        provision(&mut alice, members);

        // Channel mints a question-gate; Alice wraps the held epoch for its public key (no answer).
        let q = create_question_gate("favorite color?blue");
        let env = alice
            .wrap_epoch_for_gate("chan_epoch_1", "chan", &q.gate_public)
            .unwrap();

        // Bob joins with the answer and holds the epoch key.
        let mut bob = engine("did:plc:bob", 2);
        bob.redeem_question_gate(
            "chan_epoch_1",
            "chan",
            &env,
            &q.wrapped_private,
            "favorite color?blue",
        )
        .unwrap();
        assert!(bob.holds_epoch("chan_epoch_1"));
        let msg = alice
            .seal_message("chan_epoch_1", "devA", 0, b"answer-gate hi")
            .unwrap();
        assert_eq!(bob.open_message(&msg).unwrap(), b"answer-gate hi");

        // A wrong answer never recovers the gate key.
        let mut mallory = engine("did:plc:mallory", 9);
        assert_eq!(
            mallory
                .redeem_question_gate("chan_epoch_1", "chan", &env, &q.wrapped_private, "red")
                .err(),
            Some(EngineError::Crypto("decryption failed"))
        );
        assert!(!mallory.holds_epoch("chan_epoch_1"));
    }

    // --- verify_epoch_bundle ------------------------------------------------
    //
    // The signature covers two hashes rather than the two lists, so every test here that tampers
    // with a list leaves the signature itself perfectly valid. That is the whole point: without the
    // recomputation, each of these bundles verifies.

    fn signed_bundle() -> EngineBundle {
        let mut alice = engine("did:plc:alice", 1);
        let mut bob = engine("did:plc:bob", 2);
        let members = vec![member_of(&mut alice, true), member_of(&mut bob, false)];
        provision(&mut alice, members)
    }

    #[test]
    fn a_bundle_straight_from_provision_verifies() {
        verify_epoch_bundle(&signed_bundle()).unwrap();
    }

    #[test]
    fn a_swapped_member_set_is_refused() {
        // Mallory writes herself into the set an accepted epoch names, which would let her mint the
        // next one. The signature still checks out; the hash does not.
        let mut bundle = signed_bundle();
        bundle.member_set[1].did = "did:plc:mallory".into();

        assert_eq!(
            verify_epoch_bundle(&bundle).err(),
            Some(EngineError::Invalid(
                "member set does not hash to the signed memberSetHash"
            ))
        );
    }

    #[test]
    fn a_member_set_out_of_canonical_order_is_refused() {
        let mut bundle = signed_bundle();
        bundle.member_set.reverse();

        assert!(verify_epoch_bundle(&bundle).is_err());
    }

    #[test]
    fn a_tampered_wrap_is_refused() {
        let mut bundle = signed_bundle();
        bundle.device_wraps[0].encrypted_key[0] ^= 0xff;

        assert_eq!(
            verify_epoch_bundle(&bundle).err(),
            Some(EngineError::Invalid(
                "device wraps do not hash to the signed deviceWrapsDigest"
            ))
        );
    }

    #[test]
    fn an_epoch_above_genesis_that_names_no_predecessor_is_refused() {
        // ⚠ Both fields are `Option` because genesis has no predecessor — never because a writer may
        // decline to state one. Verified by breaking each half separately, so a future change that
        // drops one check is caught by the test that names it.
        let mut alice = engine("did:plc:alice", 1);
        let mut bob = engine("did:plc:bob", 2);
        let alone = vec![member_of(&mut alice, true)];
        let both = vec![member_of(&mut alice, true), member_of(&mut bob, false)];
        let first = provision_at(&mut alice, 1, None, alone);
        let second = provision_at(&mut alice, 2, Some(&first), both);
        verify_epoch_bundle(&second).unwrap();

        for stripped in [
            EngineBundle {
                previous_member_set_hash: None,
                ..second.clone()
            },
            EngineBundle {
                previous_bundle_cid: None,
                ..second.clone()
            },
        ] {
            assert_eq!(
                verify_epoch_bundle(&stripped).err(),
                Some(EngineError::Invalid(
                    "an epoch above genesis must name the epoch it was built on"
                ))
            );
        }

        // And the converse: genesis has nothing to name, so naming something is a different lie.
        assert_eq!(
            verify_epoch_bundle(&EngineBundle {
                previous_bundle_cid: Some("bafy-out-of-nowhere".into()),
                ..first
            })
            .err(),
            Some(EngineError::Invalid(
                "the genesis epoch names a predecessor"
            ))
        );
    }

    #[test]
    fn an_edited_device_claim_is_refused() {
        // ⚡⚡ Why the claims are under the signature at all: without this digest the two lists ride
        // beside it, and a minter could deny ever having claimed anything — an absence speaking for
        // itself, one level up from the one `notWrapped` exists to stop.
        let mut bundle = signed_bundle();
        bundle.device_snapshot[0].identity_seq = 99;

        assert_eq!(
            verify_epoch_bundle(&bundle).err(),
            Some(EngineError::Invalid(
                "device claims do not hash to the signed deviceClaimsDigest"
            ))
        );
    }

    #[test]
    fn a_header_field_moved_after_signing_is_refused() {
        let mut bundle = signed_bundle();
        bundle.created_by = "did:plc:mallory".into();

        assert_eq!(
            verify_epoch_bundle(&bundle).err(),
            Some(EngineError::Crypto("bad signature"))
        );
    }

    #[test]
    fn another_identitys_key_does_not_verify_the_signature() {
        let mut bundle = signed_bundle();
        bundle.signing_public_key = engine("did:plc:mallory", 9).signing_public();

        assert_eq!(
            verify_epoch_bundle(&bundle).err(),
            Some(EngineError::Crypto("bad signature"))
        );
    }

    #[test]
    fn a_protocol_this_build_cannot_reproduce_is_refused_rather_than_guessed_at() {
        // Version 3 signs `JSON.stringify` of the header. Verifying it with the v4 transcript would
        // be a check that always fails; claiming it passed would be worse.
        let mut bundle = signed_bundle();
        bundle.protocol_version = 3;

        assert_eq!(
            verify_epoch_bundle(&bundle).err(),
            Some(EngineError::UnsupportedVersion(3))
        );
    }

    /// Re-sign a bundle after a test has edited it, so the only thing left to catch it is the rule.
    ///
    /// ⚡ The digests are recomputed too. A test that only re-signed would be caught by the digest
    /// check and would prove nothing about the rule it names — the failure has to arrive at the last
    /// gate, not the first.
    fn reseal(mut bundle: EngineBundle) -> EngineBundle {
        let signer = Ed25519KeyPair::from_seed(&[42u8; 32]);
        let (wraps_digest, claims_digest) = digests(
            &bundle.device_wraps,
            &bundle.device_snapshot,
            &bundle.not_wrapped,
        )
        .unwrap();
        bundle.device_wraps_digest = wraps_digest;
        bundle.device_claims_digest = claims_digest;

        let policy = to_policy(&bundle.policy).unwrap();
        let header = DeviceBundleHeader {
            protocol_version: bundle.protocol_version,
            channel_id: &bundle.channel_id,
            epoch_id: &bundle.epoch_id,
            epoch_number: bundle.epoch_number,
            previous_epoch_id: bundle.previous_epoch_id.as_deref(),
            created_by: &bundle.created_by,
            created_at: bundle.created_at,
            member_set_hash: &bundle.member_set_hash,
            previous_member_set_hash: bundle.previous_member_set_hash.as_deref(),
            previous_bundle_cid: bundle.previous_bundle_cid.as_deref(),
            epoch_key_commitment: &bundle.epoch_key_commitment,
            policy: &policy,
            device_wraps_digest: &bundle.device_wraps_digest,
            device_claims_digest: &bundle.device_claims_digest,
        };
        let signature = wire::sign_device_bundle(&signer, &header).to_vec();
        EngineBundle {
            signature,
            signing_public_key: signer.public_bytes().to_vec(),
            ..bundle
        }
    }

    #[test]
    fn a_key_wrapped_for_a_device_the_epoch_does_not_list_is_refused() {
        // The case `provision_epoch` cannot produce, because it builds every list from one argument. A
        // minter who wants a passenger has to sign a header whose member set covers two people and
        // whose wrap digest covers three — so it is built by hand, and every earlier check passes.
        let mut base = signed_bundle();
        base.device_wraps.push(EngineWrappedKey {
            member_did: "did:plc:mallory".into(),
            key_id: "mallory-phone".into(),
            ephemeral_public: vec![7u8; 65],
            iv: vec![7u8; NONCE_LEN],
            encrypted_key: vec![7u8; 48],
            kem_ciphertext: Some(vec![7u8; 1088]),
        });

        assert_eq!(
            verify_epoch_bundle(&reseal(base)).err(),
            Some(EngineError::Invalid(
                "a key is wrapped for a device this epoch does not list"
            ))
        );
    }

    #[test]
    fn a_device_the_epoch_calls_live_and_never_wraps_for_is_refused() {
        // ⚡⚡ D43's coverage obligation, from the other side: the minter says Bob's laptop was live and
        // then addresses nothing to it. Per key id, never a per-member boolean — a person whose phone
        // was covered and whose laptop was not is exactly the case a boolean cannot express.
        let mut base = signed_bundle();
        base.device_snapshot[1].key_ids.push("bob-laptop".into());

        assert_eq!(
            verify_epoch_bundle(&reseal(base)).err(),
            Some(EngineError::Invalid(
                "a device this epoch lists as live has no wrapped key"
            ))
        );
    }

    #[test]
    fn an_epoch_claiming_something_about_a_stranger_is_refused() {
        // ⚡ The passenger attack in its other clothes: name a stranger in the snapshot list and their
        // key ids become "listed", which is precisely what the recipient check reads.
        let mut base = signed_bundle();
        base.device_snapshot.push(EngineDeviceSnapshot {
            did: "did:plc:mallory".into(),
            identity_cid: "bafy-mallory".into(),
            identity_seq: 1,
            key_ids: vec!["mallory-phone".into()],
        });

        assert_eq!(
            verify_epoch_bundle(&reseal(base)).err(),
            Some(EngineError::Invalid(
                "the epoch claims something about a non-member"
            ))
        );
    }

    #[test]
    fn a_member_the_epoch_says_nothing_about_is_refused() {
        let mut base = signed_bundle();
        base.device_snapshot.retain(|s| s.did != "did:plc:bob");
        base.device_wraps.retain(|w| w.member_did != "did:plc:bob");

        assert_eq!(
            verify_epoch_bundle(&reseal(base)).err(),
            Some(EngineError::Invalid(
                "a member of the epoch is claimed about in neither list"
            ))
        );
    }

    #[test]
    fn a_member_claimed_about_in_both_lists_is_refused() {
        let mut base = signed_bundle();
        base.not_wrapped.push(EngineNotWrapped {
            did: "did:plc:bob".into(),
            identity_cid: "bafy-did:plc:bob".into(),
            identity_seq: 1,
        });

        assert_eq!(
            verify_epoch_bundle(&reseal(base)).err(),
            Some(EngineError::Invalid("a member is claimed about twice"))
        );
    }

    // --- verify_epoch_transition --------------------------------------------
    //
    // Every bundle in this section is intact: each one passes `verify_epoch_bundle` before the
    // transition is asked about, which is the point. A stranger's epoch is not malformed — it is
    // perfectly well-formed and simply not this chain's next height.

    #[test]
    fn a_real_chain_of_two_epochs_is_accepted_and_names_the_newcomer() {
        let mut alice = engine("did:plc:alice", 1);
        let mut bob = engine("did:plc:bob", 2);

        let alone = vec![member_of(&mut alice, true)];
        let both = vec![member_of(&mut alice, true), member_of(&mut bob, false)];

        let first = provision_at(&mut alice, 1, None, alone);
        let second = provision_at(&mut alice, 2, Some(&first), both);
        verify_epoch_bundle(&first).unwrap();
        verify_epoch_bundle(&second).unwrap();

        verify_epoch_genesis(&first, "did:plc:alice").unwrap();
        let delta = verify_epoch_transition(&first, &second, "did:plc:alice").unwrap();
        assert_eq!(delta.added, vec!["did:plc:bob".to_string()]);
        assert!(delta.removed.is_empty());
    }

    #[test]
    fn a_stranger_mints_a_valid_bundle_that_is_not_this_chains_next_height() {
        let mut alice = engine("did:plc:alice", 1);
        let mut mallory = engine("did:plc:mallory", 9);

        let alone = vec![member_of(&mut alice, true)];
        let with_her = vec![member_of(&mut alice, true), member_of(&mut mallory, false)];

        let first = provision_at(&mut alice, 1, None, alone);
        let hers = provision_at(&mut mallory, 2, Some(&first), with_her);

        // Intact, and that is exactly the problem the transition rule exists for.
        verify_epoch_bundle(&hers).unwrap();
        assert_eq!(
            verify_epoch_transition(&first, &hers, "did:plc:alice").err(),
            Some(EngineError::Invalid(
                "it was minted by somebody the previous epoch did not name"
            ))
        );
    }

    #[test]
    fn a_member_cannot_promote_themselves_in_the_epoch_they_mint() {
        let mut alice = engine("did:plc:alice", 1);
        let mut bob = engine("did:plc:bob", 2);

        let before = vec![member_of(&mut alice, true), member_of(&mut bob, false)];
        let promoted = vec![member_of(&mut alice, true), member_of(&mut bob, true)];

        let first = provision_at(&mut alice, 1, None, before);
        let bobs = provision_at(&mut bob, 2, Some(&first), promoted);

        verify_epoch_bundle(&bobs).unwrap();
        assert_eq!(
            verify_epoch_transition(&first, &bobs, "did:plc:alice").err(),
            Some(EngineError::Invalid("a member's role changed in a mint"))
        );
    }

    #[test]
    fn a_departure_is_reported_rather_than_refused() {
        let mut alice = engine("did:plc:alice", 1);
        let mut bob = engine("did:plc:bob", 2);

        let both = vec![member_of(&mut alice, true), member_of(&mut bob, false)];
        let alone = vec![member_of(&mut alice, true)];

        let first = provision_at(&mut alice, 1, None, both);
        let second = provision_at(&mut alice, 2, Some(&first), alone);

        let delta = verify_epoch_transition(&first, &second, "did:plc:alice").unwrap();
        assert_eq!(delta.removed, vec!["did:plc:bob".to_string()]);
    }

    #[test]
    fn the_previous_epoch_is_verified_here_and_not_taken_on_trust() {
        let mut alice = engine("did:plc:alice", 1);
        let mut mallory = engine("did:plc:mallory", 9);

        let alone = vec![member_of(&mut alice, true)];
        let with_her = vec![member_of(&mut alice, true), member_of(&mut mallory, false)];

        let mut first = provision_at(&mut alice, 1, None, alone);
        let hers = provision_at(&mut mallory, 2, Some(&first), with_her);

        // The attack the caller-verifies-first contract left open: write yourself into the *previous*
        // epoch's member set and you are somebody it named. The hash and the signature over it are
        // untouched and still Alice's, so nothing but checking the predecessor catches this.
        first.member_set.push(EngineMemberSetEntry {
            did: "did:plc:mallory".into(),
            is_operator: false,
        });

        assert_eq!(
            verify_epoch_transition(&first, &hers, "did:plc:alice").err(),
            Some(EngineError::Invalid(
                "member set does not hash to the signed memberSetHash"
            ))
        );
    }

    #[test]
    fn a_forged_genesis_member_set_is_refused_without_a_separate_call() {
        let mut alice = engine("did:plc:alice", 1);
        let alone = vec![member_of(&mut alice, true)];
        let mut first = provision_at(&mut alice, 1, None, alone);

        first.member_set.push(EngineMemberSetEntry {
            did: "did:plc:mallory".into(),
            is_operator: true,
        });

        assert_eq!(
            verify_epoch_genesis(&first, "did:plc:alice").err(),
            Some(EngineError::Invalid(
                "member set does not hash to the signed memberSetHash"
            ))
        );
    }

    #[test]
    fn a_first_epoch_somebody_else_minted_is_not_a_genesis() {
        let mut mallory = engine("did:plc:mallory", 9);
        let hers = vec![member_of(&mut mallory, true)];
        let first = provision_at(&mut mallory, 1, None, hers);

        verify_epoch_bundle(&first).unwrap();
        assert_eq!(
            verify_epoch_genesis(&first, "did:plc:alice").err(),
            Some(EngineError::Invalid(
                "the first epoch was not minted by the channel's creator"
            ))
        );
    }
}
