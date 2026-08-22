//! Who somebody is: this identity's own keys and signed record, and the rules for believing another
//! person's.
//!
//! ⚡⚡ **The identity layer answers *who* and a channel answers *where***, which is why an
//! [`IdentityAnchor`] is kept per DID for the whole engine rather than once per channel — a person met
//! in a second channel is not met for the first time.

use super::*;

impl Engine {
    // --- identity ----------------------------------------------------------

    /// This identity's DID.
    pub fn did(&self) -> &str {
        &self.did
    }

    /// The raw uncompressed SEC1 self-seal ECDH public point (65 bytes).
    ///
    /// ⚠ **Not what peers wrap epoch keys to** — that has been a device key since D46. This is the
    /// published commitment to the key this account seals its own state with.
    pub fn ecdh_public(&self) -> Vec<u8> {
        self.identity_ecdh_public().to_vec()
    }

    /// The raw Ed25519 signing public key (32 bytes) — the **account's**, which verifies its identity
    /// record.
    ///
    /// ⚠⚠ **Not the key this session's bundles carry.** On a device those are signed by the device's
    /// own key ([`Engine::acting_signing_public`]), and a reader accepts them because the account
    /// signed the package naming it. Confusing the two puts a key on a record that did not sign it.
    pub fn signing_public(&self) -> Vec<u8> {
        self.identity_signing_public().to_vec()
    }

    /// The key this session actually signs epochs, capabilities, redemptions and fork statements
    /// with — the account's own on an account session, this device's on a device session.
    pub fn acting_signing_public(&self) -> Vec<u8> {
        self.acting_public().to_vec()
    }

    /// The three identity fingerprints under this identity's DID.
    ///
    /// ⓘ A function of published values, so a device answers it exactly as the account does — which is
    /// what lets a second browser show the same Shadow Seal a person already compared.
    pub fn fingerprints(&self) -> EngineFingerprints {
        to_engine_fp(self.identity_fingerprints())
    }

    /// This identity's Shadow Seal (readable code + QR) to compare out of band.
    pub fn shadow_seal(&self) -> EngineShadowSeal {
        // ⓘ The fingerprint is Base64 this engine just derived, so the decode never fails.
        let seal =
            wisy_protocol::identity::shadow_seal(&self.identity_fingerprints().identity, &self.did)
                .expect("a derived identity fingerprint is valid base64");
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
    pub fn mint_device_key(
        &mut self,
        device_id: &str,
        created_at: u64,
    ) -> Result<EngineDeviceKeyMint> {
        // ⚠⚠ **Before the pair is generated, because minting *installs*.** A refusal arriving after the
        // insert would leave this device holding the private half of a package no reader accepts.
        // ⓘ The whole window is measured, not just this argument: `notAfter` is derived from it, so a
        // `createdAt` inside the bound can still end the window past it.
        writes_a_readable_instant(
            created_at.saturating_add(device::DEVICE_KEY_LIFETIME_MS),
            "a device key is minted at an instant this protocol can carry",
        )?;
        // ⛔ Identity-only, and one of [`wisy_protocol::delegation`]'s four refusals: a device that
        // could mint a package would sign its own successor for ever, so the 30-day window would stop
        // being a window. A device renews itself by proposing a fresh enrollment the account endorses.
        let (pair, seed) = DeviceKeyPair::generate()?;
        let package = pair.package(
            self.as_account()?.signing(),
            &self.did,
            device_id,
            created_at,
        );
        let key = to_engine_device_key(&package);
        self.device_keys.insert(package.key_id.clone(), pair);
        Ok(EngineDeviceKeyMint {
            seed: seed.as_slice().to_vec(),
            key,
        })
    }

    /// Reproduce a device key from the seed the host stored, and hold it under `key_id`.
    ///
    /// ⚠ The engine cannot check that `key_id` is this seed's own: a key id hashes the **package**, and
    /// a package names a `createdAt` the seed does not carry. A mismatch is not a hole — the key id is
    /// bound into every wrap's HKDF context, so a mislabelled key opens nothing — but it does mean the
    /// failure surfaces at the first unwrap rather than here.
    ///
    /// ⓘ Loading a key also takes up whatever it can now open among the channel heads this engine has
    /// already accepted ([`Engine::take_up`]) — the arrival of the key *is* the event, so a restored
    /// session needs no ordering rule and no second call.
    ///
    /// ⚡⚡ **The returned list is every channel where that sweep hit a fault, and it is the news.** A
    /// wrap addressed to this key that does not open is somebody's fault — a minter who wrote a bad
    /// ciphertext, a root that does not commit to its own epoch, a seed loaded under a key id that is
    /// not its own, a slot already holding a different key. Reported as *not held*, all four are
    /// indistinguishable from *this epoch never addressed me*, and a faulty distribution stays invisible
    /// for ever. ⓘ Empty is the ordinary answer, and a channel's absence from it says nothing about
    /// whether the root came up — that is [`Engine::holds_epoch`], which is a question and not an event.
    /// ⚡ One channel's fault does not stop the sweep: this call is about a key, and the other channels'
    /// roots are owed to it regardless.
    ///
    /// ⚠⚠ **A key id is a published name, so a second and different key under it is refused and the one
    /// already loaded stays.** The id names the package peers wrapped to, the identity record listed,
    /// and every wrap's HKDF context binds — it is not a slot the host may reuse. Overwritten, a restore
    /// that produced the wrong seed would evict the only key that opens anything, and the evidence would
    /// be an epoch that quietly stopped opening. ⓘ The same seed twice is a restore running again, not
    /// an event: identical derived pairs are idempotent. ⚡ The comparison is on the public halves and
    /// needs no constant time — they are public.
    pub fn load_device_key(
        &mut self,
        key_id: &str,
        seed: &[u8],
    ) -> Result<Vec<EngineRecoveryFault>> {
        let seed = to_array::<{ device::DEVICE_SEED_LEN }>(seed, "device seed must be 32 bytes")?;
        let pair = DeviceKeyPair::from_seed(&seed)?;
        match self.device_keys.get(key_id) {
            // ⚡ **Every half a device key has**, and the comparison is one value rather than a list of
            // `||`s: [`DeviceKeyPair::public_halves`] destructures the pair, so a fourth key added
            // later fails to compile instead of being quietly excluded. What the list had left out was
            // the signing half — the one that says *who wrote this message*, and the one part with no
            // wrap to fail afterwards: the epoch would still open, and every message would go out
            // signed by a key nobody's record names.
            Some(held) if held.public_halves() != pair.public_halves() => {
                return Err(EngineError::Invalid(
                    "a different device key is already loaded under this key id",
                ));
            }
            Some(_) => {}
            None => {
                self.device_keys.insert(key_id.to_string(), pair);
            }
        }
        let mut faults = Vec::new();
        for channel in self.channels.keys().cloned().collect::<Vec<_>>() {
            if let Err(reason) = self.take_up(&channel) {
                faults.push(EngineRecoveryFault {
                    epoch_id: self.channels[&channel]
                        .branches
                        .tip()
                        .map(|b| b.bundle.epoch_id.clone())
                        .unwrap_or_default(),
                    channel,
                    reason: reason.to_string(),
                });
            }
        }
        Ok(faults)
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
    ) -> Result<EngineIdentityRecord> {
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
    ) -> Result<EngineIdentityRecord> {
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
    ///
    /// ⛔ Identity-only. Attesting a successor is the account saying *this other key is me now*, which
    /// is the one statement no delegate may make on its behalf.
    pub fn attest_successor(
        &self,
        new_identity_fp: &str,
        rotated_at: &str,
    ) -> Result<EngineRotationProof> {
        let identity = self.as_account()?;
        let fp = identity.fingerprints(&self.did);
        let payload =
            wire::rotation_proof_payload(&self.did, &fp.identity, new_identity_fp, rotated_at);
        let sig = identity.signing().sign(&payload);
        Ok(EngineRotationProof {
            prev_identity_fp: fp.identity,
            prev_signing_public_key: b64(&identity.signing_public()),
            proof: b64(&sig),
        })
    }

    /// Seal a short value so that only this **account** can read it back — a channel address on the
    /// member's own participation record, which is otherwise addressed opaquely.
    ///
    /// ⚡⚡ **Keyed on the account key, at whatever version this session holds** ([`crate::keyring`]).
    /// Version 0 is the identity scalar, so every field written before the keyring existed opens
    /// unchanged; every later version is drawn, wrapped per device, and re-drawn by a revoke. ⇒ the
    /// same person recovers this after restoring their DNA elsewhere, **and** an endorsed device can
    /// read and write it, **and** a withdrawn one stops being able to.
    ///
    /// ⚠⚠ **The caller must record [`Engine::account_key_version`] beside the ciphertext**, in the
    /// clear. A version inside the seal it selects is a version nobody can read.
    ///
    /// ⚠ A fresh nonce per call: the bytes differ every time over identical input, so a caller
    /// deciding whether a record needs rewriting must compare this field's presence, not its value.
    pub fn seal_self_index(&self, plaintext: &str) -> Result<EngineSealedField> {
        let sealed = self_index::seal_with(&self.account_key().index_key(), plaintext)?;
        Ok(EngineSealedField {
            iv: b64(&sealed.iv),
            ciphertext: b64(&sealed.ciphertext),
            key_version: Some(self.account_key_version()),
        })
    }

    /// Recover a value this account sealed to itself at the version this session holds.
    ///
    /// Fails on a value sealed by another account, on one sealed under a **different account key
    /// version**, on tampered bytes and on a malformed envelope — the same answer to a caller in each
    /// case, and an ordinary one: a repository swept after a re-key or a revoke holds fields the
    /// current key cannot open, and refusing them one at a time is what lets the rest of the sweep
    /// succeed.
    pub fn open_self_index(&self, field: &EngineSealedField) -> Result<String> {
        Ok(self_index::open_with(
            &self.account_key_at(field.key_version)?.index_key(),
            &to_sealed(field)?,
        )?)
    }

    fn build_identity_record(
        &self,
        created_at: &str,
        handle: Option<&str>,
        rotated_at: Option<&str>,
        rotation: Option<EngineRotationProof>,
        devices: EngineDeviceList,
    ) -> Result<EngineIdentityRecord> {
        // ⛔ The first of [`wisy_protocol::delegation`]'s refusals, and the one the others follow
        // from: the record **is** the device list, so a device that could rewrite it could un-revoke
        // itself and outlive any withdrawal.
        let identity = self.as_account()?;
        let fp = identity.fingerprints(&self.did);
        let ecdh = identity.ecdh_public_raw();
        let signing = identity.signing_public();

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
            signing_public: &signing,
            fingerprints: &fp,
            created_at,
            rotated_at,
            rotation: rotation_header,
            identity_seq: devices.identity_seq,
            device_keys: &listed,
            key_version: devices.key_version,
            // ⚡ Declared exactly when there is something to declare. An account with no keyring
            // signs the transcript it has always signed, so publishing this build changes nothing a
            // deployed reader has to be upgraded for.
            authority_version: devices.key_version.map(|_| delegation::AUTHORITY_VERSION),
        };
        let signature = wire::sign_identity(identity.signing(), &header).to_vec();
        drop(listed);

        Ok(EngineIdentityRecord {
            did: self.did.clone(),
            handle: handle.map(str::to_string),
            version: CRYPTO_IDENTITY_VERSION,
            suite: CRYPTO_SUITE.to_string(),
            ecdh_public: ecdh.to_vec(),
            signing_public: signing.to_vec(),
            fingerprints: to_engine_fp(fp),
            created_at: created_at.to_string(),
            rotated_at: rotated_at.map(str::to_string),
            rotation,
            identity_seq: devices.identity_seq,
            device_keys: devices.keys,
            key_version: devices.key_version,
            authority_version: devices.key_version.map(|_| delegation::AUTHORITY_VERSION),
            signature,
        })
    }
}

/// Verify a public crypto-identity record end to end: its fingerprints match its keys, its own signature
/// is valid, and (if it claims to continue a previous identity) the previous key attested to it. Returns
/// the verified fingerprints. This is pure cryptography — deciding whether the DID or the previous
/// identity is TRUSTED (via a Shadow Seal or a prior contact) is a separate, out-of-band decision.
pub fn verify_identity_record(record: &EngineIdentityRecord) -> Result<EngineFingerprints> {
    Ok(verified(record)?.0)
}

/// Every device key a verified identity record and its published successions resolve to — and, in
/// their own fields, the ones that did not resolve.
///
/// ⚡⚡ **The query a device list is owed, and the reason it exists is that a blank row was answering
/// four questions.** Building the list from the record alone shows a renewed device under a key it
/// no longer uses; building it from the record plus the successions still shows an **unresolved**
/// device as simply absent, which is the one state a person can neither wait out nor re-enrol their
/// way past without being told what it is. ⇒ three fields, three sentences.
///
/// ⛔ Pure and unauthenticated on purpose: it verifies the record and every succession, and holds
/// nothing. ⓘ Liveness is not applied here — `notBefore`/`notAfter`/`revokedAt` travel on each key,
/// and the surface asks that question at the instant it is drawing.
pub fn resolve_device_keys(
    record: &EngineIdentityRecord,
    renewals: &[EngineDeviceRenewal],
) -> Result<EngineResolvedDevices> {
    verify_identity_record(record)?;
    let roots = to_device_packages(&record.device_keys)?;
    let resolution = renewal::resolve(&roots, &to_renewals(renewals)?).map_err(renewal_refused)?;
    let mut keys: Vec<EngineDeviceKey> = roots.iter().map(to_engine_device_key).collect();
    keys.extend(resolution.keys.iter().map(to_engine_device_key));
    Ok(EngineResolvedDevices {
        keys,
        contested: resolution.contested.iter().map(to_engine_contest).collect(),
        refused: resolution
            .refused
            .iter()
            .map(|r| r.reason().to_string())
            .collect(),
    })
}

/// The record id of an identity record: a domain-separated hash of the transcript its author signed.
///
/// ⚡⚡ **There is deliberately no way to compute one without verifying (D64).** An id read off an
/// unverified record would be a name for something nobody signed — which is precisely the fault this
/// value exists to remove one collection along, where a *storage address* named a bundle. ⓘ Both
/// answers come out of one body, so the id can never be derived over bytes a check did not see.
///
/// ⓘ Public because a minter has to **cite** it: what an epoch says it read about a member is this
/// value, and coverage compares it against what each reader derives for itself. The bundle's
/// counterpart needs no call of its own — a chain's predecessor is
/// [`crate::EngineChannelHead::branch_id`], which this engine computed when it accepted the record.
pub fn verified_record_id(record: &EngineIdentityRecord) -> Result<String> {
    Ok(verified(record)?.1)
}

fn verified(record: &EngineIdentityRecord) -> Result<(EngineFingerprints, String)> {
    // ⚠⚠ **Version and suite are checked, not merely hashed.** The fingerprint is computed with the
    // constants this build knows, so a record naming a different version still produces a fingerprint
    // that matches its keys — the two fields would be a *signed* claim nobody ever reads. A record
    // saying `version: 999` and one saying `2` would then be equally acceptable, which is the same
    // failure as accepting an unknown protocol version anywhere else: *cannot check* dressed as
    // *checked*.
    if record.version != CRYPTO_IDENTITY_VERSION {
        return Err(EngineError::Invalid(
            "identity record is not this protocol's version",
        ));
    }
    if record.suite != CRYPTO_SUITE {
        return Err(EngineError::Invalid(
            "identity record names a different crypto suite",
        ));
    }

    // ⚠⚠ **On the curve, not merely 65 bytes long.** A signed point that is off the curve is a key
    // nobody can agree with, and the error surfaces at whoever is *obliged* to use it rather than at
    // its owner. Length is a shape check; this is the validity one.
    EcdhKeyPair::validate_public(&record.ecdh_public)
        .map_err(|_| EngineError::Invalid("identity ecdh public is not a P-256 point"))?;
    let ecdh = to_array::<65>(&record.ecdh_public, "identity ecdh public must be 65 bytes")?;
    let signing = to_array::<32>(
        &record.signing_public,
        "identity signing public must be 32 bytes",
    )?;
    let signature = to_array::<64>(&record.signature, "identity signature must be 64 bytes")?;

    // A signer cannot claim a fingerprint it did not derive from its own keys.
    let expected = fingerprints_from_public(&record.did, &ecdh, &signing);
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
        signing_public: &signing,
        fingerprints: &claimed,
        created_at: &record.created_at,
        rotated_at: record.rotated_at.as_deref(),
        rotation: rotation_header,
        identity_seq: record.identity_seq,
        device_keys: &listed,
        key_version: record.key_version,
        authority_version: record.authority_version,
    };
    // ⛔⛔ **Read before the signature, and this is the whole point of the field.** A record written
    // under a rule this build does not implement produces a transcript this build cannot rebuild —
    // so verifying first would report an honest record as a forged one, which is the sentence a
    // person would then be shown. Refusing on the declared number says the true thing instead.
    if let Err(refusal) = delegation::rule_for(record.authority_version) {
        return Err(match refusal {
            delegation::AuthorityRefusal::Unsupported(v) => EngineError::UnsupportedAuthority(v),
            delegation::AuthorityRefusal::Redundant => EngineError::Invalid(
                "this record declares authority version 0, which is the rule absence already spells",
            ),
        });
    }
    // ⚠ And the other direction: contents that need a rule, without the rule being declared. Such a
    // record fails its signature on every reader old enough not to know the field, which would be
    // reported as a forgery — so its own author is refused here rather than a stranger later.
    if !wire::identity_record_declares_its_contents(&header) {
        return Err(EngineError::Invalid(
            "this record carries an account key version without declaring the rule that introduced it",
        ));
    }
    wire::verify_identity(&signing, &header, &signature)?;
    let record_id = wire::identity_record_id(&header);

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
        let payload = wire::rotation_proof_payload(
            &record.did,
            &r.prev_identity_fp,
            &claimed.identity,
            rotated_at,
        );
        verify(&prev_pub, &payload, &proof)?;
    }

    Ok((record.fingerprints.clone(), record_id))
}

/// One identity a DID has been: the public values a succession is judged against, and where this
/// engine last read it.
///
/// ⚡⚡ **The values, and nothing else.** Keeping the whole predecessor record would be keeping a
/// document to re-read the same four fields out of; keeping a bare sequence number — which is what
/// D43's floor is — cannot tell one identity from another at all.
/// ⓘ The signing key is here *as well as* the fingerprint because the fingerprint hashes two keys and
/// a rotation proof names one of them, so a verifier holding only the hash can compare neither.
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct IdentityLink {
    pub(super) identity_fp: String,
    #[serde(with = "serde_bytes")]
    pub(super) signing_public: Vec<u8>,
    pub(super) identity_seq: u64,
    /// The record id of the record carrying this sequence.
    ///
    /// ⚡⚡ **It held the address the caller said it fetched this at, and D64 removed both halves of
    /// that.** The address was chosen by whoever served the bytes, so the equal-sequence rule below
    /// refused one signed record offered at two addresses as **an equivocation its author never
    /// committed** — the mirror of what the same mistake did to bundles, where one signed record at
    /// two addresses became two records. And it was an `Option` because an intermediate link of a
    /// rotation chain had no address anybody had reported; a record id is **derived**, so every record
    /// has one and the option had nothing left to represent.
    pub(super) record_id: String,
}

impl IdentityLink {
    fn of(
        record: &EngineIdentityRecord,
        fingerprints: &EngineFingerprints,
        record_id: &str,
    ) -> Self {
        Self {
            identity_fp: fingerprints.identity.clone(),
            signing_public: record.signing_public.clone(),
            identity_seq: record.identity_seq,
            record_id: record_id.to_string(),
        }
    }
}

/// One record's device verify keys as catalog entries: `(did, keyId) → Ed25519 public key`.
///
/// ⓘ Read off the record rather than off a package list a caller assembled, and only ever from one
/// [`verify_identity_record`] has already put through [`device::verify_device_set`] — which is what
/// checks that each key id really is the hash of the package claiming it, and that the identity signed
/// the package at all.
pub(super) fn devices_of(record: &EngineIdentityRecord) -> Result<Vec<CatalogRow>> {
    record
        .device_keys
        .iter()
        .map(|d| {
            Ok((
                (record.did.clone(), d.key_id.clone()),
                to_array::<SIGN_KEY_LEN>(
                    &d.signing_public,
                    "device signing public must be 32 bytes",
                )?,
            ))
        })
        .collect()
}

/// Every identity one DID has been, as this engine established them.
///
/// ⚡⚡ **An identity is a chain, so an anchor is a chain too.** Holding only the current link, a reader
/// that had followed Alice across a re-keying could no longer read any chain that cites her *older*
/// record — which is every chain older than the rotation, walked from its genesis. A record of an
/// identity this engine watched retire is one it knows the owner of; what it must never do is treat it
/// as the identity to continue *from*.
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct IdentityAnchor {
    pub(super) did: String,
    /// The identity this DID is now.
    pub(super) head: IdentityLink,
    /// The fingerprints it had before that, oldest first. ⓘ Fingerprints alone: a retired identity is
    /// only ever *recognised*, and every value a succession is judged against belongs to the head.
    pub(super) retired: Vec<String>,
}

impl IdentityAnchor {
    /// The anchor a first contact leaves behind. ⓘ Private, and takes the fingerprints
    /// [`verify_identity_record`] returned rather than the ones the record claims — a value built from
    /// an unverified record is the one thing this type must not be constructible from.
    pub(super) fn adopt(
        record: &EngineIdentityRecord,
        fingerprints: &EngineFingerprints,
        record_id: &str,
    ) -> Self {
        Self {
            did: record.did.clone(),
            head: IdentityLink::of(record, fingerprints, record_id),
            retired: Vec::new(),
        }
    }

    /// The signing key of the identity this DID **is now**. ⓘ The head's, never a retired one's: what
    /// this answers is *may this key act*, and a replaced identity may not.
    pub(super) fn signing_public(&self) -> &[u8] {
        &self.head.signing_public
    }

    /// Whether this engine has watched that identity be **replaced**.
    ///
    /// ⚡⚡ **[[Q21]]'s question, and it is not *is this key valid*.** A retired identity's records must
    /// stay readable — every chain older than the rotation cites one, and refusing them is the
    /// liveness [[D56.2]] bought. What must never happen is a replaced identity **advancing** a chain,
    /// and telling the two apart is the branch model's job, not this one's. Here the answer is only
    /// *this DID has moved on from that fingerprint*.
    pub(super) fn has_retired(&self, identity_fp: &str) -> bool {
        self.retired.iter().any(|fp| fp == identity_fp)
    }

    /// Every identity this DID has been, oldest first.
    fn history(&self) -> Vec<&str> {
        self.retired
            .iter()
            .map(String::as_str)
            .chain(core::iter::once(self.head.identity_fp.as_str()))
            .collect()
    }

    /// Admit `next` under this anchor, moving it if the record says more than the anchor holds.
    ///
    /// ⚡⚡ **The one place the succession rule is written.** It has two callers — the two-record
    /// [`verify_identity_successor`] and the acceptance boundary's walk from what this engine
    /// established — and they ask the same question of different evidence. Two copies of it would be
    /// two rules, and the second one is always the lenient one.
    ///
    /// ⓘ A rotation proof's *signature* is not verified here and does not need to be:
    /// [`verify_identity_record`] already verified it against the `prevSigningPublicKey` and
    /// `prevIdentityFp` written beside it. What is missing there, and supplied here, is that those two
    /// values are the anchor's own — which is what turns *somebody signed this handover* into *the
    /// previous identity signed it*.
    pub(super) fn admit(
        &mut self,
        next: &EngineIdentityRecord,
        next_fp: &EngineFingerprints,
        next_id: &str,
    ) -> Result<()> {
        if next.did != self.did {
            return Err(EngineError::Invalid(
                "a continuing identity record must carry the same DID",
            ));
        }
        // ⓘ The fingerprint hashes the DID and both public keys, so *the same fingerprint* is the same
        // identity restated — a new device list, a new sequence, the same keys. Nothing to prove.
        if next_fp.identity == self.head.identity_fp {
            match next.identity_seq.cmp(&self.head.identity_seq) {
                // ⚠⚠ **One sequence, one record.** Two device lists numbered alike are a contradiction
                // by their own author, and the floor cannot see it: the floor bars a *lower* sequence,
                // and this is the same one. Readers served one each then wrap to different device sets
                // and agree on every check they can run.
                // ⚡ One comparison, where there were four cases. Every record has a derived id, so
                // *this reader never said* is not a state any more — and the comparison is now about
                // what the author signed rather than about where somebody served it.
                Ordering::Equal => {
                    if next_id != self.head.record_id {
                        return Err(EngineError::Invalid(
                            "this is a second identity record at a sequence this identity already used",
                        ));
                    }
                }
                Ordering::Greater => {
                    self.head.identity_seq = next.identity_seq;
                    self.head.record_id = next_id.to_string();
                }
                // ⚠ An earlier revision of the identity that is already established. Admissible on
                // purpose: an epoch is entitled to cite an older record (D43), and refusing it here
                // would make every chain this reader has not been following unwalkable. How fresh a
                // *cited* record must be is the channel's floor, which is the number every reader of
                // that chain shares.
                Ordering::Less => {}
            }
            return Ok(());
        }
        // An identity this DID has since replaced: recognised, and never the one to continue from.
        if self.retired.contains(&next_fp.identity) {
            return Ok(());
        }
        let Some(rotation) = &next.rotation else {
            // ⓘ *Claims nothing* must not read as *continues whatever it is presented beside*.
            return Err(EngineError::Invalid(
                "this record is a different identity, and claims no handover from the one it continues",
            ));
        };
        // ⚠⚠ A handover is a step, so it cannot happen at a standstill or backwards. Without this, a
        // compromised key and the identity it belongs to sit at one sequence and D43's ratchet can
        // never tell which of the two a later snapshot is citing.
        if next.identity_seq <= self.head.identity_seq {
            return Err(EngineError::Invalid(
                "a successor identity must carry a higher identitySeq than the identity it continues",
            ));
        }
        if rotation.prev_identity_fp != self.head.identity_fp {
            return Err(EngineError::Invalid(
                "the successor names a previous identity fingerprint that is not the one it continues",
            ));
        }
        if rotation.prev_signing_public_key != b64(&self.head.signing_public) {
            return Err(EngineError::Invalid(
                "the rotation proof was not made by the previous identity's key",
            ));
        }
        self.retired.push(self.head.identity_fp.clone());
        self.head = IdentityLink::of(next, next_fp, next_id);
        Ok(())
    }

    /// Fold a checkpoint's anchor for this DID into the one this session holds.
    ///
    /// ⚡ **Both were written by this identity's own acceptances, so neither outranks the other — but
    /// an identity chain is append-only, so one history must be a prefix of the other.** That makes
    /// *which is later* a question with an answer, and a divergence a contradiction worth naming
    /// rather than a tie to break by arrival order.
    pub(super) fn merge(&mut self, other: IdentityAnchor) -> Result<()> {
        let (mine, theirs) = (self.history(), other.history());
        let shared = mine.len().min(theirs.len());
        if mine[..shared] != theirs[..shared] {
            return Err(EngineError::Invalid(
                "a checkpoint and this session disagree about which identities a member's DID has been",
            ));
        }
        match theirs.len().cmp(&mine.len()) {
            Ordering::Greater => *self = other,
            Ordering::Less => {}
            Ordering::Equal => match other.head.identity_seq.cmp(&self.head.identity_seq) {
                Ordering::Greater => self.head = other.head,
                Ordering::Less => {}
                Ordering::Equal => {
                    if self.head.record_id != other.head.record_id {
                        return Err(EngineError::Invalid(
                            "this is a second identity record at a sequence this identity already used",
                        ));
                    }
                }
            },
        }
        Ok(())
    }
}

/// Verify that `next` really is the identity `previous` handed over to: both records are valid, they
/// are one account, and the previous identity's own key attested to exactly this succession.
///
/// ⚡⚡ **A succession is a claim about two records, so it takes two.** [`verify_identity_record`] can
/// check that the proof beside a record was made by the key the record names — and nothing in that one
/// record says the key is the *previous identity's*. An attacker signs a perfectly valid proof with
/// their own key, writes somebody else's fingerprint into `prevIdentityFp`, and every signature checks
/// out. What closes it is the predecessor's record: it carries the public keys the fingerprint is
/// computed from, so the two claims can be compared instead of believed.
///
/// ⇒ **clients must not assemble this themselves.** Five checks, five chances to keep four of them, on
/// every implementation — which is the same argument that moved the DNA codec in here.
///
/// ⚠ Still cryptography, not trust: this proves the handover happened. Whether `previous` was ever the
/// person you meant is the Shadow Seal's question, out of band, exactly as before.
pub fn verify_identity_successor(
    previous: &EngineIdentityRecord,
    next: &EngineIdentityRecord,
) -> Result<EngineFingerprints> {
    let previous_fp = verify_identity_record(previous)?;
    let next_fp = verify_identity_record(next)?;
    // ⓘ The continuity rule accepts an identity restating itself, which is right where it is asked
    // *may this record follow that one*. Here the question is *did a handover happen*, and a record
    // that is the same identity is an answer of no.
    if next_fp.identity == previous_fp.identity {
        return Err(EngineError::Invalid(
            "a successor identity must not be the identity it continues",
        ));
    }
    IdentityAnchor::adopt(previous, &previous_fp, &verified_record_id(previous)?).admit(
        next,
        &next_fp,
        &verified_record_id(next)?,
    )?;
    Ok(next_fp)
}
