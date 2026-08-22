//! Taking a second machine into an account: propose here, endorse there, complete here.
//!
//! ⚡⚡ **Three calls, and each one is on the machine that holds what it needs.** The proposing device
//! has no identity, so [`begin_device_enrollment`] is a free function — there is no [`Engine`] to be a
//! method of, and that is the shape of the problem rather than an inconvenience. The endorsing device
//! has the identity, so [`Engine::endorse_device_enrollment`] is a method. And completion is back on
//! the proposing device, still identity-less until the moment it succeeds — a free function again.
//!
//! ⓘ Nothing here is stateful. The proposing device is resumed from its staged seed and the claim it
//! kept, both ordinary values its host stores; the endorsing device keeps nothing at all. ⇒ a ceremony
//! interrupted by a closed tab, a reload or a flat battery continues from what is on disk, and one
//! abandoned halfway costs a discarded 32-byte seed.
//!
//! See [`wisy_protocol::enrollment`] for what each artefact proves, and for the reason **no seed
//! travels** — the endorsed device's authority comes from the package this module signs
//! ([`wisy_protocol::delegation`]) and its reach into the account's own private state from one wrap of
//! the account key ([`wisy_protocol::keyring`]).

use super::*;

use wisy_protocol::enrollment::{
    self, grant_matches_identity, open_grant, propose, seal_grant, verify_claim, EnrollmentClaim,
    EnrollmentGrant, EnrollmentRefusal,
};

/// Turn a protocol refusal into the engine's error, keeping its own sentence.
///
/// ⓘ [`EngineError::Invalid`] rather than `Crypto`, including for the ones a decryption produced: from
/// the caller's side every one of these is *the artefact you handed in is not one this device may
/// act on*, and which internal step noticed is not a distinction anybody at a screen can use.
fn refused(refusal: EnrollmentRefusal) -> EngineError {
    EngineError::Invalid(refusal.reason())
}

impl Engine {
    /// As an **authorised** device: check a claim, sign a package over it, and seal the *account key*
    /// to the keys that asked.
    ///
    /// ⛔⛔ **No seed crosses this boundary, in either direction.** An earlier cut took the account's
    /// whole [`EngineDna`] and sealed it into the grant, which made every enrolled browser a full
    /// account and a revoke a request rather than a withdrawal. What is handed over now is one wrap of
    /// the account key — see [`wisy_protocol::enrollment`] for the argument and
    /// [`wisy_protocol::delegation`] for where the endorsed device's *authority* comes from instead,
    /// which is the package this call signs and not anything sealed in the grant.
    ///
    /// ⓘ `keyring` is the account's own published keyring; this engine opens it with its identity
    /// scalar, which is a value it derives and never returns.
    ///
    /// ⚠⚠ **`current` must be the record read from the account's own server**, not one assembled
    /// locally. Two things are established from it that a local view cannot establish: that the
    /// account really publishes an identity, and that the identity it publishes is **this device's**
    /// — a machine that has been superseded must not be able to take a new device in, because the
    /// package it signs would be signed by a key no reader accepts and the device would be enrolled
    /// into nothing.
    ///
    /// The caller publishes the returned `key` in the account's device list under CAS, merging rather
    /// than replacing, and only then hands the `grant` back to the proposing device.
    pub fn endorse_device_enrollment(
        &self,
        keyring: &EngineKeyring,
        claim: &EngineEnrollmentClaim,
        current: &EngineIdentityRecord,
        now_ms: u64,
    ) -> Result<EngineEnrollment> {
        // ⛔⛔ **The account key, opened here from the account's own published keyring.** It replaced a
        // `DnaBackup` argument, and the difference is the whole correction: no seed enters this call,
        // no seed leaves it, and what the endorsed device receives is a scoped key the next revoke
        // re-draws ([`wisy_protocol::keyring`]).
        //
        // ⛔ Identity-only: signing the package is signing a device key package, which
        // [`wisy_protocol::delegation`] refuses to a device outright — a device that could take
        // another device in could take one in for somebody else.
        let identity = self.as_account()?;
        let mine = identity.fingerprints(&self.did);
        let account_key = keyring::open_for_owner(
            &self.did,
            &identity.ecdh().scalar_bytes(),
            &to_keyring(keyring)?,
        )
        .map_err(|r| EngineError::Invalid(r.reason()))?;

        // ⚠⚠ **The published record decides whether this device may endorse at all.** Its signature,
        // its device set and any handover it claims are all checked here, on the way past.
        let published = verify_identity_record(current)?;
        if current.did != self.did {
            return Err(EngineError::Invalid(
                "that identity record belongs to a different account",
            ));
        }
        if published.identity != mine.identity {
            return Err(EngineError::Invalid(
                "this device is no longer this account's identity, so it cannot take a device in",
            ));
        }

        let claim = to_claim(claim)?;
        verify_claim(&claim, &self.did, now_ms).map_err(refused)?;

        // ⚠⚠ **The replay a nonce cannot catch**: the same claim endorsed twice mints two packages for
        // one device, both live, both an obligation on every minter in every channel for a month. The
        // published list is what says whether it has happened, so the check is against the record and
        // never against anything this session remembers.
        if current.device_keys.iter().any(|d| {
            d.ecdh_public == claim.ecdh_public
                && d.mlkem_public == claim.mlkem_public
                && d.signing_public == claim.signing_public
        }) {
            return Err(refused(EnrollmentRefusal::AlreadyEnrolled));
        }

        // ⓘ The same instant bound a self-minted key is held to, and for the same reason: `notAfter` is
        // derived from this argument, so a `now` inside the bound can still end the window past it.
        writes_a_readable_instant(
            now_ms.saturating_add(device::DEVICE_KEY_LIFETIME_MS),
            "a device key is minted at an instant this protocol can carry",
        )?;
        let package = device::package_over(
            identity.signing(),
            &self.did,
            &claim.device_id,
            &claim.ecdh_public,
            &claim.mlkem_public,
            &claim.signing_public,
            now_ms,
        );
        let grant = seal_grant(
            &claim,
            &package.key_id,
            &mine.identity,
            &account_key,
            now_ms,
        )?;

        Ok(EngineEnrollment {
            key: to_engine_device_key(&package),
            grant: to_engine_grant(&grant),
        })
    }

    /// Publish this account's key to exactly `recipients`, and to this account's own scalar.
    ///
    /// ⚡⚡ **One operation, and whether the version moves is derived rather than asked.** A caller
    /// never chooses between *add a device* and *rotate*: adding one needs no new key, because the
    /// arrival already has nothing to un-learn — and **losing** one does, because the point of a
    /// withdrawal is that what comes next is beyond it. So the rule is the whole of it: *if every
    /// device the current keyring addresses is still in `recipients`, keep the version; otherwise draw
    /// the next one.* ⓘ A flag here would have been a second place to decide what a revoke means.
    ///
    /// ⓘ `current` is `None` on an account that has never had a keyring. Pass the **live** packages
    /// from the record about to be published — the same list the epoch minter is obliged to wrap for,
    /// so a device cannot be current for traffic and stale for its own index.
    ///
    /// ⚠⚠ **A new version does not reach back**, and no surface may say otherwise. Values already
    /// sealed under the old one stay readable to whoever held it, and epoch keys already delivered are
    /// not touched at all — those are rotated per channel, which is a separate, visible act.
    /// ⛔ Identity-only, and structurally so: every version has to be sealed to the account's own
    /// scalar as well as to the devices, or a DNA restore would find an index it cannot open. A device
    /// has no scalar, so it cannot produce a keyring even if it wanted to.
    /// ⚡⚡ **`renewals` is why a device that succeeded itself does not silently lose its reach.** A
    /// renewed key is not in the identity record and never will be, so a keyring addressed only from
    /// the record would stop addressing the very device the succession was for — the account key
    /// would rotate away underneath a browser that is doing exactly what it was designed to do. ⓘ
    /// Resolved here at `now_ms` by the same rule every reader uses.
    pub fn address_account_key(
        &self,
        current: Option<&EngineKeyring>,
        recipients: &[EngineDeviceKey],
        renewals: &[EngineDeviceRenewal],
        now_ms: u64,
    ) -> Result<EngineKeyring> {
        let roots = to_device_packages(recipients)?;
        // ⚡⚡ **Resolved against every key the record names, then filtered to the live ones — in that
        // order.** A withdrawn key is exactly the predecessor a succession names, so resolving
        // against an already-filtered list refuses the whole call with *this renewal succeeds a key
        // this account does not publish*, which is a true sentence about the wrong subject: nothing
        // is wrong with the renewal, its parent has simply been withdrawn. ⇒ the succession resolves
        // and is then dropped by the same liveness rule everything else here is dropped by.
        let mut packages = roots.clone();
        // ⓘ A contested device gets no wrap, and the rotation still happens. Refusing the whole call
        // would mean a device that has just produced two successors can stop the account rotating
        // away from it — which is precisely backwards.
        packages.extend(renewed_keys(&roots, renewals)?);
        packages.retain(|p| p.is_live_at(now_ms));
        let scalar = self.as_account()?.ecdh().scalar_bytes();
        let ring = match current {
            None => keyring::rotate(&self.did, &scalar, keyring::LEGACY_VERSION, &packages)?.1,
            Some(published) => {
                let held = keyring::open_for_owner(&self.did, &scalar, &to_keyring(published)?)
                    .map_err(|r| EngineError::Invalid(r.reason()))?;
                let kept = published
                    .devices
                    .iter()
                    .all(|w| packages.iter().any(|p| p.key_id == w.key_id));
                if kept {
                    keyring::readdress(&self.did, &scalar, &held, &packages)?
                } else {
                    keyring::rotate(&self.did, &scalar, held.version(), &packages)?.1
                }
            }
        };
        Ok(to_engine_keyring(&ring))
    }

    /// Carry **this** device's key forward, without asking the account for anything.
    ///
    /// ⚡⚡ **The one thing a device may do that touches which keys exist, and it is not an
    /// exception to [`wisy_protocol::delegation`]'s refusal.** That refusal is about signing device
    /// key *packages* — the power to authorise **any** device, which would make a compromise
    /// permanent. This signs one succession of the key it already holds, under the same stable
    /// device id, and introduces nobody. See [`wisy_protocol::renewal`] for the seven rules that make
    /// the difference structural rather than a matter of intent.
    ///
    /// ⛔⛔ **Revocation still stands above it.** Withdrawing the identity-signed key this session
    /// descends from kills every successor it ever signed, at the same instant, however long the
    /// succession had grown.
    ///
    /// ⚠⚠ **The seed comes back and the host must store it before publishing the succession.** A
    /// published renewal whose seed was lost is a key every peer will start wrapping to and nobody
    /// can open — which reads, from the inside, exactly like the channel going quiet.
    ///
    /// ⓘ The successor is **installed** here as well as returned, so the wraps addressed to it open
    /// from the moment it is published. What the session goes on *acting* under is still the key it
    /// opened with, until it is reloaded under the new id — the two are the same device and both are
    /// live, so nothing is owed in between.
    pub fn renew_device_key(
        &mut self,
        published: &EngineIdentityRecord,
        renewals: &[EngineDeviceRenewal],
        created_at: u64,
    ) -> Result<EngineDeviceRenewalMint> {
        let key_id = self.acting_key_id().ok_or(EngineError::Invalid(
            "this session is the account itself, which has no device key to carry forward — mint a \
             device key instead",
        ))?;
        writes_a_readable_instant(
            created_at.saturating_add(device::DEVICE_KEY_LIFETIME_MS),
            "a device key is renewed at an instant this protocol can carry",
        )?;
        if published.did != self.did {
            return Err(EngineError::Invalid(
                "that identity record belongs to a different account",
            ));
        }
        verify_identity_record(published)?;

        // ⚡ The predecessor is looked up in the resolved set rather than the record, so the second
        // renewal of a device works exactly as the first one did.
        let mut packages = to_device_packages(&published.device_keys)?;
        let resolution =
            renewal::resolve(&packages, &to_renewals(renewals)?).map_err(renewal_refused)?;
        // ⛔⛔ **Here the contest is raised rather than contained, because the operation *is* about
        // this device.** Somewhere else an unresolved device simply contributes no key and the rest
        // of the account carries on; a session asking to succeed a key whose succession is already
        // disputed would be adding a third future to two. ⇒ say the true sentence and stop.
        contest_over(&resolution.contested, &key_id)?;
        packages.extend(resolution.keys);
        let predecessor =
            packages
                .into_iter()
                .find(|p| p.key_id == key_id)
                .ok_or(EngineError::Invalid(
                    "this account does not publish the key this session is acting under",
                ))?;

        let (successor, seed) = DeviceKeyPair::generate()?;
        // ⓘ The predecessor pair is this engine's own — the one it opened with — so the endorsement
        // is made by a key that never leaves and the private half of neither side travels.
        let signing = self.device_keys.get(&key_id).ok_or(EngineError::Invalid(
            "this session does not hold the private half of the key it acts under",
        ))?;
        let link = renewal::renew(&predecessor, signing, &successor, created_at);

        // ⛔ Verified before it is installed or returned, by the same function every peer will run.
        // A succession this engine would have to be talked into believing is one no reader will.
        let resolved = renewal::resolve(
            std::slice::from_ref(&predecessor),
            std::slice::from_ref(&link),
        )
        .map_err(renewal_refused)?
        .keys
        .pop()
        .ok_or(EngineError::Invalid(
            "this renewal resolves to no key, so it would authorise nothing",
        ))?;

        self.load_device_key(&resolved.key_id, seed.as_slice())?;
        Ok(EngineDeviceRenewalMint {
            seed: seed.as_slice().to_vec(),
            renewal: to_engine_renewal(&link),
            key_id: resolved.key_id,
            not_before: resolved.not_before,
            not_after: resolved.not_after,
        })
    }

    /// Withdraw one device: the record that says so and the keyring that stops addressing it, built
    /// together.
    ///
    /// ⚡⚡ **One call because a revoke that is half published is worse than one that never started.**
    /// The two documents are different halves of one statement — the record withdraws the device's
    /// *authority* and the keyring withdraws its *reach* — and a client that built them from two calls
    /// could ship either alone. Published record without a rotated keyring: the device cannot act and
    /// still reads everything the account writes. Rotated keyring without the record: the device
    /// cannot read and still signs epochs every member accepts.
    ///
    /// ⚠⚠ **The third effect is not here, and no surface may pretend it is.** Every channel the
    /// account is in is still handing this device's key an epoch root until that channel mints a
    /// successor over the same member set — on a quiet channel, for ever. That is one write per
    /// channel, on a list the *client* holds, so it is reported per channel and resumable rather than
    /// folded into this answer.
    ///
    /// ⓘ The publish order is the one the caller must keep: the **keyring first**, then the record. A
    /// record naming a version whose material does not exist yet is a window in which every remaining
    /// device is locked out ([`wisy_protocol::keyring::check_currentness`]).
    ///
    /// ⛔ Identity-only, and twice: writing the record and sealing the new key to the account's own
    /// scalar are both acts a device cannot perform.
    pub fn revoke_device(
        &self,
        current: &EngineIdentityRecord,
        keyring: &EngineKeyring,
        renewals: &[EngineDeviceRenewal],
        key_id: &str,
        revoked_at: u64,
        created_at: &str,
    ) -> Result<EngineRevocation> {
        // ⚠ Against the published record rather than against anything this session remembers: what a
        // revoke removes is a line from a document, and the document is the one the account serves.
        verify_identity_record(current)?;
        if current.did != self.did {
            return Err(EngineError::Invalid(
                "that identity record belongs to a different account",
            ));
        }
        if !current.device_keys.iter().any(|d| d.key_id == key_id) {
            return Err(EngineError::Invalid(
                "this account's identity record does not list that device key",
            ));
        }

        // ⓘ A device already withdrawn keeps the instant it was withdrawn at. Overwriting it would
        // move a fact about the past because somebody pressed a button twice.
        let keys: Vec<EngineDeviceKey> = current
            .device_keys
            .iter()
            .map(|d| match d.key_id == key_id && d.revoked_at.is_none() {
                true => EngineDeviceKey {
                    revoked_at: Some(revoked_at),
                    ..d.clone()
                },
                false => d.clone(),
            })
            .collect();

        // ⚡ The whole list, at the withdrawal's own instant: `address_account_key` resolves the
        // successions against it and then drops whatever is not live, which is one liveness rule
        // rather than two that can disagree. ⛔ Filtering here first would hide the withdrawn key
        // from the succession that names it, and the call would refuse instead of withdrawing.
        let next = self.address_account_key(Some(keyring), &keys, renewals, revoked_at)?;
        if next.version == keyring.version {
            return Err(EngineError::Invalid(
                "that device is already withdrawn, so nothing here would change",
            ));
        }

        let record = self.sign_identity_record(
            created_at,
            current.handle.as_deref(),
            EngineDeviceList {
                identity_seq: current.identity_seq.saturating_add(1),
                keys,
                key_version: Some(next.version),
            },
        )?;
        Ok(EngineRevocation {
            keyring: next,
            record,
        })
    }
}

/// As the **proposing** device: make a device key that stays here, and the public request to carry.
///
/// ⚠⚠ **`seed` is the one secret this returns and it must be staged secretly** — it is an ordinary
/// device seed with the ordinary rule, unreachable from any backup and reproducible from nothing else.
/// ⛔ It is deliberately **not** in the claim: the claim is the value a person photographs, and every
/// byte of it may be seen by anybody.
///
/// ⓘ Staged, not installed. Until an endorsement comes back, this pair names nothing — no package
/// exists over it and no record lists it — so abandoning the ceremony leaves nothing to undo.
pub fn begin_device_enrollment(
    did: &str,
    device_id: &str,
    now_ms: u64,
) -> Result<EngineEnrollmentProposal> {
    writes_a_readable_instant(
        now_ms.saturating_add(enrollment::CLAIM_LIFETIME_MS),
        "a device enrollment is proposed at an instant this protocol can carry",
    )?;
    let (_pair, seed, claim) = propose(did, device_id, now_ms)?;
    Ok(EngineEnrollmentProposal {
        seed: seed.as_slice().to_vec(),
        claim: to_engine_claim(&claim),
    })
}

/// As the **proposing** device, once the account has published: check everything, then hand back the
/// identity to install.
///
/// ⚡⚡ **`published` is read by this device from the account's own server, and that is the point.**
/// Everything else in the ceremony arrived down the same hand-carried path as the grant; this is the
/// one input that did not, so it is what turns *somebody answered me* into *the account took me in*.
/// ⇒ a grant whose package was never published, or was published for different keys, is refused here
/// — before any private key is installed and before the host has anything to undo.
///
/// The order is the whole of the safety: the record is verified, the package is found in it and
/// matched against the keys **this** device staged, and only then is the grant opened and the identity
/// it carries checked against the fingerprint the record publishes.
pub fn complete_device_enrollment(
    staged_seed: &[u8],
    claim: &EngineEnrollmentClaim,
    grant: &EngineEnrollmentGrant,
    published: &EngineIdentityRecord,
    now_ms: u64,
) -> Result<EngineEnrolled> {
    let claim = to_claim(claim)?;
    let grant = to_grant(grant)?;

    let fingerprints = verify_identity_record(published)?;
    if published.did != claim.did {
        return Err(EngineError::Invalid(
            "that identity record belongs to a different account",
        ));
    }
    if fingerprints.identity != grant.identity_fp {
        return Err(refused(EnrollmentRefusal::NotTheIdentity));
    }

    let listed = published
        .device_keys
        .iter()
        .find(|d| d.key_id == grant.key_id)
        .ok_or_else(|| refused(EnrollmentRefusal::NotPublished))?;
    // ⚠⚠ **Exactly the halves this device staged, not merely a package with the right id.** A key id
    // is the hash of the package's own contents, so this cannot currently disagree — which is why it
    // is worth asserting: it is the one check that would go quiet if that binding ever stopped
    // holding, and what it protects against is installing a private key for a public one nobody
    // published.
    let seed =
        to_array::<{ device::DEVICE_SEED_LEN }>(staged_seed, "a device seed must be 32 bytes")?;
    let staged = DeviceKeyPair::from_seed(&seed)?;
    let (ecdh, mlkem, signing) = staged.public_halves();
    if listed.ecdh_public != ecdh
        || listed.mlkem_public != mlkem
        || listed.signing_public != signing
        || listed.device_id != claim.device_id
    {
        return Err(refused(EnrollmentRefusal::NotThisDevice));
    }
    // ⓘ A package the account published and then revoked, or one whose window has already closed, is
    // an endorsement that has been taken back. Installing it would leave this device holding a key
    // nobody will ever wrap to and believing it had been let in.
    if !to_device_packages(std::slice::from_ref(listed))?[0].is_live_at(now_ms) {
        return Err(refused(EnrollmentRefusal::NotPublished));
    }

    // ⚡⚡ **Opening is the possession proof the claim could not carry**, and the account key that comes
    // out is dropped at the end of this call. That is not an omission: an engine on this device does
    // not exist yet — it has no identity to be constructed from — so there is nowhere to keep it. The
    // verdict is what this call produces, and the key is re-read from the published keyring by
    // whichever session eventually acts here.
    let _account_key = open_grant(&staged, &claim, &grant).map_err(refused)?;
    grant_matches_identity(&grant, &fingerprints.identity).map_err(refused)?;

    Ok(EngineEnrolled {
        device_id: claim.device_id.clone(),
        key_id: grant.key_id.clone(),
        key_version: grant.key_version,
    })
}

/// The account key a grant carries, opened with the pair the arriving device staged.
///
/// ⓘ Separate from [`complete_device_enrollment`] because the two answer different questions: that
/// one says *was I really taken in*, and this one hands over the key that lets the session act. The
/// verdict is worth having on its own — a host may want to check before it writes anything to disk.
pub(super) fn open_enrollment_key(
    staged: &DeviceKeyPair,
    claim: &EngineEnrollmentClaim,
    grant: &EngineEnrollmentGrant,
) -> Result<keyring::AccountKey> {
    open_grant(staged, &to_claim(claim)?, &to_grant(grant)?).map_err(refused)
}

fn to_engine_claim(claim: &EnrollmentClaim) -> EngineEnrollmentClaim {
    EngineEnrollmentClaim {
        did: claim.did.clone(),
        device_id: claim.device_id.clone(),
        ecdh_public: claim.ecdh_public.to_vec(),
        mlkem_public: claim.mlkem_public.clone(),
        signing_public: claim.signing_public.to_vec(),
        nonce: claim.nonce.clone(),
        created_at: claim.created_at,
        not_after: claim.not_after,
        proof: claim.proof.to_vec(),
    }
}

fn to_claim(claim: &EngineEnrollmentClaim) -> Result<EnrollmentClaim> {
    Ok(EnrollmentClaim {
        did: claim.did.clone(),
        device_id: claim.device_id.clone(),
        ecdh_public: to_array::<65>(&claim.ecdh_public, "device ecdh public must be 65 bytes")?,
        mlkem_public: claim.mlkem_public.clone(),
        signing_public: to_array::<32>(
            &claim.signing_public,
            "device signing public must be 32 bytes",
        )?,
        nonce: claim.nonce.clone(),
        created_at: claim.created_at,
        not_after: claim.not_after,
        proof: to_array::<64>(&claim.proof, "an enrollment proof must be 64 bytes")?,
    })
}

fn to_engine_grant(grant: &EnrollmentGrant) -> EngineEnrollmentGrant {
    EngineEnrollmentGrant {
        nonce: grant.nonce.clone(),
        key_id: grant.key_id.clone(),
        identity_fp: grant.identity_fp.clone(),
        endorsed_at: grant.endorsed_at,
        key_version: grant.key_version,
        ephemeral_public: grant.ephemeral_public.to_vec(),
        iv: grant.iv.to_vec(),
        encrypted_account_key: grant.encrypted_account_key.clone(),
        kem_ciphertext: grant.kem_ciphertext.clone(),
    }
}

/// The host's keyring as the protocol's, with every length checked rather than assumed.
pub(super) fn to_keyring(keyring: &EngineKeyring) -> Result<keyring::Keyring> {
    Ok(keyring::Keyring {
        version: keyring.version,
        owner: keyring::OwnerSeal {
            iv: to_array::<NONCE_LEN>(&keyring.owner_iv, "an aead nonce must be 12 bytes")?,
            ciphertext: keyring.owner_ciphertext.clone(),
        },
        devices: keyring
            .devices
            .iter()
            .map(|w| {
                Ok(keyring::DeviceWrap {
                    key_id: w.key_id.clone(),
                    ephemeral_public: to_array::<65>(
                        &w.ephemeral_public,
                        "an ephemeral public must be 65 bytes",
                    )?,
                    iv: to_array::<NONCE_LEN>(&w.iv, "an aead nonce must be 12 bytes")?,
                    ciphertext: w.ciphertext.clone(),
                    kem_ciphertext: w.kem_ciphertext.clone(),
                })
            })
            .collect::<Result<Vec<_>>>()?,
    })
}

/// The protocol's keyring as the host's.
fn to_engine_keyring(keyring: &keyring::Keyring) -> EngineKeyring {
    EngineKeyring {
        version: keyring.version,
        owner_iv: keyring.owner.iv.to_vec(),
        owner_ciphertext: keyring.owner.ciphertext.clone(),
        devices: keyring
            .devices
            .iter()
            .map(|w| EngineAccountKeyWrap {
                key_id: w.key_id.clone(),
                ephemeral_public: w.ephemeral_public.to_vec(),
                iv: w.iv.to_vec(),
                ciphertext: w.ciphertext.clone(),
                kem_ciphertext: w.kem_ciphertext.clone(),
            })
            .collect(),
    }
}

fn to_grant(grant: &EngineEnrollmentGrant) -> Result<EnrollmentGrant> {
    Ok(EnrollmentGrant {
        nonce: grant.nonce.clone(),
        key_id: grant.key_id.clone(),
        identity_fp: grant.identity_fp.clone(),
        endorsed_at: grant.endorsed_at,
        key_version: grant.key_version,
        ephemeral_public: to_array::<65>(
            &grant.ephemeral_public,
            "an ephemeral public must be 65 bytes",
        )?,
        iv: to_array::<NONCE_LEN>(&grant.iv, "an aead nonce must be 12 bytes")?,
        encrypted_account_key: grant.encrypted_account_key.clone(),
        kem_ciphertext: grant.kem_ciphertext.clone(),
    })
}
