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
//! See [`wisy_protocol::enrollment`] for what each artefact proves, and for the reason the identity is
//! what travels.

use super::*;

use wisy_protocol::dna::DnaBackup;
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
    /// As an **authorised** device: check a claim, sign a package over it, and seal this identity to
    /// the keys that asked.
    ///
    /// ⚠⚠ **`account` is this account's own DNA, handed back in so it can be handed on.** The engine
    /// derives its identity from the seed and never keeps either half, so it cannot produce them on
    /// request — which is the right shape: they live exactly where the host put them, and this call is
    /// the one place they are read out again. ⓘ The identity seed is checked against this engine's own
    /// identity before anything else happens, so a wrong DNA refuses rather than sealing an account
    /// nobody asked for.
    ///
    /// ⚡ Both seeds, because one of them is not an account: a machine with the identity seed alone
    /// could sign, and could not open its History Vault or seal a local row.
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
        account: &EngineDna,
        claim: &EngineEnrollmentClaim,
        current: &EngineIdentityRecord,
        now_ms: u64,
    ) -> Result<EngineEnrollment> {
        let handing_over = to_dna_backup(account)?;
        let mine = self.identity.fingerprints(&self.did);
        // ⚡ Derived and compared rather than trusted: the argument is a secret the host is holding for
        // this engine, and the only honest way to ask whether it is the right one is to build the
        // identity from it.
        let offered = Identity::from_seed(&handing_over.identity_seed)?;
        if offered.fingerprints(&self.did).identity != mine.identity {
            return Err(EngineError::Invalid(
                "that identity seed is not this session's identity",
            ));
        }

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
            self.identity.signing(),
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
            &handing_over,
            now_ms,
        )?;

        Ok(EngineEnrollment {
            key: to_engine_device_key(&package),
            grant: to_engine_grant(&grant),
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

    let account = open_grant(&staged, &claim, &grant).map_err(refused)?;
    grant_matches_identity(&account.identity_seed, &claim.did, &fingerprints.identity)
        .map_err(refused)?;

    Ok(EngineEnrolled {
        device_id: claim.device_id.clone(),
        key_id: grant.key_id.clone(),
        account: EngineDna {
            did: claim.did.clone(),
            identity_seed: account.identity_seed.to_vec(),
            vault_seed: account.vault_seed.to_vec(),
        },
    })
}

/// The host's DNA as the protocol's, with the two lengths checked rather than assumed.
fn to_dna_backup(account: &EngineDna) -> Result<DnaBackup> {
    Ok(DnaBackup {
        did: account.did.clone(),
        identity_seed: Zeroizing::new(to_array::<{ dna::SEED_LEN }>(
            &account.identity_seed,
            "an identity seed must be 32 bytes",
        )?),
        vault_seed: Zeroizing::new(to_array::<{ dna::SEED_LEN }>(
            &account.vault_seed,
            "a vault seed must be 32 bytes",
        )?),
    })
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
        ephemeral_public: grant.ephemeral_public.to_vec(),
        iv: grant.iv.to_vec(),
        encrypted_identity: grant.encrypted_identity.clone(),
        kem_ciphertext: grant.kem_ciphertext.clone(),
    }
}

fn to_grant(grant: &EngineEnrollmentGrant) -> Result<EnrollmentGrant> {
    Ok(EnrollmentGrant {
        nonce: grant.nonce.clone(),
        key_id: grant.key_id.clone(),
        identity_fp: grant.identity_fp.clone(),
        endorsed_at: grant.endorsed_at,
        ephemeral_public: to_array::<65>(
            &grant.ephemeral_public,
            "an ephemeral public must be 65 bytes",
        )?,
        iv: to_array::<NONCE_LEN>(&grant.iv, "an aead nonce must be 12 bytes")?,
        encrypted_identity: grant.encrypted_identity.clone(),
        kem_ciphertext: grant.kem_ciphertext.clone(),
    })
}
