//! Spaces: founding one, speaking for one, and deciding whether somebody else's copy is real.
//!
//! ⚡⚡ **Every verification here is offline.** No DID is resolved, no server is asked and no index is
//! consulted, because a Space's identity is a hash of the bytes its founder signed. That is what lets
//! a copy stand on its own — and it is the whole reason a Space can outlive the account that founded
//! it, the server that hosted it, and any index that ever listed it.
//!
//! ⛔ Nothing here holds or derives a key. A Space admits nobody, so there is nothing to be let into.

use super::*;

use crate::types::{
    EngineSpaceGenesis, EngineSpaceManager, EngineSpacePolicy, EngineSpacePolicyDraft,
    EngineSpaceProfile, EngineSpaceProfileDraft,
};
use wisy_crypto::random;
use wisy_protocol::space::{
    self, SpaceGenesis, SpaceManager, SpacePolicy, SpaceProfile, SpaceRefusal, SPACE_NONCE_LEN,
};

impl Engine {
    /// Found a Space: draw its entropy, sign its genesis, and hand back the record to publish.
    ///
    /// ⚡ **The nonce is the engine's, not the host's.** It is what separates two Spaces one account
    /// founds in the same second, and a host that could supply it could supply a constant — which
    /// would make those two Spaces one, silently, and only for that host's users.
    ///
    /// ⓘ The engine keeps nothing. A Space is not a session, and the returned record is the only
    /// artefact; losing it before publication loses the Space, exactly as it should.
    pub fn found_space(&self, created_at: &str) -> Result<EngineSpaceGenesis> {
        let mut nonce = [0u8; SPACE_NONCE_LEN];
        random::fill(&mut nonce)?;
        let signature = space::sign_space_genesis(
            self.identity.signing(),
            space::SPACE_GENESIS_VERSION,
            &self.did,
            created_at,
            &nonce,
        );
        Ok(EngineSpaceGenesis {
            version: space::SPACE_GENESIS_VERSION,
            founder_did: self.did.clone(),
            created_at: created_at.to_string(),
            nonce: nonce.to_vec(),
            founder_signing_public: self.identity.signing_public().to_vec(),
            signature: signature.to_vec(),
        })
    }

    /// Sign a Space's display record under this identity's key.
    ///
    /// ⚠ It does not check that this identity is authorised — nothing here can, because the authority
    /// lives in records this engine has not been handed. What decides is
    /// [`verify_space_profile`], applied by every reader including the author's own next session.
    pub fn sign_space_profile(&self, draft: &EngineSpaceProfileDraft) -> EngineSpaceProfile {
        let mut profile = SpaceProfile {
            version: space::SPACE_PROFILE_VERSION,
            space_id: draft.space_id.clone(),
            seq: draft.seq,
            updated_at: draft.updated_at.clone(),
            name: draft.name.clone(),
            description: draft.description.clone(),
            logo: draft.logo.clone(),
            about: draft.about.clone(),
            cover: draft.cover.clone(),
            accent: draft.accent.clone(),
            tags: draft.tags.clone(),
            language: draft.language.clone(),
            listed: draft.listed,
            filing: space::SpaceFiling::from_word(draft.filing.as_deref().unwrap_or("open")),
            signer_did: self.did.clone(),
            signer_signing_public: self.identity.signing_public(),
            signature: [0u8; 64],
        };
        profile.signature = space::sign_space_profile(self.identity.signing(), &profile);
        from_profile(&profile)
    }

    /// Sign a Space's authority record under this identity's key.
    pub fn sign_space_policy(&self, draft: &EngineSpacePolicyDraft) -> Result<EngineSpacePolicy> {
        let mut policy = SpacePolicy {
            version: space::SPACE_POLICY_VERSION,
            space_id: draft.space_id.clone(),
            prev: draft.prev.clone(),
            updated_at: draft.updated_at.clone(),
            managers: to_managers(&draft.managers)?,
            signer_did: self.did.clone(),
            signer_signing_public: self.identity.signing_public(),
            signature: [0u8; 64],
        };
        policy.signature = space::sign_space_policy(self.identity.signing(), &policy);
        Ok(from_policy(&policy))
    }
}

/// Verify a Space genesis and return the id it derives to.
///
/// ⚡⚡ **The whole of what a replica has to satisfy**, and the only call a reader needs to decide that
/// a copy found in a stranger's repository names the Space it was looking for: derive the id and
/// compare it with the one asked about. A copy that derives a different id is a different Space, not a
/// tampered one — and one that derives the same id with a broken signature is refused outright.
pub fn verify_space_genesis(genesis: &EngineSpaceGenesis) -> Result<String> {
    space::verify_space_genesis(&to_genesis(genesis)?).map_err(space_refused)
}

/// Verify a Space profile against the Space's genesis and the policy in force.
///
/// ⓘ The genesis is passed rather than a key list, so the authority cannot be assembled wrongly by a
/// caller.
///
/// ⚡⚡ **No revision already held is consulted.** A record either is a validly signed profile by an
/// authorised key for this Space or it is not, and both readers of a pair of rivals get the same
/// answer. Which revision is *current* is [`space_profile_current`], a question about the set.
pub fn verify_space_profile(
    profile: &EngineSpaceProfile,
    genesis: &EngineSpaceGenesis,
    policy: Option<&EngineSpacePolicy>,
) -> Result<()> {
    let genesis = to_genesis(genesis)?;
    let space_id = space::verify_space_genesis(&genesis).map_err(space_refused)?;
    let policy = policy.map(to_policy).transpose()?;
    let authority = space::space_authority(&genesis.founder_signing_public, policy.as_ref());
    space::verify_space_profile(&to_profile(profile)?, &space_id, &authority).map_err(space_refused)
}

/// Whether a display record is a well-formed profile signed by the key it carries, and which Space it
/// names — with nothing else consulted.
///
/// ⚡⚡ **What lets an index hold a record it cannot yet place.** A profile can arrive before its
/// Space's genesis or before the policy authorising its signer; refusing it then is permanent, because
/// nothing re-offers a record when the thing that would have placed it turns up. ⇒ store on this,
/// decide on [`verify_space_profile`] — every time the record is read, from the set as it then stands.
pub fn verify_space_profile_record(profile: &EngineSpaceProfile) -> Result<String> {
    space::verify_space_profile_record(&to_profile(profile)?).map_err(space_refused)
}

/// Which of the display records held is current: the highest `seq`, ties by lowest record id.
///
/// ⚠ Every entry is expected to have passed [`verify_space_profile`] already — this decides between
/// admissible records and does not re-admit them.
pub fn space_profile_current(held: &[EngineSpaceProfile]) -> Result<Option<EngineSpaceProfile>> {
    let profiles: Vec<SpaceProfile> = held.iter().map(to_profile).collect::<Result<_>>()?;
    Ok(space::space_profile_current(&profiles).map(from_profile))
}

/// Verify a Space policy as the successor of the parent it names.
///
/// Authority is only ever handed on by somebody who already had it: the root policy is signed by the
/// genesis key, and every later one by a key its parent authorised.
pub fn verify_space_policy(
    policy: &EngineSpacePolicy,
    genesis: &EngineSpaceGenesis,
    parent: Option<&EngineSpacePolicy>,
) -> Result<()> {
    let genesis = to_genesis(genesis)?;
    let space_id = space::verify_space_genesis(&genesis).map_err(space_refused)?;
    let parent = parent.map(to_policy).transpose()?;
    space::verify_space_policy(
        &to_policy(policy)?,
        &space_id,
        &genesis.founder_signing_public,
        parent.as_ref(),
    )
    .map_err(space_refused)
}

/// Whether an authority record is a well-formed policy signed by the key it carries, and which Space
/// it names — with no genesis and no parent consulted.
///
/// ⚡⚡ **The link that lets a chain be assembled out of order.** A successor routinely reaches a reader
/// before the parent it names, the two having been written into different repositories. Held on this,
/// it authorises nobody until [`space_policy_head`] walks onto it, and the walk re-derives that from
/// the whole set rather than remembering a verdict taken when the record was filed.
pub fn verify_space_policy_record(policy: &EngineSpacePolicy) -> Result<String> {
    space::verify_space_policy_record(&to_policy(policy)?).map_err(space_refused)
}

/// A policy's own id — what its successor names as `prev`, and the rkey it is published at.
pub fn space_policy_id(policy: &EngineSpacePolicy) -> Result<String> {
    Ok(space::space_policy_id(&to_policy(policy)?))
}

/// The policy in force, computed from every policy held for the Space.
///
/// ⚡⚡ **A walk over the set, never a memory of arrival order.** Start at the root and take the
/// admissible successor with the lowest id at each step, so a fork — two authorised keys both
/// answering one parent, which is a legitimate thing for both of them to do — is settled identically
/// by every reader in the network and by a rebuilt index.
pub fn space_policy_head(
    genesis: &EngineSpaceGenesis,
    held: &[EngineSpacePolicy],
) -> Result<Option<EngineSpacePolicy>> {
    let genesis = to_genesis(genesis)?;
    let space_id = space::verify_space_genesis(&genesis).map_err(space_refused)?;
    let policies: Vec<SpacePolicy> = held.iter().map(to_policy).collect::<Result<_>>()?;
    Ok(
        space::space_policy_head(&space_id, &genesis.founder_signing_public, &policies)
            .map(from_policy),
    )
}

fn space_refused(refusal: SpaceRefusal) -> EngineError {
    EngineError::Invalid(refusal.reason())
}

fn to_genesis(g: &EngineSpaceGenesis) -> Result<SpaceGenesis> {
    Ok(SpaceGenesis {
        version: g.version,
        founder_did: g.founder_did.clone(),
        created_at: g.created_at.clone(),
        nonce: to_array::<SPACE_NONCE_LEN>(&g.nonce, "a space nonce must be 16 bytes")?,
        founder_signing_public: to_array::<32>(
            &g.founder_signing_public,
            "a space founder key must be 32 bytes",
        )?,
        signature: to_array::<64>(&g.signature, "a space signature must be 64 bytes")?,
    })
}

fn to_profile(p: &EngineSpaceProfile) -> Result<SpaceProfile> {
    Ok(SpaceProfile {
        version: p.version,
        space_id: p.space_id.clone(),
        seq: p.seq,
        updated_at: p.updated_at.clone(),
        name: p.name.clone(),
        description: p.description.clone(),
        logo: p.logo.clone(),
        about: p.about.clone(),
        cover: p.cover.clone(),
        accent: p.accent.clone(),
        tags: p.tags.clone(),
        language: p.language.clone(),
        listed: p.listed,
        // ⓘ An unrecognised word reads as `open`, in one place, so a future restriction cannot be
        // guessed at by a reader that has never heard of it.
        filing: space::SpaceFiling::from_word(p.filing.as_deref().unwrap_or("open")),
        signer_did: p.signer_did.clone(),
        signer_signing_public: to_array::<32>(
            &p.signer_signing_public,
            "a space signer key must be 32 bytes",
        )?,
        signature: to_array::<64>(&p.signature, "a space signature must be 64 bytes")?,
    })
}

fn from_profile(p: &SpaceProfile) -> EngineSpaceProfile {
    EngineSpaceProfile {
        version: p.version,
        space_id: p.space_id.clone(),
        seq: p.seq,
        updated_at: p.updated_at.clone(),
        name: p.name.clone(),
        description: p.description.clone(),
        logo: p.logo.clone(),
        about: p.about.clone(),
        cover: p.cover.clone(),
        accent: p.accent.clone(),
        tags: p.tags.clone(),
        language: p.language.clone(),
        listed: p.listed,
        filing: Some(p.filing.as_str().to_string()),
        signer_did: p.signer_did.clone(),
        signer_signing_public: p.signer_signing_public.to_vec(),
        signature: p.signature.to_vec(),
    }
}

fn to_policy(p: &EngineSpacePolicy) -> Result<SpacePolicy> {
    Ok(SpacePolicy {
        version: p.version,
        space_id: p.space_id.clone(),
        prev: p.prev.clone(),
        updated_at: p.updated_at.clone(),
        managers: to_managers(&p.managers)?,
        signer_did: p.signer_did.clone(),
        signer_signing_public: to_array::<32>(
            &p.signer_signing_public,
            "a space signer key must be 32 bytes",
        )?,
        signature: to_array::<64>(&p.signature, "a space signature must be 64 bytes")?,
    })
}

fn from_policy(p: &SpacePolicy) -> EngineSpacePolicy {
    EngineSpacePolicy {
        version: p.version,
        space_id: p.space_id.clone(),
        prev: p.prev.clone(),
        updated_at: p.updated_at.clone(),
        managers: p
            .managers
            .iter()
            .map(|m| EngineSpaceManager {
                did: m.did.clone(),
                signing_public: m.signing_public.to_vec(),
            })
            .collect(),
        signer_did: p.signer_did.clone(),
        signer_signing_public: p.signer_signing_public.to_vec(),
        signature: p.signature.to_vec(),
    }
}

fn to_managers(managers: &[EngineSpaceManager]) -> Result<Vec<SpaceManager>> {
    managers
        .iter()
        .map(|m| {
            Ok(SpaceManager {
                did: m.did.clone(),
                signing_public: to_array::<32>(
                    &m.signing_public,
                    "a space manager key must be 32 bytes",
                )?,
            })
        })
        .collect()
}
