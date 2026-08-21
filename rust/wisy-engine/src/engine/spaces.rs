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
    EngineSpaceFounderTransition, EngineSpaceFounderTransitionDraft, EngineSpaceGenesis,
    EngineSpaceManager, EngineSpacePolicy, EngineSpacePolicyDraft, EngineSpaceProfile,
    EngineSpaceProfileDraft,
};
use wisy_crypto::random;
use wisy_protocol::founding::{self, SpaceFounderTransition};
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

    /// Sign a step of this Space's founding authority onto a successor key.
    ///
    /// ⛔⛔ **Signing it is not being entitled to.** Nothing here can tell whether this identity is the
    /// founder authority in force — the records that decide are ones the engine has not been handed —
    /// so what this produces is a claim, and [`space_founder_chain`] is what makes it a succession, for
    /// every reader including the signer's own next session.
    ///
    /// ⚠ **It cannot be undone by signing another one.** Once this is published the key that signed it
    /// is retired, and only the successor may sign what comes next. A caller offering this to somebody
    /// owes them that sentence before the press, not after it.
    pub fn sign_space_founder_transition(
        &self,
        draft: &EngineSpaceFounderTransitionDraft,
    ) -> Result<EngineSpaceFounderTransition> {
        let mut transition = SpaceFounderTransition {
            version: founding::SPACE_FOUNDER_VERSION,
            space_id: draft.space_id.clone(),
            prev: draft.prev.clone(),
            at_policy: draft.at_policy.clone(),
            from_profile_seq: draft.from_profile_seq,
            rotated_at: draft.rotated_at.clone(),
            next_did: draft.next_did.clone(),
            next_signing_public: to_array::<32>(
                &draft.next_signing_public,
                "a space successor key must be 32 bytes",
            )?,
            signer_did: self.did.clone(),
            signer_signing_public: self.identity.signing_public(),
            signature: [0u8; 64],
        };
        transition.signature =
            founding::sign_space_founder_transition(self.identity.signing(), &transition);
        Ok(from_transition(&transition))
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
///
/// ⚡⚡ **`succession` is what keeps a history readable across a founder transition.** A revision below
/// a transition's pin is measured against the key that held the Space when it was written; one at or
/// above it is measured against the successor. ⇒ moving an identity does not take a Space's name off
/// it, and does not leave the retired key able to write a new one.
///
/// ⚠ Handing in an empty succession where one exists authorises a **retired** key. It is a fact about
/// the set, so a caller that has not read the transitions has not read the Space.
pub fn verify_space_profile(
    profile: &EngineSpaceProfile,
    genesis: &EngineSpaceGenesis,
    policy: Option<&EngineSpacePolicy>,
    succession: &[EngineSpaceFounderTransition],
) -> Result<()> {
    let genesis = to_genesis(genesis)?;
    let space_id = space::verify_space_genesis(&genesis).map_err(space_refused)?;
    let policy = policy.map(to_policy).transpose()?;
    let profile = to_profile(profile)?;
    let held = to_transitions(succession)?;
    let chain = founding::space_founder_chain(&space_id, &genesis.founder_signing_public, &held);
    let founder = founding::space_founder_key_at_profile_seq(
        &genesis.founder_signing_public,
        &chain,
        profile.seq,
    );
    let authority = space::space_authority(&founder, policy.as_ref());
    space::verify_space_profile(&profile, &space_id, &authority).map_err(space_refused)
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
///
/// ⚠⚠ **This answers *may this link be written now*, and only that.** The founder key it measures
/// against is the one in force today, so a link signed before a founder transition — legitimately, by
/// the key that then held the Space — is refused here. Whether such a link is on the chain is a
/// question about the whole set, and [`space_policy_head`] is the only thing that answers it.
pub fn verify_space_policy(
    policy: &EngineSpacePolicy,
    genesis: &EngineSpaceGenesis,
    parent: Option<&EngineSpacePolicy>,
    succession: &[EngineSpaceFounderTransition],
) -> Result<()> {
    let genesis = to_genesis(genesis)?;
    let space_id = space::verify_space_genesis(&genesis).map_err(space_refused)?;
    let parent = parent.map(to_policy).transpose()?;
    let held = to_transitions(succession)?;
    let chain = founding::space_founder_chain(&space_id, &genesis.founder_signing_public, &held);
    space::verify_space_policy(
        &to_policy(policy)?,
        &space_id,
        &founding::space_founder_key(&genesis.founder_signing_public, &chain),
        parent.as_ref(),
    )
    .map_err(space_refused)
}

/// Verify a founder transition as the successor of the one it names, signed by the founder in force.
///
/// ⛔⛔ The signer is compared against the **founder key alone**. A manager who could sign one would be
/// able to hand the Space to themselves, which is the exact attack the founder's unconditional place
/// in the authority exists to prevent.
pub fn verify_space_founder_transition(
    transition: &EngineSpaceFounderTransition,
    genesis: &EngineSpaceGenesis,
    parent: Option<&EngineSpaceFounderTransition>,
    succession: &[EngineSpaceFounderTransition],
) -> Result<()> {
    let genesis = to_genesis(genesis)?;
    let space_id = space::verify_space_genesis(&genesis).map_err(space_refused)?;
    let parent = parent.map(to_transition).transpose()?;
    let held = to_transitions(succession)?;
    let chain = founding::space_founder_chain(&space_id, &genesis.founder_signing_public, &held);
    founding::verify_space_founder_transition(
        &to_transition(transition)?,
        &space_id,
        &founding::space_founder_key(&genesis.founder_signing_public, &chain),
        parent.as_ref(),
    )
    .map_err(space_refused)
}

/// Whether a record is a well-formed founder transition signed by the key it carries, and which Space
/// it names — with no genesis and no predecessor consulted.
pub fn verify_space_founder_transition_record(
    transition: &EngineSpaceFounderTransition,
) -> Result<String> {
    founding::verify_space_founder_transition_record(&to_transition(transition)?)
        .map_err(space_refused)
}

/// A transition's own id — what the next one names as `prev`, and the rkey it is published at.
pub fn space_founder_transition_id(transition: &EngineSpaceFounderTransition) -> Result<String> {
    Ok(founding::space_founder_transition_id(&to_transition(
        transition,
    )?))
}

/// The founder authority in force: the genesis key until a settled transition moves it.
///
/// ⚡⚡ **The one place this is computed.** Assembling it anywhere else is how a caller ends up
/// authorising a retired key, and the mistake makes no noise: every signature still verifies.
pub fn space_founder_key(
    genesis: &EngineSpaceGenesis,
    held: &[EngineSpaceFounderTransition],
) -> Result<Vec<u8>> {
    let genesis = to_genesis(genesis)?;
    let space_id = space::verify_space_genesis(&genesis).map_err(space_refused)?;
    let held = to_transitions(held)?;
    let chain = founding::space_founder_chain(&space_id, &genesis.founder_signing_public, &held);
    Ok(founding::space_founder_key(&genesis.founder_signing_public, &chain).to_vec())
}

/// The succession in force, oldest first — what a host publishes against, and what it shows a person.
pub fn space_founder_chain(
    genesis: &EngineSpaceGenesis,
    held: &[EngineSpaceFounderTransition],
) -> Result<Vec<EngineSpaceFounderTransition>> {
    let genesis = to_genesis(genesis)?;
    let space_id = space::verify_space_genesis(&genesis).map_err(space_refused)?;
    let held = to_transitions(held)?;
    Ok(
        founding::space_founder_chain(&space_id, &genesis.founder_signing_public, &held)
            .into_iter()
            .map(from_transition)
            .collect(),
    )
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
///
/// ⛔⛔ **`succession` pins the walk.** Each founder transition names the head it happened at, and that
/// link becomes a waypoint the walk must pass through — otherwise a retired founding key, which was
/// real authority at every node below the transition, could fork the chain there and name itself a
/// manager on the branch. ⚠ A waypoint that is not held answers `None`: falling back to a shorter
/// chain would return exactly what the pin refuses.
pub fn space_policy_head(
    genesis: &EngineSpaceGenesis,
    held: &[EngineSpacePolicy],
    succession: &[EngineSpaceFounderTransition],
) -> Result<Option<EngineSpacePolicy>> {
    let genesis = to_genesis(genesis)?;
    let space_id = space::verify_space_genesis(&genesis).map_err(space_refused)?;
    let policies: Vec<SpacePolicy> = held.iter().map(to_policy).collect::<Result<_>>()?;
    let transitions = to_transitions(succession)?;
    let chain =
        founding::space_founder_chain(&space_id, &genesis.founder_signing_public, &transitions);
    Ok(space::space_policy_head(
        &space_id,
        &genesis.founder_signing_public,
        &policies,
        &chain,
    )
    .map(from_policy))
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

fn to_transition(t: &EngineSpaceFounderTransition) -> Result<SpaceFounderTransition> {
    Ok(SpaceFounderTransition {
        version: t.version,
        space_id: t.space_id.clone(),
        prev: t.prev.clone(),
        at_policy: t.at_policy.clone(),
        from_profile_seq: t.from_profile_seq,
        rotated_at: t.rotated_at.clone(),
        next_did: t.next_did.clone(),
        next_signing_public: to_array::<32>(
            &t.next_signing_public,
            "a space successor key must be 32 bytes",
        )?,
        signer_did: t.signer_did.clone(),
        signer_signing_public: to_array::<32>(
            &t.signer_signing_public,
            "a space signer key must be 32 bytes",
        )?,
        signature: to_array::<64>(&t.signature, "a space signature must be 64 bytes")?,
    })
}

fn from_transition(t: &SpaceFounderTransition) -> EngineSpaceFounderTransition {
    EngineSpaceFounderTransition {
        version: t.version,
        space_id: t.space_id.clone(),
        prev: t.prev.clone(),
        at_policy: t.at_policy.clone(),
        from_profile_seq: t.from_profile_seq,
        rotated_at: t.rotated_at.clone(),
        next_did: t.next_did.clone(),
        next_signing_public: t.next_signing_public.to_vec(),
        signer_did: t.signer_did.clone(),
        signer_signing_public: t.signer_signing_public.to_vec(),
        signature: t.signature.to_vec(),
    }
}

fn to_transitions(held: &[EngineSpaceFounderTransition]) -> Result<Vec<SpaceFounderTransition>> {
    held.iter().map(to_transition).collect()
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
