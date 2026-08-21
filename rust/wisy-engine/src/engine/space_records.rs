//! Carrying a Space's records between the host's shape and the protocol's.
//!
//! ⓘ Nothing decides anything here. It is the width of the arrays and the spelling of the fields, kept
//! out of [`super::spaces`] so that the rules there read as rules.

use super::*;

use crate::types::{
    EngineSpaceFounderTransition, EngineSpaceGenesis, EngineSpaceManager, EngineSpacePolicy,
    EngineSpaceProfile,
};
use wisy_protocol::founding::SpaceFounderTransition;
use wisy_protocol::space::{
    self, SpaceGenesis, SpaceManager, SpacePolicy, SpaceProfile, SpaceRefusal, SPACE_NONCE_LEN,
};

pub(super) fn space_refused(refusal: SpaceRefusal) -> EngineError {
    EngineError::Invalid(refusal.reason())
}

pub(super) fn to_genesis(g: &EngineSpaceGenesis) -> Result<SpaceGenesis> {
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

pub(super) fn to_profile(p: &EngineSpaceProfile) -> Result<SpaceProfile> {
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

pub(super) fn from_profile(p: &SpaceProfile) -> EngineSpaceProfile {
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

pub(super) fn to_policy(p: &EngineSpacePolicy) -> Result<SpacePolicy> {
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

pub(super) fn from_policy(p: &SpacePolicy) -> EngineSpacePolicy {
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

pub(super) fn to_transition(t: &EngineSpaceFounderTransition) -> Result<SpaceFounderTransition> {
    Ok(SpaceFounderTransition {
        version: t.version,
        space_id: t.space_id.clone(),
        prev: t.prev.clone(),
        at_policy: t.at_policy.clone(),
        at_profile: t.at_profile.clone(),
        from_profile_seq: t.from_profile_seq,
        rotated_at: t.rotated_at.clone(),
        did: t.did.clone(),
        prev_identity_fp: t.prev_identity_fp.clone(),
        next_identity_fp: t.next_identity_fp.clone(),
        next_signing_public: to_array::<32>(
            &t.next_signing_public,
            "a space successor key must be 32 bytes",
        )?,
        signer_signing_public: to_array::<32>(
            &t.signer_signing_public,
            "a space signer key must be 32 bytes",
        )?,
        signature: to_array::<64>(&t.signature, "a space signature must be 64 bytes")?,
        next_signature: to_array::<64>(
            &t.next_signature,
            "a space successor's acceptance must be 64 bytes",
        )?,
    })
}

pub(super) fn from_transition(
    t: &SpaceFounderTransition,
    previous: &EngineIdentityRecord,
    next: &EngineIdentityRecord,
) -> EngineSpaceFounderTransition {
    EngineSpaceFounderTransition {
        version: t.version,
        space_id: t.space_id.clone(),
        prev: t.prev.clone(),
        at_policy: t.at_policy.clone(),
        at_profile: t.at_profile.clone(),
        from_profile_seq: t.from_profile_seq,
        rotated_at: t.rotated_at.clone(),
        did: t.did.clone(),
        prev_identity_fp: t.prev_identity_fp.clone(),
        next_identity_fp: t.next_identity_fp.clone(),
        next_signing_public: t.next_signing_public.to_vec(),
        signer_signing_public: t.signer_signing_public.to_vec(),
        signature: t.signature.to_vec(),
        next_signature: t.next_signature.to_vec(),
        previous: previous.clone(),
        next: next.clone(),
    }
}

pub(super) fn to_managers(managers: &[EngineSpaceManager]) -> Result<Vec<SpaceManager>> {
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
