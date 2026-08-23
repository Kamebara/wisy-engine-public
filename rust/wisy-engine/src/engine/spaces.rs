//! Spaces: founding one, speaking for one, and deciding whether somebody else's copy is real.
//!
//! ⚡⚡ **Every verification here is offline.** No DID is resolved, no server is asked and no index is
//! consulted, because a Space's identity is a hash of the bytes its founder signed. That is what lets
//! a copy stand on its own — and it is the whole reason a Space can outlive the account that founded
//! it, the server that hosted it, and any index that ever listed it.
//!
//! ⛔ Nothing here holds or derives a key. A Space admits nobody, so there is nothing to be let into.
//!
//! ⛔⛔ **A reader answers with the standing it read under, and never with a bare yes.** Whether the
//! founding authority is the account's is a separate question from whether a record is admissible, and
//! [`super::space_authority`] is where the two are kept apart.

use super::space_authority::{bond_holds, identity_bond, Authority};
use super::space_records::{
    from_policy, from_profile, from_transition, space_refused, to_genesis, to_managers, to_policy,
    to_profile, to_transition,
};
use super::*;

use crate::types::{
    EngineSpaceAuthorityFloor, EngineSpaceFounderTransition, EngineSpaceFounderTransitionDraft,
    EngineSpaceGenesis, EngineSpacePolicy, EngineSpacePolicyDraft, EngineSpaceProfile,
    EngineSpaceProfileDraft, EngineSpaceSuccession,
};
use wisy_crypto::random;
use wisy_protocol::founding::{self, SpaceFounderTransition};
use wisy_protocol::space::{self, SpacePolicy, SpaceProfile, SPACE_NONCE_LEN};

/// The shape an [`EngineSpaceAuthorityFloor`] is written and read at.
///
/// ⓘ Its own number, moving for its own reasons — a floor and a channel's acceptance state are two
/// artefacts and neither's format is the other's business.
const AUTHORITY_FLOOR_FORMAT: u32 = 1;

impl Engine {
    /// Found a Space: draw its entropy, sign its genesis, and hand back the record to publish.
    ///
    /// ⚡ **The nonce is the engine's, not the host's.** It is what separates two Spaces one account
    /// founds in the same second, and a host that could supply it could supply a constant — which
    /// would make those two Spaces one, silently, and only for that host's users.
    ///
    /// ⓘ The engine keeps nothing. A Space is not a session, and the returned record is the only
    /// artefact; losing it before publication loses the Space, exactly as it should.
    ///
    /// ⛔ Identity-only. Founder authority is the one standing that outlives every device this account
    /// ever has, and D68 settles a contested succession on the identity line — a Space founded by a
    /// delegate would put that standing inside one browser's blast radius
    /// ([`wisy_protocol::delegation`]).
    pub fn found_space(&self, created_at: &str) -> Result<EngineSpaceGenesis> {
        let identity = self.as_account()?;
        let mut nonce = [0u8; SPACE_NONCE_LEN];
        random::fill(&mut nonce)?;
        let signature = space::sign_space_genesis(
            identity.signing(),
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
            founder_signing_public: identity.signing_public().to_vec(),
            signature: signature.to_vec(),
        })
    }

    /// Sign a Space's display record under this identity's key.
    ///
    /// ⚠ It does not check that this identity is authorised — nothing here can, because the authority
    /// lives in records this engine has not been handed. What decides is
    /// [`verify_space_profile`], applied by every reader including the author's own next session.
    ///
    /// ⛔ Identity-only, for [`Engine::found_space`]'s reason.
    pub fn sign_space_profile(
        &self,
        draft: &EngineSpaceProfileDraft,
    ) -> Result<EngineSpaceProfile> {
        let identity = self.as_account()?;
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
            signer_signing_public: identity.signing_public(),
            signature: [0u8; 64],
        };
        profile.signature = space::sign_space_profile(identity.signing(), &profile);
        Ok(from_profile(&profile))
    }

    /// Sign a Space's authority record under this identity's key.
    ///
    /// ⛔ Identity-only, for [`Engine::found_space`]'s reason.
    pub fn sign_space_policy(&self, draft: &EngineSpacePolicyDraft) -> Result<EngineSpacePolicy> {
        let identity = self.as_account()?;
        let mut policy = SpacePolicy {
            version: space::SPACE_POLICY_VERSION,
            space_id: draft.space_id.clone(),
            prev: draft.prev.clone(),
            updated_at: draft.updated_at.clone(),
            managers: to_managers(&draft.managers)?,
            signer_did: self.did.clone(),
            signer_signing_public: identity.signing_public(),
            signature: [0u8; 64],
        };
        policy.signature = space::sign_space_policy(identity.signing(), &policy);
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
    ///
    /// ⛔⛔ **The successor is read off a proved succession, never off a field.** The draft carries the
    /// two identity records and this refuses to sign until [`verify_identity_successor`] holds over
    /// the pair — which is what keeps this the Space half of an identity handover instead of a
    /// generic transfer of ownership to whatever key was typed in.
    ///
    /// ⚠ **What comes back is half a record.** `nextSignature` is zero-filled, and every reader
    /// refuses it until the successor has run [`Engine::accept_space_founder_transition`] over these
    /// exact fields. That is not ceremony: what this device signs is a *position*, and a retired key
    /// can sign as many positions as it likes.
    pub fn sign_space_founder_transition(
        &self,
        draft: &EngineSpaceFounderTransitionDraft,
    ) -> Result<EngineSpaceFounderTransition> {
        let identity = self.as_account()?;
        let bond = identity_bond(&draft.previous, &draft.next)?;
        // ⚠ Signing somebody else's handover would be signing a statement about a Space this engine
        // does not hold the founder key for. It would be refused on reading; refusing to write it is
        // where a person can still be told why.
        if bond.signer != identity.signing_public() {
            return Err(EngineError::Invalid(
                "this device's key is not the one this handover retires",
            ));
        }
        let mut transition = SpaceFounderTransition {
            version: founding::SPACE_FOUNDER_VERSION,
            space_id: draft.space_id.clone(),
            prev: draft.prev.clone(),
            at_policy: draft.at_policy.clone(),
            at_profile: draft.at_profile.clone(),
            from_profile_seq: draft.from_profile_seq,
            rotated_at: draft.rotated_at.clone(),
            did: bond.did,
            prev_identity_fp: bond.prev_identity_fp,
            next_identity_fp: bond.next_identity_fp,
            next_signing_public: bond.next,
            signer_signing_public: identity.signing_public(),
            signature: [0u8; 64],
            next_signature: [0u8; 64],
        };
        transition.signature =
            founding::sign_space_founder_transition(identity.signing(), &transition);
        Ok(from_transition(&transition, &draft.previous, &draft.next))
    }

    /// Accept a founder transition under the key it hands this Space's authority to.
    ///
    /// ⛔⛔ **The second half of the record, and the half that makes it a decision.** The predecessor's
    /// signature names a position — a pinned policy link, a pinned display revision, a seq floor —
    /// and a key the account has retired can sign a thousand of them and grind their ids. This says
    /// *this exact position*, over the whole of what the predecessor signed, so a rival that reached
    /// no further than the retired key is an off-line claim like any other.
    ///
    /// ⚠ **It is not a rubber stamp of a name.** A caller offering this to somebody owes them the
    /// fields: which revision it pins, which policy link it pins, and from which revision the old key
    /// stops being able to sign.
    pub fn accept_space_founder_transition(
        &self,
        transition: &EngineSpaceFounderTransition,
    ) -> Result<EngineSpaceFounderTransition> {
        let identity = self.as_account()?;
        let bond = identity_bond(&transition.previous, &transition.next)?;
        if bond.next != identity.signing_public() {
            return Err(EngineError::Invalid(
                "this device's key is not the one this handover hands authority to",
            ));
        }
        // ⚠ Checked before signing rather than after: accepting a record whose carried evidence does
        // not prove the handover it names would be signing somebody else's sentence.
        bond_holds(transition)?;
        let mut accepted = to_transition(transition)?;
        accepted.next_signature =
            founding::accept_space_founder_transition(identity.signing(), &accepted);
        Ok(from_transition(
            &accepted,
            &transition.previous,
            &transition.next,
        ))
    }

    /// Seal what this engine has **proved** about a Space's founding authority, so a later read cannot
    /// un-prove it.
    ///
    /// ⛔⛔ **Only ever from a reading that stands `current`.** The floor's whole safety is that it is
    /// a photograph of a fully proved state: written under a lag it would pin a key the account had
    /// already retired, and pin it permanently, which is the opposite of what it is for.
    ///
    /// ⚡ **A shortcut, and the signed history stays the fallback.** A caller that loses this is a
    /// fresh reader — always in its power, and it costs only the monotonicity. ⓘ Re-sealing from a
    /// thinner set of records writes a lower floor; that is less protection and never more, because
    /// the floor only ever *raises* what can be placed.
    pub fn seal_space_authority(
        &self,
        genesis: &EngineSpaceGenesis,
        profiles: &[EngineSpaceProfile],
        policies: &[EngineSpacePolicy],
        succession: &[EngineSpaceFounderTransition],
        identity: &[EngineIdentityRecord],
    ) -> Result<EngineSealedField> {
        let g = to_genesis(genesis)?;
        let space_id = space::verify_space_genesis(&g).map_err(space_refused)?;
        let authority = Authority::read(&space_id, &g, succession, identity, None)?;
        authority.current()?;

        let held: Vec<SpacePolicy> = policies.iter().map(to_policy).collect::<Result<_>>()?;
        let head = space::space_policy_head(
            &space_id,
            &g.founder_signing_public,
            &held,
            &authority.chain(),
        );
        // ⓘ Only the revisions that are admissible under this reading count towards the floor — a
        // record the reader would refuse today must not become a revision it insists on tomorrow.
        let admissible: Vec<SpaceProfile> = profiles
            .iter()
            .map(to_profile)
            .collect::<Result<Vec<_>>>()?
            .into_iter()
            .filter(|p| {
                space::space_profile_admissible(
                    p,
                    &space_id,
                    &g.founder_signing_public,
                    &authority.chain(),
                    head,
                )
                .is_ok()
            })
            .collect();
        let floor = EngineSpaceAuthorityFloor {
            space_id,
            founder_signing_public: authority.founder_key().to_vec(),
            profile_seq: admissible.iter().map(|p| p.seq).max().unwrap_or(0),
            policy_id: head.map(space::space_policy_id),
        };

        self.seal_authority_floor(&floor)
    }

    /// Write a floor out under this identity.
    ///
    /// ⓘ Shared with [`Engine::adopt_space_authority`] so the durable copy, the device's own copy and
    /// the one carried across a transfer are one artefact rather than three shapes that drift.
    pub(super) fn seal_authority_floor(
        &self,
        floor: &EngineSpaceAuthorityFloor,
    ) -> Result<EngineSealedField> {
        let mut bytes = AUTHORITY_FLOOR_FORMAT.to_le_bytes().to_vec();
        serde_json::to_writer(&mut bytes, floor)
            .map_err(|_| EngineError::Invalid("an authority floor does not serialize"))?;
        let sealed = checkpoint::seal_space_authority(&self.account_key().authority_key(), &bytes)?;
        Ok(EngineSealedField {
            iv: b64(&sealed.iv),
            ciphertext: b64(&sealed.ciphertext),
            key_version: Some(self.account_key_version()),
        })
    }

    /// Move a floor this identity sealed under an older account key version onto the current one.
    ///
    /// ⚡⚡ **A rotation's other half.** Holding the old version keeps *this* machine reading; it does
    /// nothing for the machine taken in afterwards, which was never a recipient of that version and
    /// never will be. Re-sealing is what makes the account's own state reach the devices the account
    /// currently has.
    ///
    /// ⛔ It re-seals what it **opened**, never what it was handed: the floor is verified out of its
    /// old envelope by the key that version names and written back under the current one, so a host
    /// that substituted bytes gets a refusal rather than a floor of its choosing.
    ///
    /// ⓘ A no-op in effect where the field is already current — the bytes differ (a fresh nonce) and
    /// the contents do not. Callers skip that case rather than relying on it.
    pub fn reseal_space_authority(&self, field: &EngineSealedField) -> Result<EngineSealedField> {
        self.seal_authority_floor(&self.open_space_authority(field)?)
    }

    /// Open a floor this identity sealed earlier.
    ///
    /// ⚠ Fails closed on another identity's and on any altered byte — which is the point: a floor a
    /// host could write would be a host choosing which revisions a retired key gets to have signed.
    pub fn open_space_authority(
        &self,
        field: &EngineSealedField,
    ) -> Result<EngineSpaceAuthorityFloor> {
        let sealed = to_sealed(field)?;
        let key = self.account_key_at(field.key_version)?.authority_key();
        let bytes = checkpoint::open_space_authority(&key, &sealed)?;
        // ⚡⚡ Looked at, not parsed out of the payload. A number a decoder has to succeed at to read is
        // a number that only works when it is not needed.
        let unknown = || {
            EngineError::Invalid(
                "this authority floor was written in a format this engine does not know",
            )
        };
        let version = bytes
            .get(..4)
            .and_then(|head| <[u8; 4]>::try_from(head).ok())
            .map(u32::from_le_bytes)
            .ok_or_else(unknown)?;
        if version != AUTHORITY_FLOOR_FORMAT {
            return Err(unknown());
        }
        serde_json::from_slice(&bytes[4..])
            .map_err(|_| EngineError::Invalid("an authority floor does not parse"))
    }
}

/// Verify a Space genesis and return the id it derives to.
///
/// ⚡⚡ **The whole of what a replica has to satisfy**, and the only call a reader needs to decide that
/// a copy found in a stranger's repository names the Space it was looking for: derive the id and
/// compare it with the one asked about. A copy that derives a different id is a different Space, not a
/// tampered one — and one that derives the same id with a broken signature is refused outright.
///
/// ⚡⚡ **It asks for no succession and no identity, and that is deliberate.** A Space outlives its
/// founder: this call is what still answers when the account is gone, the identity server is dark and
/// every transition is unreachable. Nothing about the founding authority can take a Space's genesis
/// away from a reader that holds it.
pub fn verify_space_genesis(genesis: &EngineSpaceGenesis) -> Result<String> {
    space::verify_space_genesis(&to_genesis(genesis)?).map_err(space_refused)
}

/// Verify a Space profile against the Space's genesis and the policy in force, and answer **under
/// which standing** it was admitted.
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
///
/// ⛔⛔ **The answer is the word, not the `Ok`.** `current` means the key that signed this is one the
/// account stands behind today. `incomplete` means the Space lags its founder's identity and this
/// revision is one the lag still dates — readable, and not a licence for anything above it, which is
/// refused here. `unknown` means no identity line was proved: the record stands on its own signature
/// and this says nothing at all about the account, so a caller that renders it as settled has made a
/// claim the engine did not.
pub fn verify_space_profile(
    profile: &EngineSpaceProfile,
    genesis: &EngineSpaceGenesis,
    policy: Option<&EngineSpacePolicy>,
    succession: &[EngineSpaceFounderTransition],
    identity: &[EngineIdentityRecord],
    floor: Option<&EngineSpaceAuthorityFloor>,
) -> Result<String> {
    let genesis = to_genesis(genesis)?;
    let space_id = space::verify_space_genesis(&genesis).map_err(space_refused)?;
    let policy = policy.map(to_policy).transpose()?;
    let profile = to_profile(profile)?;
    let authority = Authority::read(&space_id, &genesis, succession, identity, floor)?;
    // ⛔⛔ **The retired key's new revision, refused where it can be recognised.** Under a lag there is
    // a key the account has demonstrably moved past, and nothing pins a revision it writes today — so
    // what the succession and this reader's own floor can date is admissible and everything above it
    // is not. ⓘ Under `unknown` nothing bounds this, because nothing is known; the standing says so.
    if authority
        .profile_below()
        .is_some_and(|below| profile.seq >= below)
    {
        return Err(EngineError::Invalid(
            "this space's founding authority has moved past what its records carry, and nothing \
             here dates this revision to before the move",
        ));
    }
    space::space_profile_admissible(
        &profile,
        &space_id,
        &genesis.founder_signing_public,
        &authority.chain(),
        policy.as_ref(),
    )
    .map_err(space_refused)?;
    Ok(authority.standing().to_string())
}

/// A display revision's own name — how a founder transition names the revision it pinned.
pub fn space_profile_ref(profile: &EngineSpaceProfile) -> Result<String> {
    Ok(space::space_profile_ref(&to_profile(profile)?))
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

/// Verify a Space policy as the successor of the parent it names, and answer under which standing.
///
/// Authority is only ever handed on by somebody who already had it: the root policy is signed by the
/// genesis key, and every later one by a key its parent authorised.
///
/// ⛔⛔ **It takes the whole set of policies, not the parent, and that is a correctness point.** The
/// founder key a link is measured against is the one that held the Space **where that link sits** —
/// so the earlier shape, which measured every link against the key in force *today*, refused a
/// Space's entire history the moment its founder handed it on. A succession that erases what it
/// succeeds is not a succession.
///
/// ⚠ A link hanging off a node above the pinned waypoint is refused rather than merely left off the
/// head: the retired key was genuine authority at every one of those nodes.
pub fn verify_space_policy(
    policy: &EngineSpacePolicy,
    genesis: &EngineSpaceGenesis,
    held: &[EngineSpacePolicy],
    succession: &[EngineSpaceFounderTransition],
    identity: &[EngineIdentityRecord],
    floor: Option<&EngineSpaceAuthorityFloor>,
) -> Result<String> {
    let genesis = to_genesis(genesis)?;
    let space_id = space::verify_space_genesis(&genesis).map_err(space_refused)?;
    let policies: Vec<SpacePolicy> = held.iter().map(to_policy).collect::<Result<_>>()?;
    let candidate = to_policy(policy)?;
    let authority = Authority::read(&space_id, &genesis, succession, identity, floor)?;
    // ⛔ The policy twin of the revision ceiling: under a lag, only the links something dates can be
    // placed, and a link the retired founding key writes past that point would name it a manager of a
    // Space it no longer holds.
    let bounded = authority.placeable(&policies);
    if let Some(placeable) = &bounded {
        let id = space::space_policy_id(&candidate);
        if !placeable.iter().any(|p| space::space_policy_id(p) == id) {
            return Err(EngineError::Invalid(
                "this space's founding authority has moved past what its records carry, and nothing \
                 here places this policy link below the move",
            ));
        }
    }
    space::space_policy_admissible(
        &candidate,
        &space_id,
        &genesis.founder_signing_public,
        bounded.as_deref().unwrap_or(&policies),
        &authority.chain(),
    )
    .map_err(space_refused)?;
    Ok(authority.standing().to_string())
}

/// Verify a founder transition as the successor of the one it names, signed by the founder in force.
///
/// ⛔⛔ The signer is compared against the **founder key alone**. A manager who could sign one would be
/// able to hand the Space to themselves, which is the exact attack the founder's unconditional place
/// in the authority exists to prevent.
///
/// ⛔⛔ **And the identity handover it names is re-proved here**, from the two records the transition
/// carries. Trusting the signer to have checked would be trusting the very key this record retires.
///
/// ⚠ **This one is not gated on the standing, and must not be.** Under a lag the missing step is
/// exactly what this call exists to publish; refusing it there would lock the catch-up out and make
/// the lag permanent.
pub fn verify_space_founder_transition(
    transition: &EngineSpaceFounderTransition,
    genesis: &EngineSpaceGenesis,
    parent: Option<&EngineSpaceFounderTransition>,
    succession: &[EngineSpaceFounderTransition],
    identity: &[EngineIdentityRecord],
) -> Result<()> {
    bond_holds(transition)?;
    let genesis = to_genesis(genesis)?;
    let space_id = space::verify_space_genesis(&genesis).map_err(space_refused)?;
    let parent = parent.map(to_transition).transpose()?;
    let authority = Authority::read(&space_id, &genesis, succession, identity, None)?;
    founding::verify_space_founder_transition(
        &to_transition(transition)?,
        &space_id,
        &authority.founder_key(),
        parent.as_ref(),
    )
    .map_err(space_refused)
}

/// Whether a record is a well-formed founder transition signed by the key it carries, and which Space
/// it names — with no genesis and no predecessor consulted.
pub fn verify_space_founder_transition_record(
    transition: &EngineSpaceFounderTransition,
) -> Result<String> {
    bond_holds(transition)?;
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
/// ⚡⚡ **The one place this is computed, and a question about *now*.** Assembling it anywhere else is
/// how a caller ends up authorising a retired key, and the mistake makes no noise: every signature
/// still verifies.
///
/// ⛔ **So it refuses under anything but `current`.** Naming a key here is naming who may sign the next
/// record, and there is no honest version of that sentence without the account's own proved line — an
/// unreadable one is a refusal, never the key in force before the transition, which is the retired one.
/// ⓘ Reading a Space does not go through here; [`verify_space_profile`] answers with its standing.
pub fn space_founder_key(
    genesis: &EngineSpaceGenesis,
    held: &[EngineSpaceFounderTransition],
    identity: &[EngineIdentityRecord],
    floor: Option<&EngineSpaceAuthorityFloor>,
) -> Result<Vec<u8>> {
    let g = to_genesis(genesis)?;
    let space_id = space::verify_space_genesis(&g).map_err(space_refused)?;
    let authority = Authority::read(&space_id, &g, held, identity, floor)?;
    authority.current()?;
    Ok(authority.founder_key().to_vec())
}

/// The proved Space authority, as the one thing a verifier outside this engine may act on.
///
/// ⛔⛔ **This is the whole of the trust boundary between the Engine and the WISY social verifier.**
/// That verifier holds meanings — audiences, roles, labels, entitlements — and every one of them
/// begins *the party who governs this resource says*. Before this operation existed, the way it got
/// hold of that party was a constructor called `from_engine_verified` which took a DID and 32 bytes
/// and believed them. ⇒ what leaves here is
/// [`founding::VerifiedSpaceAuthority`], which has private fields and no constructor but the walk.
///
/// ⛔ **Refuses under anything but `current`**, for [`space_founder_key`]'s reason and it is the same
/// reason: naming who governs something now is a claim about the account's key right now, and there is
/// no honest version of that sentence without the account's own proved identity line.
pub fn engine_space_authority(
    genesis: &EngineSpaceGenesis,
    held: &[EngineSpaceFounderTransition],
    identity: &[EngineIdentityRecord],
    floor: Option<&EngineSpaceAuthorityFloor>,
) -> Result<EngineSpaceAuthority> {
    let g = to_genesis(genesis)?;
    let space_id = space::verify_space_genesis(&g).map_err(space_refused)?;
    let authority = Authority::read(&space_id, &g, held, identity, floor)?;
    authority.current()?;

    // ⛔⛔ **The identity line is walked here, not taken from the caller.** This is the check whose
    // absence let a typed lineage produce an authority: the founder's current key is derived from
    // records this engine verified, and the Space's settled founding key has to *be* that key.
    let founder = super::signer::current_signer(identity)?;
    if founder.did() != g.founder_did {
        return Err(EngineError::Invalid(
            "these identity records are not the account this space names as its founder",
        ));
    }
    if founder.signing_public() != authority.candidate().founder_signing_public() {
        return Err(EngineError::Invalid(
            "this space's settled founding key is not the key its founder currently signs with",
        ));
    }

    Ok(EngineSpaceAuthority::new(
        authority.candidate().clone(),
        founder,
    ))
}

/// The succession in force, oldest first — what a host publishes against, and what it shows a person.
///
/// ⚡⚡ **The standing travels with it, because the chain alone cannot say whether it is finished.** A
/// Space may lag its founder's identity by any number of handovers, and *this is the account's key*
/// and *this is a key the account has retired and not yet moved off* are two different answers a host
/// has to be able to tell apart.
pub fn space_founder_chain(
    genesis: &EngineSpaceGenesis,
    held: &[EngineSpaceFounderTransition],
    identity: &[EngineIdentityRecord],
    floor: Option<&EngineSpaceAuthorityFloor>,
) -> Result<EngineSpaceSuccession> {
    let g = to_genesis(genesis)?;
    let space_id = space::verify_space_genesis(&g).map_err(space_refused)?;
    let authority = Authority::read(&space_id, &g, held, identity, floor)?;
    // ⓘ Answered as the records that were handed in — in chain order, so a caller applying the
    // positions in sequence gets them in the sequence they happened — and so the identity evidence
    // travels back out with them.
    let chain: Vec<EngineSpaceFounderTransition> = authority
        .records()
        .iter()
        .map(|step| {
            let want = founding::space_founder_transition_id(step);
            held.iter()
                .find(|t| transition_id_of(t).as_deref() == Some(want.as_str()))
                .cloned()
                .ok_or(EngineError::Invalid(
                    "a settled transition is not among the records it was settled from",
                ))
        })
        .collect::<Result<_>>()?;
    Ok(EngineSpaceSuccession {
        standing: authority.standing().to_string(),
        founder_signing_public: authority.founder_key().to_vec(),
        chain,
    })
}

fn transition_id_of(t: &EngineSpaceFounderTransition) -> Option<String> {
    to_transition(t)
        .ok()
        .map(|t| founding::space_founder_transition_id(&t))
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
///
/// ⚠ **Under a lag the walk is bounded rather than refused.** The head a lagging Space had when it was
/// last placeable is still a head somebody signed while they held the Space; answering nothing there
/// would take a Space's managers away because its founder changed a key elsewhere.
pub fn space_policy_head(
    genesis: &EngineSpaceGenesis,
    held: &[EngineSpacePolicy],
    succession: &[EngineSpaceFounderTransition],
    identity: &[EngineIdentityRecord],
    floor: Option<&EngineSpaceAuthorityFloor>,
) -> Result<Option<EngineSpacePolicy>> {
    let genesis = to_genesis(genesis)?;
    let space_id = space::verify_space_genesis(&genesis).map_err(space_refused)?;
    let policies: Vec<SpacePolicy> = held.iter().map(to_policy).collect::<Result<_>>()?;
    let authority = Authority::read(&space_id, &genesis, succession, identity, floor)?;
    let bounded = authority.placeable(&policies);
    Ok(space::space_policy_head(
        &space_id,
        &genesis.founder_signing_public,
        bounded.as_deref().unwrap_or(&policies),
        &authority.chain(),
    )
    .map(from_policy))
}
