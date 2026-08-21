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
    EngineSpaceProfileDraft, EngineSpaceSuccession,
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
        let bond = identity_bond(&draft.previous, &draft.next)?;
        // ⚠ Signing somebody else's handover would be signing a statement about a Space this engine
        // does not hold the founder key for. It would be refused on reading; refusing to write it is
        // where a person can still be told why.
        if bond.signer != self.identity.signing_public() {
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
            signer_signing_public: self.identity.signing_public(),
            signature: [0u8; 64],
            next_signature: [0u8; 64],
        };
        transition.signature =
            founding::sign_space_founder_transition(self.identity.signing(), &transition);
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
        let bond = identity_bond(&transition.previous, &transition.next)?;
        if bond.next != self.identity.signing_public() {
            return Err(EngineError::Invalid(
                "this device's key is not the one this handover hands authority to",
            ));
        }
        // ⚠ Checked before signing rather than after: accepting a record whose carried evidence does
        // not prove the handover it names would be signing somebody else's sentence.
        bond_holds(transition)?;
        let mut accepted = to_transition(transition)?;
        accepted.next_signature =
            founding::accept_space_founder_transition(self.identity.signing(), &accepted);
        Ok(from_transition(
            &accepted,
            &transition.previous,
            &transition.next,
        ))
    }
}

/// What the identity records say, once they have been proved to be a succession.
struct IdentityBond {
    did: String,
    prev_identity_fp: String,
    next_identity_fp: String,
    signer: [u8; 32],
    next: [u8; 32],
}

/// Prove that `next` is the identity `previous` handed over to, and read the two keys off the records
/// rather than off anybody's claim about them.
fn identity_bond(
    previous: &EngineIdentityRecord,
    next: &EngineIdentityRecord,
) -> Result<IdentityBond> {
    let before = verify_identity_record(previous)?;
    let after = verify_identity_successor(previous, next)?;
    if previous.did != next.did {
        return Err(EngineError::Invalid(
            "a continuing identity record must carry the same DID",
        ));
    }
    Ok(IdentityBond {
        did: previous.did.clone(),
        prev_identity_fp: before.identity,
        next_identity_fp: after.identity,
        signer: to_array::<32>(&previous.signing_public, "an identity key must be 32 bytes")?,
        next: to_array::<32>(&next.signing_public, "an identity key must be 32 bytes")?,
    })
}

/// Whether the transition's own fields are the handover the records beside it prove.
///
/// ⚠ The signature covers the fields, so this is not *do the records agree with the signer* — it is
/// *is the thing the signer signed the thing these records are*. A swapped record fails here rather
/// than being believed.
fn bond_holds(t: &EngineSpaceFounderTransition) -> Result<()> {
    let bond = identity_bond(&t.previous, &t.next)?;
    let matches = bond.did == t.did
        && bond.prev_identity_fp == t.prev_identity_fp
        && bond.next_identity_fp == t.next_identity_fp
        && bond.signer.as_slice() == t.signer_signing_public.as_slice()
        && bond.next.as_slice() == t.next_signing_public.as_slice();
    if !matches {
        return Err(EngineError::Invalid(
            "a space founder transition does not name the handover the records beside it prove",
        ));
    }
    Ok(())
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
///
/// ⛔ `identity` is the founder DID's own record chain, genesis first — see [`founder_line`]. It is
/// what settles a succession somebody has published a rival to, and without it such a Space reads as
/// unavailable rather than as its old key's.
///
/// ⛔⛔ **This is a decision about the Space as it stands now, so it requires the succession to have
/// caught up** ([`settled_current`]). A founder whose identity has moved and whose Space has not
/// followed holds a key the account retired: what it wrote already stands, and it may write nothing
/// new. ⇒ its old revisions are read through [`verify_space_profile_historical`], and a new one at a
/// higher `seq` is refused rather than quietly admitted.
pub fn verify_space_profile(
    profile: &EngineSpaceProfile,
    genesis: &EngineSpaceGenesis,
    policy: Option<&EngineSpacePolicy>,
    succession: &[EngineSpaceFounderTransition],
    identity: &[EngineIdentityRecord],
) -> Result<()> {
    let genesis = to_genesis(genesis)?;
    let space_id = space::verify_space_genesis(&genesis).map_err(space_refused)?;
    let policy = policy.map(to_policy).transpose()?;
    let profile = to_profile(profile)?;
    let chain = settled_current(&space_id, &genesis, succession, identity)?;
    space::space_profile_admissible(
        &profile,
        &space_id,
        &genesis.founder_signing_public,
        &chain.iter().collect::<Vec<_>>(),
        policy.as_ref(),
    )
    .map_err(space_refused)
}

/// Whether a display revision is admissible as **history** — a revision the settled succession dates
/// to before a pin, and which therefore stands whatever the founder's identity has done since.
///
/// ⚡⚡ **A separate call because it answers a separate question**, and the separation is the whole of
/// what keeps [`verify_space_profile`] honest. *What is this Space called now* needs the key in force
/// to be the account's; *what did this Space's founder write while they held it* does not, and a
/// Space whose account has moved on must not lose its history to a rule about its future.
///
/// ⛔ **A revision the succession does not date is not history.** Below the last settled transition's
/// pin, the key that signed is the key that held the Space then and the record stands. At or above it
/// — and that includes every revision of a Space holding no transition at all — nothing here can say
/// whether it was written before or after the account moved, and guessing would admit exactly the
/// record a retired key writes today.
pub fn verify_space_profile_historical(
    profile: &EngineSpaceProfile,
    genesis: &EngineSpaceGenesis,
    policy: Option<&EngineSpacePolicy>,
    succession: &[EngineSpaceFounderTransition],
    identity: &[EngineIdentityRecord],
) -> Result<()> {
    let genesis = to_genesis(genesis)?;
    let space_id = space::verify_space_genesis(&genesis).map_err(space_refused)?;
    let policy = policy.map(to_policy).transpose()?;
    let profile = to_profile(profile)?;
    let chain = settled_chain(&space_id, &genesis, succession, identity)?;
    if profile.seq >= historical_below(&chain) {
        return Err(EngineError::Invalid(
            "this space revision is not one its founder succession dates to before a transition, so \
             it is not history and cannot be read as history",
        ));
    }
    space::space_profile_admissible(
        &profile,
        &space_id,
        &genesis.founder_signing_public,
        &chain.iter().collect::<Vec<_>>(),
        policy.as_ref(),
    )
    .map_err(space_refused)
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

/// Verify a Space policy as the successor of the parent it names.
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
) -> Result<()> {
    let genesis = to_genesis(genesis)?;
    let space_id = space::verify_space_genesis(&genesis).map_err(space_refused)?;
    let policies: Vec<SpacePolicy> = held.iter().map(to_policy).collect::<Result<_>>()?;
    let chain = settled_current(&space_id, &genesis, succession, identity)?;
    space::space_policy_admissible(
        &to_policy(policy)?,
        &space_id,
        &genesis.founder_signing_public,
        &policies,
        &chain.iter().collect::<Vec<_>>(),
    )
    .map_err(space_refused)
}

/// Verify a founder transition as the successor of the one it names, signed by the founder in force.
///
/// ⛔⛔ The signer is compared against the **founder key alone**. A manager who could sign one would be
/// able to hand the Space to themselves, which is the exact attack the founder's unconditional place
/// in the authority exists to prevent.
///
/// ⛔⛔ **And the identity handover it names is re-proved here**, from the two records the transition
/// carries. Trusting the signer to have checked would be trusting the very key this record retires.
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
    let chain = settled_chain(&space_id, &genesis, succession, identity)?;
    founding::verify_space_founder_transition(
        &to_transition(transition)?,
        &space_id,
        &founding::space_founder_key(
            &genesis.founder_signing_public,
            &chain.iter().collect::<Vec<_>>(),
        ),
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
/// ⚡⚡ **The one place this is computed.** Assembling it anywhere else is how a caller ends up
/// authorising a retired key, and the mistake makes no noise: every signature still verifies.
/// ⚠ An unreadable identity line is a refusal, not a key. Where a transition asks to move the
/// authority and the founder DID's line cannot be proved, answering with the key in force *before*
/// the transition would be answering with the retired one.
pub fn space_founder_key(
    genesis: &EngineSpaceGenesis,
    held: &[EngineSpaceFounderTransition],
    identity: &[EngineIdentityRecord],
) -> Result<Vec<u8>> {
    let g = to_genesis(genesis)?;
    let space_id = space::verify_space_genesis(&g).map_err(space_refused)?;
    let chain = settled_current(&space_id, &g, held, identity)?;
    Ok(
        founding::space_founder_key(&g.founder_signing_public, &chain.iter().collect::<Vec<_>>())
            .to_vec(),
    )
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
) -> Result<EngineSpaceSuccession> {
    let g = to_genesis(genesis)?;
    let space_id = space::verify_space_genesis(&g).map_err(space_refused)?;
    let (chain, standing) = settled(&space_id, &g, held, identity)?;
    // ⓘ Answered as the records that were handed in — in chain order, so a caller applying the
    // positions in sequence gets them in the sequence they happened — and so the identity evidence
    // travels back out with them.
    let chain: Vec<EngineSpaceFounderTransition> = chain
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
    let founder_signing_public = chain
        .last()
        .map(|t| t.next_signing_public.clone())
        .unwrap_or_else(|| g.founder_signing_public.to_vec());
    Ok(EngineSpaceSuccession {
        chain,
        standing: standing_word(standing).to_string(),
        founder_signing_public,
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
pub fn space_policy_head(
    genesis: &EngineSpaceGenesis,
    held: &[EngineSpacePolicy],
    succession: &[EngineSpaceFounderTransition],
    identity: &[EngineIdentityRecord],
) -> Result<Option<EngineSpacePolicy>> {
    let genesis = to_genesis(genesis)?;
    let space_id = space::verify_space_genesis(&genesis).map_err(space_refused)?;
    let policies: Vec<SpacePolicy> = held.iter().map(to_policy).collect::<Result<_>>()?;
    // ⛔ Under an incomplete standing this refuses rather than answering `None`: `None` is *this Space
    // has no policy*, and a Space whose founder has moved on has an authority chain that cannot be
    // placed, which is a different sentence and has to read as one.
    let chain = settled_current(&space_id, &genesis, succession, identity)?;
    Ok(space::space_policy_head(
        &space_id,
        &genesis.founder_signing_public,
        &policies,
        &chain.iter().collect::<Vec<_>>(),
    )
    .map(from_policy))
}

/// The founder DID's identity line, or `None` where it cannot be proved from what was handed in.
///
/// ⛔⛔ **A caller's raw fingerprint would not do, and that is the point of taking records.** The line
/// is what settles a contested succession, so a value the caller could type is a value an attacker
/// could type. What is accepted here is the DID's current identity record and its verified
/// predecessors, checked link by link in this engine.
///
/// ⚠ **Complete, genesis first, or nothing.** A partial line cannot tell *not this account's* from
/// *further back than I hold*, and reading the second as the first would drop a genuine old
/// succession and leave a retired key holding the Space. The first record must therefore be the one
/// that continues nothing.
///
/// ⓘ Where the records came from stays the reader's fact, exactly as on every other identity path —
/// this proves the line is real, not that it was fetched from the right server.
fn founder_line(
    founder_did: &str,
    identity: &[EngineIdentityRecord],
) -> Option<Vec<founding::FounderIdentityStep>> {
    let first = identity.first()?;
    if first.rotation.is_some() {
        return None;
    }
    let mut line = Vec::with_capacity(identity.len());
    for (at, record) in identity.iter().enumerate() {
        if record.did != founder_did {
            return None;
        }
        let fp = match at {
            0 => verify_identity_record(record).ok()?,
            _ => verify_identity_successor(&identity[at - 1], record).ok()?,
        };
        line.push(founding::FounderIdentityStep {
            identity_fp: fp.identity,
            signing_public: to_array::<32>(&record.signing_public, "an identity key").ok()?,
        });
    }
    Some(line)
}

/// The succession in force: every transition whose identity handover holds, walked to a settled
/// chain against the founder's identity line — or a refusal where that line cannot be read.
///
/// ⚡⚡ **One place, because getting it wrong is silent.** A caller that assembled this itself and
/// dropped a transition would authorise a retired key while every signature still verified.
///
/// ⚠ A transition whose carried records do not prove the handover it names is **not on the chain**,
/// the same way one signed by the wrong key is not — holding a record is not honouring it. It is not
/// an error, because making it one would let a single junk record in a repository brick every Space
/// its owner ever founded.
fn settled(
    space_id: &str,
    genesis: &SpaceGenesis,
    succession: &[EngineSpaceFounderTransition],
    identity: &[EngineIdentityRecord],
) -> Result<(Vec<SpaceFounderTransition>, founding::SpaceFounderStanding)> {
    let held: Vec<SpaceFounderTransition> = succession
        .iter()
        .filter(|t| bond_holds(t).is_ok())
        .map(to_transition)
        .collect::<Result<_>>()?;
    let line = founder_line(&genesis.founder_did, identity);
    let lineage = match &line {
        Some(steps) => founding::FounderLineage::Resolved(steps),
        None => founding::FounderLineage::Unresolved,
    };
    let settled =
        founding::space_founder_chain(space_id, &genesis.founder_signing_public, &held, lineage)
            .map_err(space_refused)?;
    Ok((
        settled.chain.into_iter().cloned().collect(),
        settled.standing,
    ))
}

/// The settled chain alone, for the calls that only need to measure a record against it.
///
/// ⚠ **Says nothing about whether the chain has caught up.** Only
/// [`Engine::sign_space_founder_transition`]'s reader — the call that verifies the *next* transition —
/// may use this, and for the reason that makes it safe: the missing step is exactly what that call
/// exists to publish, so refusing it under an incomplete standing would lock the catch-up out.
fn settled_chain(
    space_id: &str,
    genesis: &SpaceGenesis,
    succession: &[EngineSpaceFounderTransition],
    identity: &[EngineIdentityRecord],
) -> Result<Vec<SpaceFounderTransition>> {
    Ok(settled(space_id, genesis, succession, identity)?.0)
}

/// The settled chain, **only where the account's own line stands behind the key it ends on**.
///
/// ⛔⛔ **The standing is not a field to report beside an answer — it decides whether there is one.**
/// A chain whose last step the identity has moved past ends on a key the account has **retired**, and
/// every signature under it still verifies, so a caller handed the chain alone authorises a retired
/// key and hears nothing. ⇒ every current-authority decision comes through here, and an incomplete or
/// unproved standing is unavailability rather than a quieter yes.
///
/// ⚠ `unknown` refuses for the same reason `incomplete` does, not a weaker one: it means no line was
/// proved, so *the key in force is the account's* is a claim nothing here can back. ⓘ A reader that
/// wants the Space's history under a retired key asks [`verify_space_profile_historical`], which
/// answers a different question and says so.
fn settled_current(
    space_id: &str,
    genesis: &SpaceGenesis,
    succession: &[EngineSpaceFounderTransition],
    identity: &[EngineIdentityRecord],
) -> Result<Vec<SpaceFounderTransition>> {
    let (chain, standing) = settled(space_id, genesis, succession, identity)?;
    match standing {
        founding::SpaceFounderStanding::Current => Ok(chain),
        founding::SpaceFounderStanding::Incomplete => Err(EngineError::Invalid(
            "this space has not followed the account that founded it, so its current state is \
             unavailable until the missing founder transition is published",
        )),
        founding::SpaceFounderStanding::Unknown => Err(EngineError::Invalid(
            "this space's founder identity line was not read, so nothing here can be taken as current",
        )),
    }
}

/// The revision below which a display record is **history** — the boundary the settled succession
/// dates, and `0` where it dates nothing.
fn historical_below(chain: &[SpaceFounderTransition]) -> u64 {
    chain.last().map(|t| t.from_profile_seq).unwrap_or(0)
}

fn standing_word(standing: founding::SpaceFounderStanding) -> &'static str {
    match standing {
        founding::SpaceFounderStanding::Current => "current",
        founding::SpaceFounderStanding::Incomplete => "incomplete",
        founding::SpaceFounderStanding::Unknown => "unknown",
    }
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

fn from_transition(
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
