//! Who holds a Space now, what a reader may still read when it cannot tell, and the floor that keeps
//! the second question from un-answering the first.
//!
//! ## ⚡⚡ Two questions, and collapsing them cost a Space its history
//!
//! - **What was already proved** — the genesis, the revisions and the policy links a reader has
//!   established. A Space *outlives* its founder — that is the reason the whole Space surface is
//!   offline and keyless — so this must survive the founder's server going dark, the account being
//!   abandoned, and the identity line being unreadable for any reason at all.
//! - **Who may write now** — a decision about the account's current key, which needs the account's
//!   own proved identity line and gets no answer without it.
//!
//! ⛔⛔ The shape before this one answered both with one refusal: no line, no Space. That is correct
//! about the second question and destroys the first — an identity server that times out took every
//! Space it had ever founded off every screen, including Spaces nobody had ever moved.
//!
//! ## ⛔ So the standing decides what is *placeable*, not whether there is an answer
//!
//! - [`SpaceFounderStanding::Current`] — the key in force is the account's. Nothing is undated.
//! - [`SpaceFounderStanding::Incomplete`] — the line was proved and the Space lags it. ⇒ the key at the
//!   end of the chain is one the account has **retired**, and that is knowledge, so it is enforced:
//!   only what something dates to before the lag can be placed, and everything above it is refused.
//! - [`SpaceFounderStanding::Unknown`] — no line was proved. ⇒ nothing is known, so nothing is
//!   enforced *and nothing is claimed*: the records stand on their own signatures and the answer says
//!   `unknown`, which a caller shows as an authority it could not confirm rather than as a Space.
//!
//! ⚠ **`unknown` is where a caller has to do its half.** Reading it as `current` is the mistake this
//! whole module exists to make impossible to fall into silently — which is why every reader here
//! returns the word instead of `()`.
//!
//! ## ⚡ And the floor is what stops a repository walking a reader backwards
//!
//! A settled succession is derived from records a host serves, so a host that stops serving one has
//! *un-settled* it. Without memory the reader falls back to the key that transition retired — the
//! attack is simply to withhold. ⇒ [`EngineSpaceAuthorityFloor`]: what this identity has proved,
//! sealed to itself, honoured monotonically. It never grants anything (see its type doc); it raises
//! what can be dated and refuses a chain that has gone backwards.

use super::space_records::{space_refused, to_genesis, to_policy, to_transition};
use super::*;

use crate::types::{
    EngineSpaceAuthorityFloor, EngineSpaceFounderTransition, EngineSpaceGenesis, EngineSpacePolicy,
};
use wisy_protocol::founding::{self, SpaceFounderStanding, SpaceFounderTransition};
use wisy_protocol::space::{self, SpaceGenesis, SpacePolicy};

/// What the identity records say, once they have been proved to be a succession.
pub(super) struct IdentityBond {
    pub did: String,
    pub prev_identity_fp: String,
    pub next_identity_fp: String,
    pub signer: [u8; 32],
    pub next: [u8; 32],
}

/// Prove that `next` is the identity `previous` handed over to, and read the two keys off the records
/// rather than off anybody's claim about them.
pub(super) fn identity_bond(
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
pub(super) fn bond_holds(t: &EngineSpaceFounderTransition) -> Result<()> {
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
/// ⛔ **One walk, and it is [`super::signer::verified_signers`].** A second copy of *verify each record
/// against the one before it* here is exactly the divergence this file's header warns about, and the
/// signer walk adds the sequence-monotonicity check this one never had.
fn founder_line(
    founder_did: &str,
    identity: &[EngineIdentityRecord],
) -> Option<Vec<founding::FounderIdentityStep>> {
    let signers = super::signer::verified_signers(identity).ok()?;
    if signers.first()?.did() != founder_did {
        return None;
    }
    Some(
        signers
            .iter()
            .map(|s| founding::FounderIdentityStep {
                identity_fp: s.identity_fp().to_string(),
                signing_public: *s.signing_public(),
            })
            .collect(),
    )
}

/// The succession in force, and what this reader may place against it.
///
/// ⚡⚡ **One place, because getting it wrong is silent.** A caller that assembled this itself and
/// dropped a transition would authorise a retired key while every signature still verified.
///
/// ⛔ **The walk itself is [`founding::verify_space_authority`] and is not repeated here.** This type
/// is what the engine adds on top of it: reading engine record shapes, filtering by the bond, and the
/// two placement bounds a lagging Space needs. ⓘ A second copy of the walk in this file is exactly the
/// divergence the module header warns about.
pub(super) struct Authority {
    verified: founding::SpaceAuthorityCandidate,
    floor: Option<EngineSpaceAuthorityFloor>,
}

impl Authority {
    /// Settle the succession against the founder's identity line, then honour what this reader has
    /// already proved.
    ///
    /// ⚠ A transition whose carried records do not prove the handover it names is **not on the
    /// chain**, the same way one signed by the wrong key is not — holding a record is not honouring
    /// it. It is not an error, because making it one would let a single junk record in a repository
    /// brick every Space its owner ever founded.
    pub fn read(
        space_id: &str,
        genesis: &SpaceGenesis,
        succession: &[EngineSpaceFounderTransition],
        identity: &[EngineIdentityRecord],
        floor: Option<&EngineSpaceAuthorityFloor>,
    ) -> Result<Self> {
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

        // ⚠ Refused rather than ignored: a floor proved about another Space is a caller mixing up two
        // stores, and honouring it would bound this Space by a revision that was never about it.
        let floor = match floor {
            Some(f) if f.space_id != space_id => {
                return Err(EngineError::Invalid(
                    "this authority floor was proved about a different space",
                ))
            }
            other => other.cloned(),
        };
        let floor_key = match &floor {
            Some(f) => Some(to_array::<32>(
                &f.founder_signing_public,
                "an authority floor's founding key must be 32 bytes",
            )?),
            None => None,
        };

        let verified =
            founding::space_authority_candidate(genesis, &held, lineage, floor_key.as_ref())
                .map_err(space_refused)?;

        Ok(Self { verified, floor })
    }

    /// What the Space's own records settle to, before anything is decided about the account.
    ///
    /// ⚠⚠ **A candidate, not an authority**, and it is `pub(super)` because that distinction is only
    /// safe while nothing outside can present one. [`engine_space_authority`] is what a consumer gets.
    pub(super) fn candidate(&self) -> &founding::SpaceAuthorityCandidate {
        &self.verified
    }

    pub fn chain(&self) -> Vec<&SpaceFounderTransition> {
        self.verified.chain().iter().collect()
    }

    pub fn records(&self) -> &[SpaceFounderTransition] {
        self.verified.chain()
    }

    /// `"current"`, `"incomplete"` or `"unknown"` — the word every reader hands back.
    pub fn standing(&self) -> &'static str {
        match self.verified.standing() {
            SpaceFounderStanding::Current => "current",
            SpaceFounderStanding::Incomplete => "incomplete",
            SpaceFounderStanding::Unknown => "unknown",
        }
    }

    /// The founder authority in force: the genesis key until a settled transition moves it.
    pub fn founder_key(&self) -> [u8; 32] {
        *self.verified.founder_signing_public()
    }

    /// Refuse unless the account's own line stands behind the key the chain ends on.
    ///
    /// ⛔⛔ **For deciding a write, and only that.** *What is this Space called* is a question about
    /// records that already exist and must keep its answer through an outage; *which key may sign the
    /// next one* is a claim about the account right now, and there is no honest version of it without
    /// the account's line. ⇒ every current-authority decision comes through here and nothing else does.
    pub fn current(&self) -> Result<()> {
        match self.verified.standing() {
            SpaceFounderStanding::Current => Ok(()),
            SpaceFounderStanding::Incomplete => Err(EngineError::Invalid(
                "this space has not followed the account that founded it, so no key here is the one \
                 entitled to write it now — the missing founder transition has to be published",
            )),
            SpaceFounderStanding::Unknown => Err(EngineError::Invalid(
                "this space's founder identity line was not read, so no key here can be named as the \
                 one entitled to write it now",
            )),
        }
    }

    /// The exclusive ceiling on a display revision this reader can place in time, or `None` where
    /// nothing bounds it.
    ///
    /// ⚡ Under a lag the pin is what dates a revision — below it, the key that signed held the Space
    /// then — and the floor raises that to whatever this reader had already established. ⓘ `0` where
    /// the Space lags and nothing dates anything: a strict *below* refuses every revision, which is
    /// the honest answer and not an empty Space, because the genesis reads either way.
    pub fn profile_below(&self) -> Option<u64> {
        match self.verified.standing() {
            SpaceFounderStanding::Current | SpaceFounderStanding::Unknown => None,
            SpaceFounderStanding::Incomplete => {
                let pinned = self
                    .verified
                    .chain()
                    .last()
                    .map(|t| t.from_profile_seq)
                    .unwrap_or(0);
                let proved = self
                    .floor
                    .as_ref()
                    .map(|f| f.profile_seq.saturating_add(1))
                    .unwrap_or(0);
                Some(pinned.max(proved))
            }
        }
    }

    /// The policy links this reader can place, out of the ones held — or `None` where nothing bounds
    /// them.
    ///
    /// ⚡ The policy twin of [`Self::profile_below`], and needed for the same reason: past the point a
    /// lagging Space can be dated, the founding key it still carries is one the account has retired,
    /// and a link it writes there would name it a manager of a Space it no longer holds.
    pub fn placeable(&self, held: &[SpacePolicy]) -> Option<Vec<SpacePolicy>> {
        match self.verified.standing() {
            SpaceFounderStanding::Current | SpaceFounderStanding::Unknown => None,
            // ⓘ The deeper of the two bounds, because both are things somebody proved: the pin is what
            // the account signed, the floor is what this reader established, and neither retracts the
            // other.
            SpaceFounderStanding::Incomplete => Some(
                [
                    self.verified
                        .chain()
                        .last()
                        .and_then(|t| t.at_policy.clone()),
                    self.floor.as_ref().and_then(|f| f.policy_id.clone()),
                ]
                .iter()
                .flatten()
                .filter_map(|id| space::space_policy_prefix(held, id))
                .max_by_key(|prefix| prefix.len())
                .map(|prefix| prefix.into_iter().cloned().collect())
                .unwrap_or_default(),
            ),
        }
    }
}

/// Who the Engine **proved** currently speaks for a Space.
///
/// ⛔⛔ **One producer, [`engine_space_authority`], and it is the whole walk.** The type this replaces
/// lived in `wisy-protocol` and its constructor took a `FounderLineage` whose steps a caller writes —
/// so a caller holding a retired founder key minted a successor, signed both halves of a transition,
/// typed the lineage that makes it settle, and was accepted as the current authority with no identity
/// record ever read. ⓘ It could not be fixed in that crate: verifying an identity record is this
/// crate's, and a `pub(crate)` seal there shuts this crate out exactly as it shuts out a stranger.
///
/// ⚡ So the token moved to where the missing fact lives, and it carries that fact:
/// [`Self::founder_signer`] is the founder's own proved current key, walked from verified identity
/// records, and the Space's settled founding key is compared against it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EngineSpaceAuthority {
    candidate: founding::SpaceAuthorityCandidate,
    founder: VerifiedSigner,
}

impl EngineSpaceAuthority {
    /// ⛔ `pub(super)`, so [`super::spaces::engine_space_authority`] is the only thing that can call it
    /// and the *one producer* rule is a fact about the module graph rather than a convention.
    pub(super) fn new(
        candidate: founding::SpaceAuthorityCandidate,
        founder: VerifiedSigner,
    ) -> Self {
        EngineSpaceAuthority { candidate, founder }
    }

    /// The id derived from the genesis signature.
    pub fn space_id(&self) -> &str {
        self.candidate.space_id()
    }
    /// The account that speaks for it — **proved**, not read off the genesis.
    pub fn did(&self) -> &str {
        self.founder.did()
    }
    /// Its proved current signing key.
    pub fn signing_public(&self) -> &[u8; 32] {
        self.founder.signing_public()
    }
    /// The scope it governs: `["space", <space_id>]`.
    pub fn scope_path(&self) -> &[String] {
        self.candidate.scope_path()
    }
    /// The founder's proved signer, for a consumer that has to bind a signature to this account.
    pub fn founder_signer(&self) -> &VerifiedSigner {
        &self.founder
    }
    /// Whether this authority covers `resource` — containment over segments, one way only.
    pub fn governs(&self, resource: &[String]) -> bool {
        self.candidate.governs(resource)
    }
}

impl Engine {
    /// Seal a floor that reached this identity through a **proved** handover from the previous one.
    ///
    /// ⚡⚡ **This is the only way a floor crosses between identities, and it is not a copy.** A floor
    /// is sealed for authorship rather than secrecy, so what matters is not that the bytes travelled
    /// safely but that the engine taking them up can say *whose* they were. A blob handed over by a
    /// host is a host raising a floor, and a raised floor admits revisions a retired key signed
    /// ([`Authority::profile_below`]) — so it is exactly as dangerous as it sounds and is refused here.
    ///
    /// ⇒ what is accepted is the predecessor's floor together with the two identity records that
    /// prove the predecessor handed this identity its succession — the same bond the transfer ceremony
    /// itself stands on ([`identity_bond`]). ⓘ Which makes trusting it trusting *this account's own
    /// earlier self*, which is what a floor always was.
    ///
    /// ⚠ It re-seals what it is given and proves nothing about the Space. The floor stays a floor:
    /// [`merge_space_authority_floors`] is where it meets what the records say, and a floor with no
    /// key on the line is refused there rather than here.
    pub fn adopt_space_authority(
        &self,
        floor: &EngineSpaceAuthorityFloor,
        previous: &EngineIdentityRecord,
        next: &EngineIdentityRecord,
    ) -> Result<EngineSealedField> {
        let bond = identity_bond(previous, next)?;
        // ⛔ The successor has to be *this* engine. Otherwise this is a signing oracle: hand it any
        // two linked records and it seals a floor for an identity that never proved a thing.
        // ⛔ Identity-only twice over: the handover has to name *this account's* current key, and a
        // floor adoption is an act on the identity line rather than inside a channel.
        let signing = self.as_account()?.signing_public();
        if bond.did != self.did || bond.next.as_slice() != signing.as_slice() {
            return Err(EngineError::Invalid(
                "an authority floor is only adopted onto the identity the handover names, and these \
                 records name another",
            ));
        }
        self.seal_authority_floor(floor)
    }
}

/// Fold every floor this reader holds for one Space into the one in force.
///
/// ⚡⚡ **Monotonic, and the only direction is forward.** The two copies — the device's own and the
/// durable one in the account's repository — go out of step whenever a device was offline for a
/// transition, and *whichever is older* is the one an attacker would rather the reader used. So there
/// is no newest-wins here and no timestamp to lie about: each floor is placed on the founder line the
/// held records derive, and the one furthest along it decides the key.
///
/// ⛔ **A floor whose key is on no version of the line is refused, not dropped.** It is either a floor
/// about a Space this reader cannot currently derive the line of, or a floor somebody made up, and
/// there is no reading of it that is safe to ignore — a caller shows the Space as `unavailable` and
/// keeps both copies rather than silently continuing on the weaker one.
///
/// ⓘ The revision ceiling and the policy link take the *deepest* of what any floor proved, because
/// each was proved: a later key holding the Space does not un-prove that an earlier one held it up to
/// some revision, and dropping that would make an ordinary rotation forget a Space's history.
pub fn merge_space_authority_floors(
    genesis: &EngineSpaceGenesis,
    policies: &[EngineSpacePolicy],
    succession: &[EngineSpaceFounderTransition],
    identity: &[EngineIdentityRecord],
    floors: &[EngineSpaceAuthorityFloor],
) -> Result<Option<EngineSpaceAuthorityFloor>> {
    if floors.is_empty() {
        return Ok(None);
    }
    let g = to_genesis(genesis)?;
    let space_id = space::verify_space_genesis(&g).map_err(space_refused)?;
    let authority = Authority::read(&space_id, &g, succession, identity, None)?;
    let line = founding::space_founder_line(
        &g.founder_signing_public,
        &authority.chain().into_iter().collect::<Vec<_>>(),
    );

    let mut at = 0usize;
    let mut key = g.founder_signing_public;
    for floor in floors {
        if floor.space_id != space_id {
            return Err(EngineError::Invalid(
                "this authority floor was proved about a different space",
            ));
        }
        let position = line
            .iter()
            .position(|k| k.as_slice() == floor.founder_signing_public.as_slice())
            .ok_or(EngineError::Invalid(
                "an authority floor names a founding key this space's records do not reach, so the \
                 two cannot be reconciled and neither may be discarded",
            ))?;
        if position >= at {
            at = position;
            key = line[position];
        }
    }

    let held: Vec<SpacePolicy> = policies.iter().map(to_policy).collect::<Result<_>>()?;
    let policy_id = floors
        .iter()
        .filter_map(|f| f.policy_id.as_deref())
        .filter_map(|id| space::space_policy_prefix(&held, id).map(|prefix| (prefix.len(), id)))
        .max_by_key(|(depth, _)| *depth)
        .map(|(_, id)| id.to_string())
        // ⓘ Nothing held resolves either link — which is an outage, not a retraction, so the claim
        // is carried unchanged rather than dropped for want of the records that would place it.
        .or_else(|| floors.iter().find_map(|f| f.policy_id.clone()));

    Ok(Some(EngineSpaceAuthorityFloor {
        space_id,
        founder_signing_public: key.to_vec(),
        profile_seq: floors.iter().map(|f| f.profile_seq).max().unwrap_or(0),
        policy_id,
    }))
}

// ⓘ `self_reached` lived here and is gone: the floor comparison moved into
// [`founding::verify_space_authority`], so the rule *a chain that has not reached the proved key is
// incomplete* is now stated once, next to the walk it bounds, rather than beside it.
