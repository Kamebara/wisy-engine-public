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

use super::space_records::{space_refused, to_transition};
use super::*;

use crate::types::{EngineSpaceAuthorityFloor, EngineSpaceFounderTransition};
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

/// The succession in force, and what this reader may place against it.
///
/// ⚡⚡ **One place, because getting it wrong is silent.** A caller that assembled this itself and
/// dropped a transition would authorise a retired key while every signature still verified.
pub(super) struct Authority {
    genesis_key: [u8; 32],
    chain: Vec<SpaceFounderTransition>,
    standing: SpaceFounderStanding,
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
        let settled = founding::space_founder_chain(
            space_id,
            &genesis.founder_signing_public,
            &held,
            lineage,
        )
        .map_err(space_refused)?;
        let chain: Vec<SpaceFounderTransition> = settled.chain.into_iter().cloned().collect();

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

        // ⛔⛔ **Monotonic, and this is the whole of what the floor buys.** A settled succession is
        // derived from records somebody serves, so a repository that stops serving a transition has
        // un-settled it — and the reader falls back to the key that transition **retired**. The attack
        // is to withhold, and it needs no forgery. ⇒ a chain that has not reached the key this reader
        // already proved is not a shorter chain, it is an incomplete one.
        let standing = match &floor {
            Some(f) if !self_reached(&genesis.founder_signing_public, &chain, f) => {
                SpaceFounderStanding::Incomplete
            }
            _ => settled.standing,
        };

        Ok(Self {
            genesis_key: genesis.founder_signing_public,
            chain,
            standing,
            floor,
        })
    }

    pub fn chain(&self) -> Vec<&SpaceFounderTransition> {
        self.chain.iter().collect()
    }

    pub fn records(&self) -> &[SpaceFounderTransition] {
        &self.chain
    }

    /// `"current"`, `"incomplete"` or `"unknown"` — the word every reader hands back.
    pub fn standing(&self) -> &'static str {
        match self.standing {
            SpaceFounderStanding::Current => "current",
            SpaceFounderStanding::Incomplete => "incomplete",
            SpaceFounderStanding::Unknown => "unknown",
        }
    }

    /// The founder authority in force: the genesis key until a settled transition moves it.
    pub fn founder_key(&self) -> [u8; 32] {
        founding::space_founder_key(&self.genesis_key, &self.chain())
    }

    /// Refuse unless the account's own line stands behind the key the chain ends on.
    ///
    /// ⛔⛔ **For deciding a write, and only that.** *What is this Space called* is a question about
    /// records that already exist and must keep its answer through an outage; *which key may sign the
    /// next one* is a claim about the account right now, and there is no honest version of it without
    /// the account's line. ⇒ every current-authority decision comes through here and nothing else does.
    pub fn current(&self) -> Result<()> {
        match self.standing {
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
        match self.standing {
            SpaceFounderStanding::Current | SpaceFounderStanding::Unknown => None,
            SpaceFounderStanding::Incomplete => {
                let pinned = self.chain.last().map(|t| t.from_profile_seq).unwrap_or(0);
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
        match self.standing {
            SpaceFounderStanding::Current | SpaceFounderStanding::Unknown => None,
            // ⓘ The deeper of the two bounds, because both are things somebody proved: the pin is what
            // the account signed, the floor is what this reader established, and neither retracts the
            // other.
            SpaceFounderStanding::Incomplete => Some(
                [
                    self.chain.last().and_then(|t| t.at_policy.clone()),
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

/// Whether the settled chain has reached the founder key this reader had already proved.
fn self_reached(
    genesis_key: &[u8; 32],
    chain: &[SpaceFounderTransition],
    floor: &EngineSpaceAuthorityFloor,
) -> bool {
    founding::space_founder_line(genesis_key, &chain.iter().collect::<Vec<_>>())
        .iter()
        .any(|key| key.as_slice() == floor.founder_signing_public.as_slice())
}
