//! One channel's accepted records, the fork evidence over them, and the canonical reading of it.
//!
//! ⚡⚡ **A channel used to be a head, and a head is a decision taken at the moment of arrival.** An
//! epoch that was not the successor of the one record this engine was holding was refused outright, so
//! two members minting the height after a head they both accepted split the channel permanently — and
//! *which* of them won was decided by whose record reached whose reader first. That is the fault
//! [`wisy_protocol::fork`] exists to delete, and this is the state it needed: a channel holds **every**
//! record it has accepted, keyed by the one value in a record nobody chooses, and *which chain this is*
//! is a function computed over them rather than a fact recorded when they arrived.
//!
//! ⚠⚠ **The records outlive the evidence.** Compaction drops the *argument* below a settled height —
//! withdrawals, votes, the branch shadows — because nothing under a settlement can change an answer.
//! It does not drop the accepted bundles: epoch keys are cumulative, a member at height 5 still holds
//! and still reads 4, and a bundle is what [`Engine::take_up`] opens a root out of after a restart.
//! ⇒ two reductions with two reasons, and only one of them is compaction.

use super::*;

use wisy_protocol::fork::{
    canonicalize, compact, BranchRecord, Canonicalization, EvidenceBudget, Floor, ForkEvidence,
    MintAuthority, Refusal, Vote, Withdrawal,
};

/// One accepted record: where it was read, what accepting it established, and what entitled its minter
/// to mint at the slot it sits in.
///
/// ⓘ `may_mint_next` is computed once, here, rather than read out of the policy on every
/// canonicalization: it is a pure function of a bundle that has already been verified, and deriving it
/// again per call would be a fallible step inside a walk that must not fail.
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct AcceptedBranch {
    /// The bundle and the address it was read at.
    pub(super) located: EngineLocatedBundle,
    /// What accepting it established, as the answer is rebuilt from.
    pub(super) last: AcceptedRecord,
    /// Policy or admission — see [`MintAuthority`], and [[D62.1]] for why the difference is the whole
    /// of what makes a settled height closed against a newcomer too.
    pub(super) authority: MintAuthority,
    /// Who may mint the height above this record: its own signed member set filtered by its own
    /// `mayMint`.
    pub(super) may_mint_next: BTreeSet<String>,
}

impl AcceptedBranch {
    /// This record as canonicalization sees it — the shadow arithmetic is done on.
    fn shadow(&self) -> BranchRecord {
        BranchRecord {
            cid: self.located.cid.clone(),
            height: self.located.bundle.epoch_number,
            parent: self.located.bundle.previous_bundle_cid.clone(),
            minter: self.located.bundle.created_by.clone(),
            authority: self.authority,
            may_mint_next: self.may_mint_next.clone(),
        }
    }
}

/// Who may mint the height after one accepted record: its signed member set, filtered by its own
/// `mayMint` authority.
///
/// ⚡ **It lives on the record below, because that is whose policy governs the next transition** — the
/// same sentence D42 makes about every other authority in this protocol, and the reason a settlement
/// rule can ask *who could still mint here* and get an answer nobody at the contested height chose.
pub(super) fn may_mint_of(bundle: &EngineBundle, creator: &str) -> Result<BTreeSet<String>> {
    let policy = to_policy(&bundle.policy)?;
    Ok(bundle
        .member_set
        .iter()
        .filter(|m| {
            policy
                .may_mint
                .permits(&m.did, role_of(m.is_operator), creator)
        })
        .map(|m| m.did.clone())
        .collect())
}

/// Why a whole evidence set was not read, in the engine's words.
///
/// ⚠⚠ **A budget refusal is a [`EngineError::ResourceLimit`] and a malformed one is an `Invalid`**, and
/// the difference is what a caller does next. The first says *this is more argument than I will read*
/// — the records are fine and another device with more room reads them. The second says the caller
/// handed in something self-contradictory.
fn refused(r: Refusal) -> EngineError {
    match r {
        Refusal::TooMuchInput => EngineError::ResourceLimit(
            "more fork evidence was handed in at once than this engine will sort",
        ),
        Refusal::TooManyItems | Refusal::TooLarge | Refusal::TooMuchWork => {
            EngineError::ResourceLimit(
                "this channel's fork evidence is more argument than this engine will read",
            )
        }
        Refusal::ContradictoryRecord(_) => EngineError::Invalid(
            "two records of this channel claim one content address and do not agree",
        ),
        Refusal::BelowTheFloor(_) => {
            EngineError::Invalid("this record sits under a height this channel has already settled")
        }
    }
}

/// The answer before anything has been read: no records, nothing settled, nowhere to work.
fn nothing() -> Canonicalization {
    Canonicalization {
        settled_height: 0,
        settled_cid: None,
        tip: None,
        statuses: BTreeMap::new(),
        branches: Vec::new(),
        withdrawn: Vec::new(),
        rebase: Vec::new(),
    }
}

/// Every record this engine has accepted for one channel, and what they come to.
pub(super) struct Branches {
    /// The founder — the authorised minter at height 1, and a fact about which repository the channel
    /// record was read from rather than a field anybody signs (D6/D10).
    creator: String,
    /// Every accepted record, by content address. ⚠ Never pruned: see the module note.
    records: BTreeMap<String, AcceptedBranch>,
    /// Verified withdrawals above the floor.
    withdrawals: Vec<Withdrawal>,
    /// Verified votes above the floor.
    votes: Vec<Vote>,
    /// The settled record the evidence begins above, once what is under it has been compacted.
    floor: Option<Floor>,
    /// The canonical reading of all of it, recomputed whenever any of it changes.
    canonical: Canonicalization,
}

impl Branches {
    pub(super) fn new(creator: &str) -> Self {
        Self {
            creator: creator.to_string(),
            records: BTreeMap::new(),
            withdrawals: Vec::new(),
            votes: Vec::new(),
            floor: None,
            canonical: nothing(),
        }
    }

    /// Rebuild from a checkpoint's own parts, then re-derive the answer rather than restoring one.
    ///
    /// ⚡⚡ **The canonicalization is not sealed and must not be**, because it is `f(evidence)` and a
    /// stored copy is a second answer that can disagree with the first. A build that changed the
    /// function would come back from a checkpoint still believing the old verdict — which is the one
    /// thing [[I13]] rules out.
    ///
    /// ⚠⚠ **Two entries under one address are refused rather than resolved.** Collected into the map
    /// they were silently last-wins, so which of two records a restored channel believed was decided
    /// by their order in a `Vec` — the same shape as `first-seen`, one layer down and inside the
    /// engine's own storage. ⓘ A duplicate at all is refused, not only a contradicting one: the
    /// export walks a `BTreeMap`, so this engine cannot have written one, and a checkpoint it did not
    /// write is not one to interpret. The canonicalization takes the identical view of the same fault
    /// ([`Refusal::ContradictoryRecord`]) and would never have been shown the second copy.
    pub(super) fn restore(
        creator: &str,
        records: Vec<AcceptedBranch>,
        withdrawals: Vec<Withdrawal>,
        votes: Vec<Vote>,
        floor: Option<Floor>,
    ) -> Result<Self> {
        let mut by_cid: BTreeMap<String, AcceptedBranch> = BTreeMap::new();
        for branch in records {
            if by_cid.insert(branch.located.cid.clone(), branch).is_some() {
                return Err(EngineError::Invalid(
                    "this checkpoint carries two records of the channel under one content address",
                ));
            }
        }
        let mut branches = Self {
            creator: creator.to_string(),
            records: by_cid,
            withdrawals,
            votes,
            floor,
            canonical: nothing(),
        };
        branches.resettle()?;
        Ok(branches)
    }

    /// The evidence as [`wisy_protocol::fork`] reads it.
    ///
    /// ⓘ Records at or below the floor are left out rather than handed in and refused: the floor is
    /// this engine's own compaction, so presenting what it deliberately dropped would be asking the
    /// canonicalization to reject a set the engine built.
    fn evidence(&self) -> ForkEvidence {
        let floor_height = self.floor.as_ref().map_or(0, |f| f.height);
        ForkEvidence {
            creator: self.creator.clone(),
            floor: self.floor.clone(),
            records: self
                .records
                .values()
                .filter(|b| b.located.bundle.epoch_number > floor_height)
                .map(AcceptedBranch::shadow)
                .collect(),
            withdrawals: self.withdrawals.clone(),
            votes: self.votes.clone(),
        }
    }

    /// What the answer would be with one more record in it. ⓘ Asked **before** anything moves, so an
    /// acceptance that turns out to be a rebase or a refusal leaves the channel as it found it.
    pub(super) fn reading_with(&self, candidate: &BranchRecord) -> Result<Canonicalization> {
        let mut evidence = self.evidence();
        evidence.records.push(candidate.clone());
        canonicalize(&evidence, EvidenceBudget::STANDARD).map_err(refused)
    }

    /// Recompute the answer, drop the argument below whatever it settled, and read the answer **off
    /// what is kept**.
    ///
    /// ⚠⚠ **The second canonicalization is the point, not a tidy-up.** Compaction removes finished
    /// argument, so an answer computed before it names records and withdrawals that are no longer
    /// evidence — and a restarted engine, canonicalizing the compacted set, would report a *different*
    /// answer to the same channel. The reported state has to be a function of the state that is
    /// actually kept, or a restart changes it. ⓘ It converges after one round: compaction is
    /// idempotent, so the second answer's floor is the first's.
    fn resettle(&mut self) -> Result<()> {
        let evidence = self.evidence();
        let reading = canonicalize(&evidence, EvidenceBudget::STANDARD).map_err(refused)?;
        // ⚡ The compaction is asked of the same function every reader uses, so what the engine keeps
        // is exactly what the protocol says is keepable — rather than a second, engine-local rule
        // about pruning that could quietly diverge from it.
        let smaller = compact(&evidence, &reading);
        self.floor = smaller.floor;
        self.withdrawals = smaller.withdrawals;
        self.votes = smaller.votes;
        self.canonical =
            canonicalize(&self.evidence(), EvidenceBudget::STANDARD).map_err(refused)?;
        Ok(())
    }

    /// Adopt a verified record and re-derive the answer.
    ///
    /// ⚠ The rollback is not decoration. `resettle` cannot refuse a set [`Branches::reading_with`] has
    /// already read — it is the same evidence — but *cannot* is a claim about two call sites agreeing,
    /// and a record left in the map beside a stale answer is the one state this type must not have.
    pub(super) fn adopt(&mut self, branch: AcceptedBranch) -> Result<()> {
        let cid = branch.located.cid.clone();
        let displaced = self.records.insert(cid.clone(), branch);
        if let Err(e) = self.resettle() {
            match displaced {
                Some(was) => self.records.insert(cid, was),
                None => self.records.remove(&cid),
            };
            return Err(e);
        }
        Ok(())
    }

    /// Adopt a withdrawal whose signature and standing the engine has already checked.
    pub(super) fn adopt_withdrawal(&mut self, w: Withdrawal) -> Result<()> {
        self.withdrawals.push(w);
        self.resettle()
    }

    /// Adopt a vote whose signature and standing the engine has already checked.
    pub(super) fn adopt_vote(&mut self, v: Vote) -> Result<()> {
        self.votes.push(v);
        self.resettle()
    }

    pub(super) fn canonical(&self) -> &Canonicalization {
        &self.canonical
    }

    pub(super) fn get(&self, cid: &str) -> Option<&AcceptedBranch> {
        self.records.get(cid)
    }

    pub(super) fn get_mut(&mut self, cid: &str) -> Option<&mut AcceptedBranch> {
        self.records.get_mut(cid)
    }

    pub(super) fn all(&self) -> impl Iterator<Item = &AcceptedBranch> {
        self.records.values()
    }

    /// Every accepted record, for the checkpoint. ⓘ Sorted by address, because a `BTreeMap` is.
    pub(super) fn sealed(&self) -> Vec<AcceptedBranch> {
        self.records.values().cloned().collect()
    }

    pub(super) fn withdrawals(&self) -> &[Withdrawal] {
        &self.withdrawals
    }

    pub(super) fn votes(&self) -> &[Vote] {
        &self.votes
    }

    pub(super) fn floor(&self) -> Option<&Floor> {
        self.floor.as_ref()
    }

    /// The record this engine is working on: the highest one reached without an unresolved argument.
    ///
    /// ⚠⚠ **`None` is an ordinary state and not an empty channel.** A contested height with nothing
    /// under it — two rivals at genesis — has no tip, and neither does a channel whose only argument
    /// is at the bottom. What that costs is *sending*, which is the price §*The price, stated exactly
    /// where it falls* names: reading continues, because every branch's root is still held.
    pub(super) fn tip(&self) -> Option<&AcceptedBranch> {
        self.canonical
            .tip
            .as_ref()
            .and_then(|cid| self.records.get(cid))
    }

    /// The one accepted record carrying an `epochId`, refusing to guess when two do.
    ///
    /// ⚠⚠ **An `epochId` is a string its minter chooses, so two rivals can share one** — which is
    /// exactly why the chain is keyed on content addresses everywhere else. A gate envelope names an
    /// `epochId` and nothing else, so this is where that ambiguity has to be answered, and the only
    /// safe answer to *which of two* is to say so rather than to pick.
    /// ⓘ `Ok(None)` is *no accepted record carries it* — which is the ordinary answer for an epoch a
    /// minter is holding and has not published yet. `Err` is *two do*, and the two must not collapse.
    pub(super) fn by_epoch_id(&self, epoch_id: &str) -> Result<Option<&AcceptedBranch>> {
        let mut found = self
            .records
            .values()
            .filter(|b| b.located.bundle.epoch_id == epoch_id);
        let Some(first) = found.next() else {
            return Ok(None);
        };
        if found.next().is_some() {
            return Err(EngineError::Invalid(
                "two accepted records of this channel carry that epoch id, so which one is meant is unestablished",
            ));
        }
        Ok(Some(first))
    }
}
