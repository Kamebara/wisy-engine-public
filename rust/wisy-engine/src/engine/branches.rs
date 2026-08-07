//! One channel's accepted records, the fork evidence over them, and the canonical reading of it.
//!
//! ⚡⚡ **A channel used to be a head, and a head is a decision taken at the moment of arrival.** An
//! epoch that was not the successor of the one record this engine was holding was refused outright, so
//! two members minting the height after a head they both accepted split the channel permanently — and
//! *which* of them won was decided by whose record reached whose reader first. That is the fault
//! [`wisy_protocol::fork`] exists to delete, and this is the state it needed: a channel holds **every**
//! record it has accepted, keyed by a value nobody but its own minter has any say in, and *which chain
//! this is* is a function computed over them rather than a fact recorded when they arrived.
//!
//! ⚠⚠ **And that key only became honest with D64.** It was the record's **storage address** until then
//! — a value chosen by whoever served the bytes — so one signed bundle offered at two addresses sat
//! here as two rivals nobody minted, with two branch tags, two message chains and two rows against the
//! evidence budget behind them. It is a **branch id** now: a hash of the bytes the minter signed,
//! computed by this engine, and no call anywhere accepts one from a caller. ⓘ Which is a claim about
//! *hosts and readers*, not about minters — see [`crate::engine::convert::branch_id_of`] for what it
//! does and does not say.
//!
//! ⚠⚠ **Nothing here is ever dropped, and that is Protocol 5 v1.** An earlier draft compacted the
//! argument below a settled height away; the ruling removed both, because what compaction dropped was
//! exactly the evidence that would have shown a reader its settlement was wrong. What keeps the
//! evidence bounded instead is its **shape** — [`Statements`] holds one row per `(slot, signer)`
//! however many times that signer signs — and, when even that is full, a refusal that asks for the
//! channel to be begun again rather than for anything to be forgotten.
//!
//! ⚠⚠ **Every mutation here is decide-then-swap.** The answer for the proposed state is computed
//! whole, and only a complete success replaces anything: a refusal leaves the records, the statements
//! and the canonicalization exactly as they were, so a caller that fixes the fault and asks again is
//! not meeting the wreckage of the attempt. ⓘ Which is also why nothing copies the record map — the
//! candidate is added to the *evidence* the reading is computed from, never to the store.

use super::*;

use wisy_protocol::fork::{
    authorised_at, canonicalize, standing_at, BranchRecord, Canonicalization, EvidenceBudget,
    ForkEvidence, Limit, MintAuthority, Missing, Refusal, Renunciations, Standing, Statements,
};

/// One accepted record: what it is, what accepting it established, and what entitled its minter to
/// mint at the slot it sits in.
///
/// ⚡⚡ **No storage address is kept here, and that is D64's durable half.** This held the bundle *and*
/// the rkey *and* the CID it happened to be fetched at, so a value chosen by whoever served the bytes
/// was carried in the engine's trusted state and across every checkpoint. What is stored now is the
/// bundle and the id derived from it; where a host found it is the host's to remember, and a host that
/// remembers it wrongly gets a failed fetch.
///
/// ⓘ `may_mint_next` is computed once, here, rather than read out of the policy on every
/// canonicalization: it is a pure function of a bundle that has already been verified, and deriving it
/// again per call would be a fallible step inside a walk that must not fail.
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct AcceptedBranch {
    /// The record's branch id, as this engine computed it from the bundle below.
    pub(super) branch_id: String,
    /// The bundle as accepted.
    pub(super) bundle: EngineBundle,
    /// What accepting it established, as the answer is rebuilt from.
    pub(super) last: AcceptedRecord,
    /// Policy or admission — see [`MintAuthority`]: the difference is what makes a join **portable**
    /// and is the whole of [`Canonicalization::rebase`].
    pub(super) authority: MintAuthority,
    /// Who may mint the height above this record: its own signed member set filtered by its own
    /// `mayMint`.
    pub(super) may_mint_next: BTreeSet<String>,
}

impl AcceptedBranch {
    /// This record as canonicalization sees it — the shadow arithmetic is done on.
    pub(super) fn shadow(&self) -> BranchRecord {
        BranchRecord {
            branch_id: self.branch_id.clone(),
            height: self.bundle.epoch_number,
            parent: self.bundle.previous_branch_id.clone(),
            minter: self.bundle.created_by.clone(),
            authority: self.authority,
            may_mint_next: self.may_mint_next.clone(),
        }
    }
}

/// Who may mint the height after one accepted record: its signed member set, filtered by its own
/// `mayMint` authority.
///
/// ⚡ **It lives on the record below, because that is whose policy governs the next transition** — the
/// same sentence D42 makes about every other authority in this protocol, and the reason
/// [`wisy_protocol::fork::authorised_at`] can answer *who could mint here* with a fact nobody at the
/// contested height chose.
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
/// ⚠⚠ **Three different answers a caller acts on differently.** A transport refusal says *you sent
/// that many times* — deliver it once. A reinitialization says *this chain has outgrown any reader* —
/// begin the channel again. A contradiction says the caller handed in something self-contradictory.
fn refused(r: Refusal) -> EngineError {
    match r {
        Refusal::TooMuchInput => EngineError::ResourceLimit(
            "more fork evidence was handed in at once than this engine will sort",
        ),
        Refusal::ReinitializationRequired(limit) => {
            EngineError::ChannelReinitializationRequired(match limit {
                Limit::Records => "this channel holds as many epoch records as a reader will carry",
                Limit::Withdrawals => {
                    "this channel's fork argument holds as many withdrawals as a reader will carry"
                }
                Limit::Votes => {
                    "this channel's fork argument holds as many votes as a reader will carry"
                }
                Limit::Bytes | Limit::Work => {
                    "this channel's fork argument is more than a reader will read"
                }
            })
        }
        Refusal::ContradictoryRecord(_) => {
            EngineError::Invalid("two records of this channel claim one branch id and do not agree")
        }
    }
}

/// What a statement named that this engine has not accepted yet.
fn not_yet(m: Missing) -> EngineError {
    match m {
        Missing::Record(_) => EngineError::MissingDependency(
            "this engine has not accepted the record this statement is about",
        ),
        Missing::Parent(_) => EngineError::MissingDependency(
            "this engine has not accepted the record the slot this statement names was built on",
        ),
    }
}

/// Every record this engine has accepted for one channel, and what they come to.
pub(super) struct Branches {
    /// The founder — the authorised minter at height 1, and a fact about which repository the channel
    /// record was read from rather than a field anybody signs (D6/D10).
    creator: String,
    /// Every accepted record, by branch id. ⚠ Never pruned: see the module note.
    records: BTreeMap<String, AcceptedBranch>,
    /// Which minters have disowned which slot. ⓘ A set since D63: a renunciation names no target.
    withdrawals: Renunciations,
    /// What every member has said about which rival to carry, normalized.
    votes: Statements,
    /// The canonical reading of all of it, recomputed whenever any of it changes.
    canonical: Canonicalization,
}

impl Branches {
    pub(super) fn new(creator: &str) -> Self {
        Self {
            creator: creator.to_string(),
            records: BTreeMap::new(),
            withdrawals: Renunciations::default(),
            votes: Statements::default(),
            canonical: Canonicalization::nothing(),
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
    /// write is not one to interpret.
    pub(super) fn restore(
        creator: &str,
        records: Vec<AcceptedBranch>,
        withdrawals: Renunciations,
        votes: Statements,
    ) -> Result<Self> {
        let mut by_id: BTreeMap<String, AcceptedBranch> = BTreeMap::new();
        for branch in records {
            if by_id.insert(branch.branch_id.clone(), branch).is_some() {
                return Err(EngineError::Invalid(
                    "this checkpoint carries two records of the channel under one branch id",
                ));
            }
        }
        let mut branches = Self {
            creator: creator.to_string(),
            records: by_id,
            withdrawals,
            votes,
            canonical: Canonicalization::nothing(),
        };
        let canonical = branches.reading(&branches.withdrawals, &branches.votes, None)?;
        branches.canonical = canonical;
        Ok(branches)
    }

    /// The answer this engine would hold with these statements and, optionally, one more record.
    ///
    /// ⚡ **Computed from a *proposed* evidence set and never from the store**, which is what makes
    /// every adoption below atomic without a rollback and without copying the record map.
    fn reading(
        &self,
        withdrawals: &Renunciations,
        votes: &Statements,
        candidate: Option<&BranchRecord>,
    ) -> Result<Canonicalization> {
        let mut records: Vec<BranchRecord> =
            self.records.values().map(AcceptedBranch::shadow).collect();
        records.extend(candidate.cloned());
        let evidence = ForkEvidence {
            creator: self.creator.clone(),
            records,
            withdrawals: withdrawals.clone(),
            votes: votes.clone(),
        };
        canonicalize(&evidence, EvidenceBudget::STANDARD).map_err(refused)
    }

    /// What the answer would be with one more record in it. ⓘ Asked **before** anything moves, so an
    /// acceptance that turns out to be a refusal leaves the channel as it found it.
    pub(super) fn reading_with(&self, candidate: &BranchRecord) -> Result<Canonicalization> {
        self.reading(&self.withdrawals, &self.votes, Some(candidate))
    }

    /// Where one record sits and who was entitled to mint there, read off this engine's own accepted
    /// records.
    ///
    /// ⚠⚠ **Never off the statement.** A caller stating the height and the parent of a slot could
    /// yield at a slot that does not exist, or — worse — at the *right* height on the *wrong* parent,
    /// which is a withdrawal that looks like it ends one contest and ends a different one.
    pub(super) fn standing(&self, branch_id: &str) -> Result<Standing> {
        let evidence = ForkEvidence {
            creator: self.creator.clone(),
            records: self.records.values().map(AcceptedBranch::shadow).collect(),
            ..Default::default()
        };
        standing_at(&evidence, branch_id).map_err(not_yet)
    }

    /// Where a slot sits and who was entitled to mint there, read off the record **below** it.
    ///
    /// ⚡⚡ **Arithmetic on the parent, and that is D63's quiet improvement.** A withdrawal used to
    /// locate its slot by naming a *third* record — the one its signer yielded to — so the check was
    /// *does the slot you claim match the record you picked*, and a minter could not yield at all
    /// until they had fetched a rival they may only have heard about. The slot is signed directly now:
    /// the parent fixes both the height (`parent.height + 1`) and the authority, and nothing a caller
    /// names besides the parent takes part.
    ///
    /// ⓘ Three answers, as everywhere else in this path: a parent not yet accepted is retryable, a
    /// height the parent does not lead to is wrong, and standing is a set the caller never states.
    pub(super) fn standing_of_slot(&self, height: u64, parent: Option<&str>) -> Result<Standing> {
        let below = match parent {
            None => None,
            Some(p) => Some(self.records.get(p).ok_or(EngineError::MissingDependency(
                "this engine has not accepted the record the slot this statement names was built on",
            ))?),
        };
        let expected = below.map_or(1, |b| b.bundle.epoch_number + 1);
        if height != expected {
            return Err(EngineError::Invalid(
                "this statement names a height the record it says the slot sits on does not lead to",
            ));
        }
        Ok(Standing {
            height,
            parent: parent.map(str::to_string),
            authorised: authorised_at(&self.creator, below.map(AcceptedBranch::shadow).as_ref()),
        })
    }

    /// Put a record in beside the answer that was computed with it.
    ///
    /// ⚡⚡ **Infallible, and there is deliberately no `adopt` that does both.** Every caller has other
    /// fallible work of its own — taking up the root, staging device keys — and a helper that asked
    /// its own question at the moment of mutation is a helper that guarantees *one* step is atomic
    /// while the operation around it is not. ⇒ ask [`Branches::reading_with`] first, commit here.
    pub(super) fn install(&mut self, branch: AcceptedBranch, canonical: Canonicalization) {
        self.records.insert(branch.branch_id.clone(), branch);
        self.canonical = canonical;
    }

    /// Adopt a withdrawal whose signature, standing and slot the engine has already checked.
    pub(super) fn adopt_withdrawal(&mut self, at: &Standing, by: &str) -> Result<()> {
        let mut proposed = self.withdrawals.clone();
        proposed.absorb(at.height, at.parent.as_deref(), by);
        let canonical = self.reading(&proposed, &self.votes, None)?;
        self.withdrawals = proposed;
        self.canonical = canonical;
        Ok(())
    }

    /// Adopt a vote whose signature, standing and slot the engine has already checked.
    pub(super) fn adopt_vote(&mut self, at: &Standing, by: &str, target: &str) -> Result<()> {
        let mut proposed = self.votes.clone();
        proposed.absorb(at.height, at.parent.as_deref(), by, target);
        let canonical = self.reading(&self.withdrawals, &proposed, None)?;
        self.votes = proposed;
        self.canonical = canonical;
        Ok(())
    }

    pub(super) fn canonical(&self) -> &Canonicalization {
        &self.canonical
    }

    /// Fill the withdrawal rows without asking anything.
    ///
    /// ⚡ Test-only, and for [`crate::chains::Chains::force_recv_chains`]'s reason: the canonical
    /// budget is `4096` normalized rows, and reaching it through this engine's own API means `4096`
    /// established identities. What the call site has to prove is what happens at the ceiling — that
    /// the next statement is refused and **nothing moves** — and that is a fact about the ceiling, not
    /// about how many people it took to get there.
    #[cfg(test)]
    pub(super) fn force_withdrawals(&mut self, rows: usize) {
        for i in 0..rows {
            self.withdrawals
                .absorb(2, Some("bafy-forced"), &format!("did:plc:forced{i}"));
        }
    }

    pub(super) fn get(&self, branch_id: &str) -> Option<&AcceptedBranch> {
        self.records.get(branch_id)
    }

    pub(super) fn get_mut(&mut self, branch_id: &str) -> Option<&mut AcceptedBranch> {
        self.records.get_mut(branch_id)
    }

    pub(super) fn all(&self) -> impl Iterator<Item = &AcceptedBranch> {
        self.records.values()
    }

    /// Every accepted record, for the checkpoint. ⓘ Sorted by branch id, because a `BTreeMap` is.
    pub(super) fn sealed(&self) -> Vec<AcceptedBranch> {
        self.records.values().cloned().collect()
    }

    pub(super) fn withdrawals(&self) -> &Renunciations {
        &self.withdrawals
    }

    pub(super) fn votes(&self) -> &Statements {
        &self.votes
    }

    /// The record this engine is working on: the highest one reached without an unresolved argument.
    ///
    /// ⚠⚠ **`None` is an ordinary state and not an empty channel.** A contested height with nothing
    /// under it — two rivals at genesis — has no tip, and neither does a channel whose only argument
    /// is at the bottom. What that costs is *sending*: reading continues, because every branch's root
    /// is still held.
    pub(super) fn tip(&self) -> Option<&AcceptedBranch> {
        self.canonical
            .tip
            .as_ref()
            .and_then(|id| self.records.get(id))
    }

    /// Where one record would have to be minted again to be on the canonical chain, if this reader
    /// has anywhere to point at. ⓘ `None` for every ordinary record: see [`Canonicalization::rebase`].
    pub(super) fn rebase_onto(&self, branch_id: &str) -> Option<String> {
        self.canonical
            .rebase
            .iter()
            .find(|r| r.branch_id == branch_id)
            .map(|r| r.onto.clone())
    }

    /// The one accepted record carrying an `epochId`, refusing to guess when two do.
    ///
    /// ⚠⚠ **An `epochId` is a string its minter chooses, so two rivals can share one** — which is
    /// exactly why the chain is keyed on branch ids everywhere else. A gate envelope names an
    /// `epochId` and nothing else, so this is where that ambiguity has to be answered, and the only
    /// safe answer to *which of two* is to say so rather than to pick.
    /// ⓘ `Ok(None)` is *no accepted record carries it* — which is the ordinary answer for an epoch a
    /// minter is holding and has not published yet. `Err` is *two do*, and the two must not collapse.
    pub(super) fn by_epoch_id(&self, epoch_id: &str) -> Result<Option<&AcceptedBranch>> {
        let mut found = self
            .records
            .values()
            .filter(|b| b.bundle.epoch_id == epoch_id);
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
