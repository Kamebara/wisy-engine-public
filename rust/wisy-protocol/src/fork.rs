//! What a channel's chain is when two members mint the same height, and how a reader decides — from
//! the evidence and from nothing else.
//!
//! ⚡⚡ **`first-seen` is a rule about the reader, not about the chain.** Two members may both mint the
//! height after a head they both accepted; the two records agree on every field either can state, and
//! an engine that settled it by *which one reached me first* made the split **permanent** — every later
//! epoch of either branch became unacceptable to the other, including heights nobody was arguing about,
//! and one channel became two under one name with no way back. No key leaks; what fails is the
//! integrity of membership, because a removal on one branch does not hold on the other.
//!
//! This module is the replacement, and it is deliberately a **pure function**: given the same verified
//! evidence, it answers the same thing in any arrival order ([`I13`]). It holds no state, does no
//! cryptography, and knows nothing about keys — the engine hands it what it has already verified.
//!
//! ## What the evidence is
//!
//! - **Records** — every accepted epoch above the settled height, keyed by its own content address,
//!   naming the address of the record it was built on. ⚠ Never by `epochId`: that is a string its
//!   minter chooses, so two rivals can share one.
//! - **Withdrawals** — a signed statement by a minter that they disown whatever they minted at one
//!   height on one parent, and which record they yield to. **Irrevocable**, and a withdrawn record may
//!   never be a yield target, or two minters yield to each other and the channel dies of politeness.
//! - **Votes** — a signed statement by a member of the parent's authorised set that one rival is the
//!   one to carry. ⓘ `k` of them move the **tip** and settle nothing.
//!
//! ## Who could still mint here, which is the only question settlement asks
//!
//! ⚡⚡ **There are two ways to be entitled to mint, and only one of them is closed by withdrawals.**
//! The parent's `mayMint` names a set, and once every member of it but the winner's has signed the
//! slot away, none of them can mint an admissible rival there again. A **newcomer** is entitled by a
//! gate rather than by that set, so no withdrawal speaks about them — and a join that lands on a
//! closed slot would otherwise drag `settledHeight` backwards, which is the one thing it may never
//! do. ⇒ admission is treated as what it is: **portable**. The record does not contest the settled
//! slot, it is reported in [`Canonicalization::rebase`] and minted again on the canonical tip. Which
//! makes the two cases exhaustive — a late rival is either withdrawn or rebasable — and that
//! exhaustiveness is what [[D62]]'s argument rests on.
//!
//! ## What a bound here may and may not be
//!
//! ⛔ **A bound may refuse a *set*; it may never keep a *part* of one.** A cap that kept the first `N`
//! records would answer *whichever `N` arrived first* — `first-seen` for a third time, and the exact
//! failure this module exists to remove. But unbounded is not the alternative: an unbounded reader is
//! one anybody with a signing key can make do arbitrary work. ⇒ three rules, and together they are
//! [[D62.2]]:
//!
//! 1. **[`EvidenceBudget`] refuses the whole set or none of it.** The refusal is a function of the
//!    set, so two readers holding the same evidence refuse together and neither invents a chain.
//!    ⚠⚠ And *of the set* means **after deduplication**: a canonical bound counted over the raw list
//!    would let anybody who can deliver one signed record twice change the verdict on a set they did
//!    not add anything to. What the raw list is bounded by is [`EvidenceBudget::max_raw_items`], and
//!    that is a **transport** refusal — it pays for the deduplication itself and says nothing about
//!    which chain this is.
//! 2. **[`compact`] drops what is finished.** Below a settled height nothing can change, so removing
//!    it is the one reduction that cannot change an answer — and it is what stops an honest channel
//!    that has argued and resolved many times from meeting the budget by living a long time.
//!    ⚠⚠ *Cannot change an answer* includes the third answer: a newcomer's record landing under the
//!    floor is still [`Canonicalization::rebase`], never a refusal, because compaction is a fact
//!    about this reader's storage and admission is portable whether or not somebody tidied up.
//! 3. **Every question is a lookup, never a scan.** Signatures are cheap to make, so anything
//!    quadratic in signed items is a denial of service bought at linear cost.
//!
//! ⓘ What may be refused *in part* is derived state — a chain, a retained message key — because
//! refusing one says *this device cannot open this message now*, and no other reader's answer depends
//! on it. That budget lives with the chains, not here.
//!
//! ## The three answers, and only the first is irreversible
//!
//! `settledHeight` is the highest height no admissible rival can ever appear at again. `tip` is where
//! this reader is working, is **expected to retreat**, and costs nothing when it does *because epoch
//! keys are cumulative* — a member at height 5 still holds 4, so dropping to 4 loses no reader,
//! including the readers who took the other rival at 5. A height's life is
//! `open → tip → contested → carried → settled`.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// What entitled a record's minter to mint at the slot it sits in.
///
/// ⚡⚡ **The two are not two kinds of permission, they are permission over two different things.**
/// A policy minter is named by the record below, so their right is a claim on *that slot* and dies
/// with it. A newcomer's right came from a gate — open, gated or invited, and which of the three is
/// deliberately not carried here — so it is a claim on **the channel**, and a claim on the channel
/// can be made again somewhere else. That difference is the whole of [[D62]]'s missing half.
/// ⚠⚠ **No `Default`, on purpose.** A default would make `Policy` the value a caller gets by saying
/// nothing — and `Policy` is the *stronger* claim, the one that can contest a settled slot. A binding
/// that forgot the field, or a caller that filled a struct with `..Default::default()`, would be
/// asserting policy authority it never established. ⇒ every construction states it, and the engine
/// states it from a **verified transition or a verified admission verdict** and from nowhere else.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum MintAuthority {
    /// The parent's own `mayMint` names this DID.
    Policy,
    /// An admission proof carried by a DID the parent's policy does not name. **Portable.**
    Admission,
}

/// One accepted record, as canonicalization sees it.
///
/// ⓘ Everything here was established by the engine's acceptance path before this module is called:
/// the signature, the minter join, the transition against **this** parent, and the policy that says
/// who may mint the next height. This is the shadow that arithmetic is done on, not a claim.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BranchRecord {
    /// The record's content address — the one value in it nobody chooses.
    pub cid: String,
    /// Its height in the chain.
    pub height: u64,
    /// The address of the record it was built on. `None` at genesis and nowhere else.
    pub parent: Option<String>,
    /// The DID that minted it.
    pub minter: String,
    /// What entitled that DID to mint here.
    pub authority: MintAuthority,
    /// Who may mint the height **after** this record — its own signed member set filtered by its own
    /// `mayMint`. ⚡ It lives on the parent because that is whose policy governs the next transition,
    /// which is the same sentence D42 makes about every other authority.
    pub may_mint_next: BTreeSet<String>,
}

/// A minter disowning what they minted at one slot, in favour of one record.
///
/// ⚠⚠ **It disowns a *slot*, not a cid.** A minter who published two rivals at one height would
/// otherwise withdraw one and keep the other, and the settlement rule would count them as finished.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Withdrawal {
    /// The height being signed away.
    pub height: u64,
    /// The parent whose successors are being signed away — a minter yields at one fork point, not in
    /// general.
    pub parent: Option<String>,
    /// The record this minter yields to.
    pub yields_to: String,
    /// Whose withdrawal it is. ⓘ The engine has already checked the signature against this DID.
    pub by: String,
}

/// One member of the parent's authorised set carrying one rival.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Vote {
    /// The contested height.
    pub height: u64,
    /// The fork point the rivals share.
    pub parent: Option<String>,
    /// The record voted for.
    pub cid: String,
    /// Whose vote it is. ⓘ Signature already checked by the engine, membership checked here.
    pub by: String,
}

/// Everything a reader has that bears on which chain this is.
///
/// ⓘ `creator` is here because height 1 has no predecessor to read an authority off, and the answer
/// to *who may mint a genesis* is the channel's founder — a fact about which repository the channel
/// record was read from (D6/D10), never a field anybody signs.
#[derive(Clone, Debug, Default)]
pub struct ForkEvidence {
    /// The channel's founder: the authorised minter at height 1.
    pub creator: String,
    /// The settled record this evidence begins above, when the evidence below it has been compacted
    /// away. `None` means the set still reaches back to genesis.
    pub floor: Option<Floor>,
    /// Every accepted record above the settled height, in any order.
    pub records: Vec<BranchRecord>,
    /// Every withdrawal this reader has, in any order.
    pub withdrawals: Vec<Withdrawal>,
    /// Every vote this reader has, in any order.
    pub votes: Vec<Vote>,
}

/// What one height's argument has come to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HeightStatus {
    /// No admissible rival can ever appear here again: every authorised minter but one signed the
    /// height away.
    Settled(String),
    /// One live record, and nothing says another cannot arrive.
    Uncontested(String),
    /// Two or more live records and no quorum that picks between them.
    Contested(Vec<String>),
    /// Two or more live records, and `k` of the authorised set carried one. ⚡ The tip moves; nothing
    /// is settled, and a conflicting certificate returns this height to [`HeightStatus::Contested`].
    Carried(String, Vec<String>),
}

impl HeightStatus {
    /// The record this status would have the reader build on, if it names one.
    pub fn chosen(&self) -> Option<&str> {
        match self {
            Self::Settled(cid) | Self::Uncontested(cid) | Self::Carried(cid, _) => Some(cid),
            Self::Contested(_) => None,
        }
    }
}

/// The whole answer, and the only thing two engines with one evidence set must agree on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Canonicalization {
    /// The highest settled height. `0` when even the first height is open.
    pub settled_height: u64,
    /// The record settled at that height, if any height is.
    pub settled_cid: Option<String>,
    /// Where this reader works: the highest record reached without an unresolved argument.
    pub tip: Option<String>,
    /// Every height from the settled one upwards, and what it has come to.
    pub statuses: BTreeMap<u64, HeightStatus>,
    /// Every live record, sorted — the branch ordering [`I13`] names.
    pub branches: Vec<String>,
    /// Every record a withdrawal killed, sorted. ⓘ Kept because *dead* and *never seen* must not look
    /// the same to a caller either.
    pub withdrawn: Vec<String>,
    /// Every admission-minted record that landed on a settled slot it did not win, sorted: **valid
    /// joins that must be minted again on the canonical tip**, and the third thing a record can be.
    ///
    /// ⚠ The records built on top of one stay where they are and are simply unreachable, exactly as
    /// any record above an argument is: rebasing a join re-mints the join, and what was said inside
    /// the branch it started is a matter for [[D44]]'s re-share, not for arithmetic over cids.
    pub rebase: Vec<String>,
}

/// The settled record a reader starts its walk from, once the evidence below it has been compacted.
///
/// ⚡⚡ **Compaction is only sound because the thing it drops is *finished*.** A settled height can
/// never be re-opened, so nothing below it can change any answer — but the walk still needs two facts
/// the dropped records carried: which record the chain stands on, and whose policy governs the height
/// above it. Those move here, and everything else goes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Floor {
    /// The settled height this evidence begins at.
    pub height: u64,
    /// The record settled there.
    pub cid: String,
    /// Its `mayMint`: who may mint the height above.
    pub may_mint_next: BTreeSet<String>,
}

/// What a reader will spend on one canonicalization before refusing the **whole** set.
///
/// ⚡⚡ **Whole-set, which is the only shape a bound may take here.** A cap that kept the first `N`
/// records would answer *whichever `N` arrived first* — [[D62.2]]'s exact failure. A cap that refuses
/// the entire evidence set is a **function of the set**, so two readers holding the same evidence
/// refuse together and neither invents a different chain. ⓘ A refusal is therefore a real outcome and
/// not an error path: it says *this is more argument than I will read*, and the caller's state is
/// untouched because nothing has been applied.
///
/// ⚠ The numbers are the **owner's** and are declared here so that they are one thing rather than
/// scattered comparisons. They bound argument, not membership: an ordinary channel that has never
/// forked carries one record and no withdrawals at all.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EvidenceBudget {
    /// How many items may be **handed in**, counting every record, withdrawal, vote and named
    /// authorised minter, before the set is refused unread.
    ///
    /// ⚡⚡ **A transport bound, and it is the one thing that may be counted over duplicates**, because
    /// what it pays for is the deduplication: the reader cannot know a copy is a copy until it has
    /// sorted them, and something has to bound *that*. ⓘ It is deliberately far above the canonical
    /// counts — a caller near it is one whose delivery layer is repeating itself, not one arguing.
    ///
    /// ⚠ Authorised minters are counted here for a reason that has bitten this module once: a
    /// record's `mayMint` is a set the record's own author chooses the size of, so a single record
    /// naming a million DIDs is a million items of work that the record count says is one.
    pub max_raw_items: usize,
    /// Total identifier bytes of everything handed in, duplicates included. ⓘ Same reason: comparing
    /// strings to deduplicate them costs what the strings are.
    pub max_raw_bytes: usize,
    /// **Distinct** accepted records above the floor.
    pub max_records: usize,
    /// **Distinct** withdrawals above the floor: one per `(slot, signer, target)`.
    pub max_withdrawals: usize,
    /// **Distinct** votes above the floor: one per `(slot, record, voter)`.
    pub max_votes: usize,
    /// Total bytes of every identifier in the **deduplicated** set.
    pub max_bytes: usize,
    /// Indexing and walking steps. ⓘ Deterministic: the same evidence costs the same count, so a
    /// refusal here is as order-independent as an answer.
    pub max_steps: u64,
}

impl EvidenceBudget {
    /// The standard budget. ⓘ Sized so that no honest channel meets it: `4096` distinct records above
    /// the floor is a fork argument thousands of heights deep, and `4 MiB` of identifiers is orders of
    /// magnitude past what a real member set produces.
    pub const STANDARD: Self = Self {
        max_raw_items: 1 << 18,
        max_raw_bytes: 32 << 20,
        max_records: 4096,
        max_withdrawals: 4096,
        max_votes: 8192,
        max_bytes: 4 << 20,
        max_steps: 1 << 22,
    };
}

/// Why a whole evidence set was not read. ⓘ Never *which part* — there is no such answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// More was handed in than this reader will sort, duplicates included. ⚠ **Not a statement about
    /// the argument**: it says the delivery was too large to deduplicate, which is a fact about a
    /// transport rather than about which chain this is.
    TooMuchInput,
    /// More distinct records, withdrawals or votes than the budget allows.
    TooManyItems,
    /// More identifier bytes in the deduplicated set than the budget allows.
    TooLarge,
    /// The walk would cost more steps than the budget allows.
    TooMuchWork,
    /// Two records claim one content address and disagree. ⚠ A cid is a **content** address, so this
    /// is the caller contradicting itself rather than a fork, and picking either one would be picking
    /// by arrival.
    ContradictoryRecord(String),
    /// A **policy**-minted record sits at or below the floor, which is settled and therefore closed.
    ///
    /// ⚠⚠ Policy, and never admission. A minter the parent's `mayMint` names has already signed that
    /// slot away — reaching under a settled floor is that minter contradicting their own signature.
    /// A newcomer signed nothing there, so their record is not a rival to refuse but a join to
    /// relocate: it comes back in [`Canonicalization::rebase`], compacted or not.
    BelowTheFloor(String),
}

/// How many of `n` authorised minters carry a rival. ⚡ **Derived and never a policy field**: under
/// `mayChangePolicy` a number in the policy is one governance raises to `n` to make the tip
/// unmovable. `k > n/2` also means any two quorums intersect, so two conflicting certificates prove a
/// named member signed both — a conflict with a defendant rather than an anonymous fork.
pub fn quorum_of(n: usize) -> usize {
    n / 2 + 1
}

/// One slot: a height and the record its rivals were all built on.
type Slot<'a> = (u64, Option<&'a str>);

/// The evidence, deduplicated and keyed, so that no part of the walk is a scan.
///
/// ⚡⚡ **Every scan inside a loop is a multiplier somebody else controls.** Withdrawals and votes are
/// signed, and a member who can make one can make ten thousand; against `records × withdrawals` that
/// is quadratic work bought at linear cost, which is a denial of service with a valid signature on
/// it. ⇒ each kind is indexed exactly once, in sorted containers, and every question afterwards is a
/// lookup. ⓘ It also removes the duplicates: the same withdrawal heard twice is one withdrawal, and a
/// `BTreeSet` says so without a rule about it.
struct Index<'a> {
    /// Every record by its content address, with duplicates already proven identical.
    by_cid: BTreeMap<&'a str, &'a BranchRecord>,
    /// The records at each slot, keyed by cid so the order is the cid order.
    by_slot: BTreeMap<Slot<'a>, BTreeMap<&'a str, &'a BranchRecord>>,
    /// Who yielded to what, per slot. ⚠⚠ A signer who yields **twice to different records at one
    /// slot** has contradicted themselves: they are recorded as having renounced the slot — which
    /// kills their own records there — and as yielding to *nothing*, because there is no
    /// order-independent way to say which they meant, and picking one would be picking by arrival.
    yields: BTreeMap<Slot<'a>, BTreeMap<&'a str, Option<&'a str>>>,
    /// `(height, parent, signer)` for every signer who disowned that slot.
    renounced: BTreeSet<(u64, Option<&'a str>, &'a str)>,
    /// The distinct voters for each record at each slot.
    votes: BTreeMap<(Slot<'a>, &'a str), BTreeSet<&'a str>>,
    /// Newcomers' records at or below the floor: valid joins on ground that is already settled, so
    /// they are relocated rather than read. ⓘ Sorted, because it goes straight into an answer.
    below: BTreeSet<&'a str>,
}

/// One distinct withdrawal: the slot, who signed it, and what they yielded to.
///
/// ⚠ The **whole** statement is the identity, not `(slot, signer)`. A signer who yields twice to
/// different records has said two things and both count, because *saying two things* is precisely what
/// the contradiction rule below is measuring — collapsing them at the door would make a contradiction
/// indistinguishable from a repeat.
type WithdrawalId<'a> = (u64, Option<&'a str>, &'a str, &'a str);

/// One distinct vote: the slot, the record carried, and who carried it.
type VoteId<'a> = (u64, Option<&'a str>, &'a str, &'a str);

impl<'a> Index<'a> {
    fn build(evidence: &'a ForkEvidence, budget: EvidenceBudget) -> Result<Self, Refusal> {
        // 0 · ⚡⚡ **The transport bound, and it is the only count taken over duplicates.** Nothing
        // below can tell a copy from a fresh claim until it has sorted them, so something has to pay
        // for the sorting — and that something must not be the canonical budget, or delivering one
        // signed record twice would change the verdict on a set nobody added anything to.
        //
        // ⚠ `mayMint` is counted item by item rather than record by record. `BTreeSet::len` is `O(1)`,
        // so this stays a walk of the lists; without it a single record naming a million minters is
        // *one* record by the count and a million comparisons by the clock, and the byte scan just
        // below would already have run over all of them.
        let sets: usize = evidence
            .records
            .iter()
            .map(|r| r.may_mint_next.len())
            .sum::<usize>()
            + evidence.floor.as_ref().map_or(0, |f| f.may_mint_next.len());
        let raw = evidence.records.len()
            + evidence.withdrawals.len()
            + evidence.votes.len()
            + sets
            + usize::from(evidence.floor.is_some());
        if raw > budget.max_raw_items {
            return Err(Refusal::TooMuchInput);
        }
        if raw_bytes(evidence) > budget.max_raw_bytes {
            return Err(Refusal::TooMuchInput);
        }
        // ⚡ The work bound, from the counts and before the work: `n log n` for each index, plus the
        // authority sets that are cloned and compared as the walk climbs, plus the floor's own.
        let n = raw as u64;
        let steps = n
            .saturating_mul(n.max(2).ilog2() as u64 + 1)
            .saturating_add(n);
        if steps > budget.max_steps {
            return Err(Refusal::TooMuchWork);
        }

        // 1 · ⚠⚠ **Contradictions before anything else, and every one of them looked at.** A cid is a
        // content address, so two different records under one is the caller contradicting itself.
        // Returning at the *first* one found would name whichever the list reached first — an
        // arrival-ordered refusal, which is the same fault as an arrival-ordered answer. ⇒ collect,
        // then name the smallest.
        let mut all: BTreeMap<&str, &BranchRecord> = BTreeMap::new();
        let mut contradictory: BTreeSet<&str> = BTreeSet::new();
        for record in &evidence.records {
            if let Some(seen) = all.insert(record.cid.as_str(), record) {
                if seen != record {
                    contradictory.insert(record.cid.as_str());
                }
            }
        }
        if let Some(cid) = contradictory.first() {
            return Err(Refusal::ContradictoryRecord((*cid).to_string()));
        }

        // 2 · The floor divides the distinct records into three, and the third one is why this is a
        // split rather than a refusal.
        let floor = evidence.floor.as_ref().map_or(0, |f| f.height);
        let floor_cid = evidence.floor.as_ref().map(|f| f.cid.as_str());
        let mut by_cid: BTreeMap<&str, &BranchRecord> = BTreeMap::new();
        let mut by_slot: BTreeMap<Slot, BTreeMap<&str, &BranchRecord>> = BTreeMap::new();
        let mut below: BTreeSet<&str> = BTreeSet::new();
        let mut reopening: BTreeSet<&str> = BTreeSet::new();
        for (cid, record) in &all {
            if record.height <= floor {
                // ⓘ The floor restating itself is not a rival to anything.
                if Some(*cid) == floor_cid {
                    continue;
                }
                // ⚡⚡ **This is the whole of finding 1.** Before the split, compaction turned a
                // newcomer's join from *rebase me* into *you are re-opening a settled height* — so
                // whether a valid join was accepted depended on whether this reader had tidied its
                // storage, which is not a fact about the channel at all. A policy minter under the
                // floor **has** signed that slot away; a newcomer never signed anything there.
                match record.authority {
                    MintAuthority::Admission => below.insert(cid),
                    MintAuthority::Policy => reopening.insert(cid),
                };
                continue;
            }
            by_cid.insert(cid, record);
            by_slot
                .entry((record.height, record.parent.as_deref()))
                .or_default()
                .insert(cid, record);
        }
        if let Some(cid) = reopening.first() {
            return Err(Refusal::BelowTheFloor((*cid).to_string()));
        }

        let mut yields: BTreeMap<Slot, BTreeMap<&str, Option<&str>>> = BTreeMap::new();
        let mut renounced = BTreeSet::new();
        let mut distinct_withdrawals: BTreeSet<WithdrawalId> = BTreeSet::new();
        for w in &evidence.withdrawals {
            let slot = (w.height, w.parent.as_deref());
            distinct_withdrawals.insert((w.height, w.parent.as_deref(), &w.by, &w.yields_to));
            renounced.insert((w.height, w.parent.as_deref(), w.by.as_str()));
            yields
                .entry(slot)
                .or_default()
                .entry(w.by.as_str())
                .and_modify(|to| {
                    if *to != Some(w.yields_to.as_str()) {
                        *to = None;
                    }
                })
                .or_insert(Some(w.yields_to.as_str()));
        }

        let mut votes: BTreeMap<(Slot, &str), BTreeSet<&str>> = BTreeMap::new();
        let mut distinct_votes: BTreeSet<VoteId> = BTreeSet::new();
        for v in &evidence.votes {
            distinct_votes.insert((v.height, v.parent.as_deref(), &v.cid, &v.by));
            votes
                .entry(((v.height, v.parent.as_deref()), v.cid.as_str()))
                .or_default()
                .insert(v.by.as_str());
        }

        // 3 · ⚡⚡ **And now the canonical counts, over the set rather than over the delivery.** Every
        // number here is a property of the deduplicated evidence, so two readers given the same
        // evidence — one of them ten times over — refuse or answer identically.
        if all.len() > budget.max_records
            || distinct_withdrawals.len() > budget.max_withdrawals
            || distinct_votes.len() > budget.max_votes
        {
            return Err(Refusal::TooManyItems);
        }
        let bytes = evidence.creator.len()
            + evidence.floor.as_ref().map_or(0, |f| {
                f.cid.len() + f.may_mint_next.iter().map(String::len).sum::<usize>()
            })
            + all
                .values()
                .map(|r| {
                    r.cid.len()
                        + r.minter.len()
                        + r.parent.as_ref().map_or(0, String::len)
                        + r.may_mint_next.iter().map(String::len).sum::<usize>()
                })
                .sum::<usize>()
            + distinct_withdrawals
                .iter()
                .map(|(_, p, by, to)| p.map_or(0, str::len) + by.len() + to.len())
                .sum::<usize>()
            + distinct_votes
                .iter()
                .map(|(_, p, cid, by)| p.map_or(0, str::len) + cid.len() + by.len())
                .sum::<usize>();
        if bytes > budget.max_bytes {
            return Err(Refusal::TooLarge);
        }

        Ok(Self {
            by_cid,
            by_slot,
            yields,
            renounced,
            votes,
            below,
        })
    }
}

/// Every identifier byte handed in, duplicates included. ⓘ `String::len` is `O(1)`, so this is a walk
/// of the lists and not of the text — which is what makes it affordable to run before the size is known
/// to be sane, given that the item count above already bounds how many lengths there are to add up.
fn raw_bytes(evidence: &ForkEvidence) -> usize {
    let mut bytes = evidence.creator.len();
    if let Some(f) = &evidence.floor {
        bytes += f.cid.len() + f.may_mint_next.iter().map(String::len).sum::<usize>();
    }
    for r in &evidence.records {
        bytes += r.cid.len()
            + r.minter.len()
            + r.parent.as_ref().map_or(0, String::len)
            + r.may_mint_next.iter().map(String::len).sum::<usize>();
    }
    for w in &evidence.withdrawals {
        bytes += w.by.len() + w.yields_to.len() + w.parent.as_ref().map_or(0, String::len);
    }
    for v in &evidence.votes {
        bytes += v.by.len() + v.cid.len() + v.parent.as_ref().map_or(0, String::len);
    }
    bytes
}

/// Everything below a settled height, dropped — with the two facts it carried moved into a [`Floor`].
///
/// ⚡⚡ **The bound on evidence is not only a refusal; it is also this.** A channel that argues and
/// resolves, over and over, would otherwise accumulate every finished argument for ever and meet the
/// budget honestly. A settled height can never re-open, so what sits below it cannot change any
/// answer — and dropping it is the one reduction that costs nothing, because it removes *finished*
/// evidence rather than choosing between live evidence.
///
/// ⓘ Returns the evidence unchanged when nothing has settled, and canonicalizing the result gives the
/// same answer above the floor as canonicalizing the whole.
pub fn compact(evidence: &ForkEvidence, canonical: &Canonicalization) -> ForkEvidence {
    let (Some(cid), height) = (canonical.settled_cid.as_ref(), canonical.settled_height) else {
        return evidence.clone();
    };
    let may_mint_next = match evidence.records.iter().find(|r| &r.cid == cid) {
        Some(record) => record.may_mint_next.clone(),
        // The settled record is already below the floor we were given, so its policy is the floor's.
        None => match &evidence.floor {
            Some(floor) if floor.cid == *cid => floor.may_mint_next.clone(),
            _ => return evidence.clone(),
        },
    };

    ForkEvidence {
        creator: evidence.creator.clone(),
        floor: Some(Floor {
            height,
            cid: cid.clone(),
            may_mint_next,
        }),
        records: evidence
            .records
            .iter()
            .filter(|r| r.height > height)
            .cloned()
            .collect(),
        withdrawals: evidence
            .withdrawals
            .iter()
            .filter(|w| w.height > height)
            .cloned()
            .collect(),
        votes: evidence
            .votes
            .iter()
            .filter(|v| v.height > height)
            .cloned()
            .collect(),
    }
}

/// The canonical reading of one channel's evidence.
///
/// ⚡⚡ **`state = f(evidence)`.** No arrival order is an input, nothing here is remembered between
/// calls, and every tie is broken by a signature or by nothing at all. A tie broken by content — the
/// lowest hash, the earliest timestamp — is **grindable** by whoever chooses the content, which is
/// why there is no such rule here and why a contested height simply stays contested.
pub fn canonicalize(
    evidence: &ForkEvidence,
    budget: EvidenceBudget,
) -> Result<Canonicalization, Refusal> {
    let index = Index::build(evidence, budget)?;
    let Index {
        by_cid,
        by_slot,
        yields,
        renounced,
        votes,
        below,
    } = &index;

    // A record is dead if its own minter signed away the slot it sits in. ⓘ Slot, not cid — see
    // [`Withdrawal`]. ⚡ One lookup per record rather than a scan of every withdrawal: a signed
    // withdrawal is cheap to make and `records × withdrawals` would have made it cheap to make
    // **expensive**, which is the shape of every CPU-multiplier bug.
    let mut dead: BTreeSet<&str> = BTreeSet::new();
    for record in &evidence.records {
        if renounced.contains(&(
            record.height,
            record.parent.as_deref(),
            record.minter.as_str(),
        )) {
            dead.insert(record.cid.as_str());
        }
    }

    let mut statuses = BTreeMap::new();
    let mut settled_height = 0;
    let mut settled_cid: Option<String> = None;
    let mut tip: Option<String> = None;
    // ⓘ Below a floor everything is finished, so the walk starts on the settled record rather than at
    // genesis, and the two facts its predecessors carried — where the chain stands and whose policy
    // governs the next height — come from the floor itself.
    let (mut parent, mut height, mut authorised) = match &evidence.floor {
        Some(floor) => (
            Some(floor.cid.as_str()),
            floor.height + 1,
            floor.may_mint_next.clone(),
        ),
        // At height 1 there is no predecessor to read an authority off, and the answer is the founder.
        None => (None, 1, [evidence.creator.clone()].into_iter().collect()),
    };
    // ⚡⚡ **The floor re-states what it replaced, or compaction would not be answer-preserving.** The
    // dropped evidence produced three things about the settled height — its status, the record in the
    // branch list, and a tip to fall back to when everything above is an argument — and a reduction
    // that quietly loses them is a reduction that changes the answer.
    if let Some(floor) = &evidence.floor {
        settled_height = floor.height;
        settled_cid = Some(floor.cid.clone());
        tip = Some(floor.cid.clone());
        statuses.insert(floor.height, HeightStatus::Settled(floor.cid.clone()));
    }
    let mut still_settling = true;
    // Which record each settled height closed on, so a record that lands on one afterwards can be told
    // apart from a record at a height that is merely quiet.
    //
    // ⚠⚠ **The height and not the slot.** Keyed on `(height, parent)`, a newcomer minting on a parent
    // that lost was *not* stale and went to `branches` — and compaction, which cannot remember any
    // parent below the floor, called the same record `rebase`. Two answers for one join, decided by
    // whether this reader had tidied up. Every height at or under `settledHeight` is closed, whatever
    // was hung off it.
    let mut closed: BTreeMap<u64, String> = evidence
        .floor
        .iter()
        .map(|f| (f.height, f.cid.clone()))
        .collect();

    loop {
        // ⚡ The slot's own records, looked up rather than filtered out of the whole set. Already
        // sorted by cid, because the index is keyed on it.
        let live: Vec<&BranchRecord> = by_slot
            .get(&(height, parent))
            .map(|slot| {
                slot.values()
                    .copied()
                    .filter(|r| !dead.contains(r.cid.as_str()))
                    .collect()
            })
            .unwrap_or_default();
        if live.is_empty() {
            break;
        }

        let status = decide(&live, &authorised, parent, height, yields, votes, &dead);
        let chosen = status.chosen().map(str::to_string);
        // ⚠⚠ Settlement is only ever the bottom of the chain: a height above an unsettled one cannot
        // be closed, because the argument below it can still remove the parent this record hangs off.
        if still_settling && matches!(status, HeightStatus::Settled(_)) {
            settled_height = height;
            settled_cid.clone_from(&chosen);
            if let Some(cid) = &chosen {
                closed.insert(height, cid.clone());
            }
        } else {
            still_settling = false;
        }
        statuses.insert(height, status);

        let Some(chosen) = chosen else { break };
        tip = Some(chosen.clone());
        let Some(record) = by_cid.get(chosen.as_str()) else {
            break;
        };
        authorised.clone_from(&record.may_mint_next);
        parent = Some(record.cid.as_str());
        height += 1;
    }

    // ⚡⚡ **What a settled slot leaves standing, and why the two cases are exhaustive.** A record
    // that arrives at a slot already closed was minted either by somebody the parent's policy names
    // — who has therefore signed the slot away, so it is already `dead` above — or by somebody it
    // does not, which can only be an admission. So *every* late rival at a settled height is
    // accounted for by exactly one of these lists, and none of them moves `settledHeight`.
    let stale = |r: &BranchRecord| {
        r.authority == MintAuthority::Admission
            && r.height <= settled_height
            && closed.get(&r.height).map(String::as_str) != Some(r.cid.as_str())
    };

    // ⓘ And the same list is where the joins under the floor come out — evidence this walk never read,
    // because there is nothing left below the floor to read it against, but a join all the same. That
    // is the identity `compact` has to preserve: the same record, the same answer, tidied or not.
    let mut rebase: Vec<String> = evidence
        .records
        .iter()
        .filter(|r| !dead.contains(r.cid.as_str()) && stale(r))
        .map(|r| r.cid.clone())
        .chain(
            below
                .iter()
                .filter(|cid| !dead.contains(**cid))
                .map(|cid| (*cid).to_string()),
        )
        .collect();
    rebase.sort();
    rebase.dedup();

    let mut branches: Vec<String> = evidence
        .records
        .iter()
        .filter(|r| !dead.contains(r.cid.as_str()) && !stale(r) && !below.contains(r.cid.as_str()))
        .map(|r| r.cid.clone())
        .chain(evidence.floor.iter().map(|f| f.cid.clone()))
        .collect();
    branches.sort();
    branches.dedup();
    let mut withdrawn: Vec<String> = dead.iter().map(|c| c.to_string()).collect();
    withdrawn.sort();

    Ok(Canonicalization {
        settled_height,
        settled_cid,
        tip,
        statuses,
        branches,
        withdrawn,
        rebase,
    })
}

/// One height's verdict, given the live records at it and who was authorised to mint there.
fn decide(
    live: &[&BranchRecord],
    authorised: &BTreeSet<String>,
    parent: Option<&str>,
    height: u64,
    yields: &BTreeMap<Slot, BTreeMap<&str, Option<&str>>>,
    all_votes: &BTreeMap<(Slot, &str), BTreeSet<&str>>,
    dead: &BTreeSet<&str>,
) -> HeightStatus {
    let cids: Vec<String> = live.iter().map(|r| r.cid.clone()).collect();
    let slot = (height, parent);
    let yielded = yields.get(&slot);

    // ⚡⚡ **Settlement is the question *can a rival still be minted*, and the answer is a set
    // difference.** A rival must be minted by somebody the parent's policy authorises, so once every
    // authorised minter but one has signed the slot away, no admissible rival can ever exist — and
    // that is final without assuming anything about who is honest or online. ⓘ Which is why it is
    // strictly more than *the losing minter withdrew*: that closes the rivals a reader has **seen**,
    // and this closes the ones nobody has minted yet.
    // ⚠⚠ **A minter holding two live records here has contradicted themselves, and neither can be
    // settled to.** The rule below excuses the candidate's own minter from signing — which is sound
    // only while *the candidate* is the one thing that minter is standing behind. With two of them
    // the excused signature would decide which, and the loop's sort order would answer: a settlement
    // picked by content, which is the one tie-break [`canonicalize`] refuses everywhere else. ⇒ they
    // are disqualified as candidates and the height stays an argument until its minter withdraws the
    // slot, which kills both at once.
    let mut seen: BTreeSet<&str> = BTreeSet::new();
    let mut equivocators: BTreeSet<&str> = BTreeSet::new();
    for record in live {
        if !seen.insert(record.minter.as_str()) {
            equivocators.insert(record.minter.as_str());
        }
    }

    for candidate in live {
        if equivocators.contains(candidate.minter.as_str()) {
            continue;
        }
        // ⚡ The winner's own minter is not asked to sign: they are not a party that could still mint
        // an *admissible rival*, they are the party being agreed with. ⚠⚠ What that leaves standing is
        // the winner's minter equivocating — publishing a second record of their own here — which is
        // the [[I2]] boundary already ruled and the same assumption every *authority over your own
        // record* argument rests on: **non-equivocation is stated with detection, never enforced.**
        let others = authorised
            .iter()
            .filter(|did| **did != candidate.minter)
            .all(|did| {
                yielded.and_then(|slot| slot.get(did.as_str()).copied().flatten())
                    == Some(candidate.cid.as_str())
            });
        if others && !dead.contains(candidate.cid.as_str()) {
            return HeightStatus::Settled(candidate.cid.clone());
        }
    }

    if live.len() == 1 {
        return HeightStatus::Uncontested(cids[0].clone());
    }

    // A quorum carries one rival — unless two of them carry different ones, in which case the height
    // goes back to being an argument. ⚠⚠ Two conflicting certificates never make two answers: they
    // make none.
    let k = quorum_of(authorised.len());
    let mut carried: Vec<&String> = Vec::new();
    if !authorised.is_empty() {
        for cid in &cids {
            let voters = all_votes.get(&(slot, cid.as_str())).map_or(0, |v| {
                v.iter().filter(|by| authorised.contains(**by)).count()
            });
            if voters >= k {
                carried.push(cid);
            }
        }
    }
    match carried.as_slice() {
        [one] => HeightStatus::Carried((*one).clone(), cids),
        _ => HeightStatus::Contested(cids),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn members(dids: &[&str]) -> BTreeSet<String> {
        dids.iter().map(|d| d.to_string()).collect()
    }

    /// Canonicalize under the standard budget — the reading every test below means unless it is
    /// testing the budget itself.
    fn read(evidence: &ForkEvidence) -> Canonicalization {
        canonicalize(evidence, EvidenceBudget::STANDARD).expect("within the standard budget")
    }

    fn record(cid: &str, height: u64, parent: Option<&str>, minter: &str) -> BranchRecord {
        BranchRecord {
            cid: cid.into(),
            height,
            parent: parent.map(str::to_string),
            minter: minter.into(),
            authority: MintAuthority::Policy,
            may_mint_next: members(&["alice", "bob", "carol"]),
        }
    }

    /// Genesis plus two rivals at height 2, which is the shape every test here starts from.
    fn split() -> ForkEvidence {
        ForkEvidence {
            creator: "alice".into(),
            records: vec![
                record("g", 1, None, "alice"),
                record("x", 2, Some("g"), "alice"),
                record("y", 2, Some("g"), "bob"),
            ],
            ..Default::default()
        }
    }

    #[test]
    fn a_contested_height_stays_contested_and_the_tip_is_the_height_below_it() {
        let c = read(&split());
        assert_eq!(
            c.statuses[&2],
            HeightStatus::Contested(vec!["x".into(), "y".into()])
        );
        assert_eq!(c.tip.as_deref(), Some("g"));
        // ⓘ Genesis is settled and it takes no withdrawal to settle it: the only party who could mint
        // one is the founder, and the founder is the winner — *"genesis counts as settled"* falls out
        // of the general rule rather than being an exception written beside it.
        assert_eq!(c.settled_height, 1);
        assert_eq!(c.settled_cid.as_deref(), Some("g"));
        // ⚡ Both rivals are live: a branch is not discarded because another one exists.
        assert_eq!(c.branches, vec!["g", "x", "y"]);
    }

    #[test]
    fn the_same_evidence_in_any_order_is_the_same_answer() {
        // ⚡⚡ [[I13]] itself, and the reason it is asserted over the *canonicalization* rather than
        // over two engines: engine state is arrival-ordered by definition — which device is asking,
        // which positions have been spent — and none of that is what two readers must agree on.
        let forward = split();
        let mut backward = forward.clone();
        backward.records.reverse();
        assert_eq!(read(&forward), read(&backward));

        let mut settled = split();
        settled.withdrawals = vec![
            Withdrawal {
                height: 2,
                parent: Some("g".into()),
                yields_to: "y".into(),
                by: "alice".into(),
            },
            Withdrawal {
                height: 2,
                parent: Some("g".into()),
                yields_to: "y".into(),
                by: "carol".into(),
            },
        ];
        let mut shuffled = settled.clone();
        shuffled.records.reverse();
        shuffled.withdrawals.reverse();
        assert_eq!(read(&settled), read(&shuffled));
        assert_eq!(read(&settled).settled_cid.as_deref(), Some("y"));
    }

    #[test]
    fn a_height_settles_only_when_no_admissible_rival_can_still_be_minted() {
        // ⚠⚠ The rule that makes `settledHeight` monotone without an authority: the losing minter
        // withdrawing closes the rivals a reader has **seen**, and says nothing about the ones nobody
        // has minted yet. Carol has not signed, so Carol can still mint here.
        let mut one = split();
        one.withdrawals = vec![Withdrawal {
            height: 2,
            parent: Some("g".into()),
            yields_to: "y".into(),
            by: "alice".into(),
        }];
        let c = read(&one);
        assert_eq!(c.settled_height, 1, "genesis only");
        assert_eq!(c.statuses[&2], HeightStatus::Uncontested("y".into()));
        assert_eq!(c.tip.as_deref(), Some("y"));
        assert_eq!(c.withdrawn, vec!["x"]);

        // And once the last holdout signs, the height is closed for good.
        let mut both = one.clone();
        both.withdrawals.push(Withdrawal {
            height: 2,
            parent: Some("g".into()),
            yields_to: "y".into(),
            by: "carol".into(),
        });
        let c = read(&both);
        assert_eq!(c.settled_height, 2);
        assert_eq!(c.settled_cid.as_deref(), Some("y"));
        assert_eq!(c.statuses[&2], HeightStatus::Settled("y".into()));
    }

    #[test]
    fn a_late_rival_cannot_reopen_a_settled_height() {
        // ⚡⚡ What *irreversible* has to mean if it is not to be `first-seen` in better clothes: the
        // late record is refused by its own author's signature, not by this reader's history.
        let mut settled = split();
        settled.withdrawals = vec![
            Withdrawal {
                height: 2,
                parent: Some("g".into()),
                yields_to: "y".into(),
                by: "alice".into(),
            },
            Withdrawal {
                height: 2,
                parent: Some("g".into()),
                yields_to: "y".into(),
                by: "carol".into(),
            },
        ];
        let before = read(&settled);

        let mut late = settled.clone();
        late.records.push(record("z", 2, Some("g"), "carol"));
        let after = read(&late);
        assert_eq!(after.settled_height, before.settled_height);
        assert_eq!(after.settled_cid, before.settled_cid);
        assert_eq!(after.statuses[&2], HeightStatus::Settled("y".into()));
        assert!(after.withdrawn.contains(&"z".to_string()));
    }

    #[test]
    fn a_quorum_moves_the_tip_and_settles_nothing() {
        let mut carried = split();
        carried.votes = vec![
            Vote {
                height: 2,
                parent: Some("g".into()),
                cid: "x".into(),
                by: "alice".into(),
            },
            Vote {
                height: 2,
                parent: Some("g".into()),
                cid: "x".into(),
                by: "carol".into(),
            },
        ];
        let c = read(&carried);
        assert_eq!(
            c.statuses[&2],
            HeightStatus::Carried("x".into(), vec!["x".into(), "y".into()])
        );
        assert_eq!(c.tip.as_deref(), Some("x"));
        assert_eq!(c.settled_height, 1, "a quorum never settles: genesis only");
    }

    #[test]
    fn two_conflicting_certificates_make_no_answer_and_never_two() {
        // ⛔ The owner's `n = 3` counterexample, as a test: `{alice, carol}` carry `x` and
        // `{carol, bob}` carry `y`. Both are quorums, carol is provably in both — and the height goes
        // back to being an argument rather than producing two irreversible answers.
        let mut both = split();
        both.votes = vec![
            Vote {
                height: 2,
                parent: Some("g".into()),
                cid: "x".into(),
                by: "alice".into(),
            },
            Vote {
                height: 2,
                parent: Some("g".into()),
                cid: "x".into(),
                by: "carol".into(),
            },
            Vote {
                height: 2,
                parent: Some("g".into()),
                cid: "y".into(),
                by: "carol".into(),
            },
            Vote {
                height: 2,
                parent: Some("g".into()),
                cid: "y".into(),
                by: "bob".into(),
            },
        ];
        let c = read(&both);
        assert_eq!(
            c.statuses[&2],
            HeightStatus::Contested(vec!["x".into(), "y".into()])
        );
        assert_eq!(c.tip.as_deref(), Some("g"));
    }

    #[test]
    fn a_vote_from_outside_the_authorised_set_counts_for_nothing() {
        let mut outsider = split();
        outsider.votes = vec![
            Vote {
                height: 2,
                parent: Some("g".into()),
                cid: "x".into(),
                by: "mallory".into(),
            },
            Vote {
                height: 2,
                parent: Some("g".into()),
                cid: "x".into(),
                by: "trent".into(),
            },
        ];
        assert_eq!(
            read(&outsider).statuses[&2],
            HeightStatus::Contested(vec!["x".into(), "y".into()])
        );
    }

    #[test]
    fn a_withdrawal_may_not_yield_to_a_withdrawn_record() {
        // ⚠ Otherwise two minters yield to each other and the channel dies of politeness.
        let mut circular = split();
        circular.withdrawals = vec![
            Withdrawal {
                height: 2,
                parent: Some("g".into()),
                yields_to: "y".into(),
                by: "alice".into(),
            },
            Withdrawal {
                height: 2,
                parent: Some("g".into()),
                yields_to: "x".into(),
                by: "bob".into(),
            },
            Withdrawal {
                height: 2,
                parent: Some("g".into()),
                yields_to: "x".into(),
                by: "carol".into(),
            },
        ];
        let c = read(&circular);
        assert_eq!(c.settled_height, 1, "nothing above genesis");
        assert_eq!(c.tip.as_deref(), Some("g"));
        assert!(c.branches.iter().all(|b| b == "g"), "both rivals are dead");
    }

    #[test]
    fn the_chain_above_an_argument_is_not_read_at_all() {
        // ⚡ A record built on a contested parent is not wrong; it is unreachable until the argument
        // below it is over, because the parent it hangs off may not survive.
        let mut deeper = split();
        deeper.records.push(record("x2", 3, Some("x"), "alice"));
        let c = read(&deeper);
        assert_eq!(c.tip.as_deref(), Some("g"));
        assert!(!c.statuses.contains_key(&3));
        assert!(c.branches.contains(&"x2".to_string()));
    }

    #[test]
    fn an_uncontested_chain_walks_to_its_end() {
        let straight = ForkEvidence {
            creator: "alice".into(),
            records: vec![
                record("g", 1, None, "alice"),
                record("b", 2, Some("g"), "bob"),
                record("c", 3, Some("b"), "carol"),
            ],
            ..Default::default()
        };
        let c = read(&straight);
        assert_eq!(c.tip.as_deref(), Some("c"));
        // ⚠⚠ **Not forking is not settling.** Heights 2 and 3 have one record each and are still open:
        // any authorised minter can put a rival at either of them tomorrow, and the tip would retreat.
        // Only the founder's exclusive right over genesis closes a height for free.
        assert_eq!(c.settled_height, 1);
        assert_eq!(c.statuses[&2], HeightStatus::Uncontested("b".into()));
        assert_eq!(c.statuses.len(), 3);
    }

    /// A newcomer's record: minted by a DID the parent's policy does not name, on an admission proof.
    fn admitted(cid: &str, height: u64, parent: Option<&str>, minter: &str) -> BranchRecord {
        BranchRecord {
            authority: MintAuthority::Admission,
            ..record(cid, height, parent, minter)
        }
    }

    /// The height-2 settlement every admission test below stands on: alice and carol have both
    /// yielded to `y`, so nobody the policy names can mint there again.
    fn settled_at_two() -> ForkEvidence {
        let mut e = split();
        e.withdrawals = vec![
            Withdrawal {
                height: 2,
                parent: Some("g".into()),
                yields_to: "y".into(),
                by: "alice".into(),
            },
            Withdrawal {
                height: 2,
                parent: Some("g".into()),
                yields_to: "y".into(),
                by: "carol".into(),
            },
        ];
        e
    }

    #[test]
    fn a_late_admission_rival_does_not_reopen_a_settled_height_and_is_rebased() {
        // ⚠⚠ **The hole in the first form of the settlement rule.** *Every authorised minter but the
        // winner's yielded* closes the set the parent's `mayMint` names — and a newcomer is by
        // definition **outside** that set, so an open/gated/invited join minting the same height is
        // admissible by a rule the withdrawals never spoke about. Left alone it makes
        // `settledHeight` retreat, which is the one thing it may never do.
        let settled = settled_at_two();
        let before = read(&settled);
        assert_eq!(before.settled_height, 2);

        let mut late = settled.clone();
        late.records.push(admitted("n", 2, Some("g"), "newcomer"));
        let after = read(&late);

        assert_eq!(after.settled_height, 2, "the height does not reopen");
        assert_eq!(after.settled_cid.as_deref(), Some("y"));
        assert_eq!(after.statuses[&2], HeightStatus::Settled("y".into()));
        // ⇒ And it is neither live nor dead: nothing about the join was wrong, so the answer is
        // *mint it again on the canonical tip*, which is what makes admission portable rather than
        // a claim on one slot.
        assert_eq!(after.rebase, vec!["n"]);
        assert!(!after.branches.contains(&"n".to_string()));
        assert!(!after.withdrawn.contains(&"n".to_string()));
        assert_eq!(after.branches, before.branches);
    }

    #[test]
    fn every_admission_gate_rebases_the_same_way_because_the_gate_is_not_an_input() {
        // ⚡⚡ Open, gated and invited are three answers to *may this DID join*, and that question was
        // already settled by the engine before this module is called. What arrives here is one fact —
        // **this minter's authority is portable** — so a rule that read the gate kind would be a rule
        // that could answer differently for two joins that are the same shape.
        let mut three = settled_at_two();
        three
            .records
            .push(admitted("n-open", 2, Some("g"), "did:open"));
        three
            .records
            .push(admitted("n-gated", 2, Some("g"), "did:gated"));
        three
            .records
            .push(admitted("n-invite", 2, Some("g"), "did:invited"));

        let forward = read(&three);
        assert_eq!(forward.rebase, vec!["n-gated", "n-invite", "n-open"]);
        assert_eq!(forward.settled_cid.as_deref(), Some("y"));

        // And [[I13]] over the mixed set: the same evidence in any order is the same answer.
        let mut backward = three.clone();
        backward.records.reverse();
        backward.withdrawals.reverse();
        assert_eq!(read(&backward), forward);
    }

    #[test]
    fn an_admission_at_a_height_that_is_still_open_is_a_rival_like_any_other() {
        // ⚠ The other half of the same rule, and it is not symmetry for its own sake: below a
        // settlement there is no canonical record to rebase **onto**, so refusing the newcomer's
        // record there would be discarding evidence rather than relocating it.
        let mut open = split();
        open.records.push(admitted("n", 2, Some("g"), "newcomer"));
        let c = read(&open);
        assert_eq!(
            c.statuses[&2],
            HeightStatus::Contested(vec!["n".into(), "x".into(), "y".into()])
        );
        assert!(c.rebase.is_empty());
        assert!(c.branches.contains(&"n".to_string()));
    }

    #[test]
    fn a_minter_with_two_live_records_at_one_slot_is_never_settled_to() {
        // ⚠⚠ **The cid choice that was silent.** With bob holding two rivals at one slot and everyone
        // else yielding to *bob*, the loop below used to hand back whichever of his the sort reached
        // first — a settlement decided by content, which is [[I13]]'s one forbidden tie-break wearing
        // the word `settled`. ⇒ an equivocator is not a candidate, and the yield names a cid its own
        // minter has contradicted, so there is nothing to be final about.
        let mut double = ForkEvidence {
            creator: "alice".into(),
            records: vec![
                record("g", 1, None, "alice"),
                record("b1", 2, Some("g"), "bob"),
                record("b2", 2, Some("g"), "bob"),
            ],
            ..Default::default()
        };
        double.withdrawals = vec![
            Withdrawal {
                height: 2,
                parent: Some("g".into()),
                yields_to: "b1".into(),
                by: "alice".into(),
            },
            Withdrawal {
                height: 2,
                parent: Some("g".into()),
                yields_to: "b1".into(),
                by: "carol".into(),
            },
        ];
        let c = read(&double);
        assert_eq!(c.settled_height, 1, "genesis only");
        assert_eq!(
            c.statuses[&2],
            HeightStatus::Contested(vec!["b1".into(), "b2".into()])
        );
        assert_eq!(c.tip.as_deref(), Some("g"));

        // ⇒ And the way out is the one that already exists: bob withdraws the **slot**, which kills
        // both of his at once, and the height is his no longer.
        let mut resolved = double.clone();
        resolved.records.push(record("a2", 2, Some("g"), "alice"));
        resolved.withdrawals = vec![
            Withdrawal {
                height: 2,
                parent: Some("g".into()),
                yields_to: "a2".into(),
                by: "bob".into(),
            },
            Withdrawal {
                height: 2,
                parent: Some("g".into()),
                yields_to: "a2".into(),
                by: "carol".into(),
            },
        ];
        let c = read(&resolved);
        assert_eq!(c.settled_cid.as_deref(), Some("a2"));
        assert_eq!(c.withdrawn, vec!["b1", "b2"]);
    }

    // --- the whole-set bound, and the shape it must never take -----------------------------------

    #[test]
    fn a_set_over_the_budget_is_refused_whole_and_never_read_in_part() {
        // ⚡⚡ **The one property that matters, and it is not the number.** A cap that kept the first
        // `N` would answer *whichever `N` arrived first*, which is [[D62.2]]: the module built to
        // delete `first-seen` would have re-introduced it as a memory policy. ⇒ the refusal is a
        // **function of the set**, so the same evidence in any order refuses identically and no
        // reader ever holds a canonicalization of a *part* of it.
        let mut huge = split();
        for i in 0..40u32 {
            huge.records
                .push(record(&format!("r{i}"), 3, Some("x"), "alice"));
        }
        let tight = EvidenceBudget {
            max_records: 8,
            ..EvidenceBudget::STANDARD
        };
        assert_eq!(canonicalize(&huge, tight), Err(Refusal::TooManyItems));

        let mut shuffled = huge.clone();
        shuffled.records.reverse();
        assert_eq!(
            canonicalize(&shuffled, tight),
            canonicalize(&huge, tight),
            "the refusal is as order-independent as an answer"
        );
        // ⇒ And it is the *budget* that refused, not the evidence: the same set under the standard
        // budget is an ordinary reading.
        assert_eq!(read(&huge).settled_height, 1);
    }

    #[test]
    fn each_kind_of_excess_is_refused_before_anything_is_built() {
        let big = |n: usize| {
            let mut e = split();
            e.withdrawals = (0..n)
                .map(|i| Withdrawal {
                    height: 2,
                    parent: Some("g".into()),
                    yields_to: "y".into(),
                    by: format!("did:spam{i}"),
                })
                .collect();
            e
        };
        let tight = EvidenceBudget {
            max_withdrawals: 4,
            ..EvidenceBudget::STANDARD
        };
        assert_eq!(canonicalize(&big(64), tight), Err(Refusal::TooManyItems));
        assert_eq!(
            canonicalize(
                &big(2),
                EvidenceBudget {
                    max_bytes: 16,
                    ..EvidenceBudget::STANDARD
                }
            ),
            Err(Refusal::TooLarge)
        );
        assert_eq!(
            canonicalize(
                &big(2),
                EvidenceBudget {
                    max_steps: 1,
                    ..EvidenceBudget::STANDARD
                }
            ),
            Err(Refusal::TooMuchWork)
        );
    }

    #[test]
    fn signed_spam_is_not_a_cpu_multiplier() {
        // ⚠⚠ **A signature is cheap to make, so anything quadratic in signatures is a denial of
        // service somebody can buy at linear cost.** Ten thousand withdrawals against a handful of
        // records used to be ten thousand comparisons *per record, per candidate, per height*.
        // ⇒ every question is a lookup now, and this test exists to fail loudly if a scan comes back:
        // it is well inside a budget that a quadratic walk would blow through.
        let mut spam = split();
        spam.withdrawals = (0..4000)
            .map(|i| Withdrawal {
                height: 2,
                parent: Some("g".into()),
                yields_to: "y".into(),
                by: format!("did:spam{i}"),
            })
            .collect();
        spam.votes = (0..4000)
            .map(|i| Vote {
                height: 2,
                parent: Some("g".into()),
                cid: "x".into(),
                by: format!("did:spam{i}"),
            })
            .collect();
        // ⓘ And none of it counts for anything: not one of those DIDs is in the authorised set.
        let c = read(&spam);
        assert_eq!(
            c.statuses[&2],
            HeightStatus::Contested(vec!["x".into(), "y".into()])
        );
        assert_eq!(c.settled_height, 1);
    }

    #[test]
    fn the_same_evidence_twice_is_the_same_evidence() {
        // ⓘ Duplicates are removed by the index rather than by a rule about them: a record is its
        // content address, a withdrawal is its signer at a slot, a vote is its voter.
        let one = split();
        let mut twice = one.clone();
        twice.records.extend(one.records.clone());
        twice.votes = vec![
            Vote {
                height: 2,
                parent: Some("g".into()),
                cid: "x".into(),
                by: "alice".into(),
            };
            8
        ];
        let c = read(&twice);
        assert_eq!(read(&one).branches, c.branches);
        // ⚡ Eight copies of one vote are one vote, so `k = 2` is not met and nothing is carried.
        assert_eq!(
            c.statuses[&2],
            HeightStatus::Contested(vec!["x".into(), "y".into()])
        );
    }

    #[test]
    fn one_address_with_two_contents_is_refused_rather_than_chosen_between() {
        // ⚠ A cid is a **content** address, so this is the caller contradicting itself and not a
        // fork. Taking either would be taking by arrival.
        let mut forged = split();
        let mut impostor = record("x", 2, Some("g"), "mallory");
        impostor.may_mint_next = members(&["mallory"]);
        forged.records.push(impostor);
        assert_eq!(
            canonicalize(&forged, EvidenceBudget::STANDARD),
            Err(Refusal::ContradictoryRecord("x".into()))
        );
    }

    #[test]
    fn a_signer_who_yields_twice_to_different_records_yields_to_neither() {
        // ⚠⚠ A withdrawal is irrevocable, so a second one naming a different target is a
        // contradiction, and there is no order-independent way to say which was meant. ⇒ they still
        // **renounce the slot** — their own records there die — and they count towards **no**
        // settlement, which is the conservative half in both directions.
        let mut fickle = split();
        fickle.withdrawals = vec![
            Withdrawal {
                height: 2,
                parent: Some("g".into()),
                yields_to: "y".into(),
                by: "alice".into(),
            },
            Withdrawal {
                height: 2,
                parent: Some("g".into()),
                yields_to: "x".into(),
                by: "alice".into(),
            },
            Withdrawal {
                height: 2,
                parent: Some("g".into()),
                yields_to: "y".into(),
                by: "carol".into(),
            },
        ];
        let c = read(&fickle);
        assert_eq!(
            c.withdrawn,
            vec!["x"],
            "alice's own record at the slot dies"
        );
        assert_eq!(
            c.settled_height, 1,
            "and her contradictory yield settles nothing"
        );
        assert_eq!(c.statuses[&2], HeightStatus::Uncontested("y".into()));

        // ⇒ Order-independent, which is the whole reason for the conservative choice.
        let mut backward = fickle.clone();
        backward.withdrawals.reverse();
        assert_eq!(read(&backward), c);
    }

    // --- compaction ------------------------------------------------------------------------------

    #[test]
    fn compacting_below_a_settlement_keeps_the_answer_above_it() {
        // ⚡⚡ A bound that only ever refuses would eventually refuse an honest channel that has argued
        // and resolved many times. Compaction is the other half, and it is sound for one reason: what
        // it drops is **finished**, so it cannot change an answer.
        let mut deep = settled_at_two();
        deep.records.push(record("t", 3, Some("y"), "carol"));
        let before = read(&deep);
        assert_eq!(before.settled_height, 2);
        assert_eq!(before.tip.as_deref(), Some("t"));

        let small = compact(&deep, &before);
        assert_eq!(small.records.len(), 1, "only the height above the floor");
        assert!(small.withdrawals.is_empty());
        assert_eq!(small.floor.as_ref().map(|f| f.height), Some(2));

        let after = read(&small);
        assert_eq!(after.settled_height, 2, "the floor is still settled");
        assert_eq!(after.settled_cid.as_deref(), Some("y"));
        assert_eq!(after.tip.as_deref(), Some("t"));
        assert_eq!(after.statuses[&3], before.statuses[&3]);

        // ⓘ Compacting twice is compacting once: there is nothing left below the floor to drop.
        assert_eq!(compact(&small, &after).records.len(), 1);
    }

    #[test]
    fn a_record_below_the_floor_is_refused_and_not_quietly_ignored() {
        // ⚠ Below a settled floor nothing can be argued. A caller sending one is asking this function
        // to re-open what it was told is closed, and *ignored* and *refused* must not look alike.
        let settled = settled_at_two();
        let small = compact(&settled, &read(&settled));
        let mut reopened = small.clone();
        reopened.records.push(record("z", 2, Some("g"), "carol"));
        assert_eq!(
            canonicalize(&reopened, EvidenceBudget::STANDARD),
            Err(Refusal::BelowTheFloor("z".into()))
        );
    }

    #[test]
    fn compaction_never_turns_a_portable_join_into_a_refusal() {
        // ⚡⚡ **The identity that makes [[D62.1]] and [[D62.2]] compatible.** Compaction is a fact
        // about this reader's storage; admission is portable because of what a newcomer is. If
        // tidying up changed a join from *rebase me onto the tip* into *you are re-opening a settled
        // height*, then whether a valid join was accepted would depend on when its reader last
        // compacted — which is `first-seen` wearing yet another hat.
        let settled = settled_at_two();
        let mut joined = settled.clone();
        joined.records.push(admitted("n", 2, Some("g"), "newcomer"));
        assert_eq!(read(&joined).rebase, vec!["n"]);

        let small = compact(&settled, &read(&settled));
        assert_eq!(small.floor.as_ref().map(|f| f.height), Some(2));

        // ⇒ The same join, arriving at the exact floor after the compaction: the same answer.
        let mut at_floor = small.clone();
        at_floor
            .records
            .push(admitted("n", 2, Some("g"), "newcomer"));
        let after = read(&at_floor);
        assert_eq!(after.rebase, vec!["n"]);
        assert_eq!(after.settled_height, 2, "and it does not reopen anything");
        assert!(!after.branches.contains(&"n".to_string()));

        // ⇒ And at a settled height older than the floor, where there is not even a record left to
        // compare it against.
        let mut older = small.clone();
        older.records.push(admitted("n0", 1, None, "newcomer"));
        assert_eq!(read(&older).rebase, vec!["n0"]);

        // ⛔ A **policy** rival under the floor is refused exactly as before: its minter is somebody
        // the parent's own `mayMint` names, so reaching under a settled height is that minter
        // contradicting a signature they already gave.
        let mut policy = small.clone();
        policy.records.push(record("z", 2, Some("g"), "carol"));
        assert_eq!(
            canonicalize(&policy, EvidenceBudget::STANDARD),
            Err(Refusal::BelowTheFloor("z".into()))
        );
    }

    #[test]
    fn a_join_on_a_parent_that_lost_is_rebased_like_any_other() {
        // ⚠⚠ **The case that made compaction disagree with itself.** Keyed on `(height, parent)`, a
        // newcomer minting at a settled height but hanging off a *losing* record was not stale and
        // went to `branches` — while the compacted reading, which has no parent below the floor to
        // compare, called it `rebase`. ⇒ every height at or under `settledHeight` is closed, whatever
        // was hung off it.
        let mut wrong_parent = settled_at_two();
        wrong_parent
            .records
            .push(admitted("n", 2, Some("x"), "newcomer"));
        let c = read(&wrong_parent);
        assert_eq!(c.settled_height, 2);
        assert_eq!(c.rebase, vec!["n"]);
        assert!(!c.branches.contains(&"n".to_string()));
    }

    #[test]
    fn the_canonical_budget_counts_the_set_and_never_the_copies() {
        // ⚠⚠ **Finding 2.** Counted over the delivery, a bound anybody who can send one signed record
        // twice could steer: hand the same settled evidence in a hundred times and a reader that was
        // going to answer refuses instead — a verdict changed by somebody who added nothing.
        let one = settled_at_two();
        let mut hundredfold = one.clone();
        for _ in 0..100 {
            hundredfold.records.extend(one.records.clone());
            hundredfold.withdrawals.extend(one.withdrawals.clone());
            hundredfold.votes.extend(one.votes.clone());
        }
        let tight = EvidenceBudget {
            max_records: 3,
            max_withdrawals: 2,
            ..EvidenceBudget::STANDARD
        };
        assert_eq!(canonicalize(&hundredfold, tight), canonicalize(&one, tight));
        assert_eq!(
            canonicalize(&hundredfold, tight)
                .expect("the set fits")
                .rebase,
            Vec::<String>::new()
        );
        // ⓘ And one genuinely new record is one over: the bound still bounds.
        let mut extra = one.clone();
        extra.records.push(record("z", 3, Some("y"), "carol"));
        assert_eq!(canonicalize(&extra, tight), Err(Refusal::TooManyItems));
    }

    #[test]
    fn what_bounds_the_delivery_is_a_transport_refusal_and_says_so() {
        // ⚡ Deduplicating costs what the delivery is, so *something* has to bound the delivery — but
        // it is not a statement about the argument, and it does not share a name with one.
        let one = split();
        let mut flood = one.clone();
        for _ in 0..64 {
            flood.records.extend(one.records.clone());
        }
        assert_eq!(
            canonicalize(
                &flood,
                EvidenceBudget {
                    max_raw_items: 32,
                    ..EvidenceBudget::STANDARD
                }
            ),
            Err(Refusal::TooMuchInput)
        );
        assert_eq!(
            canonicalize(
                &flood,
                EvidenceBudget {
                    max_raw_bytes: 64,
                    ..EvidenceBudget::STANDARD
                }
            ),
            Err(Refusal::TooMuchInput)
        );
        // ⇒ And under the standard budget the flood is simply the evidence it duplicates.
        assert_eq!(read(&flood), read(&one));
    }

    #[test]
    fn a_record_naming_a_crowd_is_counted_as_a_crowd() {
        // ⚠⚠ **`mayMint` is a set whose size the record's own author chooses.** Counted as *one
        // record*, a single record naming a hundred thousand DIDs is one item by the budget and a
        // hundred thousand comparisons by the clock — and the byte scan would already have walked all
        // of them before any bound was consulted. ⇒ the authorised sets are items, and so is the
        // floor's.
        let mut fat = split();
        fat.records[0].may_mint_next = (0..4096).map(|i| format!("did:plc:m{i}")).collect();
        assert_eq!(
            canonicalize(
                &fat,
                EvidenceBudget {
                    max_raw_items: 64,
                    ..EvidenceBudget::STANDARD
                }
            ),
            Err(Refusal::TooMuchInput)
        );
        let heavy_floor = ForkEvidence {
            floor: Some(Floor {
                height: 1,
                cid: "g".into(),
                may_mint_next: (0..4096).map(|i| format!("did:plc:m{i}")).collect(),
            }),
            ..split()
        };
        assert_eq!(
            canonicalize(
                &heavy_floor,
                EvidenceBudget {
                    max_raw_items: 64,
                    ..EvidenceBudget::STANDARD
                }
            ),
            Err(Refusal::TooMuchInput)
        );
    }

    #[test]
    fn nothing_settled_means_nothing_to_compact() {
        let open = split();
        let same = compact(&open, &read(&open));
        // ⓘ Genesis is settled, so the floor moves to it and only height 2 is kept — which is the
        // rule working rather than an exception: *not forking is not settling*, but founding is.
        assert_eq!(same.floor.as_ref().map(|f| f.height), Some(1));
        assert_eq!(read(&same), read(&open));
    }

    #[test]
    fn the_quorum_is_derived_and_is_a_majority() {
        assert_eq!(quorum_of(1), 1);
        assert_eq!(quorum_of(2), 2);
        assert_eq!(quorum_of(3), 2);
        assert_eq!(quorum_of(4), 3);
        // ⚡ `k > n/2` is what makes two quorums intersect, so a conflict always names a member who
        // signed both.
        for n in 1..64 {
            assert!(2 * quorum_of(n) > n);
        }
    }
}
