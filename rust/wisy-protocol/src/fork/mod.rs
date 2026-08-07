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
//! ## Protocol 5 v1: there is no irreversible answer here
//!
//! ⚡⚡ **The tip is computed from the whole evidence, every time, and it is allowed to move.** An
//! earlier draft had a settled height — a claim that no admissible rival could ever appear at a slot
//! again — and compacted the evidence below it away. Both were removed by the owner's Protocol 5 v1
//! ruling, and the counterexample that forced it is worth keeping in one sentence: *settlement excused
//! the winner's own minter from signing*, so a minter who published a second record afterwards, or a
//! yielder who signed two different targets to two different readers, left two readers permanently on
//! two different chains — and compaction had already dropped the statements that would have shown
//! either of them the contradiction.
//!
//! ⇒ what replaces it is not weaker, it is honest: **the same full evidence gives every reader one
//! answer**, and a reader holding less of it converges the moment the rest arrives. A tip that retreats
//! costs nothing, *because epoch keys are cumulative* — a member at height 5 still holds 4, so dropping
//! to 4 loses no reader, including the readers who took the other rival at 5. What stalls while a
//! height is an argument is **membership**, and nothing else.
//!
//! ## What the evidence is
//!
//! - **Records** — every accepted epoch, keyed by its **branch id**, naming the branch id of the
//!   record it was built on. ⚠ Never by `epochId`: that is a string its minter chooses, so two rivals
//!   can share one. ⚠⚠ And never by a *storage address* either, which is the same fault one layer out:
//!   an address is chosen by whoever serves the bytes, so one signed record offered twice arrived here
//!   as two rivals nobody minted. A branch id is a hash of what the minter signed (D64).
//! - **Withdrawals** — a signed statement by a minter that they disown whatever they minted at one
//!   slot. **Irrevocable**, and **targetless** since D63: what a withdrawal does is kill its signer's
//!   own records at that slot, so the record it once named was a preference this module never read.
//! - **Votes** — a signed statement by a member of the parent's authorised set that one rival is the
//!   one to carry. ⓘ `k` of them move the tip. ⓘ Still targetful, because *which one* is the entire
//!   content of a vote.
//!
//! Both kinds are stored [normalized][statements]: one bounded row per `(slot, signer, kind)`, so how
//! much a channel has to remember is not a quantity a signer chooses.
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
//! 2. **Normalization, in place of the compaction that was removed.** What kept an honest channel
//!    under the budget used to be dropping finished argument; with nothing ever finished, the bound is
//!    kept by the *shape* of what is stored — a signer's thousandth statement about a slot is the same
//!    row as their first.
//! 3. **Every question is a lookup, never a scan.** Signatures are cheap to make, so anything
//!    quadratic in signed items is a denial of service bought at linear cost.
//!
//! ⚠⚠ **And when a bound is met, the channel is not broken — it needs a new beginning.**
//! [`Refusal::ReinitializationRequired`] is every canonical limit: records, normalized withdrawals,
//! normalized votes, identifier bytes, walking work. It says *this argument has grown past what a
//! reader will carry*, and the answer is a **cryptographic continuation** of the same channel — same
//! place, new chain, old history still readable. ⓘ Not built this round; the mechanism is in the plan.
//! [`Refusal::TooMuchInput`] is deliberately **not** in that class: it says the delivery repeated
//! itself, and the answer is to deliver it once.
//!
//! ⓘ What may be refused *in part* is derived state — a chain, a retained message key — because
//! refusing one says *this device cannot open this message now*, and no other reader's answer depends
//! on it. That budget lives with the chains, not here.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

mod statements;

pub use statements::{Renunciation, Renunciations, Say, SlotKey, Statement, Statements};

/// What entitled a record's minter to mint at the slot it sits in.
///
/// ⚡⚡ **The two are not two kinds of permission, they are permission over two different things.**
/// A policy minter is named by the record below, so their right is a claim on *that slot* and dies
/// with it. A newcomer's right came from a gate — open, gated or invited, and which of the three is
/// deliberately not carried here — so it is a claim on **the channel**, and a claim on the channel
/// can be made again somewhere else. That is what makes a join **portable** and is the whole of
/// [`Canonicalization::rebase`].
/// ⚠⚠ **No `Default`, on purpose.** A default would make `Policy` the value a caller gets by saying
/// nothing — and `Policy` is the *stronger* claim. A binding that forgot the field, or a caller that
/// filled a struct with `..Default::default()`, would be asserting policy authority it never
/// established. ⇒ every construction states it, and the engine states it from a **verified transition
/// or a verified admission verdict** and from nowhere else.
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
    /// The record's branch id — ⚡ **now a value nobody but the minter has a say in.** It was the
    /// storage address until D64, which read as the same sentence and was not: an address is chosen
    /// by whoever serves the bytes, while this is chosen — as far as anyone can choose a hash — only
    /// by whoever signed them. See [`wisy_protocol::wire::branch_id`] for the exact claim.
    pub branch_id: String,
    /// Its height in the chain.
    pub height: u64,
    /// The branch id of the record it was built on. `None` at genesis and nowhere else.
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

/// A minter disowning whatever they minted at one slot.
///
/// ⚠⚠ **It disowns a *slot*, not a record.** A minter who published two rivals at one height would
/// otherwise withdraw one and keep the other.
///
/// ⚡⚡ **And it names nothing else (D63).** It carried the record its signer yielded to for as long as
/// settlement existed to read that name; with settlement gone, `For(x)` and `Equivocated` killed
/// exactly the same records, so the target was a preference the protocol ignores riding inside a
/// signature — which every later implementer would have read as a rule.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Withdrawal {
    /// The height being signed away.
    pub height: u64,
    /// The parent whose successors are being signed away — a minter yields at one fork point, not in
    /// general.
    pub parent: Option<String>,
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
    pub branch_id: String,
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
    /// Every accepted record, in any order.
    pub records: Vec<BranchRecord>,
    /// Which minters have disowned which slot. ⓘ A set since D63: a renunciation has no target, so
    /// there is nothing for two of them to disagree about.
    pub withdrawals: Renunciations,
    /// What every member has said about which rival to carry.
    pub votes: Statements,
}

/// What one height's argument has come to.
///
/// ⚠⚠ **None of these is final**, and that is the Protocol 5 v1 ruling in the type. A height with one
/// record is not closed — any authorised minter can put a rival at it tomorrow, and the reading simply
/// changes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HeightStatus {
    /// One live record, and nothing says another cannot arrive.
    Uncontested(String),
    /// Two or more live records and no quorum that picks between them.
    Contested(Vec<String>),
    /// Two or more live records, and `k` of the authorised set carried one. ⚡ The tip moves; a
    /// conflicting certificate returns this height to [`HeightStatus::Contested`].
    Carried(String, Vec<String>),
}

impl HeightStatus {
    /// The record this status would have the reader build on, if it names one.
    pub fn chosen(&self) -> Option<&str> {
        match self {
            Self::Uncontested(branch_id) | Self::Carried(branch_id, _) => Some(branch_id),
            Self::Contested(_) => None,
        }
    }
}

/// One valid join that is not on the chain this reader is working on, and the record to make it again
/// against.
///
/// ⚡⚡ **Advice, and only advice.** Nothing is refused and nothing is re-minted: the record stays in
/// evidence, its root stays held, and its messages stay readable. What this says is *if you want this
/// join to be on the canonical chain, mint it again here* — a decision somebody takes, which is why it
/// is a rebase and never a union.
///
/// ⚠⚠ **Revisable, and recomputed whenever the tip moves.** If the argument below resolves the other
/// way and the record comes back onto the canonical path, the entry simply disappears; if the tip
/// moves again, `onto` changes with it. ⓘ A rebase is deliberately **not** emitted while the tip has
/// merely retreated to this record's own parent — re-minting on the parent it already names would only
/// produce another rival at the height being argued about.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Rebase {
    /// The admission-minted record that is off the canonical path.
    pub branch_id: String,
    /// The record to mint the same join again on: this reader's tip.
    pub onto: String,
}

/// The whole answer, and the only thing two engines with one evidence set must agree on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Canonicalization {
    /// Where this reader works: the highest record reached without an unresolved argument.
    pub tip: Option<String>,
    /// The path the walk stood on, genesis-first: the tip and every record under it. ⓘ What makes
    /// *this record is on the canonical chain* a lookup for a caller rather than a second walk.
    pub path: Vec<String>,
    /// Every height from the first upwards, and what it has come to.
    pub statuses: BTreeMap<u64, HeightStatus>,
    /// Every live record, sorted — the branch ordering [`I13`] names.
    pub branches: Vec<String>,
    /// Every record a withdrawal killed, sorted. ⓘ Kept because *dead* and *never seen* must not look
    /// the same to a caller either.
    pub withdrawn: Vec<String>,
    /// Every live admission-minted record that is off the canonical path, with the record to mint it
    /// again on. Sorted by address.
    pub rebase: Vec<Rebase>,
}

impl Canonicalization {
    /// The answer before anything has been read: no records, nowhere to work.
    pub fn nothing() -> Self {
        Self {
            tip: None,
            path: Vec::new(),
            statuses: BTreeMap::new(),
            branches: Vec::new(),
            withdrawn: Vec::new(),
            rebase: Vec::new(),
        }
    }

    /// Whether some height of this chain is an argument nobody has resolved.
    ///
    /// ⓘ Any height, not the top one: an argument anywhere is what stops the chain climbing past it,
    /// and a caller that only knew about the highest would report a stalled channel as healthy. ⚠ A
    /// [`HeightStatus::Carried`] height is deliberately **not** one of these — a quorum has answered
    /// it, the tip moved, and nothing is stalled while it stands.
    pub fn contested(&self) -> bool {
        self.statuses
            .values()
            .any(|s| matches!(s, HeightStatus::Contested(_)))
    }
}

/// What a reader will spend on one canonicalization before refusing the **whole** set.
///
/// ⚡⚡ **Whole-set, which is the only shape a bound may take here.** A cap that kept the first `N`
/// records would answer *whichever `N` arrived first* — [[D62.2]]'s exact failure. A cap that refuses
/// the entire evidence set is a **function of the set**, so two readers holding the same evidence
/// refuse together and neither invents a different chain. ⓘ A refusal is therefore a real outcome and
/// not an error path: the caller's state is untouched because nothing has been applied.
///
/// ⚠ The numbers are the **owner's**. They bound argument, not membership: an ordinary channel that
/// has never forked carries one record per height and no withdrawals at all.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EvidenceBudget {
    /// How many items may be **handed in**, counting every record, normalized statement and named
    /// authorised minter, before the set is refused unread.
    ///
    /// ⚡ **A transport bound**, deliberately far above the canonical counts: a caller near it is one
    /// whose delivery layer is repeating itself, not one arguing. ⓘ Records are the one kind that
    /// still arrives as a list — statements are folded at the door — so this is what pays for sorting
    /// a record list before its size is known to be sane.
    ///
    /// ⚠ Authorised minters are counted here for a reason that has bitten this module once: a
    /// record's `mayMint` is a set the record's own author chooses the size of, so a single record
    /// naming a million DIDs is a million items of work that the record count says is one.
    pub max_raw_items: usize,
    /// Total identifier bytes of everything handed in, duplicates included.
    pub max_raw_bytes: usize,
    /// **Distinct** accepted records.
    pub max_records: usize,
    /// **Normalized** withdrawal rows: one per `(slot, signer)`.
    pub max_withdrawals: usize,
    /// **Normalized** vote rows: one per `(slot, voter)`.
    pub max_votes: usize,
    /// Total bytes of every identifier in the deduplicated set.
    pub max_bytes: usize,
    /// Indexing and walking steps. ⓘ Deterministic: the same evidence costs the same count, so a
    /// refusal here is as order-independent as an answer.
    pub max_steps: u64,
}

impl EvidenceBudget {
    /// The standard budget. ⓘ Sized so that no honest channel meets it: `4096` distinct records is a
    /// chain thousands of heights deep, and `4 MiB` of identifiers is orders of magnitude past what a
    /// real member set produces.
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

/// Which canonical quantity a channel has run out of.
///
/// ⓘ Named, because the honest sentence a client owes a person is *what* filled up — `4096` epoch
/// records is one story and an exceptionally large fork argument well before that is another — and
/// because a test that could only say *something was too big* would not notice a bound moving.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Limit {
    /// Accepted records.
    Records,
    /// Normalized withdrawal rows.
    Withdrawals,
    /// Normalized vote rows.
    Votes,
    /// Identifier bytes in the deduplicated set.
    Bytes,
    /// Walking work.
    Work,
}

/// Why a whole evidence set was not read. ⓘ Never *which part* — there is no such answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// More was handed in than this reader will sort, duplicates included. ⚠ **Not a statement about
    /// the argument**: it says the delivery was too large to deduplicate, which is a fact about a
    /// transport rather than about which chain this is — and the answer is to deliver it once, never
    /// to begin the channel again.
    TooMuchInput,
    /// A canonical limit is full: this channel's chain has grown past what a reader will carry, and
    /// what it needs is a cryptographic continuation rather than a larger reader.
    ///
    /// ⚠⚠ **Every canonical quantity is in this one class on purpose.** Records, withdrawals, votes,
    /// bytes and work are five ways to reach one situation, and a caller that had to branch on which
    /// of them it was would eventually treat one of them as recoverable when it is not.
    ReinitializationRequired(Limit),
    /// Two records claim one branch id and disagree. ⚠ A branch id is a hash of what was signed, so this
    /// is the caller contradicting itself rather than a fork, and picking either one would be picking
    /// by arrival.
    ContradictoryRecord(String),
}

/// How many of `n` authorised minters carry a rival. ⚡ **Derived and never a policy field**: under
/// `mayChangePolicy` a number in the policy is one governance raises to `n` to make the tip
/// unmovable. `k > n/2` also means any two quorums intersect, so two conflicting certificates prove a
/// named member signed both — a conflict with a defendant rather than an anonymous fork.
pub fn quorum_of(n: usize) -> usize {
    n / 2 + 1
}

/// Who could mint at the slot **above** one record, or at genesis when there is none.
///
/// ⚡⚡ **One rule, in one place, read by both the walk and the engine.** The canonicalization carries
/// this set forward as it climbs; the engine asks it to decide whether a signer had any standing to
/// make a statement about a slot. Written twice they would drift, and the drift would be a statement
/// stored in persistent evidence by somebody with no authority over it.
pub fn authorised_at(creator: &str, parent: Option<&BranchRecord>) -> BTreeSet<String> {
    match parent {
        Some(record) => record.may_mint_next.clone(),
        None => [creator.to_string()].into_iter().collect(),
    }
}

/// The slot one record sits in, and who was entitled to mint there.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Standing {
    /// The height of the slot.
    pub height: u64,
    /// The record the slot's rivals were all built on.
    pub parent: Option<String>,
    /// Who the record below entitled to mint here.
    pub authorised: BTreeSet<String>,
}

/// What this evidence does not have, so a caller can supply it and ask again.
///
/// ⚠⚠ **Not `Invalid`, and the difference is the whole reason this type exists.** A statement about a
/// record that has not arrived yet is not a wrong statement; it is one this reader cannot check *yet*.
/// Refusing it as malformed would make delivery order decide which honest statements a channel ever
/// holds — and the caller's right answer is to fetch what is named and hand the statement in again.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Missing {
    /// The record the statement is about.
    Record(String),
    /// The record that record was built on, whose policy says who could mint at the slot.
    Parent(String),
}

/// Where one record sits and who was allowed to mint there, or which record is missing.
///
/// ⓘ A scan of the record list, and deliberately so: it is asked **once per incoming statement**,
/// never inside the walk. Everything the walk does is a lookup.
pub fn standing_at(evidence: &ForkEvidence, target: &str) -> Result<Standing, Missing> {
    let record = evidence
        .records
        .iter()
        .find(|r| r.branch_id == target)
        .ok_or_else(|| Missing::Record(target.to_string()))?;
    let parent = match record.parent.as_deref() {
        None => None,
        Some(branch_id) => Some(
            evidence
                .records
                .iter()
                .find(|r| r.branch_id == branch_id)
                .ok_or_else(|| Missing::Parent(branch_id.to_string()))?,
        ),
    };
    Ok(Standing {
        height: record.height,
        parent: record.parent.clone(),
        authorised: authorised_at(&evidence.creator, parent),
    })
}

/// One slot: a height and the record its rivals were all built on.
type Slot<'a> = (u64, Option<&'a str>);

/// The evidence, deduplicated and keyed, so that no part of the walk is a scan.
///
/// ⚡⚡ **Every scan inside a loop is a multiplier somebody else controls.** Against
/// `records × statements` a member who can sign once can buy quadratic work at linear cost, which is a
/// denial of service with a valid signature on it. ⇒ each kind is indexed exactly once, in sorted
/// containers, and every question afterwards is a lookup.
struct Index<'a> {
    /// Every record by its branch id, with duplicates already proven identical.
    by_id: BTreeMap<&'a str, &'a BranchRecord>,
    /// The records at each slot, keyed by branch_id so the order is the branch_id order.
    by_slot: BTreeMap<Slot<'a>, BTreeMap<&'a str, &'a BranchRecord>>,
}

impl<'a> Index<'a> {
    fn build(evidence: &'a ForkEvidence, budget: EvidenceBudget) -> Result<Self, Refusal> {
        // 0 · ⚡⚡ **The transport bound, and it is the only count taken over duplicates.** Nothing
        // below can tell a copy from a fresh claim until it has sorted them, so something has to pay
        // for the sorting — and that something must not be the canonical budget, or delivering one
        // signed record twice would change the verdict on a set nobody added anything to.
        //
        // ⚠ `mayMint` is counted item by item rather than record by record. `BTreeSet::len` is `O(1)`,
        // so this stays a walk of the lists; without it a single record naming a million minters is
        // *one* record by the count and a million comparisons by the clock.
        let sets: usize = evidence
            .records
            .iter()
            .map(|r| r.may_mint_next.len())
            .sum::<usize>();
        let raw = evidence.records.len() + evidence.withdrawals.len() + evidence.votes.len() + sets;
        if raw > budget.max_raw_items || raw_bytes(evidence) > budget.max_raw_bytes {
            return Err(Refusal::TooMuchInput);
        }
        // ⚡ The work bound, from the counts and before the work: `n log n` for each index, plus the
        // authority sets that are cloned and compared as the walk climbs.
        let n = raw as u64;
        let steps = n
            .saturating_mul(n.max(2).ilog2() as u64 + 1)
            .saturating_add(n);
        if steps > budget.max_steps {
            return Err(Refusal::ReinitializationRequired(Limit::Work));
        }

        // 1 · ⚠⚠ **Contradictions before anything else, and every one of them looked at.** A branch_id is a
        // hash of what its minter signed, so two different records under one is the caller
        // contradicting itself.
        // Returning at the *first* one found would name whichever the list reached first — an
        // arrival-ordered refusal, which is the same fault as an arrival-ordered answer. ⇒ collect,
        // then name the smallest.
        let mut by_id: BTreeMap<&str, &BranchRecord> = BTreeMap::new();
        let mut contradictory: BTreeSet<&str> = BTreeSet::new();
        for record in &evidence.records {
            if let Some(seen) = by_id.insert(record.branch_id.as_str(), record) {
                if seen != record {
                    contradictory.insert(record.branch_id.as_str());
                }
            }
        }
        if let Some(branch_id) = contradictory.first() {
            return Err(Refusal::ContradictoryRecord((*branch_id).to_string()));
        }

        // 2 · ⚡⚡ **And now the canonical counts, over the set rather than over the delivery.** Every
        // number here is a property of the deduplicated, normalized evidence, so two readers given the
        // same evidence — one of them ten times over — refuse or answer identically.
        for (count, cap, limit) in [
            (by_id.len(), budget.max_records, Limit::Records),
            (
                evidence.withdrawals.len(),
                budget.max_withdrawals,
                Limit::Withdrawals,
            ),
            (evidence.votes.len(), budget.max_votes, Limit::Votes),
        ] {
            if count > cap {
                return Err(Refusal::ReinitializationRequired(limit));
            }
        }
        let bytes = evidence.creator.len()
            + by_id
                .values()
                .map(|r| {
                    r.branch_id.len()
                        + r.minter.len()
                        + r.parent.as_ref().map_or(0, String::len)
                        + r.may_mint_next.iter().map(String::len).sum::<usize>()
                })
                .sum::<usize>()
            + evidence.withdrawals.bytes()
            + evidence.votes.bytes();
        if bytes > budget.max_bytes {
            return Err(Refusal::ReinitializationRequired(Limit::Bytes));
        }

        let mut by_slot: BTreeMap<Slot, BTreeMap<&str, &BranchRecord>> = BTreeMap::new();
        for (branch_id, record) in &by_id {
            by_slot
                .entry((record.height, record.parent.as_deref()))
                .or_default()
                .insert(branch_id, record);
        }

        Ok(Self { by_id, by_slot })
    }
}

/// Every identifier byte handed in, duplicates included. ⓘ `String::len` is `O(1)`, so this is a walk
/// of the lists and not of the text.
fn raw_bytes(evidence: &ForkEvidence) -> usize {
    let mut bytes = evidence.creator.len() + evidence.withdrawals.bytes() + evidence.votes.bytes();
    for r in &evidence.records {
        bytes += r.branch_id.len()
            + r.minter.len()
            + r.parent.as_ref().map_or(0, String::len)
            + r.may_mint_next.iter().map(String::len).sum::<usize>();
    }
    bytes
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
    let Index { by_id, by_slot } = Index::build(evidence, budget)?;

    // A record is dead if its own minter signed away the slot it sits in. ⓘ Slot, not branch id — see
    // [`Withdrawal`]. ⚡ One membership question, and D63 is why it is only that: a renunciation says
    // one thing, so *has this minter renounced here* is the whole of what a withdrawal contributes.
    let mut dead: BTreeSet<&str> = BTreeSet::new();
    for record in by_id.values() {
        if evidence.withdrawals.renounced(
            record.height,
            record.parent.as_deref(),
            record.minter.as_str(),
        ) {
            dead.insert(record.branch_id.as_str());
        }
    }

    let mut statuses = BTreeMap::new();
    let mut tip: Option<String> = None;
    let mut path: Vec<String> = Vec::new();
    // At height 1 there is no predecessor to read an authority off, and the answer is the founder.
    let (mut parent, mut height, mut authorised) =
        (None, 1u64, authorised_at(&evidence.creator, None));

    loop {
        // ⚡ The slot's own records, looked up rather than filtered out of the whole set. Already
        // sorted by branch_id, because the index is keyed on it.
        let live: Vec<&BranchRecord> = by_slot
            .get(&(height, parent))
            .map(|slot| {
                slot.values()
                    .copied()
                    .filter(|r| !dead.contains(r.branch_id.as_str()))
                    .collect()
            })
            .unwrap_or_default();
        if live.is_empty() {
            break;
        }

        let status = decide(&live, &authorised, parent, height, &evidence.votes);
        let chosen = status.chosen().map(str::to_string);
        statuses.insert(height, status);

        let Some(chosen) = chosen else { break };
        let Some(record) = by_id.get(chosen.as_str()) else {
            break;
        };
        path.push(chosen.clone());
        tip = Some(chosen);
        authorised.clone_from(&record.may_mint_next);
        parent = Some(record.branch_id.as_str());
        height += 1;
    }

    // ⚡⚡ **A join off the canonical path, and why it is advice rather than a verdict.** A newcomer
    // is outside the parent's `mayMint` by construction, so nothing anybody signs at that slot speaks
    // about them — the record is not wrong and is not refused. What it may be is *somewhere the chain
    // is not*, and then the useful thing to say is where the chain is.
    //
    // ⚠⚠ **Except when the tip is the record's own parent.** That is the argument this record is a
    // party to, still open: minting the same join again on the same parent would add a third rival
    // rather than resolve anything. ⇒ no advice yet, and it appears the moment the tip moves past it.
    let on_path: BTreeSet<&str> = path.iter().map(String::as_str).collect();
    let mut rebase: Vec<Rebase> = by_id
        .values()
        .filter(|r| {
            r.authority == MintAuthority::Admission
                && !dead.contains(r.branch_id.as_str())
                && !on_path.contains(r.branch_id.as_str())
        })
        .filter_map(|r| {
            let onto = tip.as_deref()?;
            (Some(onto) != r.parent.as_deref()).then(|| Rebase {
                branch_id: r.branch_id.clone(),
                onto: onto.to_string(),
            })
        })
        .collect();
    rebase.sort_by(|a, b| a.branch_id.cmp(&b.branch_id));

    let branches: Vec<String> = by_id
        .values()
        .filter(|r| !dead.contains(r.branch_id.as_str()))
        .map(|r| r.branch_id.clone())
        .collect();
    let withdrawn: Vec<String> = dead.iter().map(|c| (*c).to_string()).collect();

    Ok(Canonicalization {
        tip,
        path,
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
    votes: &Statements,
) -> HeightStatus {
    let ids: Vec<String> = live.iter().map(|r| r.branch_id.clone()).collect();
    if live.len() == 1 {
        return HeightStatus::Uncontested(ids[0].clone());
    }

    // A quorum carries one rival — unless two of them carry different ones, in which case the height
    // goes back to being an argument. ⚠⚠ Two conflicting certificates never make two answers: they
    // make none.
    //
    // ⚠⚠ **And one voter is counted once.** Held as a set of voters per record, a DID that voted for
    // two rivals was counted in **both** quorums — so one extra signature from somebody who had
    // already spoken turned a carried height back into an argument, and could do it again every time a
    // quorum formed. [`Say::Equivocated`] is that DID having said nothing.
    let k = quorum_of(authorised.len());
    if authorised.is_empty() {
        return HeightStatus::Contested(ids);
    }
    let mut tally: BTreeMap<&str, usize> = BTreeMap::new();
    if let Some(at) = votes.at(height, parent) {
        for (by, say) in at {
            if !authorised.contains(by) {
                continue;
            }
            if let Some(branch_id) = say.target() {
                *tally.entry(branch_id).or_default() += 1;
            }
        }
    }
    let carried: Vec<&str> = ids
        .iter()
        .map(String::as_str)
        .filter(|branch_id| tally.get(branch_id).is_some_and(|n| *n >= k))
        .collect();
    match carried.as_slice() {
        [one] => HeightStatus::Carried((*one).to_string(), ids),
        _ => HeightStatus::Contested(ids),
    }
}

#[cfg(test)]
mod tests;
