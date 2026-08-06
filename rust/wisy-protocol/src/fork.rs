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
//! ## The one thing that is never bounded
//!
//! ⛔ **A ceiling may refuse work; it may never decide which evidence exists.** Everything here is
//! evidence, and a reader that dropped a verified record because it had seen enough would be
//! answering *whichever thirty-two arrived first* — `first-seen` for a third time, and the exact
//! failure this module exists to remove. So canonicalization is unbounded and pure, and it is
//! affordable because it has to be: records, withdrawals and votes are a few hundred bytes each and
//! their number is `(heights above the settled one) × (authorised minters)`, every factor of which is
//! a signed, channel-controlled quantity. What may be refused is [`crate::message`]'s **derived**
//! state — a chain, a retained key — because refusing one says *this device cannot open this message
//! now*, and no other reader's answer depends on it.
//!
//! ## The three answers, and only the first is irreversible
//!
//! `settledHeight` is the highest height no admissible rival can ever appear at again. `tip` is where
//! this reader is working, is **expected to retreat**, and costs nothing when it does *because epoch
//! keys are cumulative* — a member at height 5 still holds 4, so dropping to 4 loses no reader,
//! including the readers who took the other rival at 5. A height's life is
//! `open → tip → contested → carried → settled`.

use std::collections::{BTreeMap, BTreeSet};

/// What entitled a record's minter to mint at the slot it sits in.
///
/// ⚡⚡ **The two are not two kinds of permission, they are permission over two different things.**
/// A policy minter is named by the record below, so their right is a claim on *that slot* and dies
/// with it. A newcomer's right came from a gate — open, gated or invited, and which of the three is
/// deliberately not carried here — so it is a claim on **the channel**, and a claim on the channel
/// can be made again somewhere else. That difference is the whole of [[D62]]'s missing half.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum MintAuthority {
    /// The parent's own `mayMint` names this DID.
    #[default]
    Policy,
    /// An admission proof carried by a DID the parent's policy does not name. **Portable.**
    Admission,
}

/// One accepted record, as canonicalization sees it.
///
/// ⓘ Everything here was established by the engine's acceptance path before this module is called:
/// the signature, the minter join, the transition against **this** parent, and the policy that says
/// who may mint the next height. This is the shadow that arithmetic is done on, not a claim.
#[derive(Clone, Debug)]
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
#[derive(Clone, Debug)]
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
#[derive(Clone, Debug)]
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

/// How many of `n` authorised minters carry a rival. ⚡ **Derived and never a policy field**: under
/// `mayChangePolicy` a number in the policy is one governance raises to `n` to make the tip
/// unmovable. `k > n/2` also means any two quorums intersect, so two conflicting certificates prove a
/// named member signed both — a conflict with a defendant rather than an anonymous fork.
pub fn quorum_of(n: usize) -> usize {
    n / 2 + 1
}

/// The canonical reading of one channel's evidence.
///
/// ⚡⚡ **`state = f(evidence)`.** No arrival order is an input, nothing here is remembered between
/// calls, and every tie is broken by a signature or by nothing at all. A tie broken by content — the
/// lowest hash, the earliest timestamp — is **grindable** by whoever chooses the content, which is
/// why there is no such rule here and why a contested height simply stays contested.
pub fn canonicalize(evidence: &ForkEvidence) -> Canonicalization {
    let by_cid: BTreeMap<&str, &BranchRecord> = evidence
        .records
        .iter()
        .map(|r| (r.cid.as_str(), r))
        .collect();

    // A record is dead if its own minter signed away the slot it sits in. ⓘ Slot, not cid — see
    // [`Withdrawal`].
    let mut dead: BTreeSet<&str> = BTreeSet::new();
    for record in &evidence.records {
        if evidence.withdrawals.iter().any(|w| {
            w.by == record.minter && w.height == record.height && w.parent == record.parent
        }) {
            dead.insert(record.cid.as_str());
        }
    }

    let mut statuses = BTreeMap::new();
    let mut settled_height = 0;
    let mut settled_cid: Option<String> = None;
    let mut tip: Option<String> = None;
    let mut parent: Option<&str> = None;
    let mut height = 1;
    // At height 1 there is no predecessor to read an authority off, and the answer is the founder.
    let mut authorised: BTreeSet<String> = [evidence.creator.clone()].into_iter().collect();
    let mut still_settling = true;
    // Which slot each settled height closed, so a record that lands on one afterwards can be told
    // apart from a record at a height that is merely quiet.
    let mut closed: BTreeMap<u64, (Option<String>, String)> = BTreeMap::new();

    loop {
        let mut live: Vec<&BranchRecord> = evidence
            .records
            .iter()
            .filter(|r| r.height == height && r.parent.as_deref() == parent)
            .filter(|r| !dead.contains(r.cid.as_str()))
            .collect();
        if live.is_empty() {
            break;
        }
        live.sort_by(|a, b| a.cid.cmp(&b.cid));

        let status = decide(&live, &authorised, parent, height, evidence, &dead);
        let chosen = status.chosen().map(str::to_string);
        // ⚠⚠ Settlement is only ever the bottom of the chain: a height above an unsettled one cannot
        // be closed, because the argument below it can still remove the parent this record hangs off.
        if still_settling && matches!(status, HeightStatus::Settled(_)) {
            settled_height = height;
            settled_cid.clone_from(&chosen);
            if let Some(cid) = &chosen {
                closed.insert(height, (parent.map(str::to_string), cid.clone()));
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
            && closed
                .get(&r.height)
                .is_some_and(|(parent, winner)| *parent == r.parent && *winner != r.cid)
    };

    let mut rebase: Vec<String> = evidence
        .records
        .iter()
        .filter(|r| !dead.contains(r.cid.as_str()) && stale(r))
        .map(|r| r.cid.clone())
        .collect();
    rebase.sort();
    rebase.dedup();

    let mut branches: Vec<String> = evidence
        .records
        .iter()
        .filter(|r| !dead.contains(r.cid.as_str()) && !stale(r))
        .map(|r| r.cid.clone())
        .collect();
    branches.sort();
    branches.dedup();
    let mut withdrawn: Vec<String> = dead.iter().map(|c| c.to_string()).collect();
    withdrawn.sort();

    Canonicalization {
        settled_height,
        settled_cid,
        tip,
        statuses,
        branches,
        withdrawn,
        rebase,
    }
}

/// One height's verdict, given the live records at it and who was authorised to mint there.
fn decide(
    live: &[&BranchRecord],
    authorised: &BTreeSet<String>,
    parent: Option<&str>,
    height: u64,
    evidence: &ForkEvidence,
    dead: &BTreeSet<&str>,
) -> HeightStatus {
    let cids: Vec<String> = live.iter().map(|r| r.cid.clone()).collect();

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
                evidence.withdrawals.iter().any(|w| {
                    &w.by == did
                        && w.height == height
                        && w.parent.as_deref() == parent
                        && w.yields_to == candidate.cid
                })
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
            let voters: BTreeSet<&str> = evidence
                .votes
                .iter()
                .filter(|v| v.height == height && v.parent.as_deref() == parent && &v.cid == cid)
                .filter(|v| authorised.contains(&v.by))
                .map(|v| v.by.as_str())
                .collect();
            if voters.len() >= k {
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
            withdrawals: Vec::new(),
            votes: Vec::new(),
        }
    }

    #[test]
    fn a_contested_height_stays_contested_and_the_tip_is_the_height_below_it() {
        let c = canonicalize(&split());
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
        assert_eq!(canonicalize(&forward), canonicalize(&backward));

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
        assert_eq!(canonicalize(&settled), canonicalize(&shuffled));
        assert_eq!(canonicalize(&settled).settled_cid.as_deref(), Some("y"));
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
        let c = canonicalize(&one);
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
        let c = canonicalize(&both);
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
        let before = canonicalize(&settled);

        let mut late = settled.clone();
        late.records.push(record("z", 2, Some("g"), "carol"));
        let after = canonicalize(&late);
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
        let c = canonicalize(&carried);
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
        let c = canonicalize(&both);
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
            canonicalize(&outsider).statuses[&2],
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
        let c = canonicalize(&circular);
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
        let c = canonicalize(&deeper);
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
        let c = canonicalize(&straight);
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
        let before = canonicalize(&settled);
        assert_eq!(before.settled_height, 2);

        let mut late = settled.clone();
        late.records.push(admitted("n", 2, Some("g"), "newcomer"));
        let after = canonicalize(&late);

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

        let forward = canonicalize(&three);
        assert_eq!(forward.rebase, vec!["n-gated", "n-invite", "n-open"]);
        assert_eq!(forward.settled_cid.as_deref(), Some("y"));

        // And [[I13]] over the mixed set: the same evidence in any order is the same answer.
        let mut backward = three.clone();
        backward.records.reverse();
        backward.withdrawals.reverse();
        assert_eq!(canonicalize(&backward), forward);
    }

    #[test]
    fn an_admission_at_a_height_that_is_still_open_is_a_rival_like_any_other() {
        // ⚠ The other half of the same rule, and it is not symmetry for its own sake: below a
        // settlement there is no canonical record to rebase **onto**, so refusing the newcomer's
        // record there would be discarding evidence rather than relocating it.
        let mut open = split();
        open.records.push(admitted("n", 2, Some("g"), "newcomer"));
        let c = canonicalize(&open);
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
        let c = canonicalize(&double);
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
        let c = canonicalize(&resolved);
        assert_eq!(c.settled_cid.as_deref(), Some("a2"));
        assert_eq!(c.withdrawn, vec!["b1", "b2"]);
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
