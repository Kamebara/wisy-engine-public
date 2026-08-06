//! ⛔ **OPEN PROTOCOL INVARIANTS — these tests assert faults on purpose.**
//!
//! Everything in this file passes today, and every one of them is describing something that should
//! not be true. They are here because the alternative — a broken tree, or an argument in a document —
//! is not evidence. Each test is a counterexample to a sentence the shipped code makes about itself,
//! and each of them was established against `wisy-protocol/src/fork.rs` at `37df3a8`.
//!
//! ⚡⚡ **The one sentence they all attack.** [`compact`]'s own doc says *"canonicalizing the result
//! gives the same answer above the floor as canonicalizing the whole"*, and settlement's soundness
//! rests on *"a settled height can never re-open"*. Both hold only while nobody equivocates — and
//! `decide` already admits, in its own words, that **non-equivocation is stated with detection, never
//! enforced**. What these tests show is that the detection does not exist: compaction drops exactly
//! the evidence that would reveal the contradiction, so a reader that has tidied up cannot ever learn
//! that its settlement was wrong.
//!
//! ⇒ two readers, given the **same complete verified evidence**, end on different settled records and
//! neither can tell. That is [[I13]] failing, and it is not caused by any of the phase 5.1 hardening
//! work in flight — it is live in the shipped pure function.
//!
//! ⛔ **No fix is implied here.** Which of the three grounds settlement stands on is [[D62]], and D62
//! is the owner's. These tests exist so that whichever way it is ruled, the ruling is made against a
//! counterexample rather than against a description of one.

use std::collections::BTreeSet;

use wisy_protocol::fork::{
    canonicalize, compact, BranchRecord, Canonicalization, EvidenceBudget, ForkEvidence,
    HeightStatus, MintAuthority, Refusal, Vote, Withdrawal,
};

fn members(dids: &[&str]) -> BTreeSet<String> {
    dids.iter().map(|d| d.to_string()).collect()
}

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

fn yields(by: &str, to: &str) -> Withdrawal {
    Withdrawal {
        height: 2,
        parent: Some("g".into()),
        yields_to: to.into(),
        by: by.into(),
    }
}

fn vote(by: &str, cid: &str) -> Vote {
    Vote {
        height: 2,
        parent: Some("g".into()),
        cid: cid.into(),
        by: by.into(),
    }
}

/// Genesis by the founder, then two rivals at height 2 — `x` by alice, `y` by bob. The authorised set
/// at that slot is genesis's own `mayMint`: alice, bob and carol.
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

/// What a reader keeps once it has settled and tidied up.
fn settled_and_compacted(evidence: &ForkEvidence) -> ForkEvidence {
    compact(evidence, &read(evidence))
}

// ---------------------------------------------------------------------------
// 1 · An equivocating **yielder** freezes two readers on two different records.
// ---------------------------------------------------------------------------

/// ⛔ **OPEN.** Carol yields to `x` for one reader and to `y` for another. Each reader, on the
/// evidence it happens to hold, settles — irreversibly — and compacts. The statements that would
/// expose carol are then below the floor, so handing each reader the **complete** set afterwards
/// changes nothing: one is permanently on `x`, the other permanently on `y`.
///
/// ⚡⚡ **The full-evidence answer is neither of them.** With all four withdrawals in one set the
/// index collapses carol's contradicting yields to `None` — which is exactly the semantics that were
/// about to be re-derived as a new rule, and they are already here — so no candidate has the
/// complement it needs, and both records are dead of their own minters' withdrawals. The correct
/// answer is *nothing settled at that height*. Neither reader can reach it.
#[test]
fn an_equivocating_yielder_freezes_two_readers_on_two_different_settled_records() {
    // Reader 1 hears the two yields that close the slot in alice's favour.
    let mut one = split();
    one.withdrawals = vec![yields("bob", "x"), yields("carol", "x")];
    // Reader 2 hears the two that close it in bob's.
    let mut two = split();
    two.withdrawals = vec![yields("alice", "y"), yields("carol", "y")];

    assert_eq!(read(&one).settled_cid.as_deref(), Some("x"));
    assert_eq!(read(&one).settled_height, 2);
    assert_eq!(read(&two).settled_cid.as_deref(), Some("y"));
    assert_eq!(read(&two).settled_height, 2);

    // ⚡ What the whole set actually comes to: carol's yield counts for nobody, so neither rival has
    // every other authorised minter behind it — and each rival is dead of its own minter's
    // withdrawal. Height 2 never settles, and the chain stands on genesis.
    let mut whole = split();
    whole.withdrawals = vec![
        yields("bob", "x"),
        yields("carol", "x"),
        yields("alice", "y"),
        yields("carol", "y"),
    ];
    let complete = read(&whole);
    assert_eq!(complete.settled_height, 1, "genesis and no further");
    assert_eq!(complete.settled_cid.as_deref(), Some("g"));
    assert_eq!(complete.tip.as_deref(), Some("g"));
    assert!(complete.withdrawn.contains(&"x".to_string()));
    assert!(complete.withdrawn.contains(&"y".to_string()));
    assert!(
        !complete.statuses.contains_key(&2),
        "no live record is left at the contested height"
    );

    // ⚠⚠ And now the same complete evidence delivered to each reader *after* it has tidied up.
    let mut one_late = settled_and_compacted(&one);
    one_late
        .withdrawals
        .extend([yields("alice", "y"), yields("carol", "y")]);
    let mut two_late = settled_and_compacted(&two);
    two_late
        .withdrawals
        .extend([yields("bob", "x"), yields("carol", "x")]);

    let one_final = read(&one_late);
    let two_final = read(&two_late);
    assert_eq!(one_final.settled_cid.as_deref(), Some("x"));
    assert_eq!(two_final.settled_cid.as_deref(), Some("y"));

    // ⛔ The three answers that must all have been one.
    assert_ne!(
        one_final.settled_cid, two_final.settled_cid,
        "two readers hold the same verified evidence and disagree, permanently"
    );
    assert_ne!(
        one_final.settled_cid, complete.settled_cid,
        "and neither of them is the answer the evidence supports"
    );
    assert_ne!(two_final.settled_cid, complete.settled_cid);
}

// ---------------------------------------------------------------------------
// 2 · The **winner's own minter** equivocating late is hidden by the same door.
// ---------------------------------------------------------------------------

/// ⛔ **OPEN, and it is the second assumption — the one `decide` names out loud.** Settlement excuses
/// the winning candidate's own minter from yielding, because they are the party being agreed with.
/// That is sound only while the winner's minter is standing behind exactly one record. Publish a
/// second one at the same slot afterwards and the settlement was never valid.
///
/// ⚡⚡ **Two readers, two incompatible verdicts, and neither is the fault being reported.** A reader
/// that never compacted answers *this height is contested and was never settled* — `settledHeight`
/// going **down** as evidence arrives, which is the one thing it is documented never to do. A reader
/// that compacted refuses the record outright as re-opening a settled height, and in refusing it
/// throws away the only proof that its own floor is wrong.
#[test]
fn a_winner_minter_equivocating_after_settlement_is_either_a_retreat_or_a_refusal() {
    let mut settled = split();
    settled.withdrawals = vec![yields("alice", "y"), yields("carol", "y")];
    let before = read(&settled);
    assert_eq!(before.settled_cid.as_deref(), Some("y"));
    assert_eq!(before.settled_height, 2);

    // Bob — the winner's minter, the one party settlement never asked to sign — publishes a second
    // record at the very slot that was closed in his favour.
    let mut uncompacted = settled.clone();
    uncompacted.records.push(record("y2", 2, Some("g"), "bob"));
    let after = read(&uncompacted);
    assert_eq!(
        after.statuses[&2],
        HeightStatus::Contested(vec!["y".into(), "y2".into()]),
        "an equivocating minter disqualifies both of its own records as candidates"
    );
    // ⛔ `settledHeight` retreats. `types.rs` calls it *"the only field here that is irreversible"*.
    assert_eq!(after.settled_height, 1);
    assert!(
        after.settled_height < before.settled_height,
        "settledHeight moved down on new, valid, verified evidence"
    );

    // ⛔ And the reader that tidied up cannot even look at it: the record is refused as re-opening a
    // settled height, which is the same door that made finding 1 permanent.
    let mut compacted = settled_and_compacted(&settled);
    compacted.records.push(record("y2", 2, Some("g"), "bob"));
    assert_eq!(
        canonicalize(&compacted, EvidenceBudget::STANDARD),
        Err(Refusal::BelowTheFloor("y2".into())),
        "the proof that this floor is wrong is refused for sitting under that floor"
    );
}

// ---------------------------------------------------------------------------
// 3 · A double vote is counted twice.
// ---------------------------------------------------------------------------

/// ⛔ **OPEN.** Withdrawals collapse a signer's contradicting statements to *nothing*; votes do not.
/// A voter is a member of a `BTreeSet` per `(slot, record)`, so one DID voting for two rivals is
/// counted in **both** quorums.
///
/// ⚡ Safety survives — two conflicting certificates make no answer rather than two — but liveness
/// does not: **one extra signature from a voter who has already voted turns a carried height back
/// into an argument**, and it can be done again every time a quorum forms. What stalls is membership,
/// for as long as the equivocator cares to keep signing.
#[test]
fn one_voter_carrying_both_rivals_is_counted_in_both_quorums() {
    // k = 3 / 2 + 1 = 2 of the authorised {alice, bob, carol}.
    let mut carried = split();
    carried.votes = vec![vote("alice", "x"), vote("bob", "x")];
    let c = read(&carried);
    assert_eq!(
        c.statuses[&2],
        HeightStatus::Carried("x".into(), vec!["x".into(), "y".into()])
    );
    assert_eq!(c.tip.as_deref(), Some("x"));

    // Alice — who has already carried `x` — carries `y` as well. Carol adds one honest vote.
    let mut stalled = carried.clone();
    stalled
        .votes
        .extend([vote("alice", "y"), vote("carol", "y")]);
    let c = read(&stalled);
    assert_eq!(
        c.statuses[&2],
        HeightStatus::Contested(vec!["x".into(), "y".into()]),
        "both rivals reached the quorum because one voter was counted twice"
    );
    assert_eq!(
        c.tip.as_deref(),
        Some("g"),
        "the tip retreats below the slot"
    );

    // ⓘ And the arithmetic said plainly: without alice's second vote, `y` has one voter and the
    // height stays carried. The whole of the stall is one signature by a DID that had already spoken.
    let mut honest = carried.clone();
    honest.votes.push(vote("carol", "y"));
    assert_eq!(
        read(&honest).statuses[&2],
        HeightStatus::Carried("x".into(), vec!["x".into(), "y".into()])
    );
}
