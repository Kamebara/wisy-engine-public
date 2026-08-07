//! What the canonicalization answers, and the three counterexamples that decided its shape.

use super::*;

fn members(dids: &[&str]) -> BTreeSet<String> {
    dids.iter().map(|d| d.to_string()).collect()
}

/// Canonicalize under the standard budget — the reading every test below means unless it is testing
/// the budget itself.
fn read(evidence: &ForkEvidence) -> Canonicalization {
    canonicalize(evidence, EvidenceBudget::STANDARD).expect("within the standard budget")
}

fn record(branch_id: &str, height: u64, parent: Option<&str>, minter: &str) -> BranchRecord {
    BranchRecord {
        branch_id: branch_id.into(),
        height,
        parent: parent.map(str::to_string),
        minter: minter.into(),
        authority: MintAuthority::Policy,
        may_mint_next: members(&["alice", "bob", "carol"]),
    }
}

/// A newcomer's record: minted by a DID the parent's policy does not name, on an admission proof.
fn admitted(branch_id: &str, height: u64, parent: Option<&str>, minter: &str) -> BranchRecord {
    BranchRecord {
        authority: MintAuthority::Admission,
        ..record(branch_id, height, parent, minter)
    }
}

/// Genesis plus two rivals at height 2, which is the shape every test here starts from. The
/// authorised set at that slot is genesis's own `mayMint`: alice, bob and carol.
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

/// Fold renunciations of the height-2 slot into an evidence set.
fn yields(evidence: &mut ForkEvidence, said: &[&str]) {
    for by in said {
        evidence.withdrawals.absorb(2, Some("g"), by);
    }
}

/// Fold votes at the height-2 slot into an evidence set.
fn votes(evidence: &mut ForkEvidence, said: &[(&str, &str)]) {
    for (by, branch_id) in said {
        evidence.votes.absorb(2, Some("g"), by, branch_id);
    }
}

// --- the walk ------------------------------------------------------------------------------------

#[test]
fn a_contested_height_stays_contested_and_the_tip_is_the_height_below_it() {
    let c = read(&split());
    assert_eq!(
        c.statuses[&2],
        HeightStatus::Contested(vec!["x".into(), "y".into()])
    );
    assert_eq!(c.tip.as_deref(), Some("g"));
    assert_eq!(c.path, vec!["g"]);
    // ⚡ Both rivals are live: a branch is not discarded because another one exists.
    assert_eq!(c.branches, vec!["g", "x", "y"]);
    assert!(c.contested());
}

#[test]
fn the_same_evidence_in_any_order_is_the_same_answer() {
    // ⚡⚡ [[I13]] itself, and the reason it is asserted over the *canonicalization* rather than over
    // two engines: engine state is arrival-ordered by definition — which device is asking, which
    // positions have been spent — and none of that is what two readers must agree on.
    let forward = split();
    let mut backward = forward.clone();
    backward.records.reverse();
    assert_eq!(read(&forward), read(&backward));

    let mut one = split();
    yields(&mut one, &["alice", "carol"]);
    let mut other = split();
    yields(&mut other, &["carol", "alice"]);
    let mut shuffled = other.clone();
    shuffled.records.reverse();
    assert_eq!(read(&one), read(&shuffled));
}

#[test]
fn a_withdrawal_kills_its_signers_own_records_at_the_slot_and_closes_nothing() {
    // ⚠⚠ **Protocol 5 v1 in one test.** Alice disowns the slot, so `x` is dead and `y` is the only
    // live record — but the height is *not* closed. Carol has minted nothing and signed nothing, and
    // may still put a rival here tomorrow. There is no status that says otherwise any more.
    let mut one = split();
    yields(&mut one, &["alice"]);
    let c = read(&one);
    assert_eq!(c.statuses[&2], HeightStatus::Uncontested("y".into()));
    assert_eq!(c.tip.as_deref(), Some("y"));
    assert_eq!(c.withdrawn, vec!["x"]);
    assert!(!c.contested());

    // ⇒ And when carol does, the reading simply changes. The tip retreats, which costs no reader
    // anything because epoch keys are cumulative.
    let mut later = one.clone();
    later.records.push(record("z", 2, Some("g"), "carol"));
    let c = read(&later);
    assert_eq!(
        c.statuses[&2],
        HeightStatus::Contested(vec!["y".into(), "z".into()])
    );
    assert_eq!(c.tip.as_deref(), Some("g"));
}

#[test]
fn a_minter_who_withdrew_the_slot_cannot_mint_a_live_rival_at_it() {
    // ⚡ A withdrawal is about the **slot**, so it reaches records its signer had not written yet.
    // That is what stops a minter yielding one record and keeping another.
    let mut e = split();
    yields(&mut e, &["alice"]);
    e.records.push(record("x2", 2, Some("g"), "alice"));
    let c = read(&e);
    assert_eq!(c.withdrawn, vec!["x", "x2"]);
    assert_eq!(c.statuses[&2], HeightStatus::Uncontested("y".into()));
}

#[test]
fn a_quorum_moves_the_tip() {
    let mut carried = split();
    votes(&mut carried, &[("alice", "x"), ("carol", "x")]);
    let c = read(&carried);
    assert_eq!(
        c.statuses[&2],
        HeightStatus::Carried("x".into(), vec!["x".into(), "y".into()])
    );
    assert_eq!(c.tip.as_deref(), Some("x"));
    assert_eq!(c.path, vec!["g", "x"]);
}

#[test]
fn two_conflicting_certificates_make_no_answer_and_never_two() {
    // ⛔ The owner's `n = 3` counterexample, as a test: `{alice, carol}` carry `x` and `{carol, bob}`
    // carry `y`. Both are quorums, carol is provably in both — and because carol is now an
    // equivocator counting for nobody, neither rival reaches `k` at all.
    let mut both = split();
    votes(
        &mut both,
        &[("alice", "x"), ("carol", "x"), ("carol", "y"), ("bob", "y")],
    );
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
    votes(&mut outsider, &[("mallory", "x"), ("trent", "x")]);
    assert_eq!(
        read(&outsider).statuses[&2],
        HeightStatus::Contested(vec!["x".into(), "y".into()])
    );
}

#[test]
fn two_minters_yielding_to_each_other_leave_nothing_alive() {
    // ⚠ The channel dying of politeness, and it is an ordinary outcome rather than a special rule:
    // each withdrawal kills its own signer's records, and there is nothing left at the height.
    let mut circular = split();
    yields(&mut circular, &["alice", "bob"]);
    let c = read(&circular);
    assert_eq!(c.tip.as_deref(), Some("g"));
    assert_eq!(c.branches, vec!["g"]);
    assert_eq!(c.withdrawn, vec!["x", "y"]);
    assert!(!c.statuses.contains_key(&2));
}

#[test]
fn the_chain_above_an_argument_is_not_read_at_all() {
    // ⚡ A record built on a contested parent is not wrong; it is unreachable until the argument below
    // it is over, because the parent it hangs off may not survive.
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
    assert_eq!(c.path, vec!["g", "b", "c"]);
    assert_eq!(c.statuses[&2], HeightStatus::Uncontested("b".into()));
    assert_eq!(c.statuses.len(), 3);
    assert!(!c.contested());
}

// --- the three counterexamples that decided Protocol 5 v1 ----------------------------------------

#[test]
fn a_yielder_cannot_equivocate_and_two_readers_converge_on_one_answer() {
    // ⛔ **Counterexample 1, and D63 finished what Protocol 5 v1 started.** Carol used to be able to
    // yield to `x` for one reader and to `y` for another; under settlement each reader closed the
    // height irreversibly and compacted away the statements that would have shown the contradiction.
    // Removing settlement made the two readers converge. Removing the *target* means the statement
    // carol equivocated with **cannot be written**: a renunciation says one thing, so two of hers are
    // one bit, twice.
    //
    // ⇒ What is left is an ordinary partial-evidence story with no state to get stuck in.
    let mut one = split();
    yields(&mut one, &["bob", "carol"]);
    let mut two = split();
    yields(&mut two, &["alice", "carol"]);
    // Each reader's own partial evidence: the rival whose minter renounced is dead, the other stands,
    // and carol's renunciation kills nothing because carol minted nothing here.
    assert_eq!(read(&one).tip.as_deref(), Some("x"));
    assert_eq!(read(&two).tip.as_deref(), Some("y"));

    // ⚡ And the rest of the evidence arrives, in either order, at either reader.
    let mut one_late = one.clone();
    yields(&mut one_late, &["alice", "carol"]);
    let mut two_late = two.clone();
    yields(&mut two_late, &["bob", "carol"]);
    let one_final = read(&one_late);
    let two_final = read(&two_late);

    assert_eq!(
        one_final, two_final,
        "two readers holding the same verified evidence answer the same thing"
    );
    // ⇒ Which is the answer the evidence supports: each rival is dead of its own minter's
    // renunciation, and the chain stands on genesis.
    assert_eq!(one_final.tip.as_deref(), Some("g"));
    assert_eq!(one_final.withdrawn, vec!["x", "y"]);
    // ⚡⚡ And the shape of the store is the argument: carol signing all day is one row and one bit.
    assert_eq!(one_late.withdrawals.len(), 3);
    assert!(one_late.withdrawals.renounced(2, Some("g"), "carol"));
}

#[test]
fn a_winning_minter_publishing_a_second_record_is_read_and_not_refused() {
    // ⛔ **Counterexample 2, now a regression test.** Settlement excused the winner's own minter from
    // signing, so bob publishing a second record at the slot closed in his favour made the settlement
    // retrospectively false — and the reader that had compacted refused the proof of it for sitting
    // under its own floor.
    //
    // ⇒ There is no floor to sit under. The record is read, the height is an argument again, and the
    // tip retreats to genesis. ⚠ Both of bob's records stay live: nothing here punishes a minter for
    // equivocating, it simply declines to pick between them.
    let mut e = split();
    yields(&mut e, &["alice", "carol"]);
    assert_eq!(read(&e).tip.as_deref(), Some("y"));

    e.records.push(record("y2", 2, Some("g"), "bob"));
    let after = read(&e);
    assert_eq!(
        after.statuses[&2],
        HeightStatus::Contested(vec!["y".into(), "y2".into()])
    );
    assert_eq!(after.tip.as_deref(), Some("g"));
    assert_eq!(after.withdrawn, vec!["x"]);

    // ⇒ And it is not a one-way door either: bob withdrawing the slot kills both of his at once and
    // leaves nothing alive at the height.
    yields(&mut e, &["bob"]);
    let resolved = read(&e);
    assert_eq!(resolved.withdrawn, vec!["x", "y", "y2"]);
    assert_eq!(resolved.tip.as_deref(), Some("g"));
}

#[test]
fn one_voter_carrying_both_rivals_is_counted_in_neither_quorum() {
    // ⛔ **Counterexample 3, now a regression test.** Voters were a set per `(slot, record)`, so one
    // DID voting for two rivals was counted in **both** quorums: a single extra signature from
    // somebody who had already spoken turned a carried height back into an argument, and could do it
    // again every time a quorum formed. What stalled was membership, for as long as they cared to
    // keep signing.
    let mut carried = split();
    votes(&mut carried, &[("alice", "x"), ("bob", "x")]);
    assert_eq!(read(&carried).tip.as_deref(), Some("x"));

    // Alice — who has already carried `x` — carries `y` as well. She now counts for nothing, so `x`
    // is left with bob's single vote and the height is an argument.
    let mut stalled = carried.clone();
    votes(&mut stalled, &[("alice", "y")]);
    let c = read(&stalled);
    assert_eq!(
        c.statuses[&2],
        HeightStatus::Contested(vec!["x".into(), "y".into()])
    );

    // ⚠⚠ **And her second vote is not her vote *moving* either.** Kept as last-wins, alice would now
    // be behind `y`, and one honest vote from carol would hand `y` the quorum — a member who has
    // already spoken choosing the answer by speaking again. She counts for nothing instead.
    let mut with_carol = stalled.clone();
    votes(&mut with_carol, &[("carol", "y")]);
    assert_eq!(
        read(&with_carol).statuses[&2],
        HeightStatus::Contested(vec!["x".into(), "y".into()]),
        "one honest voter behind `y` is one voter, not two"
    );

    // ⇒ And the two honest voters left can still carry a rival, which is the liveness the old shape
    // cost: carol joins bob on `x` and the tip moves again.
    let mut recovered = stalled.clone();
    votes(&mut recovered, &[("carol", "x")]);
    assert_eq!(read(&recovered).tip.as_deref(), Some("x"));
}

// --- admission, and what a rebase is now ---------------------------------------------------------

#[test]
fn a_join_on_the_canonical_path_is_not_a_rebase() {
    let mut e = split();
    yields(&mut e, &["alice"]);
    e.records.push(admitted("n", 3, Some("y"), "newcomer"));
    let c = read(&e);
    assert_eq!(c.tip.as_deref(), Some("n"));
    assert!(c.rebase.is_empty());
}

#[test]
fn a_join_the_tip_has_moved_past_is_advised_to_be_minted_again_on_the_tip() {
    // ⚡⚡ A newcomer joined on `g` while the height was open; the argument then resolved to `y` and
    // the chain walked on. Nothing about the join was wrong and nothing is refused — the record is
    // live, its root is held, and the answer is *where the chain is now*.
    let mut e = split();
    e.records.push(admitted("n", 2, Some("g"), "newcomer"));
    // While height 2 is an argument the tip is `g`, which is the join's own parent: no advice yet,
    // because re-minting there would only add a fourth rival.
    assert!(read(&e).rebase.is_empty());

    yields(&mut e, &["alice"]);
    let c = read(&e);
    assert_eq!(
        c.statuses[&2],
        HeightStatus::Contested(vec!["n".into(), "y".into()]),
        "the join is an ordinary rival while the height is open"
    );
    assert!(
        read(&e).rebase.is_empty(),
        "and the tip is still its parent"
    );

    // The argument ends: bob's `y` is the only live record, the tip moves onto it, and the join is
    // now somewhere the chain is not.
    let mut carried = e.clone();
    votes(&mut carried, &[("bob", "y"), ("carol", "y")]);
    let c = read(&carried);
    assert_eq!(c.tip.as_deref(), Some("y"));
    assert_eq!(
        c.rebase,
        vec![Rebase {
            branch_id: "n".into(),
            onto: "y".into()
        }]
    );
    // ⚠ And it is still a live record of the channel: advice, never a deletion.
    assert!(c.branches.contains(&"n".to_string()));
    assert!(!c.withdrawn.contains(&"n".to_string()));
}

#[test]
fn a_rebase_disappears_when_the_join_comes_back_onto_the_canonical_path() {
    // ⚡⚡ **Revisable, which is the whole of the Protocol 5 v1 ruling about rebase.** The advice is
    // recomputed from the tip every time, so an argument that resolves the newcomer's way withdraws
    // it — and nothing was re-minted in the meantime, because 5.1 only ever advises.
    let mut e = split();
    e.records.push(admitted("n", 2, Some("g"), "newcomer"));
    let mut away = e.clone();
    votes(&mut away, &[("bob", "y"), ("carol", "y")]);
    assert_eq!(read(&away).rebase.len(), 1);

    let mut back = e.clone();
    votes(&mut back, &[("bob", "n"), ("carol", "n")]);
    let c = read(&back);
    assert_eq!(c.tip.as_deref(), Some("n"));
    assert!(c.rebase.is_empty());
}

#[test]
fn every_admission_gate_rebases_the_same_way_because_the_gate_is_not_an_input() {
    // ⚡⚡ Open, gated and invited are three answers to *may this DID join*, and that question was
    // already settled by the engine before this module is called. What arrives here is one fact —
    // **this minter's authority is portable** — so a rule that read the gate kind would answer
    // differently for two joins that are the same shape.
    let mut e = split();
    for (branch_id, did) in [
        ("n-open", "did:open"),
        ("n-gated", "did:gated"),
        ("n-invite", "did:invited"),
    ] {
        e.records.push(admitted(branch_id, 2, Some("g"), did));
    }
    votes(&mut e, &[("bob", "y"), ("carol", "y")]);
    let forward = read(&e);
    assert_eq!(
        forward
            .rebase
            .iter()
            .map(|r| &r.branch_id)
            .collect::<Vec<_>>(),
        vec!["n-gated", "n-invite", "n-open"]
    );
    assert!(forward.rebase.iter().all(|r| r.onto == "y"));

    let mut backward = e.clone();
    backward.records.reverse();
    assert_eq!(read(&backward), forward);
}

#[test]
fn a_withdrawn_join_is_dead_rather_than_rebased() {
    let mut e = split();
    e.records.push(admitted("n", 2, Some("g"), "newcomer"));
    yields(&mut e, &["newcomer", "alice"]);
    let c = read(&e);
    assert!(c.withdrawn.contains(&"n".to_string()));
    assert!(c.rebase.is_empty());
}

// --- the whole-set bound, and the shape it must never take ---------------------------------------

#[test]
fn a_set_over_the_budget_is_refused_whole_and_never_read_in_part() {
    // ⚡⚡ **The one property that matters, and it is not the number.** A cap that kept the first `N`
    // would answer *whichever `N` arrived first*, which is [[D62.2]]: the module built to delete
    // `first-seen` would have re-introduced it as a memory policy. ⇒ the refusal is a **function of
    // the set**, so the same evidence in any order refuses identically.
    let mut huge = split();
    for i in 0..40u32 {
        huge.records
            .push(record(&format!("r{i}"), 3, Some("x"), "alice"));
    }
    let tight = EvidenceBudget {
        max_records: 8,
        ..EvidenceBudget::STANDARD
    };
    assert_eq!(
        canonicalize(&huge, tight),
        Err(Refusal::ReinitializationRequired(Limit::Records))
    );

    let mut shuffled = huge.clone();
    shuffled.records.reverse();
    assert_eq!(
        canonicalize(&shuffled, tight),
        canonicalize(&huge, tight),
        "the refusal is as order-independent as an answer"
    );
    // ⇒ And it is the *budget* that refused, not the evidence.
    assert_eq!(read(&huge).tip.as_deref(), Some("g"));
}

#[test]
fn every_canonical_limit_asks_for_the_same_thing() {
    // ⚠⚠ **Records, withdrawals, votes, bytes and work are five ways to reach one situation.** The
    // honest sentence is *this channel's chain has to begin again* — a caller that branched on which
    // number filled up would eventually treat one of them as something a retry fixes.
    let statements = |n: usize| {
        let mut e = split();
        for i in 0..n {
            e.withdrawals.absorb(2, Some("g"), &format!("did:spam{i}"));
            e.votes.absorb(2, Some("g"), &format!("did:spam{i}"), "y");
        }
        e
    };
    assert_eq!(
        canonicalize(
            &statements(64),
            EvidenceBudget {
                max_withdrawals: 4,
                ..EvidenceBudget::STANDARD
            }
        ),
        Err(Refusal::ReinitializationRequired(Limit::Withdrawals))
    );
    assert_eq!(
        canonicalize(
            &statements(64),
            EvidenceBudget {
                max_votes: 4,
                ..EvidenceBudget::STANDARD
            }
        ),
        Err(Refusal::ReinitializationRequired(Limit::Votes))
    );
    assert_eq!(
        canonicalize(
            &statements(2),
            EvidenceBudget {
                max_bytes: 16,
                ..EvidenceBudget::STANDARD
            }
        ),
        Err(Refusal::ReinitializationRequired(Limit::Bytes))
    );
    assert_eq!(
        canonicalize(
            &statements(2),
            EvidenceBudget {
                max_steps: 1,
                ..EvidenceBudget::STANDARD
            }
        ),
        Err(Refusal::ReinitializationRequired(Limit::Work))
    );
}

#[test]
fn a_repeated_delivery_is_a_transport_refusal_and_never_asks_for_a_new_channel() {
    // ⚡ Deduplicating costs what the delivery is, so *something* has to bound the delivery — but it
    // is not a statement about the argument, and it must not share an answer with one: the caller's
    // job is to send it once, not to begin the channel again.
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
fn the_canonical_budget_counts_the_set_and_never_the_copies() {
    // ⚠⚠ Counted over the delivery, a bound anybody who can send one signed record twice could steer:
    // hand the same evidence in a hundred times and a reader that was going to answer refuses
    // instead — a verdict changed by somebody who added nothing.
    let one = split();
    let mut hundredfold = one.clone();
    for _ in 0..100 {
        hundredfold.records.extend(one.records.clone());
    }
    let tight = EvidenceBudget {
        max_records: 3,
        ..EvidenceBudget::STANDARD
    };
    assert_eq!(canonicalize(&hundredfold, tight), canonicalize(&one, tight));
    // ⓘ And one genuinely new record is one over: the bound still bounds.
    let mut extra = one.clone();
    extra.records.push(record("z", 3, Some("y"), "carol"));
    assert_eq!(
        canonicalize(&extra, tight),
        Err(Refusal::ReinitializationRequired(Limit::Records))
    );
}

#[test]
fn a_record_naming_a_crowd_is_counted_as_a_crowd() {
    // ⚠⚠ **`mayMint` is a set whose size the record's own author chooses.** Counted as *one record*,
    // a single record naming a hundred thousand DIDs is one item by the budget and a hundred thousand
    // comparisons by the clock — and the byte scan would already have walked all of them before any
    // bound was consulted.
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
}

#[test]
fn signed_spam_is_not_a_cpu_multiplier() {
    // ⚠⚠ **A signature is cheap to make, so anything quadratic in signatures is a denial of service
    // somebody can buy at linear cost.** This is well inside a budget a quadratic walk would blow
    // through, and it exists to fail loudly if a scan comes back.
    let mut spam = split();
    for i in 0..4000 {
        let did = format!("did:spam{i}");
        spam.withdrawals.absorb(2, Some("g"), &did);
        spam.votes.absorb(2, Some("g"), &did, "x");
    }
    // ⓘ And none of it counts for anything: not one of those DIDs is in the authorised set, and none
    // of them minted a record here.
    let c = read(&spam);
    assert_eq!(
        c.statuses[&2],
        HeightStatus::Contested(vec!["x".into(), "y".into()])
    );
    assert!(c.withdrawn.is_empty());
}

#[test]
fn one_branch_id_with_two_contents_is_refused_rather_than_chosen_between() {
    // ⚠ A branch id is a hash of the record's own signed bytes, so two different records under one id
    // is the caller contradicting itself and not a fork. Taking either would be taking by arrival.
    let mut forged = split();
    let mut impostor = record("x", 2, Some("g"), "mallory");
    impostor.may_mint_next = members(&["mallory"]);
    forged.records.push(impostor);
    assert_eq!(
        canonicalize(&forged, EvidenceBudget::STANDARD),
        Err(Refusal::ContradictoryRecord("x".into()))
    );
}

// --- standing, the one rule both layers read -----------------------------------------------------

#[test]
fn standing_is_read_off_the_record_below_and_never_off_a_statement() {
    let e = split();
    let at_two = standing_at(&e, "x").expect("the record and its parent are here");
    assert_eq!(at_two.height, 2);
    assert_eq!(at_two.parent.as_deref(), Some("g"));
    assert_eq!(at_two.authorised, members(&["alice", "bob", "carol"]));

    // ⓘ At genesis there is no predecessor to read an authority off, and the answer is the founder.
    let at_one = standing_at(&e, "g").expect("genesis is here");
    assert_eq!(at_one.height, 1);
    assert_eq!(at_one.parent, None);
    assert_eq!(at_one.authorised, members(&["alice"]));
}

#[test]
fn a_statement_about_a_record_that_has_not_arrived_names_what_is_missing() {
    // ⚠⚠ **Not *wrong*, and that distinction is the whole point.** A statement naming a record this
    // reader has not fetched is one it cannot check *yet*; refusing it as malformed would make
    // delivery order decide which honest statements a channel ever holds.
    let e = split();
    assert_eq!(
        standing_at(&e, "unheard"),
        Err(Missing::Record("unheard".into()))
    );

    let orphan = ForkEvidence {
        creator: "alice".into(),
        records: vec![record("x", 2, Some("g"), "alice")],
        ..Default::default()
    };
    assert_eq!(standing_at(&orphan, "x"), Err(Missing::Parent("g".into())));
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
