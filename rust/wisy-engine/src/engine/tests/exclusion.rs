//! **D3's accept side**: the constraint applied to the delta `accept_epoch` computed for itself.
//!
//! The protocol-level rule and its bounds are unit-tested in [`wisy_protocol::exclusion`]. What is
//! asserted here is the thing those tests structurally cannot reach: that the constraint sits
//! *inside* one acceptance, judged against a delta derived from two signed member sets, so a rogue
//! cannot get past it by choosing a friendlier minter, a rival branch, or a client that forgets.

use super::*;

fn out(dids: &[&str]) -> EngineExclusion {
    EngineExclusion::Known {
        excluded: dids.iter().map(|s| (*s).to_string()).collect(),
        binds_from: 0,
    }
}

fn accept_under(
    reader: &mut Engine,
    next: &EngineBundle,
    resolved: Vec<EngineResolvedIdentity>,
    exclusion: EngineExclusion,
) -> Result<EngineAcceptedEpoch> {
    reader.accept_epoch(EngineAcceptParams {
        next: next.clone(),
        founded_by: "did:plc:alice".into(),
        resolved,
        exclusion,
    })
}

/// Alice founds the channel alone; a successor adds Carol.
///
/// ⚠ The two members are returned rather than re-derived: `member_of` mints a **fresh device key**
/// on every call, and a different device list is a different identity record with a different id —
/// so calling it twice for one person makes two people the reader cannot reconcile.
struct Chain {
    alice: Account,
    am: EngineMember,
    cm: EngineMember,
    first: EngineBundle,
    second: EngineBundle,
    readings: Vec<EngineResolvedIdentity>,
}

fn a_chain_admitting_carol() -> Chain {
    let mut alice = engine("did:plc:alice", 1);
    let mut carol = engine("did:plc:carol", 4);
    let am = member_of(&mut alice, true);
    let cm = member_of(&mut carol, false);
    let readings = vec![reading_of(&alice, &am), reading_of(&carol, &cm)];
    let first = provision_at(&mut alice, 1, None, vec![am.clone()]);
    let second = provision_at(&mut alice, 2, Some(&first), vec![am.clone(), cm.clone()]);
    Chain {
        alice,
        am,
        cm,
        first,
        second,
        readings,
    }
}

#[test]
fn an_excluded_newcomer_is_refused_at_acceptance() {
    let c = a_chain_admitting_carol();
    let mut reader = engine("did:plc:reader", 7);

    accept_under(
        &mut reader,
        &c.first,
        c.readings.clone(),
        out(&["did:plc:carol"]),
    )
    .unwrap();
    let refusal = accept_under(&mut reader, &c.second, c.readings, out(&["did:plc:carol"]))
        .expect_err("the epoch admits somebody this channel's rules exclude");
    assert_eq!(
        refusal,
        EngineError::Invalid("it admits somebody this channel's own rules exclude")
    );
}

/// ⚡⚡ **The rogue's whole move, and it is the reason the check is here rather than in a client.**
/// The minter is not the creator, the reader is a third party, and nothing about the record is wrong
/// — it is the ordinary self-admission an `open` door allows. What refuses it is the constraint, on
/// a delta this engine computed.
#[test]
fn a_rogue_cannot_readmit_by_finding_a_different_minter() {
    let mut alice = engine("did:plc:alice", 1);
    let mut carol = engine("did:plc:carol", 4);
    let am = member_of(&mut alice, true);
    let cm = member_of(&mut carol, false);
    let readings = vec![reading_of(&alice, &am), reading_of(&carol, &cm)];

    let first = provision_at(&mut alice, 1, None, vec![am.clone()]);
    // Carol mints her own arrival — a portable admission, and Alice never touched it.
    let hers = provision_at(&mut carol, 2, Some(&first), vec![am, cm]);

    let mut reader = engine("did:plc:reader", 7);
    accept_under(
        &mut reader,
        &first,
        readings.clone(),
        out(&["did:plc:carol"]),
    )
    .unwrap();
    assert!(accept_under(
        &mut reader,
        &hers,
        readings.clone(),
        out(&["did:plc:carol"])
    )
    .is_err());

    // ⓘ And the positive control: with nobody excluded, the very same record is accepted. Without
    // this the test above would pass for any reason at all.
    let mut open_reader = engine("did:plc:reader2", 8);
    accept_under(&mut open_reader, &first, readings.clone(), out(&[])).unwrap();
    accept_under(&mut open_reader, &hers, readings, out(&[])).unwrap();
}

/// An excluded member already inside the current head does **not** invalidate that head. What their
/// presence means is a rotation is owed, and the answer is the next mint.
#[test]
fn a_present_member_does_not_invalidate_the_head_they_are_in() {
    let c = a_chain_admitting_carol();
    let mut reader = engine("did:plc:reader", 7);

    // Read the chain while nobody is excluded — Carol is now in the head.
    accept_under(&mut reader, &c.first, c.readings.clone(), out(&[])).unwrap();
    accept_under(&mut reader, &c.second, c.readings.clone(), out(&[])).unwrap();

    // The creator now excludes her. Re-presenting the head is still accepted: it adds nobody.
    let again = accept_under(&mut reader, &c.second, c.readings, out(&["did:plc:carol"])).unwrap();
    assert_eq!(again.epoch_id, c.second.epoch_id);
}

/// ⚡ And the next lawful successor is what actually removes them — a mint, not a refusal.
#[test]
fn the_next_lawful_successor_takes_them_off() {
    let mut c = a_chain_admitting_carol();
    let third = provision_at(&mut c.alice, 3, Some(&c.second), vec![c.am.clone()]);

    let mut reader = engine("did:plc:reader", 7);
    accept_under(&mut reader, &c.first, c.readings.clone(), out(&[])).unwrap();
    accept_under(&mut reader, &c.second, c.readings.clone(), out(&[])).unwrap();

    // It adds nobody, so the constraint does not touch it, and Carol is gone from the member set.
    let accepted = accept_under(&mut reader, &third, c.readings, out(&["did:plc:carol"])).unwrap();
    assert_eq!(accepted.delta.removed, vec!["did:plc:carol".to_string()]);
    assert!(accepted.delta.added.is_empty());
}

/// ⛔⛔ Fail-closed. A reader that could not establish the rules accepts no admission at all — the
/// alternative reads *I could not ask* as *nobody is excluded*, which hands an excluded member a
/// fresh key on the creator's first bad minute.
#[test]
fn unreadable_rules_stop_an_admission() {
    let c = a_chain_admitting_carol();
    let mut reader = engine("did:plc:reader", 7);

    accept_under(
        &mut reader,
        &c.first,
        c.readings.clone(),
        EngineExclusion::Unreadable,
    )
    .unwrap();
    assert_eq!(
        accept_under(
            &mut reader,
            &c.second,
            c.readings,
            EngineExclusion::Unreadable
        )
        .expect_err("it admits somebody and the rules could not be read"),
        EngineError::Invalid("it admits somebody and this channel's rules could not be read")
    );
}

/// ⚡ A quiet channel survives an unreachable channel record. Genesis and any epoch that adds
/// nobody are outside this rule entirely, so reading does not stop when the creator's server does.
#[test]
fn unreadable_rules_do_not_stop_reading_a_channel_that_admits_nobody() {
    let mut c = a_chain_admitting_carol();
    let third = provision_at(&mut c.alice, 3, Some(&c.second), vec![c.am.clone()]);

    let mut reader = engine("did:plc:reader", 7);
    accept_under(
        &mut reader,
        &c.first,
        c.readings.clone(),
        EngineExclusion::Unreadable,
    )
    .unwrap();
    accept_under(&mut reader, &c.second, c.readings.clone(), out(&[])).unwrap();
    accept_under(&mut reader, &third, c.readings, EngineExclusion::Unreadable).unwrap();
}

/// ⚠⚠ **History below the bound is replayed, not judged.** A device restoring an account walks the
/// chain from genesis; if today's exclusion refused the epoch that admitted the person *before* the
/// creator excluded them, the chain would break at that height and the whole channel would be lost
/// to enforce one membership decision.
#[test]
fn history_below_the_bound_is_replayed_rather_than_judged() {
    let mut c = a_chain_admitting_carol();
    // Epoch 3 takes Carol off; epoch 4 puts her back — the readmission the exclusion exists to stop.
    let third = provision_at(&mut c.alice, 3, Some(&c.second), vec![c.am.clone()]);
    let fourth = provision_at(
        &mut c.alice,
        4,
        Some(&third),
        vec![c.am.clone(), c.cm.clone()],
    );
    let (first, second, readings) = (c.first, c.second, c.readings);

    // What a device restoring this account knows: Carol is excluded, and the height it is deciding
    // about starts at 4. Everything below is history it is walking, not judging.
    let bound = EngineExclusion::Known {
        excluded: vec!["did:plc:carol".to_string()],
        binds_from: 4,
    };
    let mut restoring = engine("did:plc:restoring", 7);
    accept_under(&mut restoring, &first, readings.clone(), bound.clone()).unwrap();
    // ⚡ Epoch 2 admits Carol and is accepted anyway — refusing here would break the chain and lose
    // the channel, rather than removing one member from it.
    accept_under(&mut restoring, &second, readings.clone(), bound.clone()).unwrap();
    accept_under(&mut restoring, &third, readings.clone(), bound.clone()).unwrap();
    // And the candidate at the bound is judged.
    assert!(accept_under(&mut restoring, &fourth, readings, bound).is_err());
}

/// ⚡ The constraint is applied to **each candidate on its own**, so a contested height is judged
/// twice rather than once. A rival that admits nobody excluded is accepted; its twin that does is
/// refused, and the refusal of one says nothing about the other.
#[test]
fn a_contested_height_is_judged_one_candidate_at_a_time() {
    let mut alice = engine("did:plc:alice", 1);
    let mut bob = engine("did:plc:bob", 2);
    let mut carol = engine("did:plc:carol", 4);
    let (am, bm, cm) = (
        member_of(&mut alice, true),
        member_of(&mut bob, false),
        member_of(&mut carol, false),
    );
    let readings = vec![
        reading_of(&alice, &am),
        reading_of(&bob, &bm),
        reading_of(&carol, &cm),
    ];

    let first = provision_at(&mut alice, 1, None, vec![am.clone()]);
    // ⓘ Two rivals at one height, each minted by the newcomer it carries — the ordinary shape of a
    // contest under an `open` door, and the only way one engine can produce both.
    let harmless = provision_at(&mut bob, 2, Some(&first), vec![am.clone(), bm]);
    let rival = provision_at(&mut carol, 2, Some(&first), vec![am, cm]);

    let mut reader = engine("did:plc:reader", 7);
    accept_under(
        &mut reader,
        &first,
        readings.clone(),
        out(&["did:plc:carol"]),
    )
    .unwrap();
    accept_under(
        &mut reader,
        &harmless,
        readings.clone(),
        out(&["did:plc:carol"]),
    )
    .unwrap();
    assert!(accept_under(&mut reader, &rival, readings, out(&["did:plc:carol"])).is_err());
}

/// An empty exclusion is the protocol exactly as it behaved before D3 — the whole ordinary chain,
/// admissions and all, accepted unchanged.
#[test]
fn an_empty_exclusion_preserves_the_old_behaviour() {
    let c = a_chain_admitting_carol();
    let mut reader = engine("did:plc:reader", 7);
    accept_under(&mut reader, &c.first, c.readings.clone(), out(&[])).unwrap();
    let accepted = accept_under(&mut reader, &c.second, c.readings, out(&[])).unwrap();
    assert_eq!(accepted.delta.added, vec!["did:plc:carol".to_string()]);
}
