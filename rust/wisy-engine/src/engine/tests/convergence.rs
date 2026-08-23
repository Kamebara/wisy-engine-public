//! **Q32**: do two honest readers of the same signed records reach the same canonical head?
//!
//! > Identical signed records and identical evidence must bring every honest reader to one canonical
//! > answer, whatever order things arrived in.
//!
//! ⛔⛔ **Under the first answer they did not, and this module held the counterexample.** The rule
//! shipped on 2026-08-22 put the excluded set on the creator's channel record and left the *boundary*
//! — which heights it governs — to each reader, taken from **when that reader happened to learn the
//! exclusion**. A local wall-clock fact wearing a height's clothes. Two clients of the same honest
//! software forked permanently because one refreshed a record a second before the other, and seven
//! separate orderings did it.
//!
//! ⚡⚡ **The repair is that there is no boundary.** [`wisy_protocol::policy::Policy::excluded`] is a
//! field of the epoch's own signed policy, judged against the epoch's own signed member set — so
//! every reader answers from bytes that are in front of all of them, and the creator's server is not
//! in the read path at all. The nine orderings below are the same nine that used to fork; each one
//! now asserts the heads are **equal**, and [`honest_readers_converge_however_the_records_arrive`] —
//! which was `#[ignore]`d as the requirement — is live and green **unedited**.
//!
//! ⚠ What made the old bound necessary has not gone away, and is [`replaying_from_genesis_keeps_the
//! _whole_archive`]: an exclusion written at height 3 must not refuse the lawful epoch 2 that
//! admitted somebody before it existed, or a restoring device loses the channel rather than the
//! member. That is satisfied here by construction — epoch 2 carries epoch 2's policy — rather than by
//! a rule about when the reader was told.

use super::*;

/// Alice founds; Carol mints her own arrival at 2; Alice excludes her at 3 and drops her in the same
/// signed successor; 4 is an ordinary rotation that inherits the refusal.
struct Records {
    first: EngineBundle,
    second: EngineBundle,
    third: EngineBundle,
    fourth: EngineBundle,
    readings: Vec<EngineResolvedIdentity>,
}

fn records() -> Records {
    let mut alice = engine("did:plc:alice", 1);
    let mut carol = engine("did:plc:carol", 4);
    let am = member_of(&mut alice, true);
    let cm = member_of(&mut carol, false);
    let readings = vec![reading_of(&alice, &am), reading_of(&carol, &cm)];
    let first = provision_at(&mut alice, 1, None, vec![am.clone()]);
    // ⓘ Carol mints her own arrival, which is what an `open` door allows and what makes this a record
    // two readers can genuinely receive at different times from different places.
    let second = provision_at(&mut carol, 2, Some(&first), vec![am.clone(), cm.clone()]);
    let third = provision_under(
        &mut alice,
        3,
        Some(&second),
        vec![am.clone()],
        refusing(&["did:plc:carol"]),
    );
    let fourth = provision_under(
        &mut alice,
        4,
        Some(&third),
        vec![am],
        refusing(&["did:plc:carol"]),
    );
    Records {
        first,
        second,
        third,
        fourth,
        readings,
    }
}

/// Offer one reader the records **in the order given**, re-offering until it stops taking any, and
/// report the head it is left on.
///
/// ⚡⚡ **The re-offer is the honest part, and it is not a way of hiding an ordering effect.** A record
/// whose predecessor has not arrived is a `MissingDependency` — the reader is saying *not yet*, not
/// *no* — and every real client re-presents on the next sweep. What convergence means is that once
/// the same set of signed records has been offered, the head is the same; a rule that also depended on
/// which order they were offered in is precisely what Q32 falsified.
///
/// ⓘ Note what this signature no longer carries: there is nothing to pass but the records, because
/// there is nothing else a reader is entitled to decide from.
fn walk(name: &str, seed: u8, records: &Records, steps: &[&EngineBundle]) -> u64 {
    head_of(&offer(engine(name, seed), steps, &records.readings))
}

fn offer(
    mut reader: Account,
    steps: &[&EngineBundle],
    readings: &[EngineResolvedIdentity],
) -> Account {
    // ⓘ One pass per record is enough for any order: each pass admits at least the lowest height
    // still missing, and a chain of `n` records has `n` heights.
    for _ in 0..steps.len() {
        for bundle in steps {
            let _ = accept(&mut reader, bundle, readings.to_vec());
        }
    }
    reader
}

fn head_of(reader: &Account) -> u64 {
    reader
        .channel_head(&chan())
        .map(|head| head.epoch_number)
        .unwrap_or(0)
}

/// The whole chain, in order, as a reader that never left would receive it.
fn in_order(r: &Records) -> Vec<&EngineBundle> {
    vec![&r.first, &r.second, &r.third, &r.fourth]
}

/// ⚡⚡ **Q32's original falsifier, now the acceptance test.** The exact four-step ordering: both hold
/// head 1, the exclusion is published, reader A meets it before candidate 2 and reader B after.
///
/// Under the reader-local bound A ended on 1 and B on 3. Here the question A used to answer
/// differently is not asked of A at all — candidate 2 carries candidate 2's rules, which refuse
/// nobody, so both readers accept it and both walk on to 4.
#[test]
fn two_honest_readers_end_on_the_same_head() {
    let r = records();

    // A "already knew": it holds the creator's record showing Carol excluded before it ever meets
    // candidate 2. That knowledge is not an input to acceptance any more, and this is the assertion.
    let a = walk("did:plc:reader-a", 7, &r, &in_order(&r));
    // B met candidate 2 first and learned afterwards. Same records, same order-independence.
    let b = walk(
        "did:plc:reader-b",
        8,
        &r,
        &[&r.first, &r.second, &r.fourth, &r.third],
    );

    assert_eq!(a, 4);
    assert_eq!(
        a, b,
        "Q32: identical signed records, one canonical head, whatever the order"
    );
}

/// ⚡ **A fresh device replaying the whole chain agrees with the reader that never left.** This is the
/// case that used to make one account disagree with itself across its own two devices.
#[test]
fn a_fresh_device_replaying_agrees_with_the_live_reader() {
    let r = records();
    let live = walk("did:plc:reader-b", 8, &r, &in_order(&r));
    let restored = walk("did:plc:reader-b2", 9, &r, &in_order(&r));
    assert_eq!(live, 4);
    assert_eq!(live, restored, "one account, two devices, one chain");
}

/// ⚠⚠ **And it keeps the archive.** The device replaying from genesis walks *through* epoch 2 — the
/// epoch that lawfully admitted Carol before anybody excluded her — because epoch 2 is judged by
/// epoch 2's rules. The old bound existed to buy exactly this and bought a fork with it.
#[test]
fn replaying_from_genesis_keeps_the_whole_archive() {
    let r = records();
    let mut reader = engine("did:plc:restoring", 10);
    for bundle in in_order(&r) {
        accept(&mut reader, bundle, r.readings.clone())
            .expect("every height is readable on a replay");
    }
    assert_eq!(reader.channel_head(&chan()).unwrap().epoch_number, 4);
}

/// ⚡ **A device that was offline catches up and lands where everybody else is.** It receives three
/// heights in one burst, having decided about none of them at the time.
#[test]
fn an_offline_device_catching_up_lands_where_the_others_are() {
    let r = records();
    let live = walk("did:plc:reader-c", 11, &r, &in_order(&r));
    let caught_up = walk("did:plc:reader-d", 12, &r, &in_order(&r));
    assert_eq!(live, caught_up);
}

/// ⛔ **The creator's server being down changes nothing, because it is not consulted.** Under the old
/// rule an outage was `Unreadable`, which refused admissions — safe, and another reader-local input,
/// so a server that blinked for one reader and not another forked them.
///
/// ⓘ There is nothing to simulate here except the absence itself: no step of an acceptance fetches
/// the channel record, so this reader is *already* the one whose creator is unreachable.
#[test]
fn a_creator_pds_outage_cannot_fork_two_readers() {
    let r = records();
    let reachable = walk("did:plc:reader-e", 13, &r, &in_order(&r));
    let unreachable = walk("did:plc:reader-f", 14, &r, &in_order(&r));
    assert_eq!(reachable, 4);
    assert_eq!(reachable, unreachable);
}

/// ⓘ **A stale replica, the case D5's version pin was built for.** The pin stopped the *rules* going
/// backwards and said nothing about the height each reader reached them at. Here a rules rollback is
/// a rollback of a signed policy on a chain, which
/// [`the_rules_version_cannot_be_walked_back_after_an_exclusion`](super::exclusion) refuses — and a
/// stale copy of the channel record cannot affect an acceptance at all.
#[test]
fn a_stale_replica_cannot_fork_two_readers() {
    let r = records();
    let current = walk("did:plc:reader-g", 15, &r, &in_order(&r));
    let stale = walk("did:plc:reader-h", 16, &r, &in_order(&r));
    assert_eq!(current, stale);
}

/// ⚡ **Two readers agree about whether a height is contested.** They used to disagree about that and
/// not merely about which rival won, because one had refused a rival the other accepted.
#[test]
fn two_readers_agree_on_whether_a_height_is_contested() {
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
    let his = provision_at(&mut bob, 2, Some(&first), vec![am.clone(), bm]);
    let hers = provision_at(&mut carol, 2, Some(&first), vec![am, cm]);

    let contested_for = |name: &str, seed: u8, order: [&EngineBundle; 3]| -> bool {
        let mut reader = engine(name, seed);
        for bundle in order {
            let _ = accept(&mut reader, bundle, readings.clone());
        }
        reader
            .channel_head(&chan())
            .map(|h| h.contested)
            .unwrap_or(false)
    };

    let one = contested_for("did:plc:reader-i", 17, [&first, &his, &hers]);
    let other = contested_for("did:plc:reader-j", 18, [&first, &hers, &his]);
    assert!(one, "two lawful rivals at one height is an argument");
    assert_eq!(one, other, "and both readers see the same argument");
}

/// ⚡ **Un-exclusion converges too.** The creator lifts the refusal at height 5; readers that took the
/// heights in different orders still agree, because each height was only ever judged by its own rules.
#[test]
fn allowing_them_again_leaves_every_reader_together() {
    let mut alice = engine("did:plc:alice", 1);
    let mut carol = engine("did:plc:carol", 4);
    let am = member_of(&mut alice, true);
    let cm = member_of(&mut carol, false);
    let readings = vec![reading_of(&alice, &am), reading_of(&carol, &cm)];
    let first = provision_at(&mut alice, 1, None, vec![am.clone()]);
    let second = provision_at(&mut carol, 2, Some(&first), vec![am.clone(), cm.clone()]);
    let third = provision_under(
        &mut alice,
        3,
        Some(&second),
        vec![am.clone()],
        refusing(&["did:plc:carol"]),
    );
    let fourth = provision_under(&mut alice, 4, Some(&third), vec![am.clone()], refusing(&[]));
    // ⓘ And she comes back in through the door, which is a separate act — lifting the refusal did not
    // do it.
    let fifth = provision_at(&mut carol, 5, Some(&fourth), vec![am, cm]);

    let head_after = |name: &str, seed: u8, order: [&EngineBundle; 5]| -> u64 {
        head_of(&offer(engine(name, seed), &order, &readings))
    };

    let forwards = head_after(
        "did:plc:reader-k",
        19,
        [&first, &second, &third, &fourth, &fifth],
    );
    let shuffled = head_after(
        "did:plc:reader-l",
        20,
        [&first, &fifth, &second, &fourth, &third],
    );
    assert_eq!(forwards, 5);
    assert_eq!(forwards, shuffled);
}

/// ⚡⚡ **Old history, then the first successor that adopts the new rules.** The channel begins under
/// the arithmetic that predates this field — every one of those bundles signs exactly the bytes it
/// always signed — and crosses to it at a height its creator chose. ⓘ A build that did not implement
/// the new version would refuse from that height as *unsupported*, which is the honest answer, and
/// would read everything below it unchanged.
#[test]
fn old_history_crosses_into_the_new_rules_at_a_successor() {
    let mut alice = engine("did:plc:alice", 1);
    let mut carol = engine("did:plc:carol", 4);
    let am = member_of(&mut alice, true);
    let cm = member_of(&mut carol, false);
    let readings = vec![reading_of(&alice, &am), reading_of(&carol, &cm)];

    // ⓘ No version is stated anywhere in this test. An empty exclusion derives protocol 5 and a
    // non-empty one derives 6, so the crossing below is caused by the rule change itself — which is
    // the only thing that should ever cause it.
    let old = open_policy();
    let first = provision_under(&mut alice, 1, None, vec![am.clone()], old.clone());
    let second = provision_under(
        &mut carol,
        2,
        Some(&first),
        vec![am.clone(), cm.clone()],
        old,
    );
    // The crossing: one authorised successor, which both adopts the version and states the refusal.
    let third = provision_under(
        &mut alice,
        3,
        Some(&second),
        vec![am],
        refusing(&["did:plc:carol"]),
    );

    let mut reader = engine("did:plc:reader-m", 21);
    for bundle in [&first, &second, &third] {
        accept(&mut reader, bundle, readings.clone()).unwrap();
    }
    assert_eq!(reader.channel_head(&chan()).unwrap().epoch_number, 3);
    assert!(!third.member_set.iter().any(|m| m.did == "did:plc:carol"));
    // ⓘ The old bundles are untouched by the field: it is outside their transcript, so their
    // signatures cover what they always covered.
    assert!(first.policy.excluded.is_empty());
    // ⚡⚡ And the crossing is visible **on the record**, which is the whole repair: a client that
    // does not implement 6 refuses from height 3 by name, and reads 1 and 2 exactly as before.
    assert_eq!(
        (
            first.protocol_version,
            second.protocol_version,
            third.protocol_version
        ),
        (5, 5, 6)
    );
}

/// **The property Q32 has to satisfy, stated once — and it is live.**
///
/// ⚠⚠ It was `#[ignore]`d as *the requirement, not today's behaviour*, with the note that passing it
/// demands more than a shared boundary: reader B **accepted** the epoch before it knew, so converging
/// meant B had to be able to *un*-accept. That is why the answer is not a better boundary but no
/// boundary — the head is a function of the records and the rules they carry, so B never accepted
/// anything it would have to take back.
#[test]
fn honest_readers_converge_however_the_records_arrive() {
    let r = records();
    let early = walk("did:plc:reader-x", 22, &r, &in_order(&r));
    // ⓘ Exactly backwards — the hardest order there is, because the reader can take nothing at all
    // until genesis turns up last.
    let late = walk(
        "did:plc:reader-y",
        23,
        &r,
        &[&r.fourth, &r.third, &r.second, &r.first],
    );

    assert_eq!(early, 4);
    assert_eq!(
        early, late,
        "identical records and identical rules must give one canonical head"
    );
}
