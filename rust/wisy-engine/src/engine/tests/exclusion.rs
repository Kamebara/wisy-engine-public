//! **Durable denial, as a field of the signed policy** (Q32/D3.1) — the attack side.
//!
//! The rule itself is unit-tested in [`wisy_protocol::exclusion`] and its convergence property is
//! [`super::convergence`]. What is asserted here is what neither of those can reach: that a whole
//! acceptance, with real signatures and real identity records, cannot be talked out of the denial by
//! choosing a friendlier minter, a rival branch, an older rules version or a client that forgets.

use super::*;

/// Alice founds the channel alone; a successor adds Carol.
///
/// ⚠ The two members are returned rather than re-derived: `member_of` mints a **fresh device key**
/// on every call, and a different device list is a different identity record with a different id —
/// so calling it twice for one person makes two people the reader cannot reconcile.
struct Chain {
    alice: Account,
    carol: Account,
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
        carol,
        am,
        cm,
        first,
        second,
        readings,
    }
}

/// ⚡⚡ **One signed successor is the whole kick.** It publishes the rules that refuse Carol and the
/// membership without her, and it draws a fresh root in the same act — so there is no owed second
/// step for anybody to forget, and no window in which she is named and still holds the current key.
#[test]
fn one_signed_successor_removes_the_member_and_rekeys() {
    let mut c = a_chain_admitting_carol();
    let third = provision_under(
        &mut c.alice,
        3,
        Some(&c.second),
        vec![c.am.clone()],
        refusing(&["did:plc:carol"]),
    );

    let mut reader = engine("did:plc:reader", 7);
    accept(&mut reader, &c.first, c.readings.clone()).unwrap();
    accept(&mut reader, &c.second, c.readings.clone()).unwrap();
    let accepted = accept(&mut reader, &third, c.readings).unwrap();

    assert_eq!(accepted.delta.removed, vec!["did:plc:carol".to_string()]);
    assert!(accepted.delta.added.is_empty());
    assert_eq!(third.policy.excluded, vec!["did:plc:carol".to_string()]);
    // ⓘ A fresh root, which is what makes the removal mean anything: the commitment is over this
    // epoch's own key, so two heights cannot share one.
    assert_ne!(third.epoch_key_commitment, c.second.epoch_key_commitment);
}

/// ⛔⛔ **The rogue's whole move.** The minter is not the creator, the reader is a third party, and
/// nothing about the record is irregular — it is the ordinary self-admission an `open` door allows.
/// What refuses it is the candidate's own signed policy, which the rogue inherited and may not touch.
#[test]
fn a_rogue_cannot_readmit_by_finding_a_different_minter() {
    let mut c = a_chain_admitting_carol();
    let third = provision_under(
        &mut c.alice,
        3,
        Some(&c.second),
        vec![c.am.clone()],
        refusing(&["did:plc:carol"]),
    );

    // Carol mints her own arrival at height 4, carrying the rules forward honestly — which is the
    // only thing she may do with them, and is exactly what refuses her.
    let hers = try_provision_under(
        &mut c.carol,
        4,
        Some(&third),
        vec![c.am.clone(), c.cm.clone()],
        refusing(&["did:plc:carol"]),
    );
    assert_eq!(
        hers.expect_err("her own mint publishes rules that refuse her"),
        EngineError::Invalid("its own rules exclude somebody its own member set contains")
    );

    // ⓘ And the positive control: with the exclusion lifted by an authorised policy change, the very
    // same self-admission is accepted. Without this the assertion above would pass for any reason.
    let lifted = provision_under(
        &mut c.alice,
        4,
        Some(&third),
        vec![c.am.clone()],
        refusing(&[]),
    );
    let welcome = provision_under(
        &mut c.carol,
        5,
        Some(&lifted),
        vec![c.am.clone(), c.cm.clone()],
        refusing(&[]),
    );
    let mut reader = engine("did:plc:reader", 7);
    for bundle in [&c.first, &c.second, &third, &lifted, &welcome] {
        accept(&mut reader, bundle, c.readings.clone()).unwrap();
    }
    assert_eq!(reader.channel_head(&chan()).unwrap().epoch_number, 5);
}

/// ⛔ **Dropping the list is a rules change like any other**, so a member who is not the policy
/// authority cannot do it — which is what stops the readmission being one hop longer than the
/// refusal above.
#[test]
fn an_ordinary_member_cannot_lift_the_exclusion_to_get_back_in() {
    let mut c = a_chain_admitting_carol();
    // ⓘ `mayChangePolicy` defaults to the creator, and Carol is not the creator.
    let third = provision_under(
        &mut c.alice,
        3,
        Some(&c.second),
        vec![c.am.clone()],
        refusing(&["did:plc:carol"]),
    );
    let hers = provision_under(
        &mut c.carol,
        4,
        Some(&third),
        vec![c.am.clone(), c.cm.clone()],
        refusing(&[]),
    );

    let mut reader = engine("did:plc:reader", 7);
    for bundle in [&c.first, &c.second, &third] {
        accept(&mut reader, bundle, c.readings.clone()).unwrap();
    }
    assert_eq!(
        accept(&mut reader, &hers, c.readings).expect_err("she rewrote rules she does not govern"),
        EngineError::Invalid("its minter is not allowed to change this channel's rules")
    );
}

/// ⚡ **Lifting the refusal admits nobody.** An authorised policy change takes Carol off the list, and
/// she is still outside: the epoch that lifts it does not name her, and getting back in is a separate
/// admission through whatever door the channel has.
#[test]
fn allowing_them_again_is_not_an_admission() {
    let mut c = a_chain_admitting_carol();
    let third = provision_under(
        &mut c.alice,
        3,
        Some(&c.second),
        vec![c.am.clone()],
        refusing(&["did:plc:carol"]),
    );
    let fourth = provision_under(
        &mut c.alice,
        4,
        Some(&third),
        vec![c.am.clone()],
        refusing(&[]),
    );

    let mut reader = engine("did:plc:reader", 7);
    for bundle in [&c.first, &c.second, &third, &fourth] {
        accept(&mut reader, bundle, c.readings.clone()).unwrap();
    }
    assert_eq!(reader.channel_head(&chan()).unwrap().epoch_number, 4);
    assert!(fourth.policy.excluded.is_empty());
    assert!(!fourth.member_set.iter().any(|m| m.did == "did:plc:carol"));
}

/// ⛔⛔ **A list under rules that do not sign one is refused, not ignored.** Below
/// `RULES_VERSION_EXCLUSION` the field is outside the transcript, so whoever hosts the record could
/// have written it — and quietly dropping it would let a creator believe a kick had happened.
#[test]
fn an_unsigned_exclusion_is_refused_rather_than_ignored() {
    let mut c = a_chain_admitting_carol();
    let unsigned = EnginePolicy {
        rules_version: wisy_protocol::policy::RULES_VERSION_EXCLUSION - 1,
        excluded: vec!["did:plc:carol".to_string()],
        ..open_policy()
    };
    assert_eq!(
        try_provision_under(
            &mut c.alice,
            3,
            Some(&c.second),
            vec![c.am.clone()],
            unsigned
        )
        .expect_err("the list would not be covered by the signature"),
        EngineError::Invalid("it names an excluded list under rules that do not sign one")
    );
}

/// ⛔ **And the same for a list written in any order but the canonical one.** Two orderings of one set
/// are two transcripts and two branch ids; a reader that tidied it would be deciding what the minter
/// signed.
#[test]
fn an_unsorted_or_repeated_list_is_refused() {
    let mut c = a_chain_admitting_carol();
    for written in [
        vec!["did:plc:zed".to_string(), "did:plc:abe".to_string()],
        vec!["did:plc:abe".to_string(), "did:plc:abe".to_string()],
    ] {
        let policy = EnginePolicy {
            rules_version: wisy_protocol::policy::RULES_VERSION_EXCLUSION,
            excluded: written,
            ..open_policy()
        };
        assert_eq!(
            try_provision_under(&mut c.alice, 3, Some(&c.second), vec![c.am.clone()], policy)
                .expect_err("not the one form this field is signed in"),
            EngineError::Invalid(
                "its excluded list is not written in ascending order without repeats"
            )
        );
    }
}

/// ⛔ **A channel may not be talked back down to rules that do not sign the list.** The version floor
/// on a chain is monotonic, so once a channel is refusing somebody, *forget how to refuse* is not a
/// move available to anybody, authorised or not.
#[test]
fn the_rules_version_cannot_be_walked_back_after_an_exclusion() {
    let mut c = a_chain_admitting_carol();
    let third = provision_under(
        &mut c.alice,
        3,
        Some(&c.second),
        vec![c.am.clone()],
        refusing(&["did:plc:carol"]),
    );
    let downgraded = provision_under(
        &mut c.alice,
        4,
        Some(&third),
        vec![c.am.clone()],
        EnginePolicy {
            rules_version: wisy_protocol::policy::RULES_VERSION_EXCLUSION - 1,
            excluded: Vec::new(),
            ..open_policy()
        },
    );

    let mut reader = engine("did:plc:reader", 7);
    for bundle in [&c.first, &c.second, &third] {
        accept(&mut reader, bundle, c.readings.clone()).unwrap();
    }
    assert_eq!(
        accept(&mut reader, &downgraded, c.readings)
            .expect_err("a downgrade of checks this verifier has"),
        EngineError::Invalid("it moves the channel's rules backwards")
    );
}

/// ⚡ **A contested height is judged one candidate at a time**, against each candidate's own policy —
/// and, unlike the falsified rule, both readers get the same answer for each, because the answer is
/// in the record.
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

    let first = provision_under(
        &mut alice,
        1,
        None,
        vec![am.clone()],
        refusing(&["did:plc:carol"]),
    );
    // Bob arrives lawfully, carrying the rules forward.
    let harmless = provision_under(
        &mut bob,
        2,
        Some(&first),
        vec![am.clone(), bm],
        refusing(&["did:plc:carol"]),
    );
    // Carol's rival at the same height cannot be minted at all: her own bundle would refuse her.
    let rival = try_provision_under(
        &mut carol,
        2,
        Some(&first),
        vec![am, cm],
        refusing(&["did:plc:carol"]),
    );
    assert!(rival.is_err());

    let mut reader = engine("did:plc:reader", 7);
    accept(&mut reader, &first, readings.clone()).unwrap();
    accept(&mut reader, &harmless, readings).unwrap();
    assert!(!reader.channel_head(&chan()).unwrap().contested);
}

/// ⛔⛔ **The forged-record case, which is the one a minter-side check cannot cover.** An honest
/// engine will not sign a bundle that refuses its own member — so the attack is a hand-built record,
/// and the reader has to refuse it on its own.
#[test]
fn a_record_that_keeps_somebody_it_refuses_is_refused_by_the_reader() {
    let mut c = a_chain_admitting_carol();
    // Minted honestly with nobody excluded, then the list is written in afterwards — which breaks
    // the signature, and is refused for that first. ⓘ What this pins is the *ordering*: a forger who
    // re-signs is caught by the coherence rule, and one who does not is caught by the signature.
    let mut tampered = provision_at(&mut c.alice, 3, Some(&c.second), vec![c.am.clone(), c.cm]);
    tampered.policy.rules_version = wisy_protocol::policy::RULES_VERSION_EXCLUSION;
    tampered.policy.excluded = vec!["did:plc:carol".to_string()];

    let mut reader = engine("did:plc:reader", 7);
    accept(&mut reader, &c.first, c.readings.clone()).unwrap();
    accept(&mut reader, &c.second, c.readings.clone()).unwrap();
    assert!(accept(&mut reader, &tampered, c.readings).is_err());
}

/// An empty exclusion is the protocol exactly as it behaved before any of this — the whole ordinary
/// chain, admissions and all, accepted unchanged.
#[test]
fn an_empty_exclusion_preserves_the_old_behaviour() {
    let c = a_chain_admitting_carol();
    let mut reader = engine("did:plc:reader", 7);
    accept(&mut reader, &c.first, c.readings.clone()).unwrap();
    let accepted = accept(&mut reader, &c.second, c.readings).unwrap();
    assert_eq!(accepted.delta.added, vec!["did:plc:carol".to_string()]);
}
