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

/// ⛔⛔ **A list at a version that does not sign one is refused, not ignored — and the signature
/// cannot catch it.** Under protocol 5 `excluded` is outside the transcript, so a record carrying one
/// **verifies perfectly**: whoever hosts it could have written the list, and every byte still checks
/// out. ⚡ That is the whole reason this refusal exists as its own rule rather than as a consequence
/// of the signature, and quietly dropping the field would let a creator believe a kick had happened.
#[test]
fn an_unsigned_exclusion_verifies_and_is_still_refused() {
    let mut c = a_chain_admitting_carol();
    // An honest protocol-5 rotation that drops Carol — no exclusion, so nothing is signed about her.
    let mut smuggled = provision_at(&mut c.alice, 3, Some(&c.second), vec![c.am.clone()]);
    assert_eq!(smuggled.protocol_version, 5);
    // …and the denial written in afterwards, by anybody at all.
    smuggled.policy.excluded = vec!["did:plc:carol".to_string()];

    // ⚡ The signature still checks out. This is not a forgery a verifier can see.
    verify_epoch_bundle(&smuggled).expect("protocol 5 does not cover this field");

    let mut reader = engine("did:plc:reader", 7);
    accept(&mut reader, &c.first, c.readings.clone()).unwrap();
    accept(&mut reader, &c.second, c.readings.clone()).unwrap();
    assert_eq!(
        accept(&mut reader, &smuggled, c.readings).expect_err("a denial nobody signed"),
        EngineError::Invalid(
            "it names an excluded list under a protocol version that does not sign one"
        )
    );
}

/// ⚡⚡ **The version is derived from the policy, never chosen** — so an ordinary channel stays on
/// protocol 5 and stays readable by every client already shipped, and the height that first refuses
/// somebody is the height that crosses to 6.
#[test]
fn only_the_epoch_that_refuses_somebody_crosses_to_the_new_version() {
    let mut c = a_chain_admitting_carol();
    assert_eq!(c.first.protocol_version, 5);
    assert_eq!(c.second.protocol_version, 5);

    let kick = provision_under(
        &mut c.alice,
        3,
        Some(&c.second),
        vec![c.am.clone()],
        refusing(&["did:plc:carol"]),
    );
    assert_eq!(kick.protocol_version, 6);

    // ⚠ And it does not fall back when the list empties: the floor is the predecessor's version.
    let lifted = provision_under(
        &mut c.alice,
        4,
        Some(&kick),
        vec![c.am.clone()],
        open_policy(),
    );
    assert_eq!(lifted.protocol_version, 6);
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

/// ⛔ **A channel may not be talked back down to a version that does not sign the list.** Once a
/// channel is on protocol 6, *forget how to refuse* is not a move available to anybody, authorised or
/// not — because the older transcript cannot express what the newer one signed.
///
/// ⚠⚠ **The downgrade is a perfectly valid record, which is what makes the rule necessary.** A minter
/// that simply omits the predecessor's version derives protocol 5 from an empty list and signs it
/// honestly; nothing about the bytes is wrong. Only the chain knows it is a step backwards.
#[test]
fn the_protocol_version_cannot_be_walked_back_after_an_exclusion() {
    let mut c = a_chain_admitting_carol();
    let third = provision_under(
        &mut c.alice,
        3,
        Some(&c.second),
        vec![c.am.clone()],
        refusing(&["did:plc:carol"]),
    );
    assert_eq!(third.protocol_version, 6);

    // ⓘ Minted straight through `provision_epoch` so the predecessor's version can be withheld —
    // which is exactly what an attacker, or a careless client, would do.
    let downgraded = c
        .alice
        .provision_epoch(EngineProvisionParams {
            channel: chan(),
            epoch_id: "chan_epoch_4".into(),
            epoch_number: 4,
            previous_epoch_id: Some(third.epoch_id.clone()),
            previous_member_set_hash: Some(third.member_set_hash.clone()),
            previous_branch_id: Some(branch_id_of(&third).unwrap()),
            previous_protocol_version: None,
            created_at: NOW,
            policy: open_policy(),
            members: vec![c.am.clone()],
            admissions: vec![],
            renewals: vec![],
        })
        .expect("nothing about these bytes is wrong");
    assert_eq!(downgraded.protocol_version, 5);
    verify_epoch_bundle(&downgraded).expect("it is honestly signed under protocol 5");

    let mut reader = engine("did:plc:reader", 7);
    for bundle in [&c.first, &c.second, &third] {
        accept(&mut reader, bundle, c.readings.clone()).unwrap();
    }
    assert_eq!(
        accept(&mut reader, &downgraded, c.readings)
            .expect_err("a downgrade of checks this verifier has"),
        EngineError::Invalid(
            "it moves the channel to an older protocol version than the one it follows"
        )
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
    tampered.protocol_version = 6;
    tampered.policy.excluded = vec!["did:plc:carol".to_string()];

    // ⚡ Relabelling it as protocol 6 does not smuggle it through: at 6 the list **is** inside the
    // transcript, so the bytes the minter signed and the bytes this record now claims differ.
    assert!(verify_epoch_bundle(&tampered).is_err());

    let mut reader = engine("did:plc:reader", 7);
    accept(&mut reader, &c.first, c.readings.clone()).unwrap();
    accept(&mut reader, &c.second, c.readings.clone()).unwrap();
    assert!(accept(&mut reader, &tampered, c.readings).is_err());
}

/// ⛔⛔ **A version this build has never been told is `UnsupportedVersion`, before the signature.**
///
/// ⚠⚠ **Measured against the real thing, not asserted.** The published `0.14.0-rc.6` reported a valid
/// protocol-6 record as **`bad signature`** — an accusation about its author, made because of a gap in
/// the reader — which is what forced this whole correction. `tests/cross-version` runs that comparison
/// against the artefact on the registry; this pins our own half of it.
#[test]
fn a_version_this_build_does_not_implement_is_unsupported_and_not_a_forgery() {
    let c = a_chain_admitting_carol();
    let mut future = c.second.clone();
    future.protocol_version = 7;
    assert_eq!(
        verify_epoch_bundle(&future).expect_err("this build has never been told protocol 7"),
        EngineError::UnsupportedVersion(7)
    );
}

/// ⚡⚡ **Both live versions are read and replayed.** A reader that only accepted today's version
/// would lose the archive at every bump, since history is never rewritten.
#[test]
fn a_reader_replays_a_protocol_5_archive_and_the_protocol_6_height_above_it() {
    let mut c = a_chain_admitting_carol();
    let kick = provision_under(
        &mut c.alice,
        3,
        Some(&c.second),
        vec![c.am.clone()],
        refusing(&["did:plc:carol"]),
    );
    assert_eq!((c.first.protocol_version, kick.protocol_version), (5, 6));

    let mut fresh = engine("did:plc:fresh", 9);
    for bundle in [&c.first, &c.second, &kick] {
        accept(&mut fresh, bundle, c.readings.clone()).expect("both versions are readable");
    }
    assert_eq!(fresh.channel_head(&chan()).unwrap().epoch_number, 3);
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
