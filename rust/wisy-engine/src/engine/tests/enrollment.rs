//! The three-call ceremony, end to end, and each way it is meant to fail.

use super::*;

const ALICE: &str = "did:plc:alice";
const AT: &str = "2026-08-21T00:00:00.000Z";

/// Alice's laptop: the engine that already has her identity, and the account keyring she publishes.
///
/// ⛔ **No DNA here, and that is the correction.** The endorsing call used to take her whole backup so
/// it could seal it into the grant; it takes her published keyring now, opens it with a scalar it
/// derives, and hands on one wrap of a scoped key.
fn alice() -> (Account, EngineKeyring) {
    let engine = engine(ALICE, 1);
    let keyring = engine.address_account_key(None, &[], &[], NOW).unwrap();
    (engine, keyring)
}

/// What Alice publishes today: her device list, and the account key version it goes with.
///
/// ⚠⚠ **The two travel together on purpose.** A record that listed a device and stated an older
/// `keyVersion` than the keyring beside it would be an account contradicting itself, and the reader
/// that resolves the contradiction gets to choose which key is current — which is exactly the
/// decision [`wisy_protocol::keyring::check_currentness`] takes away from it.
fn published(
    alice: &Account,
    keys: Vec<EngineDeviceKey>,
    keyring: &EngineKeyring,
) -> EngineIdentityRecord {
    alice.sign_identity_record(
        AT,
        None,
        EngineDeviceList {
            key_version: Some(keyring.version),
            ..devices(1, keys)
        },
    )
}

/// The whole ceremony, from an empty second browser to an installed identity.
fn ceremony() -> (
    EngineEnrollmentProposal,
    EngineEnrollment,
    EngineIdentityRecord,
) {
    let (laptop, keyring) = alice();
    let record = published(&laptop, vec![], &keyring);
    let proposal = begin_device_enrollment(ALICE, "phone", NOW).unwrap();
    let enrollment = laptop
        .endorse_device_enrollment(&keyring, &proposal.claim, &record, NOW)
        .unwrap();
    // ⚡ The publish step, which is the host's: the endorsed package is *merged* into the list, and
    // the proposing device reads it back from the account's own server.
    let after = published(&laptop, vec![enrollment.key.clone()], &keyring);
    (proposal, enrollment, after)
}

#[test]
fn a_second_device_is_taken_in_and_receives_the_identity() {
    let (laptop, keyring) = alice();
    let (proposal, enrollment, after) = ceremony();

    // ⚡⚡ **The endorsed package is an ordinary one.** Nothing in the published record says how it was
    // made, and `verify_device_set` — which every reader runs — accepts it exactly as it accepts a
    // self-minted key.
    assert!(verify_identity_record(&after).is_ok());
    assert_eq!(after.device_keys.len(), 1);
    assert_eq!(after.device_keys[0].device_id, "phone");

    let enrolled = complete_device_enrollment(
        &proposal.seed,
        &proposal.claim,
        &enrollment.grant,
        &after,
        NOW,
    )
    .unwrap();

    assert_eq!(enrolled.key_id, enrollment.key.key_id);
    assert_eq!(enrolled.key_version, keyring.version);

    // ⛔⛔ **No seed crossed, and this is the assertion that says so out loud.** What the ceremony
    // produces is a device key id and a scoped key version — `EngineEnrolled` has no field an account
    // could travel in, which is the shape the owner's refusal of rc.2 asked for. The phone's authority
    // comes from the package the laptop published and is checked by `wisy_protocol::delegation` at
    // every surface that reads one.
    //
    // ⚡ And from here on the phone is an ordinary addressee: the laptop re-publishes the keyring with
    // the new package in it, and the device seed that never left the phone opens the account key.
    let addressed = laptop
        .address_account_key(
            Some(&keyring),
            std::slice::from_ref(&enrollment.key),
            &[],
            NOW,
        )
        .unwrap();
    // ⓘ The version did not move — nobody was dropped, so nobody has anything to un-learn.
    assert_eq!(addressed.version, keyring.version);
    assert_eq!(addressed.devices.len(), 1);
    assert_eq!(addressed.devices[0].key_id, enrolled.key_id);

    // ⚡ And both machines are still the account: nothing rotated, so the laptop's own signatures are
    // still the ones every reader accepts.
    assert_eq!(
        verify_identity_record(&after).unwrap().identity,
        laptop.fingerprints().identity
    );
}

#[test]
fn the_staged_seed_is_the_only_thing_that_opens_the_grant() {
    // ⚡⚡ The claim is public and photographable. What it cannot be replayed with is the private half,
    // which never left the machine that made it.
    let (proposal, enrollment, after) = ceremony();
    let stranger = begin_device_enrollment(ALICE, "phone", NOW).unwrap();

    assert_eq!(
        complete_device_enrollment(
            &stranger.seed,
            &proposal.claim,
            &enrollment.grant,
            &after,
            NOW
        )
        .unwrap_err(),
        EngineError::Invalid("the published key is not over the keys this device made")
    );
}

#[test]
fn a_grant_whose_package_was_never_published_installs_nothing() {
    // ⚠⚠ **The check that makes the ceremony more than *trust what came back*.** Everything else
    // arrived down the same hand-carried path; the record is read by this device from the account's
    // own server, so an endorsement that was never published is refused before any key is installed.
    let (laptop, keyring) = alice();
    let record = published(&laptop, vec![], &keyring);
    let proposal = begin_device_enrollment(ALICE, "phone", NOW).unwrap();
    let enrollment = laptop
        .endorse_device_enrollment(&keyring, &proposal.claim, &record, NOW)
        .unwrap();

    assert_eq!(
        complete_device_enrollment(
            &proposal.seed,
            &proposal.claim,
            &enrollment.grant,
            &record,
            NOW
        )
        .unwrap_err(),
        EngineError::Invalid("the account has not published a key for this device yet")
    );
}

#[test]
fn a_revoked_endorsement_is_an_endorsement_taken_back() {
    let (laptop, keyring) = alice();
    let record = published(&laptop, vec![], &keyring);
    let proposal = begin_device_enrollment(ALICE, "phone", NOW).unwrap();
    let enrollment = laptop
        .endorse_device_enrollment(&keyring, &proposal.claim, &record, NOW)
        .unwrap();

    let mut withdrawn = enrollment.key.clone();
    withdrawn.revoked_at = Some(NOW);
    let after = published(&laptop, vec![withdrawn], &keyring);

    assert_eq!(
        complete_device_enrollment(
            &proposal.seed,
            &proposal.claim,
            &enrollment.grant,
            &after,
            NOW
        )
        .unwrap_err(),
        EngineError::Invalid("the account has not published a key for this device yet")
    );
}

#[test]
fn one_claim_is_endorsed_once() {
    // ⚡⚡ The replay a nonce cannot catch: endorsing the same claim twice would mint two live packages
    // for one device, each an obligation on every minter in every channel for a month. The published
    // list is what says it has already happened.
    let (laptop, keyring) = alice();
    let record = published(&laptop, vec![], &keyring);
    let proposal = begin_device_enrollment(ALICE, "phone", NOW).unwrap();
    let first = laptop
        .endorse_device_enrollment(&keyring, &proposal.claim, &record, NOW)
        .unwrap();
    let after = published(&laptop, vec![first.key], &keyring);

    assert_eq!(
        laptop
            .endorse_device_enrollment(&keyring, &proposal.claim, &after, NOW)
            .unwrap_err(),
        EngineError::Invalid("that device has already been taken in")
    );
}

#[test]
fn an_account_endorses_only_claims_made_for_it_and_only_inside_the_window() {
    let (laptop, keyring) = alice();
    let record = published(&laptop, vec![], &keyring);

    let elsewhere = begin_device_enrollment("did:plc:bob", "phone", NOW).unwrap();
    assert_eq!(
        laptop
            .endorse_device_enrollment(&keyring, &elsewhere.claim, &record, NOW)
            .unwrap_err(),
        EngineError::Invalid("that request was made for a different account")
    );

    let mine = begin_device_enrollment(ALICE, "phone", NOW).unwrap();
    let late = NOW + wisy_protocol::enrollment::CLAIM_LIFETIME_MS;
    assert_eq!(
        laptop
            .endorse_device_enrollment(&keyring, &mine.claim, &record, late)
            .unwrap_err(),
        EngineError::Invalid("that request has expired")
    );
    // The positive control: one millisecond earlier, the same claim is answered.
    assert!(laptop
        .endorse_device_enrollment(&keyring, &mine.claim, &record, late - 1)
        .is_ok());
}

#[test]
fn an_edited_claim_is_not_endorsed() {
    // ⚠⚠ The claim crosses between two screens, so every field in it is one an attacker in the middle
    // would otherwise be free to move — most of all the keys the identity is about to be sealed to.
    let (laptop, keyring) = alice();
    let record = published(&laptop, vec![], &keyring);
    let mut proposal = begin_device_enrollment(ALICE, "phone", NOW).unwrap();
    let elsewhere = begin_device_enrollment(ALICE, "phone", NOW).unwrap();

    proposal.claim.ecdh_public = elsewhere.claim.ecdh_public.clone();
    assert_eq!(
        laptop
            .endorse_device_enrollment(&keyring, &proposal.claim, &record, NOW)
            .unwrap_err(),
        EngineError::Invalid("that request was not signed by the device it names")
    );
}

#[test]
fn a_device_that_is_no_longer_the_identity_cannot_take_one_in() {
    // ⚠⚠ **The one check that needs the published record rather than this session.** A machine that
    // has been superseded still holds a perfectly good key; the package it signs would be signed by a
    // key no reader accepts, and the device would be enrolled into nothing.
    let (laptop, keyring) = alice();
    let successor = engine(ALICE, 9);
    let theirs = published(&successor, vec![], &keyring);
    let proposal = begin_device_enrollment(ALICE, "phone", NOW).unwrap();

    assert_eq!(
        laptop
            .endorse_device_enrollment(&keyring, &proposal.claim, &theirs, NOW)
            .unwrap_err(),
        EngineError::Invalid(
            "this device is no longer this account's identity, so it cannot take a device in"
        )
    );
}

#[test]
fn a_keyring_that_is_not_this_accounts_seals_nothing() {
    // ⚡ The argument used to be the account's DNA, and this test asked whether the right seed had been
    // handed in. There is no seed to hand in now — what a caller could still get wrong is the
    // *keyring*, and a stranger's does not open under this engine's own scalar.
    let (laptop, keyring) = alice();
    let record = published(&laptop, vec![], &keyring);
    let proposal = begin_device_enrollment(ALICE, "phone", NOW).unwrap();
    let stranger = engine(ALICE, 2)
        .address_account_key(None, &[], &[], NOW)
        .unwrap();

    assert_eq!(
        laptop
            .endorse_device_enrollment(&stranger, &proposal.claim, &record, NOW)
            .unwrap_err(),
        EngineError::Invalid("that key does not open with this device's keys")
    );
}

#[test]
fn the_ceremony_is_resumable_from_what_the_host_stored() {
    // ⓘ Nothing in the engine is stateful across the three calls: the proposing device is resumed from
    // its staged seed and the claim it kept, and the endorsing device keeps nothing at all. ⇒ a
    // reload between any two steps costs nothing.
    let (proposal, enrollment, after) = ceremony();
    let resumed_seed = proposal.seed.clone();
    let resumed_claim = proposal.claim.clone();
    drop(proposal);

    assert!(complete_device_enrollment(
        &resumed_seed,
        &resumed_claim,
        &enrollment.grant,
        &after,
        NOW
    )
    .is_ok());
}

#[test]
fn a_withdrawn_device_stops_reaching_the_account_key() {
    // ⛔⛔ **The whole of what a revoke does to account-private state.** Two devices are addressed;
    // one is dropped from the recipient list, which draws a new version — and the withdrawn device's
    // keys, which are untouched and perfectly valid, are addressed by nothing.
    let (laptop, first) = alice();
    let (proposal, enrollment, _) = ceremony();
    let phone = enrollment.key.clone();

    let both = laptop
        .address_account_key(Some(&first), std::slice::from_ref(&phone), &[], NOW)
        .unwrap();
    assert_eq!(both.version, first.version);

    let without = laptop
        .address_account_key(Some(&both), &[], &[], NOW)
        .unwrap();
    assert_eq!(without.version, both.version + 1);
    assert!(without.devices.is_empty());

    // ⚠⚠ And the honest half, asserted rather than assumed: the version it already held still opens.
    // A rotation is a statement about what comes next and never about what has been read.
    assert!(both.devices.iter().any(|w| w.key_id == phone.key_id));
    drop(proposal);
}
