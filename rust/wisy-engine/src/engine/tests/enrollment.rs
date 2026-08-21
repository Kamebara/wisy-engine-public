//! The three-call ceremony, end to end, and each way it is meant to fail.

use super::*;

const ALICE: &str = "did:plc:alice";
const AT: &str = "2026-08-21T00:00:00.000Z";

/// Alice's laptop: the engine that already has her identity, and the DNA the host is holding for it.
fn alice() -> (Engine, EngineDna) {
    let seed = identity_seed(1);
    let engine = Engine::from_identity_seed(ALICE, &seed).unwrap();
    (engine, dna_of(seed))
}

/// The account as its host stores it. ⓘ The vault seed is arbitrary here and never derived from the
/// identity's — that is the whole of D34, and a test that made one a function of the other would be
/// asserting the opposite of the design.
fn dna_of(identity_seed: [u8; 32]) -> EngineDna {
    EngineDna {
        did: ALICE.into(),
        identity_seed: identity_seed.to_vec(),
        vault_seed: vec![9u8; 32],
    }
}

/// What Alice publishes today.
fn published(alice: &Engine, keys: Vec<EngineDeviceKey>) -> EngineIdentityRecord {
    alice.sign_identity_record(AT, None, devices(1, keys))
}

/// The whole ceremony, from an empty second browser to an installed identity.
fn ceremony() -> (
    EngineEnrollmentProposal,
    EngineEnrollment,
    EngineIdentityRecord,
) {
    let (laptop, dna) = alice();
    let record = published(&laptop, vec![]);
    let proposal = begin_device_enrollment(ALICE, "phone", NOW).unwrap();
    let enrollment = laptop
        .endorse_device_enrollment(&dna, &proposal.claim, &record, NOW)
        .unwrap();
    // ⚡ The publish step, which is the host's: the endorsed package is *merged* into the list, and
    // the proposing device reads it back from the account's own server.
    let after = published(&laptop, vec![enrollment.key.clone()]);
    (proposal, enrollment, after)
}

#[test]
fn a_second_device_is_taken_in_and_receives_the_identity() {
    let (laptop, dna) = alice();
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

    assert_eq!(enrolled.account.did, ALICE);
    assert_eq!(enrolled.key_id, enrollment.key.key_id);

    // ⛔⛔ **The account travelled, and this is the assertion that says so out loud.** A device key
    // alone would leave this machine unable to mint, admit, publish or even find its own channels —
    // see `wisy_protocol::enrollment`. ⚡ Both seeds, and the vault seed is the half a check that only
    // looked at signing would have missed: without it there is no History Vault and no storage secret.
    assert_eq!(enrolled.account.vault_seed, dna.vault_seed);
    let phone = Engine::from_identity_seed(ALICE, &enrolled.account.identity_seed).unwrap();
    assert_eq!(phone.fingerprints(), laptop.fingerprints());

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
    let (laptop, dna) = alice();
    let record = published(&laptop, vec![]);
    let proposal = begin_device_enrollment(ALICE, "phone", NOW).unwrap();
    let enrollment = laptop
        .endorse_device_enrollment(&dna, &proposal.claim, &record, NOW)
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
    let (laptop, dna) = alice();
    let record = published(&laptop, vec![]);
    let proposal = begin_device_enrollment(ALICE, "phone", NOW).unwrap();
    let enrollment = laptop
        .endorse_device_enrollment(&dna, &proposal.claim, &record, NOW)
        .unwrap();

    let mut withdrawn = enrollment.key.clone();
    withdrawn.revoked_at = Some(NOW);
    let after = published(&laptop, vec![withdrawn]);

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
    let (laptop, dna) = alice();
    let record = published(&laptop, vec![]);
    let proposal = begin_device_enrollment(ALICE, "phone", NOW).unwrap();
    let first = laptop
        .endorse_device_enrollment(&dna, &proposal.claim, &record, NOW)
        .unwrap();
    let after = published(&laptop, vec![first.key]);

    assert_eq!(
        laptop
            .endorse_device_enrollment(&dna, &proposal.claim, &after, NOW)
            .unwrap_err(),
        EngineError::Invalid("that device has already been taken in")
    );
}

#[test]
fn an_account_endorses_only_claims_made_for_it_and_only_inside_the_window() {
    let (laptop, dna) = alice();
    let record = published(&laptop, vec![]);

    let elsewhere = begin_device_enrollment("did:plc:bob", "phone", NOW).unwrap();
    assert_eq!(
        laptop
            .endorse_device_enrollment(&dna, &elsewhere.claim, &record, NOW)
            .unwrap_err(),
        EngineError::Invalid("that request was made for a different account")
    );

    let mine = begin_device_enrollment(ALICE, "phone", NOW).unwrap();
    let late = NOW + wisy_protocol::enrollment::CLAIM_LIFETIME_MS;
    assert_eq!(
        laptop
            .endorse_device_enrollment(&dna, &mine.claim, &record, late)
            .unwrap_err(),
        EngineError::Invalid("that request has expired")
    );
    // The positive control: one millisecond earlier, the same claim is answered.
    assert!(laptop
        .endorse_device_enrollment(&dna, &mine.claim, &record, late - 1)
        .is_ok());
}

#[test]
fn an_edited_claim_is_not_endorsed() {
    // ⚠⚠ The claim crosses between two screens, so every field in it is one an attacker in the middle
    // would otherwise be free to move — most of all the keys the identity is about to be sealed to.
    let (laptop, dna) = alice();
    let record = published(&laptop, vec![]);
    let mut proposal = begin_device_enrollment(ALICE, "phone", NOW).unwrap();
    let elsewhere = begin_device_enrollment(ALICE, "phone", NOW).unwrap();

    proposal.claim.ecdh_public = elsewhere.claim.ecdh_public.clone();
    assert_eq!(
        laptop
            .endorse_device_enrollment(&dna, &proposal.claim, &record, NOW)
            .unwrap_err(),
        EngineError::Invalid("that request was not signed by the device it names")
    );
}

#[test]
fn a_device_that_is_no_longer_the_identity_cannot_take_one_in() {
    // ⚠⚠ **The one check that needs the published record rather than this session.** A machine that
    // has been superseded still holds a perfectly good key; the package it signs would be signed by a
    // key no reader accepts, and the device would be enrolled into nothing.
    let (laptop, dna) = alice();
    let successor = engine(ALICE, 9);
    let theirs = published(&successor, vec![]);
    let proposal = begin_device_enrollment(ALICE, "phone", NOW).unwrap();

    assert_eq!(
        laptop
            .endorse_device_enrollment(&dna, &proposal.claim, &theirs, NOW)
            .unwrap_err(),
        EngineError::Invalid(
            "this device is no longer this account's identity, so it cannot take a device in"
        )
    );
}

#[test]
fn a_wrong_identity_seed_seals_nothing() {
    let (laptop, _) = alice();
    let record = published(&laptop, vec![]);
    let proposal = begin_device_enrollment(ALICE, "phone", NOW).unwrap();

    assert_eq!(
        laptop
            .endorse_device_enrollment(&dna_of(identity_seed(2)), &proposal.claim, &record, NOW)
            .unwrap_err(),
        EngineError::Invalid("that identity seed is not this session's identity")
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
fn the_endorsed_device_can_open_what_is_wrapped_to_it() {
    // ⚡⚡ The point of the whole thing: after the ceremony the phone is a recipient. It loads the seed
    // it staged under the key id the account published, and from then on it is an ordinary member
    // device — the same call a restored session makes.
    let (proposal, enrollment, after) = ceremony();
    let enrolled = complete_device_enrollment(
        &proposal.seed,
        &proposal.claim,
        &enrollment.grant,
        &after,
        NOW,
    )
    .unwrap();

    let mut phone = Engine::from_identity_seed(ALICE, &enrolled.account.identity_seed).unwrap();
    let faults = phone
        .load_device_key(&enrolled.key_id, &proposal.seed)
        .unwrap();
    assert!(faults.is_empty());
    assert!(phone.holds_device_key(&enrolled.key_id));
}
