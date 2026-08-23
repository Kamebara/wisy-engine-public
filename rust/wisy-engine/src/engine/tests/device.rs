//! A session on an endorsed device: what it can do, what it cannot, and what a revoke takes back.
//!
//! ⚡⚡ **The four claims the whole delegated path stands on, each asserted against a real session
//! rather than a mock**: a device with no identity seed loads; it survives a reload; it acts inside a
//! channel and strangers accept what it signed; and after a revoke it can neither act nor reach the
//! account's private state.
//!
//! ⛔ And the refusals, one per row of [`wisy_protocol::delegation`]'s table, because that table is
//! the security claim and a table nobody executes is a paragraph.

use super::*;

use crate::types::{EngineSpacePolicyDraft, EngineSpaceProfileDraft};

const ALICE: &str = "did:plc:alice";
const AT: &str = "2026-08-21T00:00:00.000Z";

/// Alice's account with one device of her own, a keyring addressing it, and a phone taken in beside
/// it — the ordinary two-device account every test here starts from.
struct TwoDevices {
    laptop: Account,
    /// The phone's own session: no identity seed anywhere in it.
    phone: Engine,
    /// What the account publishes: both packages, and the account key version they go with.
    record: EngineIdentityRecord,
    keyring: EngineKeyring,
    /// The phone's seed and key id — the two values a host stores so a reload can rebuild the session.
    seed: Vec<u8>,
    key_id: String,
    /// The phone's package, for a test that wants to revoke it.
    key: EngineDeviceKey,
    /// Alice's own device package, which stays throughout.
    own: EngineDeviceKey,
}

fn two_devices() -> TwoDevices {
    let mut laptop = engine(ALICE, 1);
    let own = laptop.mint_device_key("laptop", NOW).unwrap().key.clone();

    // ⓘ The account has to have a keyring before it can take anybody in: version 0 is the identity
    // scalar, and there is no such thing as addressing that to a device.
    let first = laptop
        .address_account_key(None, std::slice::from_ref(&own), &[], NOW)
        .unwrap();
    let before = publish(&laptop, vec![own.clone()], &first);

    let proposal = begin_device_enrollment(ALICE, "phone", NOW).unwrap();
    let enrollment = laptop
        .endorse_device_enrollment(&first, &proposal.claim, &before, NOW)
        .unwrap();

    // ⚡ The publish order the ceremony forces: the package must be in the record before a wrap can be
    // addressed to it, so the record moves first and the keyring follows.
    let keyring = laptop
        .address_account_key(
            Some(&first),
            &[own.clone(), enrollment.key.clone()],
            &[],
            NOW,
        )
        .unwrap();
    let record = publish(&laptop, vec![own.clone(), enrollment.key.clone()], &keyring);

    let phone = Engine::from_device_enrollment(
        &proposal.seed,
        &proposal.claim,
        &enrollment.grant,
        &record,
        NOW,
    )
    .unwrap();

    TwoDevices {
        laptop,
        phone,
        record,
        keyring,
        seed: proposal.seed.clone(),
        key_id: enrollment.key.key_id.clone(),
        key: enrollment.key,
        own,
    }
}

fn publish(
    laptop: &Account,
    keys: Vec<EngineDeviceKey>,
    keyring: &EngineKeyring,
) -> EngineIdentityRecord {
    laptop.sign_identity_record(
        AT,
        None,
        EngineDeviceList {
            key_version: Some(keyring.version),
            ..devices(1, keys)
        },
    )
}

#[test]
fn a_device_with_no_identity_seed_opens_a_session_and_is_the_account_in_public() {
    let d = two_devices();

    // ⛔⛔ The whole point, in one line: this session does not hold the account.
    assert!(!d.phone.is_account());
    assert_eq!(d.phone.acting_key_id().as_deref(), Some(d.key_id.as_str()));
    assert_eq!(d.phone.did(), ALICE);

    // ⚡ And in public it *is* Alice: the fingerprints and the Shadow Seal are functions of published
    // keys, so a person comparing a seal out of band compares the account and not the machine.
    assert_eq!(d.phone.fingerprints(), d.laptop.fingerprints());
    assert_eq!(d.phone.shadow_seal().code, d.laptop.shadow_seal().code);
    assert_eq!(d.phone.signing_public(), d.laptop.signing_public());

    // ⚠⚠ The one public value that differs, and confusing it with the line above is what would put a
    // key on a record that did not sign it.
    assert_ne!(d.phone.acting_signing_public(), d.phone.signing_public());
    assert_eq!(
        d.phone.acting_signing_public(),
        d.key.signing_public,
        "the session signs with the key the account published for it"
    );

    // ⓘ And it holds the account key, at the version the record states.
    assert_eq!(d.phone.account_key_version(), d.keyring.version);
    assert_eq!(d.laptop.account_key_version(), keyring::LEGACY_VERSION);
}

#[test]
fn a_device_may_not_change_what_the_account_is() {
    // ⛔⛔ One assertion per row of `delegation`'s refusal table. Each fails for the same reason and it
    // is not a check: the identity key is not in this session, so there is nothing to sign with.
    let d = two_devices();
    let refused = EngineError::Invalid(
        "this session is a device of the account, not the account itself — the identity key is not \
         here, and this is one of the acts only the account may sign",
    );

    // The identity record — which *is* the device list, so a device that could write it could
    // un-revoke itself.
    assert_eq!(
        d.phone
            .sign_identity_record(AT, None, devices(2, vec![]))
            .unwrap_err(),
        refused
    );
    assert_eq!(
        d.phone
            .attest_successor("some-fingerprint", AT)
            .unwrap_err(),
        refused
    );

    // A device key package — a device that could sign one would sign its own successor for ever.
    let mut phone = two_devices().phone;
    assert_eq!(phone.mint_device_key("another", NOW).unwrap_err(), refused);
    let claim = begin_device_enrollment(ALICE, "tablet", NOW).unwrap();
    assert_eq!(
        d.phone
            .endorse_device_enrollment(&d.keyring, &claim.claim, &d.record, NOW)
            .unwrap_err(),
        refused
    );

    // A Space — founder authority outlives every device this account will ever have (D68).
    assert_eq!(d.phone.found_space(AT).unwrap_err(), refused);
    assert_eq!(
        d.phone
            .sign_space_profile(&EngineSpaceProfileDraft {
                space_id: "space".into(),
                seq: 1,
                updated_at: AT.into(),
                name: "somewhere".into(),
                description: None,
                logo: None,
                about: None,
                cover: None,
                accent: None,
                tags: Vec::new(),
                language: None,
                listed: true,
                filing: None,
            })
            .unwrap_err(),
        refused
    );
    assert_eq!(
        d.phone
            .sign_space_policy(&EngineSpacePolicyDraft {
                space_id: "space".into(),
                prev: None,
                updated_at: AT.into(),
                managers: Vec::new(),
            })
            .unwrap_err(),
        refused
    );

    // And publishing the account key, which needs the owner seal only the scalar can make.
    assert_eq!(
        d.phone
            .address_account_key(None, &[], &[], NOW)
            .unwrap_err(),
        refused
    );
}

#[test]
fn a_reload_is_the_same_two_stored_values_and_the_published_documents() {
    // ⚡⚡ **Nothing about a device session is durable state a host could tamper with.** What is kept
    // is the seed and the key id; the record and the keyring are fetched. ⇒ a reload cannot be walked
    // anywhere a fresh sign-in could not.
    let d = two_devices();
    let sealed = d.phone.seal_self_index("at://alice/chan").unwrap();

    let reloaded =
        Engine::from_device_key(&d.record, &[], &d.key_id, &d.seed, &d.keyring, NOW).unwrap();
    assert_eq!(reloaded.account_key_version(), d.keyring.version);
    assert_eq!(reloaded.acting_key_id().as_deref(), Some(d.key_id.as_str()));
    assert_eq!(
        reloaded.open_self_index(&sealed).unwrap(),
        "at://alice/chan"
    );

    // ⚠ And the account itself reads what its device wrote, once it takes up the same keyring.
    let mut laptop = engine(ALICE, 1);
    assert_eq!(
        laptop
            .adopt_account_key(&d.keyring, d.record.key_version)
            .unwrap(),
        d.keyring.version
    );
    assert_eq!(laptop.open_self_index(&sealed).unwrap(), "at://alice/chan");
}

#[test]
fn a_device_mints_an_epoch_and_a_stranger_accepts_it() {
    // ⚡⚡ **The delegation, end to end and through a second party's verifier.** Bob has never heard of
    // this device; what he checks is Alice's published record, and the package in it says the key that
    // signed the bundle is one of hers.
    let mut d = two_devices();
    let mut bob = engine("did:plc:bob", 2);
    let bm = member_of(&mut bob, false);

    // Alice as a member, carrying both her packages — her laptop's and the phone's.
    let am = cited(
        &d.laptop,
        EngineMember {
            did: ALICE.to_string(),
            is_operator: true,
            identity_record_id: String::new(),
            identity_seq: 1,
            device_keys: vec![d.own.clone(), d.key.clone()],
        },
    );
    let resolved = vec![
        EngineResolvedIdentity {
            record: reading_of(&d.laptop, &am).record,
            chain: Vec::new(),
            renewals: Vec::new(),
        },
        reading_of(&bob, &bm),
    ];

    // ⓘ Minted by the **phone**, so the bundle's `signingPublicKey` is the device's.
    let bundle = provision(&mut d.phone, vec![am.clone(), bm.clone()]);
    assert_eq!(bundle.signing_public_key, d.key.signing_public);
    assert_ne!(bundle.signing_public_key, d.phone.signing_public());

    // ⇒ And Bob takes it, holds the root, and is talking to Alice.
    assert!(accept(&mut bob, &bundle, resolved.clone()).unwrap().held);

    // ⚠ The positive control the refusal below needs: a key nobody's record names is refused, so the
    // acceptance above is the *package* being honoured and not the check being absent.
    let stranger = engine(ALICE, 77);
    let mut forged = bundle.clone();
    forged.signing_public_key = stranger.signing_public();
    let mut carol = engine("did:plc:carol", 3);
    assert!(accept(&mut carol, &forged, resolved).is_err());
}

#[test]
fn what_a_device_signs_declares_the_rule_and_what_the_account_signs_declares_nothing() {
    // ⚡⚡ **The compatibility statement, asserted rather than described.** A single-key account keeps
    // publishing exactly the record it always published — nothing declared, transcript unchanged,
    // every deployed reader still reading it. Only the machine that genuinely needs the widened rule
    // says so, and it says so in bytes its own signature covers.
    let mut d = two_devices();
    let mut bob = engine("did:plc:bob", 2);
    let bm = member_of(&mut bob, false);
    let am = cited(
        &d.laptop,
        EngineMember {
            did: ALICE.to_string(),
            is_operator: true,
            identity_record_id: String::new(),
            identity_seq: 1,
            device_keys: vec![d.own.clone(), d.key.clone()],
        },
    );

    let by_account = provision(&mut d.laptop, vec![am.clone(), bm.clone()]);
    let by_device = provision(&mut d.phone, vec![am, bm]);

    assert_eq!(by_account.authority_version, None);
    assert_eq!(
        by_device.authority_version,
        Some(wisy_protocol::delegation::AUTHORITY_VERSION)
    );
}

#[test]
fn an_undeclared_bundle_is_refused_however_correctly_the_device_signed_it() {
    // ⛔⛔⛔ **The whole of the P0, in one assertion.** This bundle is not malformed: a live device of
    // Alice's signed it, over exactly the transcript its own bytes describe, and every digest
    // matches. What it does **not** do is declare the rule under which a device may sign — so a
    // reader implementing the identity-only rule and a reader implementing the delegated one give
    // the *same* verdict about it, which is what a version number is for and what calling both
    // readings "protocol 5" destroyed.
    let mut d = two_devices();
    let mut bob = engine("did:plc:bob", 2);
    let bm = member_of(&mut bob, false);
    let am = cited(
        &d.laptop,
        EngineMember {
            did: ALICE.to_string(),
            is_operator: true,
            identity_record_id: String::new(),
            identity_seq: 1,
            device_keys: vec![d.own.clone(), d.key.clone()],
        },
    );
    let resolved = vec![
        EngineResolvedIdentity {
            record: reading_of(&d.laptop, &am).record,
            chain: Vec::new(),
            renewals: Vec::new(),
        },
        reading_of(&bob, &bm),
    ];

    let declared = provision(&mut d.phone, vec![am.clone(), bm.clone()]);
    // ⚡ The positive control: as published, a stranger takes it.
    assert!(accept(&mut bob, &declared, resolved.clone()).unwrap().held);

    // ⇒ The same epoch, re-signed by the same device over the undeclared transcript. Nothing here is
    // forged and nothing is broken — it simply asks the old question, and the answer to the old
    // question is no.
    let mut carol = engine("did:plc:carol", 3);
    let undeclared = resigned_by_device(
        EngineBundle {
            authority_version: None,
            ..declared.clone()
        },
        &d.phone,
    );
    assert!(
        accept(&mut carol, &undeclared, resolved.clone()).is_err(),
        "a device signature is inadmissible where the delegated rule is not declared"
    );
}

#[test]
fn a_rule_this_build_does_not_implement_is_reported_as_that_and_not_as_a_forgery() {
    // ⛔⛔ **The honest state.** A reader meeting a rule written after it has no opinion about the
    // signature — the transcript it would rebuild is not the one that was signed — so verifying
    // first would tell a person their peer had forged a record. It says the true thing instead.
    let mut d = two_devices();
    let mut bob = engine("did:plc:bob", 2);
    let bm = member_of(&mut bob, false);
    let am = cited(
        &d.laptop,
        EngineMember {
            did: ALICE.to_string(),
            is_operator: true,
            identity_record_id: String::new(),
            identity_seq: 1,
            device_keys: vec![d.own.clone(), d.key.clone()],
        },
    );
    let bundle = provision(&mut d.phone, vec![am, bm]);

    let from_the_future = EngineBundle {
        authority_version: Some(9),
        ..bundle
    };
    assert_eq!(
        verify_epoch_bundle(&from_the_future).err(),
        Some(EngineError::UnsupportedAuthority(9)),
    );
    // ⚠ And version 0 is refused rather than read as a synonym for absence: two spellings of one
    // rule are two rules the moment a second implementation writes only one of them.
    assert!(matches!(
        verify_epoch_bundle(&EngineBundle {
            authority_version: Some(0),
            ..from_the_future
        }),
        Err(EngineError::Invalid(_))
    ));
}

#[test]
fn an_identity_record_that_carries_a_key_version_declares_the_rule_that_introduced_it() {
    let d = two_devices();
    assert_eq!(d.record.key_version, Some(d.keyring.version));
    assert_eq!(
        d.record.authority_version,
        Some(wisy_protocol::delegation::AUTHORITY_VERSION),
    );

    // ⛔ And the two cannot be separated. A record carrying the newer content without declaring the
    // rule fails its signature on every older reader and is reported there as a forgery — so its own
    // author is refused here, where the sentence can still be an accurate one.
    let mut silent = d.record.clone();
    silent.authority_version = None;
    assert_eq!(
        verify_identity_record(&silent).err(),
        Some(EngineError::Invalid(
            "this record carries an account key version without declaring the rule that introduced \
             it"
        ))
    );

    // ⚠ The positive control: an account that has never had a keyring declares nothing at all, and
    // signs the bytes it has always signed.
    let plain = engine(ALICE, 1).sign_identity_record(AT, None, devices(1, vec![]));
    assert_eq!(plain.key_version, None);
    assert_eq!(plain.authority_version, None);
    verify_identity_record(&plain).unwrap();
}

/// A genesis mint at a stated instant, which is what a test about *outliving a window* needs — the
/// shared helper fixes `createdAt` at `NOW`, and every liveness verdict is relative to it.
fn provision_when(
    minter: &mut Engine,
    members: Vec<EngineMember>,
    renewals: Vec<EngineDeviceRenewal>,
    at: u64,
) -> EngineBundle {
    minter
        .provision_epoch(EngineProvisionParams {
            channel: chan(),
            epoch_id: "chan_epoch_1".into(),
            epoch_number: 1,
            previous_epoch_id: None,
            previous_member_set_hash: None,
            previous_branch_id: None,
            previous_protocol_version: None,
            created_at: at,
            policy: open_policy(),
            members,
            admissions: vec![],
            renewals,
        })
        .unwrap()
}

/// Re-sign a bundle with the device key of `on`, so a test can change a signed field and still hand
/// the verifier a document that is internally consistent.
///
/// ⚡ Without this a negative test proves only that a tampered byte breaks a signature, which is
/// true of every field and says nothing about the rule under test.
fn resigned_by_device(bundle: EngineBundle, on: &Engine) -> EngineBundle {
    let policy = to_policy(&bundle.policy).unwrap();
    let header = wire::DeviceBundleHeader {
        protocol_version: bundle.protocol_version,
        channel_id: &bundle.channel_id,
        epoch_id: &bundle.epoch_id,
        epoch_number: bundle.epoch_number,
        previous_epoch_id: bundle.previous_epoch_id.as_deref(),
        created_by: &bundle.created_by,
        created_at: bundle.created_at,
        member_set_hash: &bundle.member_set_hash,
        previous_member_set_hash: bundle.previous_member_set_hash.as_deref(),
        previous_branch_id: bundle.previous_branch_id.as_deref(),
        epoch_key_commitment: &bundle.epoch_key_commitment,
        policy: &policy,
        device_wraps_digest: &bundle.device_wraps_digest,
        device_claims_digest: &bundle.device_claims_digest,
        admissions_digest: &bundle.admissions_digest,
        authority_version: bundle.authority_version,
    };
    let signature = on
        .acting()
        .sign(&wire::device_bundle_signing_transcript(&header))
        .to_vec();
    EngineBundle {
        signature,
        signing_public_key: on.acting_public().to_vec(),
        ..bundle
    }
}

#[test]
fn a_device_carries_itself_past_its_own_expiry_and_the_session_reloads_under_the_new_key() {
    // ⚡⚡ **The gap this closes.** Before it, an endorsed browser's authority simply ended on day 30
    // and the way back was the whole two-screen ceremony again. Here the phone succeeds itself, the
    // account is not asked for anything, and the session comes back under the new key at an instant
    // the old one is already dead at.
    let mut d = two_devices();
    let due = NOW + wisy_protocol::device::DEVICE_KEY_ROTATE_AFTER_MS;
    let mint = d.phone.renew_device_key(&d.record, &[], due).unwrap();

    assert_ne!(mint.key_id, d.key_id);
    assert_eq!(mint.not_before, due);
    let past = d.key.not_after + 1;
    assert!(mint.not_after > past, "the successor outlives its parent");

    // ⚡ The keyring has to keep addressing it, or the account key rotates away underneath a browser
    // doing exactly what it was designed to do.
    let addressed = d
        .laptop
        .address_account_key(
            Some(&d.keyring),
            &[d.own.clone(), d.key.clone()],
            std::slice::from_ref(&mint.renewal),
            due,
        )
        .unwrap();

    // ⇒ And the reload: the record is unchanged — a succession is not in it and never will be —
    // so the renewal is what makes this key resolvable at all.
    let back = Engine::from_device_key(
        &d.record,
        std::slice::from_ref(&mint.renewal),
        &mint.key_id,
        &mint.seed,
        &addressed,
        past,
    )
    .unwrap();
    assert_eq!(back.did(), ALICE);
    assert_eq!(back.acting_key_id().as_deref(), Some(mint.key_id.as_str()));
    assert!(!back.is_account());

    // ⛔ And without the succession the same reload finds nothing, which is the safe direction: a
    // renewal that did not arrive reads as expired rather than as live.
    assert!(
        Engine::from_device_key(&d.record, &[], &mint.key_id, &mint.seed, &addressed, past)
            .is_err()
    );
}

#[test]
fn a_renewed_device_keeps_minting_and_a_stranger_still_accepts_it() {
    // ⚡⚡ The succession is worth nothing if the rest of the network does not resolve it. Bob has
    // never heard of either key; what he is given is Alice's record and the succession beside it.
    let mut d = two_devices();
    let due = NOW + wisy_protocol::device::DEVICE_KEY_ROTATE_AFTER_MS;
    let mint = d.phone.renew_device_key(&d.record, &[], due).unwrap();
    let addressed = d
        .laptop
        .address_account_key(
            Some(&d.keyring),
            &[d.own.clone(), d.key.clone()],
            std::slice::from_ref(&mint.renewal),
            due,
        )
        .unwrap();
    let past = d.key.not_after + 1;
    let mut renewed = Engine::from_device_key(
        &d.record,
        std::slice::from_ref(&mint.renewal),
        &mint.key_id,
        &mint.seed,
        &addressed,
        past,
    )
    .unwrap();

    let mut bob = engine("did:plc:bob", 2);
    let bm = member_of(&mut bob, false);
    let am = cited(
        &d.laptop,
        EngineMember {
            did: ALICE.to_string(),
            is_operator: true,
            identity_record_id: String::new(),
            identity_seq: 1,
            device_keys: vec![d.own.clone(), d.key.clone()],
        },
    );
    let resolved = vec![
        EngineResolvedIdentity {
            record: reading_of(&d.laptop, &am).record,
            chain: Vec::new(),
            renewals: vec![mint.renewal.clone()],
        },
        reading_of(&bob, &bm),
    ];

    let bundle = provision_when(
        &mut renewed,
        vec![am.clone(), bm.clone()],
        vec![mint.renewal.clone()],
        past,
    );
    assert_eq!(bundle.signing_public_key, mint.renewal.signing_public);
    // ⓘ Bob holds no root here and that is honest rather than a failure: this instant is past the
    // expiry of *every* key minted at `NOW`, Bob's own included, so the only live recipient in the
    // world is the one that carried itself forward. What is asserted is the verdict — a stranger
    // accepts an epoch signed by a key the account's record does not name, because the succession
    // beside it says whose key that is.
    accept(&mut bob, &bundle, resolved).unwrap();
    assert!(bundle.device_wraps.iter().any(|w| w.key_id == mint.key_id));

    // ⛔⛔ And with the succession withheld, the identical bundle is refused — the minter's key is one
    // the account's record does not name, and a reader that took it on the bundle's own word would be
    // taking the forger's word too.
    let mut carol = engine("did:plc:carol", 3);
    let without = vec![
        EngineResolvedIdentity {
            record: reading_of(&d.laptop, &am).record,
            chain: Vec::new(),
            renewals: Vec::new(),
        },
        reading_of(&bob, &bm),
    ];
    assert!(accept(&mut carol, &bundle, without).is_err());
}

#[test]
fn revoking_the_root_stops_the_succession_it_signed() {
    // ⛔⛔⛔ **Revocation above rotation, end to end.** The phone has carried itself forward honestly;
    // the account withdraws the key the whole chain descends from, and the renewed key dies with it.
    // Without this, a renewal would be a way to outlive the withdrawal that revoked you.
    let mut d = two_devices();
    let due = NOW + wisy_protocol::device::DEVICE_KEY_ROTATE_AFTER_MS;
    let mint = d.phone.renew_device_key(&d.record, &[], due).unwrap();

    let out = d
        .laptop
        .revoke_device(
            &d.record,
            &d.keyring,
            std::slice::from_ref(&mint.renewal),
            &d.key_id,
            due + 1,
            "2026-09-12T00:00:00.000Z",
        )
        .unwrap();

    assert!(
        Engine::from_device_key(
            &out.record,
            std::slice::from_ref(&mint.renewal),
            &mint.key_id,
            &mint.seed,
            &out.keyring,
            due + 1,
        )
        .is_err(),
        "the successor of a withdrawn key opens nothing"
    );
}

#[test]
fn two_successors_of_one_device_key_are_an_unresolved_device_and_not_a_missing_one() {
    // ⛔⛔ **The sentence this test exists for is the one a person is shown.** Two genuine
    // successions of one key — a restored profile, a copied store, a thief racing the owner — leave
    // that device with *no* resolved key, so every lookup here would otherwise refuse with *this
    // account does not publish that key*: true, useless, and pointing at re-enrolment instead of at
    // the two futures the account published. ⓘ Nothing picks between them, and nothing ever will:
    // the party who produced the contest is the party who chooses the bytes.
    let mut d = two_devices();
    let due = NOW + wisy_protocol::device::DEVICE_KEY_ROTATE_AFTER_MS;
    let one = d.phone.renew_device_key(&d.record, &[], due).unwrap();
    let two = d.phone.renew_device_key(&d.record, &[], due + 1).unwrap();
    assert_ne!(one.key_id, two.key_id, "two different successors");
    let both = [one.renewal.clone(), two.renewal.clone()];

    // ⛔ Opening under either of them says which device is unresolved, by name.
    assert_eq!(
        Engine::from_device_key(
            &d.record,
            &both,
            &one.key_id,
            &one.seed,
            &d.keyring,
            due + 2
        )
        .err(),
        Some(EngineError::ContestedDeviceRenewal(d.key_id.clone()))
    );

    // ⛔ And a third succession is not a way out of it — it would be a third future.
    assert_eq!(
        d.phone.renew_device_key(&d.record, &both, due + 2).err(),
        Some(EngineError::ContestedDeviceRenewal(d.key_id.clone()))
    );

    // ⚡⚡ **The device list is told, in its own field.** This is why the query exists: built from
    // keys alone the row would simply be blank, which is the one state a person can neither wait out
    // nor act on without being told what it is.
    let seen = resolve_device_keys(&d.record, &both).unwrap();
    assert_eq!(seen.contested.len(), 1);
    assert_eq!(seen.contested[0].predecessor_key_id, d.key_id);
    assert_eq!(seen.contested[0].successor_key_ids.len(), 2);
    assert!(!seen.keys.iter().any(|k| k.key_id == one.key_id));

    // ⚡ And the rest of the account is untouched: the laptop still rotates the account key, so a
    // device that has just produced two successors cannot stop the account rotating away from it.
    assert!(d
        .laptop
        .address_account_key(
            Some(&d.keyring),
            &[d.own.clone(), d.key.clone()],
            &both,
            due + 2,
        )
        .is_ok());

    // ✅ The close: the identity key withdraws the root, and both rivals go with it.
    let out = d
        .laptop
        .revoke_device(
            &d.record,
            &d.keyring,
            &[],
            &d.key_id,
            due - 1,
            "2026-09-12T00:00:00.000Z",
        )
        .unwrap();
    let settled = resolve_device_keys(&out.record, &both).unwrap();
    assert!(
        settled.contested.is_empty(),
        "a withdrawn root has no dispute"
    );
    assert_eq!(settled.refused.len(), 2);
}

#[test]
fn the_account_itself_has_no_device_key_to_carry_forward() {
    // ⓘ The refusal that keeps the two acts apart: an account mints device keys, a device succeeds
    // its own. Folding them would give the account a second, subtly different way to add a device.
    let mut d = two_devices();
    let due = NOW + wisy_protocol::device::DEVICE_KEY_ROTATE_AFTER_MS;
    assert!(matches!(
        d.laptop.renew_device_key(&d.record, &[], due),
        Err(EngineError::Invalid(_))
    ));
}

#[test]
fn revoking_the_package_stops_the_session_from_opening_at_all() {
    // ⛔⛔ **The first of a revoke's three effects, and the one that reaches *authority*.** The
    // device's keys are untouched and perfectly valid; what changed is that the account stopped
    // saying they are its own.
    let d = two_devices();
    let mut withdrawn = d.key.clone();
    withdrawn.revoked_at = Some(NOW);
    let after = publish(&d.laptop, vec![d.own.clone(), withdrawn], &d.keyring);

    assert_eq!(
        Engine::from_device_key(&after, &[], &d.key_id, &d.seed, &d.keyring, NOW).err(),
        Some(EngineError::Invalid(
            "this device's endorsement has been revoked or has expired, so it cannot act for this \
             account"
        ))
    );
}

#[test]
fn rotating_the_keyring_without_it_stops_it_reaching_the_account_key() {
    // ⛔⛔ **The second effect**, and the one that reaches the account's private state. Even holding a
    // still-live package, a device the next version was not addressed to opens nothing written after
    // it.
    let d = two_devices();
    let next = d
        .laptop
        .address_account_key(Some(&d.keyring), std::slice::from_ref(&d.own), &[], NOW)
        .unwrap();
    assert_eq!(next.version, d.keyring.version + 1);
    let after = publish(&d.laptop, vec![d.own.clone(), d.key.clone()], &next);

    assert_eq!(
        Engine::from_device_key(&after, &[], &d.key_id, &d.seed, &next, NOW).err(),
        Some(EngineError::Invalid(
            "this account no longer addresses this device"
        ))
    );
}

#[test]
fn a_rotation_does_not_cost_the_account_the_state_it_sealed_before_it() {
    // ⛔⛔ **The fault this whole history exists for, as an exhibit.** A withdrawal draws a new
    // account key. Every self-index, checkpoint and Space floor the account already wrote stays
    // sealed under the old one — so a session that *replaced* its key could not read its own channels
    // one second after revoking a device, and reported it as `decryption failed` on every one of
    // them. The account key is a history now, and a field names the version that opens it.
    let mut d = two_devices();

    let sealed = d.laptop.seal_self_index("at:*/channel/one").unwrap();
    let before = d.laptop.account_key_version();
    assert_eq!(sealed.key_version, Some(before));

    // The withdrawal: version 2, addressed to the laptop alone.
    let next = d
        .laptop
        .address_account_key(Some(&d.keyring), std::slice::from_ref(&d.own), &[], NOW)
        .unwrap();
    let after = publish(&d.laptop, vec![d.own.clone()], &next);
    d.laptop
        .adopt_account_key(&next, after.key_version)
        .unwrap();
    assert!(d.laptop.account_key_version() > before);

    // ⚡ The point: the field written before the rotation still opens, because the version it names is
    // still held. Nothing searched for it — it was asked for by number.
    assert_eq!(
        d.laptop.open_self_index(&sealed).unwrap(),
        "at:*/channel/one"
    );
    assert_eq!(d.laptop.account_key_versions(), vec![before, next.version]);

    // ⓘ And what is written now names the new version, so the two are told apart by the field itself
    // rather than by when a reader happened to fetch it.
    assert_eq!(
        d.laptop.seal_self_index("later").unwrap().key_version,
        Some(next.version)
    );
}

#[test]
fn a_version_this_session_never_took_up_is_named_rather_than_guessed_at() {
    // ⛔⛔ **A missing key is not a broken ciphertext, and collapsing the two is how a fetch that did
    // not happen gets reported as tampering.** The refusal says which kind of thing went wrong; a
    // reader that quietly tried its other keys could not.
    let d = two_devices();
    let mut sealed = d.laptop.seal_self_index("anything").unwrap();
    sealed.key_version = Some(99);

    // ⚡ And it is a **variant**, not a sentence. It used to be an `Invalid` whose message the web
    // client matched a substring of — a contract with a string nobody declared one over, which a
    // release rewording its own error breaks silently and in the worst direction: a recoverable
    // account read as an empty one.
    assert_eq!(
        d.laptop.open_self_index(&sealed).unwrap_err(),
        EngineError::AccountKeyVersionUnavailable(99)
    );
}

#[test]
fn a_past_key_is_admitted_and_moves_nothing() {
    // ⛔⛔ **Reading the past must not be a way back into it.** Taking up an old keyring is how a
    // session opens what it sealed before a rotation; if it also moved the session's own version, a
    // host that served an old keyring would have undone the revoke by handing back bytes.
    let mut d = two_devices();
    let first = d.keyring.clone();

    let next = d
        .laptop
        .address_account_key(Some(&d.keyring), std::slice::from_ref(&d.own), &[], NOW)
        .unwrap();
    let after = publish(&d.laptop, vec![d.own.clone()], &next);
    d.laptop
        .adopt_account_key(&next, after.key_version)
        .unwrap();

    // A fresh session at version 2 only, then handed its own predecessor.
    let on_two = d.laptop.account_key_version();
    assert_eq!(
        d.laptop.adopt_past_account_key(&first).unwrap(),
        first.version
    );
    assert_eq!(d.laptop.account_key_version(), on_two);

    // ⛔ And the current version is not a *past* one, whatever a caller labels it.
    assert_eq!(
        d.laptop.adopt_past_account_key(&next).unwrap_err(),
        EngineError::Invalid(
            "that keyring is not a past version, so it must be adopted as the current one"
        )
    );
}

#[test]
fn an_older_keyring_cannot_re_admit_a_withdrawn_device() {
    // ⛔⛔ **The rollback, and why the version rides on the signed record.** The old keyring is a real
    // document this account really published, and it still addresses the withdrawn device — so
    // serving it is a revoke undone by whoever stores the bytes. The record says version 2 and that
    // is signed.
    let d = two_devices();
    let next = d
        .laptop
        .address_account_key(Some(&d.keyring), std::slice::from_ref(&d.own), &[], NOW)
        .unwrap();
    let after = publish(&d.laptop, vec![d.own.clone(), d.key.clone()], &next);

    assert_eq!(
        Engine::from_device_key(&after, &[], &d.key_id, &d.seed, &d.keyring, NOW).err(),
        Some(EngineError::Invalid(
            "this account has published a newer key than the one being offered, so the offered one \
             is out of date"
        ))
    );

    // ⚠ And a live session cannot be walked backwards either: what it has taken up is its own floor.
    let mut phone =
        Engine::from_device_key(&d.record, &[], &d.key_id, &d.seed, &d.keyring, NOW).unwrap();
    assert_eq!(
        phone
            .adopt_account_key(&d.keyring, Some(next.version))
            .unwrap_err(),
        EngineError::Invalid(
            "this account has published a newer key than the one being offered, so the offered one \
             is out of date"
        )
    );
}

#[test]
fn a_new_device_gets_the_past_only_when_a_sibling_shares_it() {
    // ⚡⚡ **Enrolling is not inheriting**, and this is the whole of §7 in one test: the phone walks the
    // chain, accepts every record, and holds the root of none of them — because an epoch minted before
    // it existed was never addressed to it. Then the laptop shares, explicitly, per branch.
    let mut d = two_devices();
    let mut bob = engine("did:plc:bob", 2);
    let bm = member_of(&mut bob, false);
    let am = cited(
        &d.laptop,
        EngineMember {
            did: ALICE.to_string(),
            is_operator: true,
            identity_record_id: String::new(),
            identity_seq: 1,
            device_keys: vec![d.own.clone()],
        },
    );
    let resolved = vec![
        EngineResolvedIdentity {
            record: reading_of(&d.laptop, &am).record,
            chain: Vec::new(),
            renewals: Vec::new(),
        },
        reading_of(&bob, &bm),
    ];

    // ⓘ An epoch minted by the laptop, wrapped for the laptop's key and Bob's — and not for the
    // phone, whose package did not exist when Alice's record was read.
    let past = provision(&mut d.laptop, vec![am.clone(), bm.clone()]);
    accept(&mut d.laptop, &past, resolved.clone()).unwrap();
    let branch = bid(&past);

    // The phone walks the same chain and reaches the same record.
    accept(&mut d.phone, &past, resolved).unwrap();
    assert!(
        !d.phone.holds_branch(&chan(), &branch),
        "the record is accepted and the root is not here — which is forward secrecy, not a fault"
    );
    assert!(d.laptop.holds_branch(&chan(), &branch));

    // ⇒ The explicit act. The laptop offers what it holds, and shares the branch it is asked for.
    let offers = d.laptop.shareable_history(&chan());
    assert!(offers.iter().any(|o| o.branch_id == branch));
    let shared = d
        .laptop
        .share_history(
            &chan(),
            std::slice::from_ref(&branch),
            &d.record,
            &d.key_id,
            NOW,
        )
        .unwrap();
    assert_eq!(shared.len(), 1);

    assert_eq!(
        d.phone.take_history(&chan(), &shared).unwrap(),
        vec![branch.clone()]
    );
    assert!(d.phone.holds_branch(&chan(), &branch));

    // ⚠ And the phone can now read what was said before it arrived — which is the point, and the
    // reason this is a separate consented act rather than a consequence of enrolling.
    let line = d
        .laptop
        .seal_message(&chan(), &device_of(&past, ALICE), b"before the phone")
        .unwrap();
    assert!(d.phone.open_message(&chan(), &line).is_ok());

    // ⓘ Idempotent: the same transfer twice is not an event.
    assert_eq!(
        d.phone.take_history(&chan(), &shared).unwrap(),
        vec![branch]
    );
}

#[test]
fn history_is_shared_only_with_a_device_this_account_currently_publishes() {
    // ⛔⛔ The recipient is resolved in the account's **own signed record**. A caller that could pass
    // public halves straight in could pass a stranger's, and this call would seal the channel's whole
    // past to them with the account's blessing.
    let mut d = two_devices();
    let mut bob = engine("did:plc:bob", 2);
    let bm = member_of(&mut bob, false);
    let am = cited(
        &d.laptop,
        EngineMember {
            did: ALICE.to_string(),
            is_operator: true,
            identity_record_id: String::new(),
            identity_seq: 1,
            device_keys: vec![d.own.clone()],
        },
    );
    let past = provision(&mut d.laptop, vec![am.clone(), bm.clone()]);
    let resolved = vec![
        EngineResolvedIdentity {
            record: reading_of(&d.laptop, &am).record,
            chain: Vec::new(),
            renewals: Vec::new(),
        },
        reading_of(&bob, &bm),
    ];
    accept(&mut d.laptop, &past, resolved).unwrap();
    let branch = bid(&past);

    assert_eq!(
        d.laptop
            .share_history(
                &chan(),
                std::slice::from_ref(&branch),
                &d.record,
                "not-a-key",
                NOW,
            )
            .unwrap_err(),
        EngineError::Invalid("this account's identity record does not list that device key")
    );

    // ⚠ And a device the account has withdrawn is given nothing, however live its keys are.
    let mut withdrawn = d.key.clone();
    withdrawn.revoked_at = Some(NOW);
    let after = publish(&d.laptop, vec![d.own.clone(), withdrawn], &d.keyring);
    assert_eq!(
        d.laptop
            .share_history(&chan(), &[branch], &after, &d.key_id, NOW)
            .unwrap_err(),
        EngineError::Invalid(
            "that device's key has been revoked or has expired, so nothing is shared with it"
        )
    );
}

#[test]
fn a_revoke_is_one_call_producing_both_halves_of_the_statement() {
    // ⚡⚡ **The two documents together, because either alone is worse than neither.** Record without
    // keyring: the device cannot act and still reads everything written next. Keyring without record:
    // it cannot read and still signs epochs every member accepts.
    let d = two_devices();
    let out = d
        .laptop
        .revoke_device(
            &d.record,
            &d.keyring,
            &[],
            &d.key_id,
            NOW + 1,
            "2026-08-22T00:00:00.000Z",
        )
        .unwrap();

    // The record: this key withdrawn at that instant, the rest untouched, the sequence climbed, and
    // the new key version stated.
    assert!(verify_identity_record(&out.record).is_ok());
    assert_eq!(out.record.identity_seq, d.record.identity_seq + 1);
    assert_eq!(out.record.key_version, Some(out.keyring.version));
    assert_eq!(out.keyring.version, d.keyring.version + 1);
    let withdrawn = out
        .record
        .device_keys
        .iter()
        .find(|k| k.key_id == d.key_id)
        .expect("the withdrawn key stays on the list, saying so");
    assert_eq!(withdrawn.revoked_at, Some(NOW + 1));
    assert!(out
        .record
        .device_keys
        .iter()
        .any(|k| k.key_id == d.own.key_id && k.revoked_at.is_none()));

    // The keyring: addressed to what is left, and to nothing else.
    assert_eq!(out.keyring.devices.len(), 1);
    assert_eq!(out.keyring.devices[0].key_id, d.own.key_id);

    // ⇒ And the withdrawn device can neither open a session nor reach the key.
    assert!(
        Engine::from_device_key(&out.record, &[], &d.key_id, &d.seed, &out.keyring, NOW + 1)
            .is_err()
    );

    // ⚠ Asking twice is refused rather than quietly drawing a third version and moving the instant
    // this device was withdrawn at.
    assert_eq!(
        d.laptop
            .revoke_device(
                &out.record,
                &out.keyring,
                &[],
                &d.key_id,
                NOW + 2,
                "2026-08-22T00:00:01.000Z"
            )
            .unwrap_err(),
        EngineError::Invalid("that device is already withdrawn, so nothing here would change")
    );
}

#[test]
fn a_revoke_names_a_key_this_account_actually_lists() {
    let d = two_devices();
    assert_eq!(
        d.laptop
            .revoke_device(&d.record, &d.keyring, &[], "not-a-key", NOW, AT)
            .unwrap_err(),
        EngineError::Invalid("this account's identity record does not list that device key")
    );
}

#[test]
fn a_seed_that_is_not_the_published_keys_installs_nothing() {
    // ⚠ A host that handed back the wrong stored seed would otherwise open a session that signs with
    // a key no reader accepts, and the fault would surface at the far end of somebody else's join.
    let d = two_devices();
    let elsewhere = begin_device_enrollment(ALICE, "phone", NOW).unwrap();

    assert_eq!(
        Engine::from_device_key(&d.record, &[], &d.key_id, &elsewhere.seed, &d.keyring, NOW).err(),
        Some(EngineError::Invalid(
            "this device seed does not reproduce the key the account published under that id"
        ))
    );
}

#[test]
fn an_expired_package_stops_a_session_although_the_key_can_still_receive() {
    // ⚠⚠ The erasure grace window keeps a device's private half alive so a wrap addressed just before
    // expiry still opens. It must not also keep the session *acting* — a device renews itself by
    // proposing a fresh enrollment the account endorses, which is the only path there is.
    let d = two_devices();
    let expiry = NOW + wisy_protocol::device::DEVICE_KEY_LIFETIME_MS;

    assert!(
        Engine::from_device_key(&d.record, &[], &d.key_id, &d.seed, &d.keyring, expiry - 1).is_ok()
    );
    assert!(
        Engine::from_device_key(&d.record, &[], &d.key_id, &d.seed, &d.keyring, expiry).is_err()
    );
}
