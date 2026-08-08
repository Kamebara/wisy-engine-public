//! The door, end to end: a bundle that carries its proofs, and an engine that reads them.
//!
//! ⚡⚡ **These are the tests the previous two rounds could not write.** The rules landed first —
//! [[D32.1d]]'s channel binding, [[D32.1e]]'s issuer key, [[D32.1f]]'s derivation of it, [[D32.1g]]'s
//! removal case — and every one of them was asserted against `verify_epoch_transition` with the
//! documents handed straight in, because `admissions` was hard-coded empty and **no proof could reach
//! the rule to be refused by it**. The bundle carries them now, so each rule is asserted where a
//! forger would actually meet it.

use super::*;
use crate::types::{EngineAdmitCapability, EngineRedemption};
use wisy_protocol::capability::{capability_id, sign_capability, sign_redemption};

/// The channel these tests run in. ⓘ `default_policy()` outright: the default **is** `invite` now, and
/// stating it as anything else here would test a door this suite is specifically about.
fn invite_policy() -> EnginePolicy {
    default_policy()
}

/// An exhibit built the way the engine will read it: the documents go through `to_admissions` first,
/// and what gets signed is exactly the bytes that come back.
///
/// ⚡ Not a second construction of the transcript. A test that assembled its own signing input would
/// pass while the engine hashed something else — which is the one failure a signature test cannot be
/// allowed to have.
fn invite(
    issuer: &Engine,
    joiner: &Engine,
    previous: &EngineBundle,
    number: u64,
    next_member_set_hash: &str,
) -> EngineAdmission {
    let capability = EngineAdmitCapability {
        v: 1,
        founded_by: chan().founded_by,
        channel_id: chan().channel_id,
        joiner_did: joiner.did().to_string(),
        mode: "invite".into(),
        issuer: issuer.did().to_string(),
        issuer_signing_fp: signing_fp_of(issuer),
        rules_version: wisy_protocol::policy::RULES_VERSION_FLOOR,
        not_before: 0,
        not_after: u64::MAX,
    };
    let redemption = EngineRedemption {
        v: 1,
        founded_by: chan().founded_by,
        channel_id: chan().channel_id,
        joiner_did: joiner.did().to_string(),
        capability_id: String::new(),
        previous_branch_id: bid(previous),
        epoch_number: number,
        next_member_set_hash: next_member_set_hash.to_string(),
    };
    signed(issuer, joiner, capability, redemption)
}

/// Sign an exhibit's two documents with the two keys the engine will check them against.
fn signed(
    issuer: &Engine,
    joiner: &Engine,
    capability: EngineAdmitCapability,
    mut redemption: EngineRedemption,
) -> EngineAdmission {
    // ⓘ The id is derived, so it is filled in from the capability rather than chosen (D64).
    let unsigned = EngineAdmission {
        capability,
        capability_signature: vec![0u8; 64],
        redemption: redemption.clone(),
        redemption_signature: vec![0u8; 64],
    };
    let view = to_admissions(std::slice::from_ref(&unsigned)).unwrap();
    redemption.capability_id = capability_id(&view[0].capability);

    let with_id = EngineAdmission {
        redemption,
        ..unsigned
    };
    let view = to_admissions(std::slice::from_ref(&with_id)).unwrap();
    EngineAdmission {
        capability_signature: sign_capability(issuer.identity.signing(), &view[0].capability)
            .to_vec(),
        redemption_signature: sign_redemption(joiner.identity.signing(), &view[0].redemption)
            .to_vec(),
        ..with_id
    }
}

fn signing_fp_of(e: &Engine) -> String {
    signing_fingerprint(&to_array::<32>(&e.signing_public(), "32 bytes").unwrap())
}

/// Alice's channel under `invite`, with Bob waiting outside and everything a mint at height 2 needs.
struct Waiting {
    alice: Engine,
    bob: Engine,
    genesis: EngineBundle,
    with_bob: Vec<EngineMember>,
    am: EngineMember,
    bm: EngineMember,
}

fn waiting() -> Waiting {
    let mut alice = engine("did:plc:alice", 1);
    let mut bob = engine("did:plc:bob", 2);
    let (am, bm) = (member_of(&mut alice, true), member_of(&mut bob, false));
    let genesis = provision_admitting(
        &mut alice,
        1,
        None,
        invite_policy(),
        vec![am.clone()],
        vec![],
    )
    .unwrap();
    Waiting {
        with_bob: vec![am.clone(), bm.clone()],
        alice,
        bob,
        genesis,
        am,
        bm,
    }
}

#[test]
fn an_invited_newcomer_enters_and_a_newcomer_without_a_proof_does_not() {
    // ⚡ The positive control the other three tests are only meaningful against: the whole path —
    // capability, redemption, both signatures, the digest, the chain rule — works.
    let mut w = waiting();
    let hash = resulting_hash(&w.with_bob);
    let proof = invite(&w.alice, &w.bob, &w.genesis, 2, &hash);

    let second = provision_admitting(
        &mut w.alice,
        2,
        Some(&w.genesis),
        invite_policy(),
        w.with_bob.clone(),
        vec![proof],
    )
    .unwrap();
    assert_eq!(
        second.member_set_hash, hash,
        "the redemption named this set"
    );

    let readings = vec![reading_of(&w.alice, &w.am), reading_of(&w.bob, &w.bm)];
    let mut carol = engine("did:plc:carol", 4);
    accept(&mut carol, &w.genesis, vec![reading_of(&w.alice, &w.am)]).unwrap();
    let delta = accept(&mut carol, &second, readings.clone()).unwrap().delta;
    assert_eq!(delta.added, vec!["did:plc:bob".to_string()]);
}

#[test]
fn a_newcomer_who_shows_nothing_is_refused_and_the_channel_does_not_move() {
    // ⛔ **The bypass phase 5.2 exists to close.** Before the bundle carried proofs this was `mayAdmit`
    // alone, and `mayAdmit` is `any-member` by default — so a member could add anybody to an `invite`
    // channel and the `join` mode was documentation.
    let mut w = waiting();
    let bare = provision_admitting(
        &mut w.alice,
        2,
        Some(&w.genesis),
        invite_policy(),
        w.with_bob.clone(),
        vec![],
    )
    .unwrap();
    let mut reader = engine("did:plc:dora", 6);
    accept(&mut reader, &w.genesis, vec![reading_of(&w.alice, &w.am)]).unwrap();
    let before = reader.channel_head(&chan()).unwrap();
    assert_eq!(
        accept(
            &mut reader,
            &bare,
            vec![reading_of(&w.alice, &w.am), reading_of(&w.bob, &w.bm)]
        )
        .err(),
        Some(EngineError::Invalid(
            "a newcomer arrives with no proof of admission"
        ))
    );
    assert_eq!(reader.channel_head(&chan()).unwrap(), before);
}

#[test]
fn a_correct_fingerprint_does_not_make_a_forged_invitation_an_invitation() {
    // ⛔⛔ **The attack the signature check exists for, and the one a fingerprint alone cannot stop.**
    // Mallory writes a capability naming Alice as the issuer *and naming Alice's real signing key* —
    // which is public, so she can. Every check the chain rule makes passes: Alice is in the
    // predecessor's set, `mayAdmit` permits her, she is still there afterwards, and the fingerprint is
    // exactly the one Alice's confirmed record publishes.
    //
    // ⚡ What refuses it is that the bytes were signed by Mallory. ⓘ Which is why the signature check
    // runs **after** the chain rule and not before: the rule is what established that Alice's key is
    // the key this document had to be signed under.
    let mut w = waiting();
    let mallory = engine("did:plc:mallory", 9);
    let hash = resulting_hash(&w.with_bob);

    let honest = invite(&w.alice, &w.bob, &w.genesis, 2, &hash);
    let forged = signed(
        &mallory,
        &w.bob,
        honest.capability.clone(),
        honest.redemption.clone(),
    );
    assert_eq!(
        forged.capability.issuer_signing_fp, honest.capability.issuer_signing_fp,
        "the forgery names the right key — that is the point of it"
    );

    // ⓘ Minted by Alice, who is entitled to mint and entitled to admit. Everything about the *mint* is
    // in order; the forgery is the exhibit, which is the only thing left to refuse it.
    let second = provision_admitting(
        &mut w.alice,
        2,
        Some(&w.genesis),
        invite_policy(),
        w.with_bob.clone(),
        vec![forged],
    )
    .unwrap();
    let mut reader = engine("did:plc:dora", 6);
    accept(&mut reader, &w.genesis, vec![reading_of(&w.alice, &w.am)]).unwrap();
    let before = reader.channel_head(&chan()).unwrap();
    assert_eq!(
        accept(
            &mut reader,
            &second,
            vec![reading_of(&w.alice, &w.am), reading_of(&w.bob, &w.bm)]
        )
        .err(),
        Some(EngineError::Invalid(
            "an admission capability's signature does not verify"
        ))
    );

    // ⚠⚠ **And the channel did not move.** A refusal that left the head advanced would be an
    // acceptance with a complaint attached.
    assert_eq!(reader.channel_head(&chan()).unwrap(), before);
}

#[test]
fn an_invitation_naming_a_key_its_issuer_does_not_publish_is_refused() {
    // ⚡⚡ **A rotation ends an authority, and nothing else does.** Whether the named key is one Alice
    // retired or one she never held is a distinction this layer cannot make and does not need: the
    // question it answers is *is this the key her confirmed record publishes*, and both answers are
    // no. ⓘ The two directions — a capability written before a rotation, and one written after it by
    // whoever kept the old key — are asserted where they can be told apart, in
    // `wisy_protocol::transition::tests::an_identity_rotation_ends_an_outstanding_invitation`.
    let mut w = waiting();
    let stranger = engine("did:plc:alice", 7);
    let hash = resulting_hash(&w.with_bob);

    let honest = invite(&w.alice, &w.bob, &w.genesis, 2, &hash);
    let elsewhere = signed(
        &w.alice,
        &w.bob,
        EngineAdmitCapability {
            issuer_signing_fp: signing_fp_of(&stranger),
            ..honest.capability.clone()
        },
        honest.redemption.clone(),
    );

    let second = provision_admitting(
        &mut w.alice,
        2,
        Some(&w.genesis),
        invite_policy(),
        w.with_bob.clone(),
        vec![elsewhere],
    )
    .unwrap();
    let mut reader = engine("did:plc:dora", 6);
    accept(&mut reader, &w.genesis, vec![reading_of(&w.alice, &w.am)]).unwrap();
    let before = reader.channel_head(&chan()).unwrap();
    assert_eq!(
        accept(
            &mut reader,
            &second,
            vec![reading_of(&w.alice, &w.am), reading_of(&w.bob, &w.bm)]
        )
        .err(),
        Some(EngineError::Invalid(
            "an admission proof was signed under a key its issuer no longer publishes"
        ))
    );
    assert_eq!(reader.channel_head(&chan()).unwrap(), before);
}

#[test]
fn adding_a_device_leaves_an_outstanding_invitation_valid() {
    // ⚡⚡ **The over-binding [[D32.1e]] corrected, asserted through the whole engine.** Alice writes
    // Bob's invitation, then adds a phone — a **new identity record**, a new record id, a new
    // `identitySeq`, and the **same signing key**. An invitation that died of that would be answering
    // an authority question with an inventory fact.
    let mut w = waiting();
    let hash_before_the_phone = resulting_hash(&w.with_bob);
    let outstanding = invite(&w.alice, &w.bob, &w.genesis, 2, &hash_before_the_phone);

    let phone = w.alice.mint_device_key("phone", NOW).unwrap();
    let grown = cited(
        &w.alice,
        EngineMember {
            identity_seq: 2,
            device_keys: vec![w.am.device_keys[0].clone(), phone.key.clone()],
            ..w.am.clone()
        },
    );
    assert_ne!(
        grown.identity_record_id, w.am.identity_record_id,
        "a device change mints a new identity record"
    );

    // ⓘ The membership is unchanged, so the hash the redemption named is still the resulting one — a
    // device list is not part of the member set (D33/D43).
    let members = vec![grown.clone(), w.bm.clone()];
    assert_eq!(resulting_hash(&members), hash_before_the_phone);

    let second = provision_admitting(
        &mut w.alice,
        2,
        Some(&w.genesis),
        invite_policy(),
        members,
        vec![outstanding],
    )
    .unwrap();
    let mut reader = engine("did:plc:dora", 6);
    accept(&mut reader, &w.genesis, vec![reading_of(&w.alice, &w.am)]).unwrap();
    let delta = accept(
        &mut reader,
        &second,
        vec![reading_of(&w.alice, &grown), reading_of(&w.bob, &w.bm)],
    )
    .unwrap()
    .delta;
    assert_eq!(delta.added, vec!["did:plc:bob".to_string()]);
}
