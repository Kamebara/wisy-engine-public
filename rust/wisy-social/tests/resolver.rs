//! What the policy resolver does with a bag of records that is not all one thing.
//!
//! ⚡⚡ **A resolver reads a *set*, and the first cut of this one read a pair.** It took the highest
//! revision, looked at exactly one rival, and stopped. It also refused the whole question the moment a
//! single record in the bag failed to bind — so a stranger could silence a Space's real policy by
//! publishing rubbish beside it.
//!
//! ⓘ Each test below records the verdict it returned on `88382f7`, before the fix.

use wisy_protocol::authz::{sign_policy, AuthzRefusal, PolicyStatement, Predicate, AUTHZ_VERSION};
use wisy_social::{current_audience_policy, VerifiedAuthority};

mod fixtures;
use fixtures::{person, policy_at, FOUNDER, HOUR, T0};

const MALLORY: &str = "did:plc:mallory";

/// **Old verdict: `Ok(revision 4)`, and the third record was never looked at.**
///
/// ⛔⛔ The scan was `rivals.next()` twice: take the first top-revision candidate as the head, compare
/// it with the second, and return. With `A, A, B` the second is a byte-identical restatement of the
/// first — correctly not a contest — and `B`, a **different** policy at the same revision, was
/// dropped on the floor. ⇒ whichever of two contesting policies a repository listed *first* won,
/// which is the ranking-before-verifying shape one level along.
#[test]
fn a_rival_at_the_top_revision_is_not_missed_because_a_duplicate_came_first() {
    let founder = person(7, FOUNDER);
    let (_, proof) = founder.founds();
    let authority = VerifiedAuthority::of(&proof);
    let space = authority.scope_path().to_vec();
    let signers = [founder.signer()];

    let open = Predicate::Anyone;
    let shut = Predicate::Account("did:plc:nobody".to_string());
    let a = policy_at(founder.keypair(), FOUNDER, &space, 4, &open);
    let b = policy_at(founder.keypair(), FOUNDER, &space, 4, &shut);

    // ⚠ The duplicate is deliberately in front. Any number of restatements of one policy is not a
    //   contest; one different policy anywhere in the set is.
    assert_eq!(
        current_audience_policy(
            &authority,
            &signers,
            &[a.clone(), a.clone(), b.clone()],
            None
        )
        .unwrap_err(),
        AuthzRefusal::AmbiguousAuthority
    );
    // ⇒ and from either end, so this is a property of the set and not of its order.
    assert_eq!(
        current_audience_policy(&authority, &signers, &[b, a.clone(), a.clone()], None)
            .unwrap_err(),
        AuthzRefusal::AmbiguousAuthority
    );
    // ⚡ The control: three restatements of the same policy still resolve.
    assert!(
        current_audience_policy(&authority, &signers, &[a.clone(), a.clone(), a], None).is_ok()
    );
}

/// **Old verdict: `Err(WrongIssuer)` — the Space had no readable policy at all.**
///
/// ⛔⛔ Every held record went through `collect::<Result<_, _>>()?`, so one that failed to bind ended
/// the question rather than leaving the set. A stranger who published a policy with the founder's DID
/// on it could therefore make the founder's own policy unresolvable — **a denial of service by
/// writing somebody else's name down**, which is the exact fault
/// `VerifiedRevocation::authorises` already refuses to have: a stranger's withdrawal is not a weaker
/// withdrawal, it is not one at all.
#[test]
fn a_strangers_record_cannot_silence_the_authoritys_own_policy() {
    let founder = person(7, FOUNDER);
    let (_, proof) = founder.founds();
    let authority = VerifiedAuthority::of(&proof);
    let space = authority.scope_path().to_vec();
    let signers = [founder.signer()];

    let open = Predicate::Anyone;
    let honest = policy_at(founder.keypair(), FOUNDER, &space, 1, &open);

    // Mallory writes the founder's DID into a policy at a revision far above the real head, and signs
    // it with the only key she has.
    let mallory = person(66, MALLORY);
    let statement = PolicyStatement {
        v: AUTHZ_VERSION,
        issuer: FOUNDER,
        resource: &space,
        revision: 99,
        policy: &Predicate::Account(MALLORY.to_string()),
        not_before: T0,
        not_after: T0 + HOUR,
        authority_version: None,
    };
    let signature = sign_policy(mallory.keypair(), &statement);
    let noise = wisy_protocol::authz::check_policy_artefact(
        &statement,
        &signature,
        &mallory.keypair().public_bytes(),
        T0,
    )
    .expect("a signature Mallory really made");

    // ⇒ the noise is ignored — a key this account has never held says nothing in its name — and the
    //   real policy still decides.
    let head =
        current_audience_policy(&authority, &signers, &[honest.clone(), noise.clone()], None)
            .expect("a stranger cannot take the question away");
    assert_eq!(head.revision(), 1);

    // ⚠⚠ And the noise never becomes the head, however high a number it writes on itself.
    let alone = current_audience_policy(&authority, &signers, &[noise], None);
    assert_eq!(
        alone.unwrap_err(),
        AuthzRefusal::MissingEvidence("any policy at all for this resource")
    );

    // ⚡ The control that keeps the two cases apart: the **same authority**, the same revision, a
    //   different policy is a real contest and is still refused.
    let rival = policy_at(
        founder.keypair(),
        FOUNDER,
        &space,
        1,
        &Predicate::Account("did:plc:nobody".to_string()),
    );
    assert_eq!(
        current_audience_policy(&authority, &signers, &[honest, rival], None).unwrap_err(),
        AuthzRefusal::AmbiguousAuthority
    );
}

/// **Old verdict: `Err(WrongIssuer)` — a rotated-away key was called a stranger.**
///
/// ⚠⚠ The two cases have to stay apart, and only the account's own proved identity line can tell them
/// apart. A key **that account has held** is not noise: dropping its policy silently would let a
/// rotation walk a Space back to an older revision the new key happens to have signed. ⇒ it is
/// refused, and named [`AuthzRefusal::SignerRetired`], which is the same undecidable sentence
/// `wisy-social`'s artefact layer already refuses to guess at.
///
/// ⓘ A stranger cannot provoke this: only the account ever held those keys.
#[test]
fn a_policy_under_a_key_this_account_retired_is_refused_and_not_ignored() {
    let founder = person(7, FOUNDER);
    let (genesis, first_proof) = founder.founds();
    let space = first_proof.scope_path().to_vec();

    let open = Predicate::Anyone;
    let shut = Predicate::Account("did:plc:nobody".to_string());
    // Revision 2 is signed while the first key is in force, and is the real head.
    let head_under_old_key = policy_at(founder.keypair(), FOUNDER, &space, 2, &shut);

    // The account rotates, and hands the Space over — ⓘ an identity rotation alone does not move a
    // Space's authority; the Engine says so in as many words, and this is the record that does.
    let successor = fixtures::rotate(&founder, 77);
    let held = fixtures::hands_over(&founder, &successor, first_proof.space_id());
    let proof = wisy_engine::engine_space_authority(&genesis, &held, &successor.line, None)
        .expect("a founder who handed over still governs their Space");
    let authority = VerifiedAuthority::of(&proof);
    let signers = wisy_engine::verified_signers(&successor.line).expect("the line resolves");

    // ⛔⛔ **The downgrade this refuses.** Revision 1 under the *new* key, revision 2 under the old
    //    one: silently dropping the old key's record hands the Space its own superseded policy back
    //    as the current one, and on a reader's first sight there is no floor to catch it.
    let stale_under_new_key = policy_at(successor.keypair(), FOUNDER, &space, 1, &open);
    assert_eq!(
        current_audience_policy(
            &authority,
            &signers,
            &[stale_under_new_key.clone(), head_under_old_key.clone()],
            None,
        )
        .unwrap_err(),
        AuthzRefusal::SignerRetired
    );

    // ⚠ Alone, too. *This account signed it and I cannot tell when* is one sentence whether or not a
    //   newer record sits beside it.
    assert_eq!(
        current_audience_policy(&authority, &signers, &[head_under_old_key], None).unwrap_err(),
        AuthzRefusal::SignerRetired
    );

    // ⚡ The control: the successor's own policy resolves, so a rotation does not brick a Space that
    //   re-signs its policy.
    let head = current_audience_policy(&authority, &signers, &[stale_under_new_key], None)
        .expect("the current key still speaks");
    assert_eq!(head.revision(), 1);
}

/// **The price of the rule above, measured rather than assumed: it is a refusal that never lifts.**
///
/// ⛔⛔ The account did everything right — rotated properly, handed the Space over, re-signed its
/// policy at a **higher** revision under the new key — and the resolver still answers
/// `SignerRetired`, because one superseded record signed by the old key is still lying in the
/// repository. Nothing the account can sign clears it; only deleting the old record does, and a
/// reader is served whatever a repository chooses to serve.
///
/// ⚠⚠ **Safe and functionally blocking.** Safe, because the alternative is the downgrade the test
/// above refuses. Blocking, because a rotation makes every Space whose old policy still exists
/// unresolvable, and *unresolvable* is not a state a product can ship. ⇒ this is a temporary
/// position, not the answer: [[Q39]] is what lifts it, and until it is ruled on §3 is not ready for a
/// product.
#[test]
fn a_higher_revision_under_the_current_key_does_not_clear_a_stale_one_under_the_retired_key() {
    let founder = person(7, FOUNDER);
    let (genesis, first_proof) = founder.founds();
    let space = first_proof.scope_path().to_vec();

    // Revision 1, signed long ago by the key the account has since retired.
    let old = policy_at(founder.keypair(), FOUNDER, &space, 1, &Predicate::Anyone);

    let successor = fixtures::rotate(&founder, 77);
    let held = fixtures::hands_over(&founder, &successor, first_proof.space_id());
    let proof = wisy_engine::engine_space_authority(&genesis, &held, &successor.line, None)
        .expect("a founder who handed over still governs their Space");
    let authority = VerifiedAuthority::of(&proof);
    let signers = wisy_engine::verified_signers(&successor.line).expect("the line resolves");

    // Revision 2, signed **now**, by the key that is current. There is no ambiguity about which is
    // the head: the higher number is under the live key.
    let new = policy_at(
        successor.keypair(),
        FOUNDER,
        &space,
        2,
        &Predicate::Account("did:plc:nobody".to_string()),
    );

    // ⛔⛔ The measurement, both orders, so it is a property of the set.
    assert_eq!(
        current_audience_policy(&authority, &signers, &[new.clone(), old.clone()], None)
            .unwrap_err(),
        AuthzRefusal::SignerRetired
    );
    assert_eq!(
        current_audience_policy(&authority, &signers, &[old, new.clone()], None).unwrap_err(),
        AuthzRefusal::SignerRetired
    );

    // ⚡ The control: with the old record gone from the set, the Space reads again — so the refusal is
    //   caused by the leftover and by nothing else.
    let head = current_audience_policy(&authority, &signers, &[new], None)
        .expect("nothing is wrong with the new policy itself");
    assert_eq!(head.revision(), 2);
}
