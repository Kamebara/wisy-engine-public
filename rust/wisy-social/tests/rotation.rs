//! What happens to a long-lived statement when its issuer rotates their signing key.
//!
//! ⛔⛔ **Measured, and the answer is that it stops being in force.** An account issues a role for a
//! year, rotates its key a day later, and the same statement no longer verifies as current under any
//! signer the reader can produce. Nothing in this file changes that — it **pins** it, so the semantics
//! cannot drift silently while the question is open.
//!
//! ⚡⚡ **Why there is no third answer today.** *In force* would mean *signed while that key was the
//! account's*, and nothing here can establish when it was signed:
//!
//! - `Claim::issued_at` is the issuer's own word about their own authority — the same reading of
//!   `rotatedAt` that `wisy_engine::VerifiedSigner` already refuses to make.
//! - `identitySeq` orders the account's *keys*, not its statements. A retired key can sign a claim
//!   dated any day it likes, so a position alone cannot say a statement came before the rotation.
//!
//! ⇒ the missing fact is a **binding between a statement and a position of the line that the line
//! itself carries** — which is a record shape, and therefore [[Q34]]. See the plan's Q34 block for the
//! candidate answers and their prices. ⓘ Until one is ruled on, a refusal is the honest answer: an
//! authorisation that outlives the reader's ability to date it is exactly the replay this whole wave
//! is about.

use wisy_protocol::authz::{sign_claim, AuthzRefusal, Claim, Scope, AUTHZ_VERSION};
use wisy_social::{historically_signed, verified_claim};

mod fixtures;
use fixtures::{person, FOUNDER, HOUR, T0};

const READER: &str = "did:plc:reader";
const YEAR: u64 = 365 * 24 * HOUR;

#[test]
fn a_long_lived_statement_does_not_survive_its_issuers_key_rotation() {
    let alice = person(7, FOUNDER);
    let scope = Scope::new(vec!["space:alpha".to_string()], Vec::<String>::new());

    // Alice, signing with the key that is hers today, grants a role for a year.
    let role = Claim {
        v: AUTHZ_VERSION,
        kind: "role",
        issuer: FOUNDER,
        subject: READER,
        scope: &scope,
        value: None,
        issued_at: T0,
        not_before: T0,
        not_after: T0 + YEAR,
        supersedes: None,
        authority_version: None,
    };
    let signature = sign_claim(alice.keypair(), &role);

    // ⚡ The control, before anything rotates: it is in force, and it is hers.
    let live = verified_claim(&role, &signature, &alice.signer(), T0 + HOUR, &[], None)
        .expect("a fresh statement under a live key");
    assert_eq!(live.issuer(), FOUNDER);

    // Alice rotates onto a new key, properly: the live key attests the successor, the successor signs
    // its own record at the next position. One account throughout.
    let alice = fixtures::rotate(&alice, 77);
    let a_day_later = T0 + 24 * HOUR;

    // ⛔ Against the account's **current** signer the signature simply does not verify — the bytes
    //    were made by a different key, and this is refused before any question of authority.
    assert_eq!(
        verified_claim(&role, &signature, &alice.signer(), a_day_later, &[], None).unwrap_err(),
        AuthzRefusal::SignatureInvalid
    );

    // ⛔⛔ And against the signer that really made it — the account's own first position — the answer
    //    is `SignerRetired`. **The role is inside its window, its issuer is who it says, its
    //    signature is intact, and it is not in force.**
    let at_signing = wisy_engine::signer_at_seq(&alice.line, 1).expect("the line resolves");
    assert_eq!(
        verified_claim(&role, &signature, &at_signing, a_day_later, &[], None).unwrap_err(),
        AuthzRefusal::SignerRetired
    );

    // ⇒ what survives is history, at the position that signed it, and history is not a licence.
    let past = historically_signed(&role, &signature, &at_signing).expect("it was really signed");
    assert_eq!(past.issuer(), FOUNDER);
    assert_eq!(past.at_seq(), 1);
}

#[test]
fn a_retired_key_cannot_date_its_way_back_into_force() {
    // ⚠⚠ **The attack any timestamp-based answer would have to survive.** A key its account has
    // retired signs a *fresh* statement and back-dates `issued_at` to before the rotation. Nothing
    // distinguishes it from the honest statement in the test above, which is the whole reason
    // `issued_at` cannot be the fact that decides.
    let alice = person(7, FOUNDER);
    let scope = Scope::new(vec!["space:alpha".to_string()], Vec::<String>::new());
    let alice = fixtures::rotate(&alice, 77);

    // ⓘ The retired key is still derivable by whoever held it — that is what makes this a threat and
    //   not a curiosity.
    let retired = wisy_protocol::identity::Identity::from_seed(&[7u8; 32]).unwrap();
    let forged = Claim {
        v: AUTHZ_VERSION,
        kind: "role",
        issuer: FOUNDER,
        subject: READER,
        scope: &scope,
        value: None,
        // ⛔ Long before the rotation, and the record says so about itself.
        issued_at: T0 - YEAR,
        not_before: T0 - YEAR,
        not_after: T0 + YEAR,
        supersedes: None,
        authority_version: None,
    };
    let signature = sign_claim(retired.signing(), &forged);
    let at_signing = wisy_engine::signer_at_seq(&alice.line, 1).expect("the line resolves");

    assert_eq!(
        verified_claim(&forged, &signature, &at_signing, T0, &[], None).unwrap_err(),
        AuthzRefusal::SignerRetired
    );
    // ⚠ And it reads as history exactly as the honest one does — **byte for byte the same evidence**,
    //   which is the measurement that says a date cannot separate them.
    assert!(historically_signed(&forged, &signature, &at_signing).is_ok());
}
