//! Four authority bypasses, written as the attack rather than as the rule.
//!
//! ⚡⚡ **Each of these was measured green before it was fixed.** A test that only ever ran against the
//! corrected code proves the code refuses *something*; a test watched succeeding as an attack and then
//! watched refusing proves it refuses **this**. The verdict each one returned on `60bea37` is recorded
//! above it, in the words the API used at the time.
//!
//! ⓘ An integration test is its own crate, so everything here goes through the public API exactly as a
//! downstream consumer would reach it. Nothing private is nameable.

use wisy_engine::{engine_space_authority, types::EngineIdentityRecord};
use wisy_protocol::authz::{
    check_delegation_chain, check_policy_artefact, grant_id, sign_claim, sign_grant, sign_policy,
    sign_revocation, AuthzRefusal, ChainLink, Claim, Grant, PolicyStatement, Predicate, Revocation,
    Scope, AUTHZ_VERSION,
};
use wisy_social::{
    current_audience_policy, verified_claim, verified_grant, verified_revocation,
    HistoricallyVerifiedPolicy, VerifiedAuthority,
};

mod fixtures;
use fixtures::{claim_of, person, policy_at, FOUNDER, HOUR, T0};

const MALLORY: &str = "did:plc:mallory";

// ---------------------------------------------------------------------------
// A — a policy signed by anybody, issued in the authority's name
// ---------------------------------------------------------------------------

/// **Old verdict: `Admitted`.** `verify_policy_artefact` took the issuer's DID off the statement and
/// the key off the caller's argument, and compared them to nothing. Mallory wrote the founder's DID
/// into `issuer`, signed with her own key, passed her own public key in, and got a `VerifiedPolicy`
/// whose `issuer()` was the founder. `VerifiedAudiencePolicy::of` then compared DID **strings** and
/// accepted it, so `Predicate::Anyone` became the Space's audience.
#[test]
fn a_policy_in_the_authorities_name_signed_by_somebody_else_is_refused() {
    let founder = person(7, FOUNDER);
    let (_, proof) = founder.founds();
    let authority = VerifiedAuthority::of(&proof);
    let space = authority.scope_path().to_vec();

    let mallory = person(66, MALLORY);
    let anyone = Predicate::Anyone;
    let statement = PolicyStatement {
        v: AUTHZ_VERSION,
        // ⛔ The founder's DID, in a statement the founder never saw.
        issuer: FOUNDER,
        resource: &space,
        revision: 1,
        policy: &anyone,
        not_before: T0,
        not_after: T0 + HOUR,
        authority_version: None,
    };
    let signature = sign_policy(mallory.keypair(), &statement);

    // ⓘ The signature is intact — under Mallory's key, which is the whole point. What used to be
    //   missing was any statement that this key may sign for that DID.
    let checked = check_policy_artefact(
        &statement,
        &signature,
        &mallory.keypair().public_bytes(),
        T0,
    )
    .unwrap();
    assert_eq!(checked.issuer(), FOUNDER);

    // ⇒ and the signer evidence is what closes it: the policy carries the key that checked it, the
    //   authority carries the key the Engine proved, and those are compared rather than the strings.
    //   ⚠⚠ Mallory's *own* proved signer is handed in, which is the strongest form of the attack:
    //   she really does hold that key, and the record really does name the founder. Refused, because
    //   the signer's DID is not the authority's.
    assert_eq!(
        HistoricallyVerifiedPolicy::of(&authority, &mallory.signer(), &checked).unwrap_err(),
        AuthzRefusal::WrongIssuer
    );
    // ⚡ The control: the founder's own policy over the same resource binds.
    let honest = policy_at(founder.keypair(), FOUNDER, &space, 1, &anyone);
    assert!(HistoricallyVerifiedPolicy::of(&authority, &founder.signer(), &honest).is_ok());
}

// ---------------------------------------------------------------------------
// B — the same trick on a claim, a grant and a withdrawal
// ---------------------------------------------------------------------------

/// **Old verdict: the attack worked** — `VerifiedClaim::issuer()` came back as `did:plc:founder` for a
/// claim Mallory signed. `verify_claim_artefact` verified under whatever key it was handed and then
/// copied `c.issuer`, a *string*, onto the result, which is exactly what a
/// `Predicate::Claim { issuer: FOUNDER, … }` is looking for.
#[test]
fn a_claim_in_somebody_elses_name_never_becomes_theirs() {
    let founder = person(7, FOUNDER);
    let (_, proof) = founder.founds();
    let authority = VerifiedAuthority::of(&proof);
    let space = Scope::new(authority.scope_path().to_vec(), Vec::<String>::new());

    // ⓘ Mallory's own signer evidence is real — she is who she says she is. She is simply not the
    //   founder, and the artefact says she is.
    let mallory = person(66, MALLORY);
    let c = Claim {
        v: AUTHZ_VERSION,
        kind: "membership",
        issuer: FOUNDER,
        subject: MALLORY,
        scope: &space,
        value: None,
        issued_at: T0,
        not_before: T0,
        not_after: T0 + HOUR,
        supersedes: None,
        authority_version: None,
    };
    let signature = sign_claim(mallory.keypair(), &c);
    assert_eq!(
        verified_claim(&c, &signature, &mallory.signer(), T0, &[], None).unwrap_err(),
        AuthzRefusal::WrongIssuer
    );

    // ⇒ and the honest one still works, so this is a binding rather than a wall.
    assert!(claim_of(
        founder.keypair(),
        &founder.signer(),
        "membership",
        FOUNDER,
        MALLORY,
        &space
    )
    .is_ok());
}

/// **Old verdict: the attack worked** — the chain resolved to `did:plc:mallory`. A chain's root was
/// compared against the authority's key and every link below it was not: `ChainLink::issuer_public`
/// was a caller-supplied key and `Grant::issuer` a caller-supplied string, with nothing between them.
/// So whoever wanted a capability the founder had delegated to Bob wrote `issuer: "did:plc:bob"` on a
/// second link and signed it themselves.
#[test]
fn a_delegation_link_cannot_be_issued_in_the_grantees_name() {
    let founder = person(7, FOUNDER);
    let (_, proof) = founder.founds();
    let authority = VerifiedAuthority::of(&proof);
    let space = authority.scope_path().to_vec();
    let scope = Scope::new(space.clone(), vec!["write".to_string()]);
    let mallory = person(66, MALLORY);

    let root = Grant {
        v: AUTHZ_VERSION,
        issuer: FOUNDER,
        subject: "did:plc:bob",
        scope: &scope,
        not_before: T0,
        not_after: T0 + HOUR,
        max_depth: 3,
        parent: None,
        authority_version: None,
    };
    let root_sig = sign_grant(founder.keypair(), &root);
    let root_id = grant_id(&root);

    let child = Grant {
        v: AUTHZ_VERSION,
        // ⛔ Bob's DID on a grant Bob never issued.
        issuer: "did:plc:bob",
        subject: MALLORY,
        scope: &scope,
        not_before: T0,
        not_after: T0 + HOUR,
        max_depth: 2,
        parent: Some(&root_id),
        authority_version: None,
    };
    let child_sig = sign_grant(mallory.keypair(), &child);

    let founder_key = founder.keypair().public_bytes();
    let mallory_key = mallory.keypair().public_bytes();
    let chain = [
        ChainLink {
            grant: &root,
            signature: &root_sig,
            issuer_public: &founder_key,
        },
        ChainLink {
            grant: &child,
            signature: &child_sig,
            issuer_public: &mallory_key,
        },
    ];

    // ⓘ The mechanism half still says yes: every signature verifies under the key beside it, and the
    //   narrowing holds. That result is not authorisation, and the type name says so.
    let checked = check_delegation_chain(&chain, &founder_key, &space, T0).unwrap();
    assert_eq!(checked.subject(), MALLORY);

    // ⇒ the authoritative half needs a proved signer per link, and Mallory's proves her own DID.
    let signers = [founder.signer(), mallory.signer()];
    assert_eq!(
        verified_grant(&chain, &authority, &signers, T0).unwrap_err(),
        AuthzRefusal::WrongIssuer
    );
}

/// **Old verdict: the attack worked** — `authorises("some-claim-id", FOUNDER, T0)` answered `true` for
/// a withdrawal Mallory signed. `verify_revocation_artefact` had the same shape, and `authorises`
/// compares the record's issuer *string* against the target claim's. ⇒ Mallory could withdraw any
/// claim the founder had ever made.
#[test]
fn a_withdrawal_cannot_be_signed_in_the_issuers_name() {
    let mallory = person(66, MALLORY);
    let r = Revocation {
        v: AUTHZ_VERSION,
        issuer: FOUNDER,
        target: "some-claim-id",
        revoked_at: T0,
        authority_version: None,
    };
    let signature = sign_revocation(mallory.keypair(), &r);
    assert_eq!(
        verified_revocation(&r, &signature, &mallory.signer(), T0).unwrap_err(),
        AuthzRefusal::WrongIssuer
    );
}

// ---------------------------------------------------------------------------
// C — a Space authority walked past the Engine
// ---------------------------------------------------------------------------

/// **Old verdict: `standing=Current`, and the authority's key was the attacker's.**
/// `wisy_protocol::verify_space_authority` was public, took a
/// `FounderLineage::Resolved(&[FounderIdentityStep { … }])` whose fields a caller writes, and returned
/// the very `VerifiedSpaceAuthority` `wisy-social` accepted as its root. So a caller holding a
/// **retired** founder key minted a successor of their own, signed both halves of a transition, typed
/// the two-step lineage that makes it settle, and the social verifier called them the current
/// authority — with the Engine's identity-record verification never invoked.
///
/// ⇒ the protocol walk is now a candidate: it still answers, and its answer is not a root authority.
#[test]
fn a_lineage_a_caller_typed_cannot_produce_a_social_authority() {
    let founder = person(7, FOUNDER);
    let (genesis, _) = founder.founds();

    let attacker = person(66, MALLORY);
    let line = [
        wisy_protocol::founding::FounderIdentityStep {
            identity_fp: "fp-anything".to_string(),
            signing_public: founder.keypair().public_bytes(),
        },
        // ⛔ The step that makes a chain settle on somebody else's key, invented here.
        wisy_protocol::founding::FounderIdentityStep {
            identity_fp: "fp-whatever".to_string(),
            signing_public: attacker.keypair().public_bytes(),
        },
    ];

    // The protocol walk still answers — over records it can check and a lineage it cannot.
    let g = wisy_protocol::space::SpaceGenesis {
        version: genesis.version,
        founder_did: genesis.founder_did.clone(),
        created_at: genesis.created_at.clone(),
        nonce: genesis.nonce.clone().try_into().unwrap(),
        founder_signing_public: genesis.founder_signing_public.clone().try_into().unwrap(),
        signature: genesis.signature.clone().try_into().unwrap(),
    };
    let candidate = wisy_protocol::founding::space_authority_candidate(
        &g,
        &[],
        wisy_protocol::founding::FounderLineage::Resolved(&line),
        None,
    )
    .unwrap();

    // ⓘ And its answer is a candidate. There is no route from one to a `VerifiedAuthority` — the only
    //   thing `of` takes is the Engine's token, whose one producer verifies identity records. The
    //   absence itself is proved in `tests/ui/a_candidate_is_not_an_authority.rs`.
    assert_eq!(candidate.founder_did(), FOUNDER);

    // ⇒ and the Engine refuses the same Space without the founder's real records.
    assert!(
        engine_space_authority(&genesis, &[], &Vec::<EngineIdentityRecord>::new(), None).is_err(),
        "no identity records, no authority"
    );
    // ⚠⚠ Including when the records handed in are a *different* account's, which is the shape the
    //    typed lineage was imitating.
    assert!(
        engine_space_authority(&genesis, &[], &attacker.line, None).is_err(),
        "somebody else's identity line is not this founder's"
    );
    // ⚡ The control: the founder's own records do produce one.
    assert!(engine_space_authority(&genesis, &[], &founder.line, None).is_ok());
}

// ---------------------------------------------------------------------------
// D — the policy that was replaced, presented as the one in force
// ---------------------------------------------------------------------------

/// **Old verdict: `Admitted`.** `revision` was in the signature and nothing anywhere read it. The
/// authority signed revision 1 (`Anyone`) and then revision 2 (nobody); a caller handed the verdict
/// revision 1 and got in. A number inside a signature is not rollback protection unless something
/// establishes which number is current.
#[test]
fn a_replaced_policy_cannot_be_presented_as_the_one_in_force() {
    let founder = person(7, FOUNDER);
    let (_, proof) = founder.founds();
    let authority = VerifiedAuthority::of(&proof);
    let space = authority.scope_path().to_vec();

    let open = Predicate::Anyone;
    let shut = Predicate::Account("did:plc:nobody".to_string());
    let first = policy_at(founder.keypair(), FOUNDER, &space, 1, &open);
    let second = policy_at(founder.keypair(), FOUNDER, &space, 2, &shut);

    let signers = [founder.signer()];

    // A reader that has seen both resolves the head, and it is the second.
    let head =
        current_audience_policy(&authority, &signers, &[first.clone(), second], &[], None).unwrap();
    assert_eq!(head.revision(), 2);

    // ⇒ and a reader that has already established revision 2 refuses to be walked back to 1.
    let floor = head.floor();
    assert_eq!(
        current_audience_policy(&authority, &signers, &[first], &[], Some(&floor)).unwrap_err(),
        AuthzRefusal::Superseded {
            by: "2".to_string()
        }
    );
}

/// Two different policies at one revision are a contest, and nothing here picks a winner.
#[test]
fn two_policies_at_one_revision_are_contested() {
    let founder = person(7, FOUNDER);
    let (_, proof) = founder.founds();
    let authority = VerifiedAuthority::of(&proof);
    let space = authority.scope_path().to_vec();

    let open = Predicate::Anyone;
    let shut = Predicate::Account("did:plc:nobody".to_string());
    let a = policy_at(founder.keypair(), FOUNDER, &space, 3, &open);
    let b = policy_at(founder.keypair(), FOUNDER, &space, 3, &shut);
    let signers = [founder.signer()];

    assert_eq!(
        current_audience_policy(&authority, &signers, &[a.clone(), b], &[], None).unwrap_err(),
        AuthzRefusal::AmbiguousAuthority
    );
    // ⚡ A repository serving one record twice is not a contest, and must not brick a Space.
    assert!(current_audience_policy(&authority, &signers, &[a.clone(), a], &[], None).is_ok());
}
