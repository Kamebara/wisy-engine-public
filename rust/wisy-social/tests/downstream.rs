//! The whole flow, from **outside** the crate, exactly as a consumer sees it.
//!
//! ⚡⚡ **A suite made only of *you cannot do this* proves nothing on its own.** An API that refuses
//! everything passes every negative test in `tests/ui/`, and would be indistinguishable from one that
//! is correctly closed. ⇒ this file is the positive control for that whole suite: it walks the
//! honest path end to end through the public API and answers `Admitted`.
//!
//! ⓘ An integration test is compiled as its own crate, so nothing private is reachable here — the
//! same view a downstream consumer has, rather than the module-internal one `src/tests.rs` has.

use wisy_crypto::sign::Ed25519KeyPair;
use wisy_protocol::authz::{
    sign_claim, sign_policy, verify_claim_artefact, verify_policy_artefact, Claim,
    CoverageObservation, Evidence, PolicyStatement, Predicate, Scope, AUTHZ_VERSION,
};
use wisy_protocol::founding::{
    verify_space_authority, FounderIdentityStep, FounderLineage, SPACE_SCOPE_SEGMENT,
};
use wisy_protocol::space::{
    sign_space_genesis, SpaceGenesis, SPACE_GENESIS_VERSION, SPACE_NONCE_LEN,
};
use wisy_social::{
    audience_verdict, AudienceQuestion, EffectiveAudience, Verdict, VerifiedAudiencePolicy,
    VerifiedAuthority,
};

const T0: u64 = 1_721_800_000_000;
const HOUR: u64 = 3_600_000;
const FOUNDER: &str = "did:plc:founder";
const READER: &str = "did:plc:reader";

fn key(seed: u8) -> Ed25519KeyPair {
    Ed25519KeyPair::from_seed(&[seed; 32])
}

#[test]
fn a_consumer_can_walk_the_whole_honest_path() {
    // 1. Somebody founds a Space, and the Engine walks its authority. ⓘ Nothing here is asserted by a
    //    caller: the id comes out of the genesis signature and the key out of the settled chain.
    let founder = key(3);
    let nonce = [3u8; SPACE_NONCE_LEN];
    let genesis = SpaceGenesis {
        version: SPACE_GENESIS_VERSION,
        founder_did: FOUNDER.to_string(),
        created_at: "2026-08-23".to_string(),
        nonce,
        founder_signing_public: founder.public_bytes(),
        signature: sign_space_genesis(
            &founder,
            SPACE_GENESIS_VERSION,
            FOUNDER,
            "2026-08-23",
            &nonce,
        ),
    };
    let line = [FounderIdentityStep {
        identity_fp: "fp-1".to_string(),
        signing_public: founder.public_bytes(),
    }];
    let proof =
        verify_space_authority(&genesis, &[], FounderLineage::Resolved(&line), None).unwrap();
    assert_eq!(proof.scope_path()[0], SPACE_SCOPE_SEGMENT);

    // 2. The social verifier takes that proof, and could not have made one.
    let authority = VerifiedAuthority::of(&proof).unwrap();
    let space = authority.scope_path().to_vec();

    // 3. The authority signs an audience: members only, as attested by the founder.
    let predicate = Predicate::Claim {
        kind: "membership".into(),
        issuer: FOUNDER.into(),
        scope: Scope::new(space.clone(), Vec::<String>::new()),
    };
    let statement = PolicyStatement {
        v: AUTHZ_VERSION,
        issuer: FOUNDER,
        resource: &space,
        revision: 1,
        policy: &predicate,
        not_before: T0,
        not_after: T0 + HOUR,
        authority_version: None,
    };
    let policy_sig = sign_policy(&founder, &statement);
    let policy =
        verify_policy_artefact(&statement, &policy_sig, &founder.public_bytes(), T0).unwrap();
    let audience =
        EffectiveAudience::from(&VerifiedAudiencePolicy::of(&authority, &policy).unwrap());

    // 4. The founder attests one member.
    let scope = Scope::new(space.clone(), Vec::<String>::new());
    let claim = Claim {
        v: AUTHZ_VERSION,
        kind: "membership",
        issuer: FOUNDER,
        subject: READER,
        scope: &scope,
        value: None,
        issued_at: T0,
        not_before: T0,
        not_after: T0 + HOUR,
        supersedes: None,
        authority_version: None,
    };
    let claim_sig = sign_claim(&founder, &claim);
    let held =
        verify_claim_artefact(&claim, &claim_sig, &founder.public_bytes(), T0, &[], None).unwrap();

    // 5. A reader that surveyed the kind and holds the claim is admitted.
    let ask = |ev: &Evidence| {
        audience_verdict(&AudienceQuestion {
            audience: &audience,
            resource: &space,
            evidence: ev,
            now_ms: T0,
        })
    };
    assert_eq!(
        ask(&Evidence::about(READER)
            .with(&held)
            .covering(CoverageObservation::observed("membership"))),
        Verdict::Admitted
    );

    // ⇒ and the two honest negatives, so the `Admitted` above is not an API that says yes to
    //   everything: a reader who surveyed and found nothing is a real no…
    assert_eq!(
        ask(&Evidence::about(READER).covering(CoverageObservation::observed("membership"))),
        Verdict::NotAdmitted
    );
    // …and one who never looked is undecided rather than shut out.
    assert!(matches!(
        ask(&Evidence::about(READER)),
        Verdict::Undecided(_)
    ));
}
