//! Real accounts, real identity records, real Spaces — shared by the integration tests.
//!
//! ⚡ Nothing here shortcuts a verification. An account is an [`Engine`] built from a seed, its
//! identity record is signed by that engine, its Space genesis is signed by that engine, and the
//! authority comes out of [`engine_space_authority`], which reads all three. ⓘ The signing keypair is
//! re-derived from the same seed so a test can sign a claim or a policy as that account — the
//! derivation is `wisy_protocol::identity::Identity`'s own, so the key is the account's and not a
//! lookalike.

#![allow(dead_code)]

use wisy_crypto::sign::Ed25519KeyPair;
use wisy_engine::types::{EngineDeviceList, EngineIdentityRecord, EngineSpaceGenesis};
use wisy_engine::{
    current_signer, engine_space_authority, Engine, EngineSpaceAuthority, VerifiedSigner,
};
use wisy_protocol::authz::{
    check_claim_artefact, check_policy_artefact, sign_claim, sign_policy, AuthzRefusal, Claim,
    PolicyStatement, Predicate, Scope, SignatureCheckedPolicy, AUTHZ_VERSION,
};
use wisy_protocol::identity::Identity;

pub const T0: u64 = 1_721_800_000_000;
pub const HOUR: u64 = 3_600_000;
pub const FOUNDER: &str = "did:plc:founder";
pub const AT: &str = "2026-08-23T00:00:00.000Z";

/// One account, as far as a test needs it.
pub struct Person {
    pub did: String,
    pub engine: Engine,
    pub identity: Identity,
    pub line: Vec<EngineIdentityRecord>,
}

fn seed(byte: u8) -> [u8; 32] {
    [byte; 32]
}

/// Build an account and publish its first identity record.
pub fn person(byte: u8, did: &str) -> Person {
    let engine = Engine::from_identity_seed(did, &seed(byte)).expect("a 32-byte seed");
    let record = engine
        .sign_identity_record(
            AT,
            None,
            EngineDeviceList {
                identity_seq: 1,
                keys: Vec::new(),
                key_version: None,
            },
        )
        .expect("this engine holds the account");
    Person {
        did: did.to_string(),
        // ⓘ Kept rather than copied out: `Ed25519KeyPair` is deliberately not `Clone`, and this is the
        //   account's own derivation, so a test signs as the account rather than as a lookalike.
        identity: Identity::from_seed(&seed(byte)).expect("a 32-byte seed"),
        engine,
        line: vec![record],
    }
}

impl Person {
    /// The key this account signs with.
    pub fn keypair(&self) -> &Ed25519KeyPair {
        self.identity.signing()
    }

    /// This account's proved current signer.
    pub fn signer(&self) -> VerifiedSigner {
        current_signer(&self.line).expect("a published line resolves")
    }

    /// Found a Space and take the Engine's proof of who governs it.
    pub fn founds(&self) -> (EngineSpaceGenesis, EngineSpaceAuthority) {
        let genesis = self.engine.found_space(AT).expect("this engine can found");
        let authority = engine_space_authority(&genesis, &[], &self.line, None)
            .expect("a freshly founded space walks");
        (genesis, authority)
    }
}

/// Rotate an account onto a fresh signing key, the way the Engine really does it: the live key
/// attests the successor's identity fingerprint, and the successor signs its own record at the next
/// position of the line.
///
/// ⇒ returns the successor, whose `line` is the account's **whole** line. ⓘ The DID does not change —
/// it is one account throughout, which is the entire difficulty.
pub fn rotate(person: &Person, byte: u8) -> Person {
    let successor = self::person(byte, &person.did);
    let fp = successor.engine.fingerprints().identity;
    let rotation = person
        .engine
        .attest_successor(&fp, AT)
        .expect("the live key attests its successor");
    let rotated = successor
        .engine
        .sign_rotated_identity_record(
            AT,
            None,
            AT,
            rotation,
            EngineDeviceList {
                identity_seq: 2,
                keys: Vec::new(),
                key_version: None,
            },
        )
        .expect("the successor signs its own record");
    let mut line = person.line.clone();
    line.push(rotated);
    Person { line, ..successor }
}

/// Hand a Space's founding authority from `from` to `to`, dual-signed the way [[D68.4]] requires.
///
/// ⓘ An identity rotation alone does **not** move a Space's authority — the Engine says so in as many
/// words. This is the record that does.
pub fn hands_over(
    from: &Person,
    to: &Person,
    space_id: &str,
) -> Vec<wisy_engine::types::EngineSpaceFounderTransition> {
    let draft = wisy_engine::types::EngineSpaceFounderTransitionDraft {
        space_id: space_id.to_string(),
        prev: None,
        at_policy: None,
        at_profile: None,
        from_profile_seq: 1,
        rotated_at: AT.to_string(),
        previous: from.line[0].clone(),
        next: to.line[1].clone(),
    };
    let half = from
        .engine
        .sign_space_founder_transition(&draft)
        .expect("the retiring key signs the position");
    let whole = to
        .engine
        .accept_space_founder_transition(&half)
        .expect("the successor accepts the whole of it");
    vec![whole]
}

/// A policy over `resource`, issued by `did` and signed by `signer` — checked, not yet bound.
pub fn policy_at(
    signer: &Ed25519KeyPair,
    did: &str,
    resource: &[String],
    revision: u64,
    predicate: &Predicate,
) -> SignatureCheckedPolicy {
    let s = PolicyStatement {
        v: AUTHZ_VERSION,
        issuer: did,
        resource,
        revision,
        policy: predicate,
        not_before: T0,
        not_after: T0 + HOUR,
        authority_version: None,
    };
    let sig = sign_policy(signer, &s);
    check_policy_artefact(&s, &sig, &signer.public_bytes(), T0).expect("a freshly signed policy")
}

/// A claim about `subject`, issued and signed by `issuer`, proved against `signer`.
pub fn claim_of(
    keypair: &Ed25519KeyPair,
    signer: &VerifiedSigner,
    kind: &str,
    issuer: &str,
    subject: &str,
    scope: &Scope,
) -> Result<wisy_social::VerifiedClaim, AuthzRefusal> {
    let c = Claim {
        v: AUTHZ_VERSION,
        kind,
        issuer,
        subject,
        scope,
        value: None,
        issued_at: T0,
        not_before: T0,
        not_after: T0 + HOUR,
        supersedes: None,
        authority_version: None,
    };
    let sig = sign_claim(keypair, &c);
    wisy_social::verified_claim(&c, &sig, signer, T0, &[], None)
}

/// A signature-checked claim, for the tests that need the mechanism half on its own.
pub fn checked_claim(
    keypair: &Ed25519KeyPair,
    kind: &str,
    issuer: &str,
    subject: &str,
    scope: &Scope,
) -> wisy_protocol::authz::SignatureCheckedClaim {
    let c = Claim {
        v: AUTHZ_VERSION,
        kind,
        issuer,
        subject,
        scope,
        value: None,
        issued_at: T0,
        not_before: T0,
        not_after: T0 + HOUR,
        supersedes: None,
        authority_version: None,
    };
    let sig = sign_claim(keypair, &c);
    check_claim_artefact(&c, &sig, &keypair.public_bytes(), T0).expect("a freshly signed claim")
}
