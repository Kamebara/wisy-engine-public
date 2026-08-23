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
    accept_succession, check_claim_artefact, check_policy_artefact, live_set_commitment,
    sign_claim, sign_head, sign_policy, sign_succession, AuthzRefusal, Claim, CollectionHead,
    HeadRepresentation, PolicyStatement, Predicate, Scope, SignatureCheckedPolicy,
    SuccessionCheckpoint, AUTHZ_VERSION,
};
use wisy_protocol::device::{DeviceKeyPackage, DeviceKeyPair};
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

    /// Mint `count` real device keys for this account, identity-signed the way the protocol requires.
    ///
    /// ⓘ Real pairs, not stubs: the private halves come back so a test can actually unwrap, which is
    /// the only way an attack about *whose device this is* can be measured rather than asserted.
    pub fn devices(&self, count: usize) -> (Vec<DeviceKeyPair>, Vec<DeviceKeyPackage>) {
        let mut pairs = Vec::with_capacity(count);
        let mut packages = Vec::with_capacity(count);
        for n in 0..count {
            let (pair, _) = DeviceKeyPair::generate().expect("a device draws its own key");
            packages.push(pair.package(
                self.keypair(),
                &self.did,
                &format!("{}-device-{n}", self.did),
                T0,
            ));
            pairs.push(pair);
        }
        (pairs, packages)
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
    // ⓘ Derived from the line rather than pinned at 2, so a test can rotate an account more than once
    //   — which is the whole of the multi-rotation carriage rule.
    let next = person.line.len() as u64 + 1;
    let rotated = successor
        .engine
        .sign_rotated_identity_record(
            AT,
            None,
            AT,
            rotation,
            EngineDeviceList {
                identity_seq: next,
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

/// A collection head over `collection`, signed by `who` at the position `at_seq` of `line`, and
/// verified back through the Engine.
///
/// ⓘ `line` is passed separately because a head signed by a **retired** key has to be checked against
/// the account's *whole* line — which, after a rotation, is the successor's copy of it.
pub fn head_of(
    who: &Person,
    line: &[EngineIdentityRecord],
    at_seq: u64,
    collection: &[String],
    revision: u64,
    previous: Option<&str>,
    ids: &[String],
) -> wisy_engine::EngineCollectionHead {
    let signers = wisy_engine::verified_signers(line).expect("a published line resolves");
    let signer = signers
        .iter()
        .find(|s| s.identity_seq() == at_seq)
        .expect("that position is in the line");
    let root = live_set_commitment(ids);
    let mut canonical: Vec<&str> = ids.iter().map(String::as_str).collect();
    canonical.sort_unstable();
    canonical.dedup();
    let h = CollectionHead {
        v: AUTHZ_VERSION,
        owner: &who.did,
        collection,
        revision,
        previous,
        live_set: &root,
        count: canonical.len() as u64,
        signer_record_id: signer.identity_record_id(),
        signer_seq: signer.identity_seq(),
        representation: HeadRepresentation::Public,
        authority_version: None,
    };
    let sig = sign_head(who.keypair(), &h);
    wisy_engine::engine_collection_head(&h, &sig, &signers).expect("the account's own head")
}

/// A rotation checkpoint from `from`'s position to `to`'s, carrying `heads`, dual-signed and verified.
///
/// ⚡ Both halves for real: the retiring key signs the handover, and the successor signs over the
/// retiring signature. Neither alone reaches [`wisy_engine::verify_rotation_checkpoint`].
///
/// ⓘ The two positions come from `to`'s line length rather than being pinned at 1 and 2, so an account
/// that has rotated twice mints its second checkpoint the same way it minted its first.
pub fn checkpoint(
    from: &Person,
    to: &Person,
    heads: &[wisy_protocol::authz::AcceptedHead],
) -> wisy_engine::VerifiedRotationCheckpoint {
    let signers = wisy_engine::verified_signers(&to.line).expect("the whole line resolves");
    let at = |seq: u64| {
        signers
            .iter()
            .find(|s| s.identity_seq() == seq)
            .expect("that position is in the line")
            .clone()
    };
    let latest = to.line.len() as u64;
    let (old, new) = (at(latest - 1), at(latest));
    let c = SuccessionCheckpoint {
        v: AUTHZ_VERSION,
        account: &to.did,
        from_record_id: old.identity_record_id(),
        from_seq: old.identity_seq(),
        to_record_id: new.identity_record_id(),
        to_seq: new.identity_seq(),
        heads,
        authority_version: None,
    };
    let retiring = sign_succession(from.keypair(), &c);
    let accepting = accept_succession(to.keypair(), &c, &retiring);
    wisy_engine::verify_rotation_checkpoint(&c, &retiring, &accepting, &signers)
        .expect("a real ceremony between two consecutive positions")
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
