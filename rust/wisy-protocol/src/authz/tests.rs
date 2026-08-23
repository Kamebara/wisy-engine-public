//! ⚡ Every test here carries its positive control in the same function: a negative assertion that
//! passes because the setup was wrong is the failure mode this whole layer is built to report on.

use super::*;
use crate::authz::claim::check_claim;
use crate::authz::grant::{check_grant, ChainLink};
use crate::authz::predicate::EvidenceClaim;
use crate::authz::revocation::{check_revocation, revocation_authorises};
use wisy_crypto::sign::Ed25519KeyPair;

const T0: u64 = 1_721_800_000_000;
const HOUR: u64 = 3_600_000;

/// ⓘ Fixed seeds rather than fresh keys: these tests are about which bytes a signature covers, and a
/// fixed seed makes a failure reproducible instead of one-in-a-run.
fn key(seed: u8) -> Ed25519KeyPair {
    Ed25519KeyPair::from_seed(&[seed; 32])
}

fn space_scope() -> Scope {
    Scope::new(vec!["space:alpha"], vec!["publish", "read"])
}

fn claim<'a>(kind: &'a str, issuer: &'a str, subject: &'a str, scope: &'a Scope) -> Claim<'a> {
    Claim {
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
    }
}

fn grant<'a>(
    issuer: &'a str,
    subject: &'a str,
    scope: &'a Scope,
    max_depth: u8,
    parent: Option<&'a str>,
) -> Grant<'a> {
    Grant {
        v: AUTHZ_VERSION,
        issuer,
        subject,
        scope,
        not_before: T0,
        not_after: T0 + HOUR,
        max_depth,
        parent,
        authority_version: None,
    }
}

// ── the shape boundary ──────────────────────────────────────────────────────────────────────────

#[test]
fn a_version_this_build_does_not_implement_is_named_and_is_not_a_forgery() {
    // ⛔⛔ The lesson Q32.4 cost a release for, asserted here before the surface has any history to
    // break: a reader meeting a rule it has not been told has **no opinion about the signature**, and
    // saying *forged* would be a claim about the author it cannot support.
    let scope = space_scope();
    let mut c = claim("k", "did:plc:issuer", "did:plc:subject", &scope);
    assert_eq!(check_claim(&c), Ok(()));
    c.v = 9;
    assert_eq!(check_claim(&c), Err(AuthzRefusal::UnsupportedVersion(9)));
    c.v = 0;
    assert_eq!(check_claim(&c), Err(AuthzRefusal::RedundantVersion));
    assert!(!AuthzRefusal::UnsupportedVersion(9).reason().is_empty());
}

#[test]
fn a_refusal_never_repeats_the_record_back_at_the_reader() {
    // ⚠ A refusal crosses to a screen. Interpolating a caller's chosen text into it is how somebody
    // else's string ends up rendered as this engine's verdict.
    for refusal in [
        AuthzRefusal::UnsupportedVersion(7),
        AuthzRefusal::Malformed("claim.kind"),
        AuthzRefusal::ActionNotHeld("delete-everything".into()),
        AuthzRefusal::Superseded {
            by: "some-id".into(),
        },
        AuthzRefusal::ChainRepeatsAGrant("some-id".into()),
        AuthzRefusal::MissingEvidence("claim kind not surveyed"),
    ] {
        let text = refusal.reason();
        assert!(!text.is_empty());
        assert!(!text.contains("delete-everything"));
        assert!(!text.contains("some-id"));
        assert!(!text.contains('7'));
    }
}

#[test]
fn an_instant_a_browser_cannot_read_back_is_refused_at_every_field_that_carries_one() {
    let scope = space_scope();
    let over = crate::instant::MAX_INSTANT + 1;

    let mut c = claim("k", "did:plc:i", "did:plc:s", &scope);
    c.not_after = over;
    assert_eq!(check_claim(&c), Err(AuthzRefusal::UnrepresentableInstant));
    let mut c = claim("k", "did:plc:i", "did:plc:s", &scope);
    c.issued_at = over;
    assert_eq!(check_claim(&c), Err(AuthzRefusal::UnrepresentableInstant));

    let mut g = grant("did:plc:i", "did:plc:s", &scope, 1, None);
    g.not_after = over;
    assert_eq!(check_grant(&g), Err(AuthzRefusal::UnrepresentableInstant));

    let r = Revocation {
        v: AUTHZ_VERSION,
        issuer: "did:plc:i",
        target: "t",
        revoked_at: over,
        authority_version: None,
    };
    assert_eq!(
        check_revocation(&r),
        Err(AuthzRefusal::UnrepresentableInstant)
    );
}

#[test]
fn a_window_that_closes_before_it_opens_is_its_own_refusal() {
    let scope = space_scope();
    let mut c = claim("k", "did:plc:i", "did:plc:s", &scope);
    c.not_before = T0 + HOUR;
    c.not_after = T0;
    assert_eq!(check_claim(&c), Err(AuthzRefusal::WindowInverted));
}

// ── claims ──────────────────────────────────────────────────────────────────────────────────────

#[test]
fn a_claim_is_named_by_what_it_says_and_by_nothing_else() {
    let scope = space_scope();
    let a = claim("role", "did:plc:i", "did:plc:s", &scope);
    assert_eq!(
        claim_id(&a),
        claim_id(&claim("role", "did:plc:i", "did:plc:s", &scope))
    );

    let other_scope = Scope::new(vec!["space:beta"], vec!["publish", "read"]);
    let narrower = Scope::new(vec!["space:alpha"], vec!["read"]);
    for different in [
        claim("label", "did:plc:i", "did:plc:s", &scope),
        claim("role", "did:plc:other", "did:plc:s", &scope),
        claim("role", "did:plc:i", "did:plc:other", &scope),
        claim("role", "did:plc:i", "did:plc:s", &other_scope),
        claim("role", "did:plc:i", "did:plc:s", &narrower),
        Claim {
            value: Some("digest"),
            ..claim("role", "did:plc:i", "did:plc:s", &scope)
        },
        Claim {
            not_after: T0 + 2 * HOUR,
            ..claim("role", "did:plc:i", "did:plc:s", &scope)
        },
        Claim {
            supersedes: Some("older"),
            ..claim("role", "did:plc:i", "did:plc:s", &scope)
        },
    ] {
        assert_ne!(claim_id(&a), claim_id(&different));
    }
}

#[test]
fn a_claim_verifies_only_under_the_key_that_issued_it() {
    let issuer = key(1);
    let stranger = key(2);
    let scope = space_scope();
    let c = claim("role", "did:plc:i", "did:plc:s", &scope);
    let sig = sign_claim(&issuer, &c);

    verify_claim(&issuer.public_bytes(), &c, &sig).unwrap();
    assert!(verify_claim(&stranger.public_bytes(), &c, &sig).is_err());
    // ⚡ And the same signature over a claim about somebody else is not a signature at all.
    let moved = claim("role", "did:plc:i", "did:plc:other", &scope);
    assert!(verify_claim(&issuer.public_bytes(), &moved, &sig).is_err());
}

#[test]
fn a_claim_and_a_grant_can_never_stand_in_for_each_other() {
    // ⛔⛔ Two heads over overlapping coordinates, and this is why there are two: one head would let a
    // statement somebody signed *about* a person be spent as a permission *for* them.
    let signer = key(3);
    let scope = space_scope();
    let c = claim("role", "did:plc:i", "did:plc:s", &scope);
    let g = grant("did:plc:i", "did:plc:s", &scope, 0, None);
    assert_ne!(claim_signing_transcript(&c), grant_signing_transcript(&g));

    let claim_sig = sign_claim(&signer, &c);
    assert!(verify_grant(&signer.public_bytes(), &g, &claim_sig).is_err());
    let grant_sig = sign_grant(&signer, &g);
    assert!(verify_claim(&signer.public_bytes(), &c, &grant_sig).is_err());
}

#[test]
fn a_withdrawn_claim_is_withdrawn_and_not_merely_expired() {
    // ⚠⚠ The order of the two answers is the message. A person told *expired* about a claim that was
    // taken back has been given the softer of two true things.
    let scope = space_scope();
    let c = claim("role", "did:plc:i", "did:plc:s", &scope);
    let id = claim_id(&c);

    assert_eq!(claim_state(&c, T0, &[], None), ClaimState::Live);
    assert_eq!(
        claim_state(&c, T0, std::slice::from_ref(&id), None),
        ClaimState::Refused(AuthzRefusal::Revoked)
    );
    // ⛔ Withdrawn wins over expired, at an instant where both are true.
    assert_eq!(
        claim_state(&c, T0 + 2 * HOUR, std::slice::from_ref(&id), None),
        ClaimState::Refused(AuthzRefusal::Revoked)
    );
    // ⚡ The positive control for the line above: without the withdrawal, that instant is expiry.
    assert_eq!(
        claim_state(&c, T0 + 2 * HOUR, &[], None),
        ClaimState::Refused(AuthzRefusal::Expired {
            not_after: T0 + HOUR
        })
    );
}

#[test]
fn a_replaced_claim_says_what_replaced_it() {
    let scope = space_scope();
    let c = claim("role", "did:plc:i", "did:plc:s", &scope);
    assert_eq!(
        claim_state(&c, T0, &[], Some("newer-id")),
        ClaimState::Refused(AuthzRefusal::Superseded {
            by: "newer-id".into()
        })
    );
}

#[test]
fn a_window_is_half_open_at_both_ends() {
    // ⓘ One spelling of *expired* in this crate: `not_after` is the instant it stops, so adjacent
    // windows tile and no instant belongs to two of them.
    let scope = space_scope();
    let c = claim("role", "did:plc:i", "did:plc:s", &scope);
    assert_eq!(
        claim_state(&c, T0 - 1, &[], None),
        ClaimState::Refused(AuthzRefusal::NotYetValid { not_before: T0 })
    );
    assert_eq!(claim_state(&c, T0, &[], None), ClaimState::Live);
    assert_eq!(claim_state(&c, T0 + HOUR - 1, &[], None), ClaimState::Live);
    assert_eq!(
        claim_state(&c, T0 + HOUR, &[], None),
        ClaimState::Refused(AuthzRefusal::Expired {
            not_after: T0 + HOUR
        })
    );
}

// ── scope ───────────────────────────────────────────────────────────────────────────────────────

#[test]
fn a_resource_is_a_path_so_a_sibling_is_never_inside_a_neighbour() {
    // ⛔⛔ The fault a flat string with a separator has and this shape cannot: `space:abcd` is **not**
    // inside `space:abc`, and a prefix test over characters says it is.
    let outer = Scope::new(vec!["space:abc"], vec!["read"]);
    let sibling = Scope::new(vec!["space:abcd"], vec!["read"]);
    let child = Scope::new(vec!["space:abc", "section:x"], vec!["read"]);

    assert!(!sibling.is_within(&outer));
    assert!(child.is_within(&outer));
    // ⚡ The positive control: containment is reflexive, so the test above is not passing on a
    // predicate that says no to everything.
    assert!(outer.is_within(&outer));
}

#[test]
fn a_scope_may_not_hold_an_action_it_was_not_given() {
    let outer = Scope::new(vec!["space:abc"], vec!["read"]);
    let wider = Scope::new(vec!["space:abc"], vec!["read", "publish"]);
    assert_eq!(
        wider.narrowing_refusal(&outer),
        Some(AuthzRefusal::ActionNotHeld("publish".into()))
    );
    assert_eq!(
        Scope::new(vec!["space:abc", "s"], vec!["read"]).narrowing_refusal(&outer),
        None
    );
}

#[test]
fn an_uncanonical_action_list_is_refused_rather_than_sorted() {
    // ⚡⚡ A verifier that sorts its input decides what a signature covers **after** the signature was
    // made — [`Policy::excluded`]'s rule, and the same reason.
    let unsorted = Scope {
        path: vec!["space:abc".into()],
        actions: vec!["read".into(), "publish".into()],
    };
    assert_eq!(
        unsorted.check(),
        Err(AuthzRefusal::Malformed("scope.actions"))
    );
    let repeated = Scope {
        path: vec!["space:abc".into()],
        actions: vec!["read".into(), "read".into()],
    };
    assert_eq!(
        repeated.check(),
        Err(AuthzRefusal::Malformed("scope.actions"))
    );
    // ⚡ The control: `Scope::new` canonicalises, and what it produces passes.
    assert_eq!(
        Scope::new(vec!["space:abc"], vec!["read", "publish"]).check(),
        Ok(())
    );
}

#[test]
fn a_scope_larger_than_this_build_walks_is_refused_before_it_is_walked() {
    let deep = Scope::new(
        (0..=MAX_SCOPE_DEPTH).map(|i| format!("s{i}")).collect(),
        vec!["read"],
    );
    assert_eq!(deep.check(), Err(AuthzRefusal::ScopeTooLarge));
    let wide = Scope::new(
        vec!["space:abc"],
        (0..=MAX_SCOPE_ACTIONS)
            .map(|i| format!("a{i:03}"))
            .collect(),
    );
    assert_eq!(wide.check(), Err(AuthzRefusal::ScopeTooLarge));
}

// ── delegation ──────────────────────────────────────────────────────────────────────────────────

/// A signed chain, kept alive by the caller so the links can borrow from it.
struct Chain {
    grants: Vec<(Grant<'static>, [u8; 64], [u8; 32])>,
}

fn links(chain: &Chain) -> Vec<ChainLink<'_>> {
    chain
        .grants
        .iter()
        .map(|(g, sig, pk)| ChainLink {
            grant: g,
            signature: sig,
            issuer_public: pk,
        })
        .collect()
}

/// Root → delegate → sub-delegate, each narrowing. ⓘ Leaked scopes so the borrows are `'static` and
/// the test bodies stay about the rule rather than about lifetimes.
fn built_chain() -> (Chain, [u8; 32]) {
    let root_key = key(10);
    let mid_key = key(11);

    let root_scope: &'static Scope = Box::leak(Box::new(Scope::new(
        vec!["space:alpha"],
        vec!["publish", "read"],
    )));
    let mid_scope: &'static Scope = Box::leak(Box::new(Scope::new(
        vec!["space:alpha", "section:x"],
        vec!["read"],
    )));

    let root = grant("did:plc:authority", "did:plc:mid", root_scope, 2, None);
    let root_sig = sign_grant(&root_key, &root);
    let root_id: &'static str = Box::leak(grant_id(&root).into_boxed_str());

    let mid = grant("did:plc:mid", "did:plc:leaf", mid_scope, 1, Some(root_id));
    let mid_sig = sign_grant(&mid_key, &mid);

    (
        Chain {
            grants: vec![
                (root, root_sig, root_key.public_bytes()),
                (mid, mid_sig, mid_key.public_bytes()),
            ],
        },
        root_key.public_bytes(),
    )
}

#[test]
fn a_chain_that_narrows_all_the_way_down_proves_the_narrowest_link() {
    let (chain, root_pk) = built_chain();
    let verified = verify_delegation_chain(&links(&chain), &[&root_pk], T0).unwrap();

    assert_eq!(verified.subject, "did:plc:leaf");
    // ⚡⚡ **The narrowest scope, never the root's.** Answering with the root would report what the
    // authority holds instead of what this person was actually given.
    assert_eq!(verified.scope.actions, vec!["read".to_string()]);
    assert!(verified.permits(&["space:alpha".into(), "section:x".into()], "read"));
    assert!(!verified.permits(&["space:alpha".into(), "section:x".into()], "publish"));
    assert!(!verified.permits(&["space:alpha".into(), "section:y".into()], "read"));
    // ⓘ And a resource *above* the grant is not permitted either — narrowing goes one way.
    assert!(!verified.permits(&["space:alpha".into()], "read"));
}

#[test]
fn a_delegate_cannot_pass_on_more_than_they_hold() {
    let (mut chain, root_pk) = built_chain();
    // ⛔ The widening, one field at a time — each its own refusal, because each is separately fixable.
    //
    // ⚠⚠ **The action has to be one the parent genuinely lacks, and the first draft of this test used
    // `publish` — which the root holds.** That is not a widening at all, so the test passed the chain
    // and asserted a refusal that had no reason to happen. ⓘ The instrument was wrong before the
    // subject was: exactly the failure mode a negative assertion hides.
    let wider: &'static Scope = Box::leak(Box::new(Scope::new(
        vec!["space:alpha", "section:x"],
        vec!["delete", "read"],
    )));
    chain.grants[1].0.scope = wider;
    let mid_key = key(11);
    chain.grants[1].1 = sign_grant(&mid_key, &chain.grants[1].0);
    assert_eq!(
        verify_delegation_chain(&links(&chain), &[&root_pk], T0),
        Err(AuthzRefusal::ActionNotHeld("delete".into()))
    );

    // ⚡⚡ And the case the mistake above accidentally proved, kept because it is a real rule: a
    // delegate may pass on **everything their parent holds**, including an action the link they
    // themselves were narrowed to did not mention. Narrowing is a ceiling, never an obligation.
    let same_as_parent: &'static Scope = Box::leak(Box::new(Scope::new(
        vec!["space:alpha", "section:x"],
        vec!["publish", "read"],
    )));
    chain.grants[1].0.scope = same_as_parent;
    chain.grants[1].1 = sign_grant(&mid_key, &chain.grants[1].0);
    assert!(verify_delegation_chain(&links(&chain), &[&root_pk], T0).is_ok());
}

#[test]
fn a_delegate_cannot_step_outside_the_resource_they_were_given() {
    let (mut chain, root_pk) = built_chain();
    let elsewhere: &'static Scope =
        Box::leak(Box::new(Scope::new(vec!["space:beta"], vec!["read"])));
    chain.grants[1].0.scope = elsewhere;
    chain.grants[1].1 = sign_grant(&key(11), &chain.grants[1].0);
    assert_eq!(
        verify_delegation_chain(&links(&chain), &[&root_pk], T0),
        Err(AuthzRefusal::ScopeNotNarrowed)
    );
}

#[test]
fn a_delegate_cannot_outlive_the_grant_they_hold() {
    let (mut chain, root_pk) = built_chain();
    chain.grants[1].0.not_after = T0 + 2 * HOUR;
    chain.grants[1].1 = sign_grant(&key(11), &chain.grants[1].0);
    assert_eq!(
        verify_delegation_chain(&links(&chain), &[&root_pk], T0),
        Err(AuthzRefusal::WindowNotNarrowed)
    );
}

#[test]
fn a_delegation_spends_a_hop_and_cannot_refill_it() {
    // ⓘ Strictly less at every step. A child permitting as much as its parent makes `max_depth` a
    // number that never decreases, which is not a depth.
    let (mut chain, root_pk) = built_chain();
    chain.grants[1].0.max_depth = 2;
    chain.grants[1].1 = sign_grant(&key(11), &chain.grants[1].0);
    assert_eq!(
        verify_delegation_chain(&links(&chain), &[&root_pk], T0),
        Err(AuthzRefusal::DelegationTooDeep)
    );
}

#[test]
fn a_signed_grant_naming_the_right_parent_still_cannot_splice_itself_in() {
    // ⚠⚠ The check that makes a chain a chain: the delegate is the next issuer. Without it, anybody
    // who can read a parent id can mint a well-signed link beneath it.
    let (mut chain, root_pk) = built_chain();
    let stranger = key(12);
    chain.grants[1].0.issuer = "did:plc:stranger";
    chain.grants[1].1 = sign_grant(&stranger, &chain.grants[1].0);
    chain.grants[1].2 = stranger.public_bytes();
    assert_eq!(
        verify_delegation_chain(&links(&chain), &[&root_pk], T0),
        Err(AuthzRefusal::IssuerIsNotTheParentSubject)
    );
}

#[test]
fn a_root_that_is_not_the_authority_is_refused_however_well_signed_it_is() {
    let (chain, _) = built_chain();
    let impostor = key(99).public_bytes();
    assert_eq!(
        verify_delegation_chain(&links(&chain), &[&impostor], T0),
        Err(AuthzRefusal::IssuerIsNotTheParentSubject)
    );
}

#[test]
fn two_possible_authorities_are_reported_and_never_ranked() {
    // ⛔⛔ The rule taken from `b70d30a`, where the identity resolver ranked rivals **before**
    // verifying them and a forged low key won permanently. Nothing here picks.
    let (chain, root_pk) = built_chain();
    let other = key(98).public_bytes();
    assert_eq!(
        verify_delegation_chain(&links(&chain), &[&root_pk, &other], T0),
        Err(AuthzRefusal::AmbiguousAuthority)
    );
    // ⚡ The control: with one authority the same chain verifies, so the refusal is about the
    // ambiguity and not about the chain.
    assert!(verify_delegation_chain(&links(&chain), &[&root_pk], T0).is_ok());
}

#[test]
fn a_chain_that_returns_to_itself_is_refused_in_one_pass() {
    let root_key = key(10);
    let scope: &'static Scope = Box::leak(Box::new(Scope::new(vec!["space:alpha"], vec!["read"])));
    let root = grant("did:plc:a", "did:plc:a", scope, 3, None);
    let sig = sign_grant(&root_key, &root);
    let id: &'static str = Box::leak(grant_id(&root).into_boxed_str());
    // ⓘ A self-issued repeat: same issuer, same subject, same scope — so the id repeats and the
    // second appearance is caught without a graph walk.
    let again = grant("did:plc:a", "did:plc:a", scope, 3, Some(id));
    let again_sig = sign_grant(&root_key, &again);
    let third = Grant {
        parent: Some(id),
        ..grant("did:plc:a", "did:plc:a", scope, 3, Some(id))
    };
    let third_sig = sign_grant(&root_key, &third);

    let chain = Chain {
        grants: vec![
            (root, sig, root_key.public_bytes()),
            (again, again_sig, root_key.public_bytes()),
            (third, third_sig, root_key.public_bytes()),
        ],
    };
    // ⓘ The depth rule bites first here, which is itself the point: the chain never gets far enough
    // to need a cycle detector.
    assert_eq!(
        verify_delegation_chain(&links(&chain), &[&root_key.public_bytes()], T0),
        Err(AuthzRefusal::DelegationTooDeep)
    );
}

#[test]
fn a_chain_longer_than_this_build_walks_is_refused_before_a_signature_is_checked() {
    let root_key = key(10);
    let scope: &'static Scope = Box::leak(Box::new(Scope::new(vec!["space:alpha"], vec!["read"])));
    let mut grants = Vec::new();
    for _ in 0..MAX_DELEGATION_DEPTH + 1 {
        let g = grant("did:plc:a", "did:plc:a", scope, 1, None);
        let sig = sign_grant(&root_key, &g);
        grants.push((g, sig, root_key.public_bytes()));
    }
    let chain = Chain { grants };
    assert_eq!(
        verify_delegation_chain(&links(&chain), &[&root_key.public_bytes()], T0),
        Err(AuthzRefusal::DelegationTooDeep)
    );
}

#[test]
fn a_chain_with_no_links_and_an_authority_with_no_keys_are_different_absences() {
    let (chain, root_pk) = built_chain();
    assert_eq!(
        verify_delegation_chain(&[], &[&root_pk], T0),
        Err(AuthzRefusal::MissingEvidence("delegation chain"))
    );
    assert_eq!(
        verify_delegation_chain(&links(&chain), &[], T0),
        Err(AuthzRefusal::MissingEvidence("root authority"))
    );
}

#[test]
fn a_chain_expires_with_its_narrowest_link() {
    let (chain, root_pk) = built_chain();
    assert!(verify_delegation_chain(&links(&chain), &[&root_pk], T0 + HOUR - 1).is_ok());
    assert_eq!(
        verify_delegation_chain(&links(&chain), &[&root_pk], T0 + HOUR),
        Err(AuthzRefusal::Expired {
            not_after: T0 + HOUR
        })
    );
}

// ── revocation ──────────────────────────────────────────────────────────────────────────────────

#[test]
fn only_the_party_who_signed_something_can_take_it_back() {
    let r = Revocation {
        v: AUTHZ_VERSION,
        issuer: "did:plc:issuer",
        target: "target-id",
        revoked_at: T0,
        authority_version: None,
    };
    assert!(revocation_authorises(&r, "did:plc:issuer", T0));
    // ⚠⚠ A stranger's withdrawal is not a weaker withdrawal, it is not one — otherwise anybody could
    // make somebody else's record unreadable by publishing rubbish about it.
    assert!(!revocation_authorises(&r, "did:plc:somebody-else", T0));
    // ⓘ And it has not happened until it has happened.
    assert!(!revocation_authorises(&r, "did:plc:issuer", T0 - 1));
}

#[test]
fn a_revocation_verifies_only_under_its_own_issuer_and_target() {
    let issuer = key(20);
    let r = Revocation {
        v: AUTHZ_VERSION,
        issuer: "did:plc:issuer",
        target: "target-id",
        revoked_at: T0,
        authority_version: None,
    };
    let sig = sign_revocation(&issuer, &r);
    verify_revocation(&issuer.public_bytes(), &r, &sig).unwrap();

    let moved = Revocation {
        target: "another-id",
        ..r
    };
    assert!(verify_revocation(&issuer.public_bytes(), &moved, &sig).is_err());
    assert!(verify_revocation(&key(21).public_bytes(), &r, &sig).is_err());
}

// ── predicates ──────────────────────────────────────────────────────────────────────────────────

fn evidence(claims: Vec<EvidenceClaim>, surveyed: Vec<&str>) -> Evidence {
    Evidence {
        subject: "did:plc:subject".into(),
        claims,
        surveyed: surveyed.into_iter().map(Into::into).collect(),
    }
}

fn holds(kind: &str, issuer: &str, scope: Scope) -> EvidenceClaim {
    EvidenceClaim {
        kind: kind.into(),
        issuer: issuer.into(),
        scope,
    }
}

#[test]
fn an_absent_claim_nobody_looked_for_is_undecided_and_not_a_refusal() {
    // ⚡⚡ The whole reason this is not a `bool`. A reader that never fetched a kind knows nothing
    // about it, and answering *no* would make a slow network indistinguishable from a locked door.
    let policy = Predicate::Claim {
        kind: "role".into(),
        issuer: "did:plc:authority".into(),
        scope: space_scope(),
    };
    assert_eq!(
        evaluate(&policy, &evidence(vec![], vec![])),
        Outcome::Undecided(AuthzRefusal::MissingEvidence("claim kind not surveyed"))
    );
    // ⇒ and the same absence, once the reader can vouch it looked, is a real negative.
    assert_eq!(
        evaluate(&policy, &evidence(vec![], vec!["role"])),
        Outcome::NotSatisfied
    );
    // ⚡ The positive control: present, it is satisfied.
    assert_eq!(
        evaluate(
            &policy,
            &evidence(
                vec![holds("role", "did:plc:authority", space_scope())],
                vec!["role"]
            )
        ),
        Outcome::Satisfied
    );
}

#[test]
fn a_claim_a_subject_wrote_about_themselves_satisfies_nothing() {
    // ⚠⚠ The self-attestation hole, closed by construction: the issuer is part of the predicate, so
    // a policy can never mean *a claim of this kind, by anybody*.
    let policy = Predicate::Claim {
        kind: "role".into(),
        issuer: "did:plc:authority".into(),
        scope: space_scope(),
    };
    assert_eq!(
        evaluate(
            &policy,
            &evidence(
                vec![holds("role", "did:plc:subject", space_scope())],
                vec!["role"]
            )
        ),
        Outcome::NotSatisfied
    );
}

#[test]
fn a_claim_in_a_narrower_scope_does_not_satisfy_a_wider_question() {
    let policy = Predicate::Claim {
        kind: "role".into(),
        issuer: "did:plc:authority".into(),
        scope: Scope::new(vec!["space:alpha"], vec!["read"]),
    };
    // ⓘ A claim over the whole Space answers a question about a section inside it…
    let inner = Predicate::Claim {
        kind: "role".into(),
        issuer: "did:plc:authority".into(),
        scope: Scope::new(vec!["space:alpha", "section:x"], vec!["read"]),
    };
    let broad = evidence(
        vec![holds(
            "role",
            "did:plc:authority",
            Scope::new(vec!["space:alpha"], vec!["read"]),
        )],
        vec!["role"],
    );
    assert_eq!(evaluate(&inner, &broad), Outcome::Satisfied);

    // …and a claim over only the section does **not** answer one about the whole Space.
    let narrow = evidence(
        vec![holds(
            "role",
            "did:plc:authority",
            Scope::new(vec!["space:alpha", "section:x"], vec!["read"]),
        )],
        vec!["role"],
    );
    assert_eq!(evaluate(&policy, &narrow), Outcome::NotSatisfied);
}

#[test]
fn a_certain_answer_ends_an_evaluation_however_much_is_unknown_beside_it() {
    let known_false = Predicate::Account("did:plc:somebody-else".into());
    let unknown = Predicate::Claim {
        kind: "never-fetched".into(),
        issuer: "did:plc:authority".into(),
        scope: space_scope(),
    };
    let ev = evidence(vec![], vec![]);

    // ⚡ An `allOf` with a branch that is definitely false is definitely false.
    assert_eq!(
        evaluate(
            &Predicate::AllOf(vec![known_false.clone(), unknown.clone()]),
            &ev
        ),
        Outcome::NotSatisfied
    );
    // ⚡ And an `anyOf` with a branch already true is true.
    assert_eq!(
        evaluate(
            &Predicate::AnyOf(vec![Predicate::Anyone, unknown.clone()]),
            &ev
        ),
        Outcome::Satisfied
    );
    // ⓘ With nothing decisive either way, the unknown survives rather than being rounded off.
    assert!(matches!(
        evaluate(&Predicate::AllOf(vec![Predicate::Anyone, unknown]), &ev),
        Outcome::Undecided(_)
    ));
}

#[test]
fn an_empty_combinator_is_refused_rather_than_answered_vacuously() {
    // ⛔ `allOf([])` would admit everybody and `anyOf([])` nobody, and neither is written on purpose.
    let ev = evidence(vec![], vec![]);
    assert_eq!(
        evaluate(&Predicate::AllOf(vec![]), &ev),
        Outcome::Undecided(AuthzRefusal::Malformed("predicate.branches"))
    );
    assert_eq!(
        evaluate(&Predicate::AnyOf(vec![]), &ev),
        Outcome::Undecided(AuthzRefusal::Malformed("predicate.branches"))
    );
    // ⚡ The control: the legitimate meaning of the first one has its own spelling.
    assert_eq!(evaluate(&Predicate::Anyone, &ev), Outcome::Satisfied);
}

#[test]
fn a_policy_deeper_or_wider_than_this_build_evaluates_is_refused_before_it_is_walked() {
    let mut deep = Predicate::Anyone;
    for _ in 0..MAX_PREDICATE_DEPTH + 1 {
        deep = Predicate::AllOf(vec![deep]);
    }
    assert_eq!(deep.check(), Err(AuthzRefusal::PredicateTooLarge));

    let wide = Predicate::AnyOf(
        (0..MAX_PREDICATE_NODES + 1)
            .map(|i| Predicate::Account(format!("did:plc:{i}")))
            .collect(),
    );
    assert_eq!(wide.check(), Err(AuthzRefusal::PredicateTooLarge));

    // ⚡ The control: one step inside each bound is fine, so the limits are limits and not an
    // always-refuse.
    let mut ok = Predicate::Anyone;
    for _ in 0..MAX_PREDICATE_DEPTH - 1 {
        ok = Predicate::AllOf(vec![ok]);
    }
    assert_eq!(ok.check(), Ok(()));
}

#[test]
fn evidence_larger_than_this_build_reads_is_refused_and_not_truncated() {
    // ⛔ Truncating would answer a question about a subset while reporting on the whole — a silent
    // cap, which is the one thing a bound must never be.
    let policy = Predicate::Anyone;
    let ev = Evidence {
        subject: "did:plc:subject".into(),
        claims: (0..MAX_EVIDENCE + 1)
            .map(|i| holds("role", &format!("did:plc:{i}"), space_scope()))
            .collect(),
        surveyed: vec!["role".into()],
    };
    assert_eq!(
        evaluate(&policy, &ev),
        Outcome::Undecided(AuthzRefusal::PredicateTooLarge)
    );
}

// ── the boundary itself ─────────────────────────────────────────────────────────────────────────

#[test]
fn no_product_noun_reaches_this_layer() {
    // ⛔⛔ The rule this module exists under, asserted against its own source rather than trusted to a
    // review. A product word here would make every *other* product have to be spelled as *not that
    // word*, and the reusable layer becomes one product's layer with extension points.
    //
    // ⓘ The scan is over identifiers, so the prose above — which has to name the words in order to
    // forbid them — is stripped first. A test that could not mention what it forbids would be a test
    // nobody could read.
    const SOURCES: &[(&str, &str)] = &[
        ("mod.rs", include_str!("mod.rs")),
        ("claim.rs", include_str!("claim.rs")),
        ("grant.rs", include_str!("grant.rs")),
        ("predicate.rs", include_str!("predicate.rs")),
        ("revocation.rs", include_str!("revocation.rs")),
        ("scope.rs", include_str!("scope.rs")),
    ];
    const FORBIDDEN: &[&str] = &[
        "Role",
        "Label",
        "Supporter",
        "Subscriber",
        "Member",
        "Article",
        "Community",
        "Space",
    ];

    for (name, source) in SOURCES {
        let code: String = source
            .lines()
            .filter(|l| !l.trim_start().starts_with("//"))
            .collect::<Vec<_>>()
            .join("\n");
        for word in FORBIDDEN {
            assert!(
                !code.contains(word),
                "{name} names the product word {word} outside a comment",
            );
        }
    }
}

#[test]
fn every_authz_domain_is_distinct_and_registered() {
    // ⚠ Two surfaces sharing a head is a signature replayable between them, and the registry is where
    // that is caught once rather than at each call site.
    let heads = [
        crate::info::authz_claim_domain(),
        crate::info::authz_claim_id_domain(),
        crate::info::authz_grant_domain(),
        crate::info::authz_grant_id_domain(),
        crate::info::authz_revocation_domain(),
    ];
    for (i, a) in heads.iter().enumerate() {
        for b in heads.iter().skip(i + 1) {
            assert_ne!(a, b);
        }
    }
}
