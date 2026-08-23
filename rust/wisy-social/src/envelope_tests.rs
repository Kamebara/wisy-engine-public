//! Attacks on the sealed envelope and the device wrap, written as attacks.
//!
//! ⚡⚡ **Every one of them was run against the build before the binding existed, and every one of them
//! worked.** There was no envelope on `7687269` — a product wanting a private object had a content key,
//! a device wrap and nothing at all binding the two to a place, a revision or an audience. So the *old
//! answer* recorded beside each attack below is not a verdict this code once gave; it is the verdict
//! **the absence of this code gave**, which for a transplant, a substitution, a replay and a
//! cross-device open is the same word every time: **it opened.**
//!
//! ⓘ The attacks a `wisy-social` consumer cannot even express — a hand-built recipient token, a
//! hand-assembled sealed object, a hand-written public header — live in `tests/ui/` as compile
//! failures. An attack that will not compile is the strongest verdict available.
//!
//! ## ⛔⛔ Why this file is **in the crate** and not in `tests/`
//!
//! It was an integration test until [`crate::audience_generation`] began requiring a
//! [`crate::ClaimFamily`], whose only producer is crate-internal until [[Q34]] names a record layout.
//! ⇒ no consumer can derive a generation, so no consumer can seal — which is the point of that change,
//! and it means the suite has to sit on this side of the boundary to exercise the mechanism at all.
//! ⓘ The fixtures are the very same file the other integration tests use, included by path rather than
//! copied: a second copy would drift, and these tests would then be measuring a different Space.
//!
//! ⚠⚠ **A suite made only of refusals proves nothing**, which is why the last test here is the honest
//! path: authority → current audience → admitted subject → active device → sealed object → opened
//! object.

use wisy_protocol::authz::{AuthzRefusal, CoverageDomain, Predicate, Scope};
use wisy_protocol::device::DeviceKeyPair;
use wisy_protocol::envelope::{
    envelope_aad, open_payload, unwrap_content_key, ContentKey, EnvelopeBinding, EnvelopePurpose,
    EnvelopeRefusal, EnvelopeSuite, PayloadRepresentation, TargetRef, WrapBinding,
    WrappedContentKey, ENVELOPE_VERSION,
};

use crate::{
    audience_generation, content_key_for_device, current_audience_policy, distribution,
    envelope_standing, open_object, published_bytes, recipient_standing, seal_evidence,
    seal_object, verified_devices, wrap_for_recipient, AdmittedRecipient, AudienceGeneration,
    AudienceQuestion, ClaimFamily, Distribution, EffectiveAudience, EnvelopeStanding, Evidence,
    EvidenceRef, ObjectRef, Primitive, RecipientRefusal, RecipientStanding, SealedObject,
    VerifiedAuthority, VerifiedCollectionHead, VerifiedDevices,
};

#[path = "../tests/fixtures.rs"]
mod fixtures;
use fixtures::{claim_of, head_of, person, policy_at, Person, FOUNDER, T0};

const BOB: &str = "did:plc:bob";
const CAROL: &str = "did:plc:carol";

/// One Space, one audience, two members with real devices — assembled only through public producers.
struct Stage {
    founder: Person,
    bob: Person,
    authority: VerifiedAuthority,
    space: Vec<String>,
    audience: EffectiveAudience,
    generation: AudienceGeneration,
    bob_pairs: Vec<DeviceKeyPair>,
    bob_devices: VerifiedDevices,
    carol_pairs: Vec<DeviceKeyPair>,
    carol_devices: VerifiedDevices,
}

/// The membership collection whose head revision **is** the audience generation.
fn members(space: &[String]) -> Vec<String> {
    let mut c = space.to_vec();
    c.push("members".to_string());
    c
}

/// The family that files this audience's membership.
///
/// ⛔ Crate-internal, because [`ClaimFamily::declared`] is — see [`crate::audience_generation`] for
/// why that is the honest state of [[Q34]] rather than a gap in this fixture.
fn membership_family(space: &[String]) -> ClaimFamily {
    ClaimFamily::declared(
        members(space),
        Primitive::Audience.claim_kind(),
        CoverageDomain::WholeCollection,
    )
}

fn audience_at(
    founder: &Person,
    authority: &VerifiedAuthority,
    space: &[String],
    revision: u64,
    predicate: &Predicate,
) -> EffectiveAudience {
    let signed = policy_at(founder.keypair(), FOUNDER, space, revision, predicate);
    let signers =
        wisy_engine::verified_signers(&founder.line).expect("the founder's line resolves");
    let head =
        current_audience_policy(authority, &signers, &[signed], &[], None).expect("one policy");
    EffectiveAudience::from(&head)
}

/// A verified head over `collection`, at `revision`.
fn head_at(
    founder: &Person,
    authority: &VerifiedAuthority,
    collection: &[String],
    revision: u64,
) -> VerifiedCollectionHead {
    // ⓘ A head above the first names its predecessor — that is the rule that makes a gap visible, and
    //   a fixture that skipped it would be testing a shape the verifier refuses.
    let previous = format!("head-{}", revision - 1);
    let head = head_of(
        founder,
        &founder.line,
        1,
        collection,
        revision,
        Some(&previous),
        &["member-a".to_string(), "member-b".to_string()],
    );
    VerifiedCollectionHead::of(authority, &head).expect("the founder's own collection")
}

fn generation_at(
    founder: &Person,
    authority: &VerifiedAuthority,
    space: &[String],
    audience: &EffectiveAudience,
    revision: u64,
) -> AudienceGeneration {
    let bound = head_at(founder, authority, &members(space), revision);
    audience_generation(audience, &membership_family(space), &bound)
        .expect("this audience's own membership head")
}

fn stage() -> Stage {
    let founder = person(3, FOUNDER);
    let bob = person(4, BOB);
    let carol = person(5, CAROL);
    let (_, proof) = founder.founds();
    let authority = VerifiedAuthority::of(&proof);
    let space = authority.scope_path().to_vec();

    let predicate = Predicate::Claim {
        kind: "membership".into(),
        issuer: FOUNDER.into(),
        scope: Scope::new(space.clone(), Vec::<String>::new()),
    };
    let audience = audience_at(&founder, &authority, &space, 1, &predicate);
    let generation = generation_at(&founder, &authority, &space, &audience, 5);

    let (bob_pairs, bob_packages) = bob.devices(2);
    let bob_devices = verified_devices(&bob.signer(), &bob_packages, &[]).expect("bob's own list");
    let (carol_pairs, carol_packages) = carol.devices(1);
    let carol_devices =
        verified_devices(&carol.signer(), &carol_packages, &[]).expect("carol's own list");

    Stage {
        founder,
        bob,
        authority,
        space,
        audience,
        generation,
        bob_pairs,
        bob_devices,
        carol_pairs,
        carol_devices,
    }
}

impl Stage {
    /// Evidence that `who` is a member, signed by the founder and bound to its proved signer.
    fn membership(&self, who: &str) -> Evidence {
        let scope = Scope::new(self.space.clone(), Vec::<String>::new());
        let claim = claim_of(
            self.founder.keypair(),
            &self.founder.signer(),
            "membership",
            FOUNDER,
            who,
            &scope,
        )
        .expect("the founder's own claim");
        Evidence::about(who)
            .with(&claim)
            .expect("a claim about this very subject")
    }

    fn standing(
        &self,
        who: &str,
        devices: &VerifiedDevices,
        generation: &AudienceGeneration,
    ) -> RecipientStanding {
        let evidence = self.membership(who);
        recipient_standing(
            &AudienceQuestion {
                audience: &self.audience,
                resource: &self.space,
                evidence: &evidence,
                now_ms: T0,
            },
            generation,
            devices,
            T0,
        )
    }

    fn admitted(&self, who: &str, devices: &VerifiedDevices) -> AdmittedRecipient {
        match self.standing(who, devices, &self.generation) {
            RecipientStanding::Admitted(r) => r,
            other => panic!("expected an admitted recipient, got {other:?}"),
        }
    }

    fn object(&self, object_id: &str, revision: u64, body: &[u8]) -> (SealedObject, ContentKey) {
        seal_object(
            &self.authority,
            &self.generation,
            &self.founder.signer(),
            &ObjectRef {
                resource: &self.space,
                object_id,
                revision,
                representation: PayloadRepresentation::Inline,
            },
            body,
        )
        .expect("the authority sealing inside its own Space")
    }
}

// ---------------------------------------------------------------------------
// 1 — a ciphertext transplanted onto another resource or revision
// ---------------------------------------------------------------------------

/// ⛔⛔ **Old answer: it opened.** With no metadata in the AAD a content key opened its ciphertext
/// wherever the ciphertext was put, so a paid article's bytes could be re-published as a free one's and
/// every holder of the free object's key read them.
#[test]
fn a_ciphertext_cannot_be_transplanted_onto_another_object_or_revision() {
    let s = stage();
    let (article, key) = s.object("article-1", 3, b"the private body");
    let (decoy, _) = s.object("article-2", 3, b"a different body");
    let (later, _) = s.object("article-1", 4, b"the next revision");

    // The attacker keeps the ciphertext and presents it under another object's metadata …
    let moved = open_payload(&key, &decoy.header().binding(), article.payload());
    assert_eq!(moved, Err(EnvelopeRefusal::NotOpenable));
    // … and under another revision of the very same object.
    let aged = open_payload(&key, &later.header().binding(), article.payload());
    assert_eq!(aged, Err(EnvelopeRefusal::NotOpenable));

    // ⓘ The positive control: under its own metadata it opens, so the two refusals above are the
    //   binding and not a broken fixture.
    assert_eq!(open_object(&article, &key).unwrap(), b"the private body");
}

/// ⛔⛔ **Old answer: it opened.** A section's object presented as the Space's, or the Space's as a
/// section's, was one path string nobody hashed.
#[test]
fn a_ciphertext_cannot_be_moved_between_a_place_and_the_place_above_it() {
    let s = stage();
    let (inside, key) = s.object("article-1", 1, b"body");
    let mut section = s.space.clone();
    section.push("section:one".to_string());

    let (in_section, _) = seal_object(
        &s.authority,
        &s.generation,
        &s.founder.signer(),
        &ObjectRef {
            resource: &section,
            object_id: "article-1",
            revision: 1,
            representation: PayloadRepresentation::Inline,
        },
        b"body",
    )
    .unwrap();

    assert_eq!(
        open_payload(&key, &in_section.header().binding(), inside.payload()),
        Err(EnvelopeRefusal::NotOpenable)
    );
}

// ---------------------------------------------------------------------------
// 2 — substituting the audience policy revision
// ---------------------------------------------------------------------------

/// ⛔⛔ **Old answer: it opened, and worse — nothing even noticed.** Without the audience in the AAD an
/// object sealed for *members* was indistinguishable from one sealed for *anyone*, so presenting it
/// under the permissive policy's metadata handed it to everybody that policy admits.
#[test]
fn an_audience_policy_revision_cannot_be_substituted() {
    let s = stage();
    let (object, key) = s.object("article-1", 1, b"members only");

    // The same authority's *other* policy — revision 2, admitting anyone.
    let open_to_all = audience_at(&s.founder, &s.authority, &s.space, 2, &Predicate::Anyone);
    let permissive = generation_at(&s.founder, &s.authority, &s.space, &open_to_all, 5);
    let (as_public, _) = seal_object(
        &s.authority,
        &permissive,
        &s.founder.signer(),
        &ObjectRef {
            resource: &s.space,
            object_id: "article-1",
            revision: 1,
            representation: PayloadRepresentation::Inline,
        },
        b"members only",
    )
    .unwrap();

    assert_ne!(permissive.audience_id(), s.generation.audience_id());
    assert_eq!(
        open_payload(&key, &as_public.header().binding(), object.payload()),
        Err(EnvelopeRefusal::NotOpenable)
    );
    // ⇒ and a reader can say *which* of the two it is looking at rather than only that it failed.
    assert_eq!(
        envelope_standing(&object, &permissive),
        EnvelopeStanding::NotThisAudience
    );
}

/// ⚡⚡ A membership change moves the head, the head **is** the generation, and the generation is in the
/// AAD — so a key from before a removal cannot open what was sealed after it.
#[test]
fn a_re_keyed_audience_leaves_the_old_key_behind() {
    let s = stage();
    let (before, key) = s.object("article-1", 1, b"body");
    let regenerated = generation_at(&s.founder, &s.authority, &s.space, &s.audience, 6);
    let (after, _) = seal_object(
        &s.authority,
        &regenerated,
        &s.founder.signer(),
        &ObjectRef {
            resource: &s.space,
            object_id: "article-1",
            revision: 1,
            representation: PayloadRepresentation::Inline,
        },
        b"body",
    )
    .unwrap();

    assert_eq!(
        open_payload(&key, &after.header().binding(), before.payload()),
        Err(EnvelopeRefusal::NotOpenable)
    );
    assert_eq!(
        envelope_standing(&before, &regenerated),
        EnvelopeStanding::Superseded { by_generation: 6 }
    );
    // ⚠⚠ And the honest half of the same sentence: the **old** ciphertext still opens under the old
    //   key. Forward secrecy is a property of what the next generation is wrapped to, never of what an
    //   already-published ciphertext stops being — and a surface that claimed otherwise would be
    //   lying.
    assert_eq!(open_object(&before, &key).unwrap(), b"body");
}

// ---------------------------------------------------------------------------
// 2b — a generation taken from a collection that is not the audience's membership
// ---------------------------------------------------------------------------

/// ⛔⛔ **Old answer: it was accepted, and its revision became the generation.** Measured on `620e700`:
/// [`audience_generation`] checked only that the head's collection was **inside** what the audience
/// governs, which every collection of the Space is.
///
/// ⇒ an attacker who is merely the issuer — or anybody serving the issuer's own records — could choose
/// *which* signed head answered *how many times has this audience been re-keyed*. Picking a stale
/// articles head pins the generation, so a re-key that should have left a removed member behind
/// re-seals under the number they still hold; picking a further-along one skips generations nobody
/// minted. Both are signed, and neither is about membership.
#[test]
fn a_generation_cannot_be_taken_from_an_unrelated_governed_collection() {
    let s = stage();
    let mut articles = s.space.clone();
    articles.push("articles".to_string());

    // A perfectly genuine head, signed by the founder, over a collection the authority governs.
    let unrelated = head_at(&s.founder, &s.authority, &articles, 9);
    assert_eq!(
        audience_generation(&s.audience, &membership_family(&s.space), &unrelated)
            .expect_err("an articles head is not a membership head"),
        AuthzRefusal::ScopeNotNarrowed
    );

    // ⛔ And the family cannot be bent to fit it either: a family of another kind is not this
    //   audience's, however well its collection lines up.
    let wrong_kind = ClaimFamily::declared(
        articles.clone(),
        Primitive::Classification.claim_kind(),
        CoverageDomain::WholeCollection,
    );
    assert_eq!(
        audience_generation(&s.audience, &wrong_kind, &unrelated)
            .expect_err("a classification family does not file membership"),
        AuthzRefusal::MissingEvidence("a family that files this audience's own membership")
    );

    // ⛔ Nor a family that enumerates only a slice of the collection: a generation is over the whole
    //   membership or it is a number about part of it.
    let slice = ClaimFamily::declared(
        members(&s.space),
        Primitive::Audience.claim_kind(),
        CoverageDomain::Within(Scope::new(s.space.clone(), Vec::<String>::new())),
    );
    let honest = head_at(&s.founder, &s.authority, &members(&s.space), 5);
    assert_eq!(
        audience_generation(&s.audience, &slice, &honest)
            .expect_err("a partial survey is not a generation"),
        AuthzRefusal::ScopeNotNarrowed
    );

    // ⓘ The positive control: the audience's own membership family, over its own head, resolves.
    assert_eq!(
        audience_generation(&s.audience, &membership_family(&s.space), &honest)
            .expect("the audience's own membership head")
            .generation(),
        5
    );
}

// ---------------------------------------------------------------------------
// 3 — a Channel epoch wrap replayed into a social envelope
// ---------------------------------------------------------------------------

/// ⛔⛔ **Old answer: nothing separated them.** A content key and an epoch root are both 32 drawn bytes
/// wrapped to a device key through the same hybrid; with one label the two would be interchangeable,
/// and an epoch key delivered as a content key would open a Space's private objects.
#[test]
fn a_channel_epoch_wrap_cannot_be_replayed_as_a_content_key_wrap() {
    let s = stage();
    let device = &s.bob_pairs[0];
    let key_id = &s.bob_devices.live_key_ids_at(T0)[0];

    let epoch_key = wisy_protocol::epoch::generate_epoch_key().unwrap();
    let epoch_wrap = wisy_protocol::epoch::wrap_epoch_key_for_device(
        &epoch_key,
        &device.ecdh_public(),
        &device.mlkem_public(),
        &wisy_protocol::epoch::DeviceWrapContext {
            epoch_key_commitment: "commit",
            epoch_id: "chan_epoch_1",
            key_id,
            created_by: FOUNDER,
        },
    )
    .unwrap();

    // The attacker relabels the epoch wrap as a content-key wrap for this very device.
    let disguised = WrappedContentKey {
        key_id: key_id.clone(),
        ephemeral_public: epoch_wrap.ephemeral_public,
        iv: epoch_wrap.iv,
        encrypted_key: epoch_wrap.encrypted_key,
        kem_ciphertext: epoch_wrap.kem_ciphertext.unwrap(),
    };
    let binding = WrapBinding {
        v: ENVELOPE_VERSION,
        suite: EnvelopeSuite::AesGcmHybridV1,
        purpose: EnvelopePurpose::Object,
        object_id: "article-1",
        revision: 1,
        audience_id: s.generation.audience_id(),
        generation: s.generation.generation(),
        recipient: BOB,
        identity_record_id: s.bob_devices.identity_record_id(),
        key_id,
    };
    assert_eq!(
        unwrap_content_key(device, &disguised, &binding).expect_err("two labels, two keys"),
        EnvelopeRefusal::NotOpenable
    );

    // ⇒ and the other direction, because a separation that only holds one way is not one. A content
    //   key wrapped for this device is not an epoch key for it either.
    let s2 = stage();
    let bob = s2.admitted(BOB, &s2.bob_devices);
    let (object, content_key) = s2.object("article-1", 1, b"body");
    let social = &wrap_for_recipient(&bob, &object, &content_key).unwrap()[0];
    let as_epoch = wisy_protocol::epoch::WrappedEpochKey {
        ephemeral_public: social.ephemeral_public,
        iv: social.iv,
        encrypted_key: social.encrypted_key.clone(),
        kem_ciphertext: Some(social.kem_ciphertext.clone()),
    };
    let pair = s2
        .bob_pairs
        .iter()
        .find(|p| {
            content_key_for_device(
                &object,
                std::slice::from_ref(social),
                p,
                &bob,
                &social.key_id,
            )
            .is_ok()
        })
        .expect("one of bob's devices holds it");
    assert!(wisy_protocol::epoch::unwrap_epoch_key_for_device(
        pair,
        &as_epoch,
        &wisy_protocol::epoch::DeviceWrapContext {
            epoch_key_commitment: "commit",
            epoch_id: "chan_epoch_1",
            key_id: &social.key_id,
            created_by: FOUNDER,
        },
    )
    .is_err());
}

// ---------------------------------------------------------------------------
// 4 · 5 — a wrap on the wrong device
// ---------------------------------------------------------------------------

/// ⛔⛔ **Old answer: it opened.** A bare hybrid wrap is addressed by ECDH point alone, so anybody
/// holding the private half opened it — and *which* device that was, and whose, went into no
/// derivation.
#[test]
fn one_persons_wrap_does_not_open_on_another_persons_device() {
    let s = stage();
    let bob = s.admitted(BOB, &s.bob_devices);
    let carol = s.admitted(CAROL, &s.carol_devices);
    let (object, key) = s.object("article-1", 1, b"body");

    let for_bob = wrap_for_recipient(&bob, &object, &key).unwrap();
    // ⓘ Carol is genuinely admitted and genuinely has a device — the refusal is about *which* device,
    //   not about her standing.
    assert!(!carol.key_ids().is_empty());
    // ⇒ Carol holds the bytes, holds a private half, and is herself admitted. The wrap is bound to
    //   **Bob's** account and **Bob's** identity record, so the key schedule differs and it does not
    //   open. ⓘ The refusal is `NotOpenable` rather than *no such wrap*, and that is the stronger of
    //   the two: the lookup succeeded and the cryptography still refused.
    assert_eq!(
        content_key_for_device(
            &object,
            &for_bob,
            &s.carol_pairs[0],
            &carol,
            &for_bob[0].key_id
        )
        .expect_err("carol's device is not the addressed one"),
        RecipientRefusal::Envelope(EnvelopeRefusal::NotOpenable)
    );
    // ⇒ and asking for her *own* device's wrap says what is actually missing rather than failing to
    //   decrypt, which is the difference between *fetch this* and *something is wrong*.
    assert_eq!(
        content_key_for_device(
            &object,
            &for_bob,
            &s.carol_pairs[0],
            &carol,
            &carol.key_ids()[0]
        )
        .expect_err("nobody wrapped this object for carol"),
        RecipientRefusal::Question(AuthzRefusal::MissingEvidence(
            "a wrap addressed to this device key"
        ))
    );
}

/// ⛔ And within one account: the laptop's wrap does not open on the phone.
#[test]
fn one_device_of_a_person_cannot_open_another_devices_wrap() {
    let s = stage();
    let bob = s.admitted(BOB, &s.bob_devices);
    let (object, key) = s.object("article-1", 1, b"body");
    let wraps = wrap_for_recipient(&bob, &object, &key).unwrap();
    assert_eq!(wraps.len(), 2, "every live device, never one per person");

    // Each pair opens its own and only its own.
    for pair in &s.bob_pairs {
        let mut opened = 0;
        for wrap in &wraps {
            if content_key_for_device(&object, &wraps, pair, &bob, &wrap.key_id).is_ok() {
                opened += 1;
            }
        }
        assert_eq!(opened, 1, "a device opened a wrap that was not its own");
    }
}

// ---------------------------------------------------------------------------
// 6 — a revoked device receiving a new wrap
// ---------------------------------------------------------------------------

/// ⛔⛔ **Old answer: it received one.** There was no producer holding the recipient set, so *which
/// devices to wrap to* was whatever list the calling code happened to be carrying — and a revoked key
/// stays in the identity record by design, so a caller filtering by hand was one forgotten predicate
/// away from delivering to it.
#[test]
fn a_revoked_device_receives_no_further_wrap_and_keeps_what_it_had() {
    let s = stage();
    // ⓘ Rebuilt from the stage's own pairs so the revoked package is the very key that already holds a
    //   wrap — which is what makes the second half of this test mean something.
    let mut packages = Vec::new();
    for (n, pair) in s.bob_pairs.iter().enumerate() {
        packages.push(pair.package(s.bob.keypair(), BOB, &format!("{BOB}-device-{n}"), T0));
    }
    let devices = verified_devices(&s.bob.signer(), &packages, &[]).unwrap();
    let bob = s.admitted(BOB, &devices);
    let (object, key) = s.object("article-1", 1, b"body");
    let before = wrap_for_recipient(&bob, &object, &key).unwrap();
    assert_eq!(before.len(), 2);

    // The owner revokes the second device.
    packages[1].revoked_at = Some(T0);
    let after_revoke = verified_devices(&s.bob.signer(), &packages, &[]).unwrap();
    let bob_after = s.admitted(BOB, &after_revoke);
    assert_eq!(bob_after.key_ids().len(), 1);

    let (next, next_key) = s.object("article-2", 1, b"later body");
    let after = wrap_for_recipient(&bob_after, &next, &next_key).unwrap();
    assert_eq!(after.len(), 1);
    assert!(!after.iter().any(|w| w.key_id == packages[1].key_id));

    // ⚠⚠ **And the honest half.** The wrap it already received still opens, because it was published
    //   and a published ciphertext cannot be recalled. Revocation is *no further wraps*, and any
    //   surface that renders it as *unshared* is lying.
    let owed = before
        .iter()
        .find(|w| w.key_id == packages[1].key_id)
        .unwrap();
    assert!(unwrap_content_key(
        &s.bob_pairs[1],
        owed,
        &WrapBinding {
            v: ENVELOPE_VERSION,
            suite: EnvelopeSuite::AesGcmHybridV1,
            purpose: EnvelopePurpose::Object,
            object_id: "article-1",
            revision: 1,
            audience_id: s.generation.audience_id(),
            generation: s.generation.generation(),
            recipient: BOB,
            identity_record_id: devices.identity_record_id(),
            key_id: &packages[1].key_id,
        }
    )
    .is_ok());
}

// ---------------------------------------------------------------------------
// 7 — two wraps for one device
// ---------------------------------------------------------------------------

/// ⛔⛔ **Old answer: whichever the repository listed first.** The same shape that let a duplicate hide
/// a genuine rival in the policy resolver (`88382f7`) — and here the winner decides which key a device
/// installs.
#[test]
fn two_conflicting_wraps_for_one_device_are_a_contest_in_both_orders() {
    let s = stage();
    let bob = s.admitted(BOB, &s.bob_devices);
    let (object, key) = s.object("article-1", 1, b"body");

    let honest = wrap_for_recipient(&bob, &object, &key).unwrap();
    // A second wrap of a *different* key to the same device: two statements about which key this
    // device is meant to hold.
    let (_, rival_key) = s.object("article-1", 1, b"body");
    let rival = wrap_for_recipient(&bob, &object, &rival_key).unwrap();

    let pair = |a: &WrappedContentKey, b: &WrappedContentKey| vec![a.clone(), b.clone()];
    for order in [pair(&honest[0], &rival[0]), pair(&rival[0], &honest[0])] {
        assert_eq!(
            distribution(&bob, &order).expect_err("nothing picks between two"),
            RecipientRefusal::Question(AuthzRefusal::AmbiguousAuthority)
        );
        assert_eq!(
            content_key_for_device(&object, &order, &s.bob_pairs[0], &bob, &honest[0].key_id)
                .expect_err("nothing picks between two"),
            RecipientRefusal::Question(AuthzRefusal::AmbiguousAuthority)
        );
    }

    // ⚡ A repository serving one record twice is ordinary and must not brick anything.
    let twice = pair(&honest[0], &honest[0]);
    assert!(matches!(
        distribution(&bob, &twice),
        Ok(Distribution::Partial { .. })
    ));
}

// ---------------------------------------------------------------------------
// 9 — a half-written distribution read as a refusal
// ---------------------------------------------------------------------------

/// ⛔⛔ **Old answer: there was one answer, so a caller had no way to tell them apart.** *This person
/// may read* and *this person has been given the means to* are two facts, and a sealer partway through
/// writing makes the second false while the first is true.
#[test]
fn a_missing_wrap_is_never_a_refusal() {
    let s = stage();
    let bob = s.admitted(BOB, &s.bob_devices);
    let (object, key) = s.object("article-1", 1, b"body");
    let all = wrap_for_recipient(&bob, &object, &key).unwrap();

    match distribution(&bob, &all[..1]).unwrap() {
        Distribution::Partial {
            delivered,
            awaiting,
        } => {
            assert_eq!(delivered.len(), 1);
            assert_eq!(awaiting.len(), 1);
        }
        other => panic!("expected a partial distribution, got {other:?}"),
    }
    // ⇒ and the standing is untouched by how much of the writing has happened.
    assert!(matches!(
        s.standing(BOB, &s.bob_devices, &s.generation),
        RecipientStanding::Admitted(_)
    ));
    // ⇒ the device that already holds its wrap reads normally throughout.
    assert!(
        content_key_for_device(&object, &all[..1], &s.bob_pairs[0], &bob, &all[0].key_id).is_ok()
            || content_key_for_device(&object, &all[..1], &s.bob_pairs[1], &bob, &all[0].key_id)
                .is_ok()
    );
    assert_eq!(
        distribution(&bob, &all).unwrap(),
        Distribution::Complete {
            delivered: bob.key_ids()
        }
    );
}

/// ⛔ An admitted person with no live device is its own state, and it is not a refusal either.
#[test]
fn an_admitted_person_with_no_live_device_is_not_refused() {
    let s = stage();
    let (_, packages) = s.bob.devices(1);
    let devices = verified_devices(&s.bob.signer(), &packages, &[]).unwrap();
    // ⓘ Long after the key's own window has closed — the person has not changed, their device has.
    let evidence = s.membership(BOB);
    let standing = recipient_standing(
        &AudienceQuestion {
            audience: &s.audience,
            resource: &s.space,
            evidence: &evidence,
            now_ms: T0,
        },
        &s.generation,
        &devices,
        T0 + 400 * 24 * 3_600_000,
    );
    assert_eq!(
        standing,
        RecipientStanding::AdmittedWithoutUsableDevice {
            did: BOB.to_string()
        }
    );
}

/// ⛔⛔ And the one route to a definitive *no* stays the verdict's own.
#[test]
fn a_stranger_is_undecided_and_not_silently_admitted() {
    let s = stage();
    let evidence = Evidence::about(BOB);
    let standing = recipient_standing(
        &AudienceQuestion {
            audience: &s.audience,
            resource: &s.space,
            evidence: &evidence,
            now_ms: T0,
        },
        &s.generation,
        &s.bob_devices,
        T0,
    );
    assert!(matches!(standing, RecipientStanding::Undecided(_)));
}

// ---------------------------------------------------------------------------
// 10 · 14 — an unknown version, and metadata edited under a fixed ciphertext
// ---------------------------------------------------------------------------

/// ⛔⛔ **Old answer: a decryption failure, reported as tampering.** Telling somebody their record is
/// forged because the reader is out of date is the fault Q32.4 measured against a published artefact.
#[test]
fn an_unknown_version_is_named_and_not_reported_as_a_forgery() {
    let s = stage();
    let (object, key) = s.object("article-1", 1, b"body");
    let header = object.header().binding();
    let future = EnvelopeBinding { v: 9, ..header };
    assert_eq!(
        open_payload(&key, &future, object.payload()),
        Err(EnvelopeRefusal::UnsupportedVersion(9))
    );
    assert_eq!(
        envelope_aad(&EnvelopeBinding {
            v: 0,
            ..object.header().binding()
        }),
        Err(EnvelopeRefusal::RedundantVersion)
    );
}

/// ⛔⛔ **Old answer: it opened.** Nothing was authenticated but the bytes, so every field beside them
/// was free to be rewritten.
#[test]
fn editing_any_metadata_field_under_a_fixed_ciphertext_fails_closed() {
    let s = stage();
    let (object, key) = s.object("article-1", 3, b"body");
    let elsewhere = vec!["space:other".to_string()];

    let edits = [
        EnvelopeBinding {
            issuer: BOB,
            ..object.header().binding()
        },
        EnvelopeBinding {
            resource: &elsewhere,
            ..object.header().binding()
        },
        EnvelopeBinding {
            revision: 4,
            ..object.header().binding()
        },
        EnvelopeBinding {
            generation: 99,
            ..object.header().binding()
        },
        EnvelopeBinding {
            policy_revision: 99,
            ..object.header().binding()
        },
        EnvelopeBinding {
            representation: PayloadRepresentation::Detached,
            ..object.header().binding()
        },
        EnvelopeBinding {
            author: BOB,
            ..object.header().binding()
        },
        EnvelopeBinding {
            purpose: EnvelopePurpose::Evidence,
            ..object.header().binding()
        },
        EnvelopeBinding {
            target: Some(TargetRef {
                uri: "at://x",
                cid: "bafy",
                revision: 1,
            }),
            ..object.header().binding()
        },
    ];
    for (i, edit) in edits.iter().enumerate() {
        assert_eq!(
            open_payload(&key, edit, object.payload()),
            Err(EnvelopeRefusal::NotOpenable),
            "edit {i} was accepted"
        );
    }
}

// ---------------------------------------------------------------------------
// 15 — the randomness boundary
// ---------------------------------------------------------------------------

/// ⚡⚡ **One `seal_object` takes exactly two draws — one key, one nonce — and both come from the one
/// platform door.**
///
/// ⛔⛔ **Old answer: `assert_ne!` on two nonces.** That is a probability dressed as a property, and a
/// suite reporting it as *reuse is structurally impossible* is reporting something it never measured.
/// ⇒ counted instead, through [`wisy_crypto::random::fault`], which is a dev-dependency door and exists
/// in no release build. ⓘ The honest ceiling stays: a repeated nonce would mean the **platform**
/// repeated a draw, because no function in this crate takes one — `seal_object` draws its own key and
/// there is no argument for it.
#[test]
fn one_seal_object_takes_exactly_one_key_draw_and_one_nonce_draw() {
    use wisy_crypto::random::fault;
    let s = stage();

    fault::restore();
    let (_, _) = s.object("article-1", 1, b"body");
    assert_eq!(
        fault::draws(),
        2,
        "one content key and one nonce, and nothing else"
    );
    fault::restore();
}

/// ⛔⛔ **A randomness failure refuses and never falls back**, at either of the two draws, and no
/// sealed object comes back.
#[test]
fn a_randomness_failure_stops_a_seal_rather_than_weakening_it() {
    use wisy_crypto::random::fault;
    let s = stage();

    for fail_at in [0u64, 1] {
        fault::fail_after(fail_at);
        let refused = seal_object(
            &s.authority,
            &s.generation,
            &s.founder.signer(),
            &ObjectRef {
                resource: &s.space,
                object_id: "article-1",
                revision: 1,
                representation: PayloadRepresentation::Inline,
            },
            b"body",
        )
        .expect_err("the platform could not supply randomness");
        fault::restore();
        assert_eq!(
            refused,
            RecipientRefusal::Envelope(EnvelopeRefusal::RandomnessUnavailable),
            "draw {fail_at} did not refuse"
        );
    }
    // ⓘ The control: with the platform back, the very same call succeeds.
    assert_eq!(fault::draws(), 0);
    let (object, key) = s.object("article-1", 1, b"body");
    assert_eq!(open_object(&object, &key).unwrap(), b"body");
}

/// ⚡ Every object and every revision still gets its own key, and the second key does not open the
/// first — which is what *a fresh key per object* means when both objects have the same coordinates.
#[test]
fn every_object_draws_its_own_key() {
    let s = stage();
    let (first, first_key) = s.object("article-1", 1, b"identical body");
    let (second, _) = s.object("article-1", 1, b"identical body");
    assert_ne!(first.payload().iv, second.payload().iv);
    assert_ne!(first.payload().ciphertext, second.payload().ciphertext);

    assert_eq!(
        open_object(&second, &first_key).expect_err("a different key"),
        RecipientRefusal::Envelope(EnvelopeRefusal::NotOpenable)
    );

    let (next_revision, _) = s.object("article-1", 2, b"identical body");
    assert_eq!(
        open_payload(
            &first_key,
            &next_revision.header().binding(),
            next_revision.payload()
        ),
        Err(EnvelopeRefusal::NotOpenable)
    );
}

// ---------------------------------------------------------------------------
// 11 · 12 · 13 — the private evidence envelope
// ---------------------------------------------------------------------------

fn evidence_stage() -> (Stage, AudienceGeneration) {
    let s = stage();
    // A **separate** audience: only Carol is in it, attested under a different claim kind.
    let moderators = audience_at(
        &s.founder,
        &s.authority,
        &s.space,
        7,
        &Predicate::Claim {
            kind: "moderation".into(),
            issuer: FOUNDER.into(),
            scope: Scope::new(s.space.clone(), Vec::<String>::new()),
        },
    );
    let generation = generation_at(&s.founder, &s.authority, &s.space, &moderators, 5);
    (
        Stage {
            audience: moderators,
            ..s
        },
        generation,
    )
}

fn report(
    s: &Stage,
    generation: &AudienceGeneration,
    target: TargetRef<'_>,
    body: &[u8],
) -> (SealedObject, ContentKey) {
    seal_evidence(
        &s.authority,
        generation,
        &s.bob.signer(),
        &EvidenceRef {
            resource: &s.space,
            report_id: "report-1",
            revision: 1,
            target,
            representation: PayloadRepresentation::Inline,
        },
        body,
    )
    .expect("a reporter sealing evidence for the moderation audience")
}

/// ⛔⛔ **Old answer: it opened.** One cipher, one key schedule and no purpose in the metadata means
/// evidence sealed for three moderators is an ordinary object of the Space, readable by the Space's
/// whole audience.
#[test]
fn evidence_cannot_be_presented_as_an_ordinary_object() {
    let (s, moderation) = evidence_stage();
    let target = TargetRef {
        uri: "at://did:plc:someone/post/1",
        cid: "bafyexact",
        revision: 2,
    };
    let (sealed, key) = report(&s, &moderation, target, b"the private evidence");

    // An ordinary object with the *same* coordinates — everything equal except the purpose.
    let (as_object, _) = seal_object(
        &s.authority,
        &moderation,
        &s.bob.signer(),
        &ObjectRef {
            resource: &s.space,
            object_id: "report-1",
            revision: 1,
            representation: PayloadRepresentation::Inline,
        },
        b"the private evidence",
    )
    .unwrap();

    assert_eq!(
        open_payload(&key, &as_object.header().binding(), sealed.payload()),
        Err(EnvelopeRefusal::NotOpenable)
    );
    assert_eq!(sealed.header().purpose(), EnvelopePurpose::Evidence);
}

/// ⛔⛔ **Old answer: it opened.** Evidence about one post could be re-attached to another, so a real
/// screenshot of a real breach became evidence against whoever the attacker preferred.
#[test]
fn evidence_cannot_be_moved_to_another_target() {
    let (s, moderation) = evidence_stage();
    let (about_one, key) = report(
        &s,
        &moderation,
        TargetRef {
            uri: "at://did:plc:someone/post/1",
            cid: "bafy-one",
            revision: 2,
        },
        b"the private evidence",
    );
    for elsewhere in [
        TargetRef {
            uri: "at://did:plc:someone/post/2",
            cid: "bafy-one",
            revision: 2,
        },
        TargetRef {
            uri: "at://did:plc:someone/post/1",
            cid: "bafy-two",
            revision: 2,
        },
        TargetRef {
            uri: "at://did:plc:someone/post/1",
            cid: "bafy-one",
            revision: 3,
        },
    ] {
        let (about_another, _) = report(&s, &moderation, elsewhere, b"the private evidence");
        assert_eq!(
            open_payload(&key, &about_another.header().binding(), about_one.payload()),
            Err(EnvelopeRefusal::NotOpenable)
        );
    }
}

/// ⛔⛔ **Old answer: whoever ran the Space read it.** With no separate audience the only boundary was
/// *can you manage this place*, which is exactly the boundary a report about a manager must not have.
#[test]
fn managing_a_space_does_not_open_its_moderation_evidence() {
    let (s, moderation) = evidence_stage();
    let (sealed, key) = report(
        &s,
        &moderation,
        TargetRef {
            uri: "at://did:plc:someone/post/1",
            cid: "bafy",
            revision: 1,
        },
        b"the private evidence",
    );

    // The founder governs the resource and signed the policy. Under the moderation audience they have
    // no claim of that kind, so nothing here admits them — and there is no privileged branch anywhere.
    let (_, founder_packages) = s.founder.devices(1);
    let founder_devices = verified_devices(&s.founder.signer(), &founder_packages, &[]).unwrap();
    let evidence = Evidence::about(FOUNDER);
    let standing = recipient_standing(
        &AudienceQuestion {
            audience: &s.audience,
            resource: &s.space,
            evidence: &evidence,
            now_ms: T0,
        },
        &moderation,
        &founder_devices,
        T0,
    );
    assert!(
        matches!(standing, RecipientStanding::Undecided(_)),
        "the Space's own authority must earn no standing in the moderation audience"
    );

    // ⇒ so no wrap can be produced for them at all: the argument that authorises one cannot be built.
    assert_eq!(sealed.header().purpose(), EnvelopePurpose::Evidence);
    let _ = key;
}

/// ⛔⛔ **What a relay may see, asserted rather than described — and *only* what this layer actually
/// keeps.**
///
/// ⚠⚠ Two things are deliberately **not** asserted here, because they are not true:
///
/// | in the clear | and it is a decision, open as **Q40** |
/// |---|---|
/// | the reporter and the exact `{uri, cid, revision}` | this hides the **evidence**, never the fact that a report exists |
/// | a stable `audience_id` on every object of one audience | a relay can group ciphertexts into audience-shaped sets without opening one |
///
/// ⇒ the sentence this test is entitled to prove is the narrow one: the private comment, the
/// attachments, their names and types, the keys and the audience's **membership** never leave.
#[test]
fn the_published_bytes_carry_the_header_and_nothing_of_the_body() {
    let (s, moderation) = evidence_stage();
    let (sealed, _) = report(
        &s,
        &moderation,
        TargetRef {
            uri: "at://did:plc:someone/post/1",
            cid: "bafy",
            revision: 1,
        },
        b"attachment.png image/png and a private comment",
    );
    let published = published_bytes(&sealed).unwrap();
    let haystack = String::from_utf8_lossy(&published).to_string();

    for secret in [
        "attachment.png",
        "image/png",
        "a private comment",
        // ⓘ The audience's own graph: its membership is named by a commitment, so no member's DID and
        //   no claim kind reaches the wire.
        CAROL,
        "moderation",
    ] {
        assert!(
            !haystack.contains(secret),
            "{secret} left in the clear on the published bytes"
        );
    }
    // ⓘ The positive control for the assertion above: the fields that are *meant* to be public are
    //   there, so this is not a test that passes because nothing was published.
    assert!(haystack.contains(FOUNDER));
    assert!(haystack.contains("report-1"));

    // ⚠⚠ And the residual, asserted rather than left to a comment. Both of these **are** in the clear,
    //   and a later ruling that changed either would break this test on purpose.
    assert!(haystack.contains(BOB), "the reporter is in the clear");
    assert!(
        haystack.contains("at://did:plc:someone/post/1"),
        "the exact target is in the clear"
    );
    let other = s.object("article-9", 1, b"an ordinary object of this Space");
    let _ = other;
    let same_audience = published_bytes(
        &report(
            &s,
            &moderation,
            TargetRef {
                uri: "at://did:plc:someone/post/2",
                cid: "bafy",
                revision: 1,
            },
            b"a second, unrelated body",
        )
        .0,
    )
    .unwrap();
    let second = String::from_utf8_lossy(&same_audience).to_string();
    assert!(
        second.contains(moderation.audience_id()) && haystack.contains(moderation.audience_id()),
        "two objects of one audience carry the same stable audience id — this is Q40's linkability"
    );
}

// ---------------------------------------------------------------------------
// the honest downstream control
// ---------------------------------------------------------------------------

/// ⚡⚡ **Authority → current audience → admitted subject → active device → sealed object → opened
/// object, through the crate's own API and nothing else.**
///
/// ⓘ Without this every refusal above would be satisfied by an API that says no to everything.
#[test]
fn a_consumer_can_walk_the_whole_honest_path() {
    // 1. The Engine walks a real Space's authority; nothing here is asserted by a caller.
    let founder = person(3, FOUNDER);
    let bob = person(4, BOB);
    let (_, proof) = founder.founds();
    let authority = VerifiedAuthority::of(&proof);
    let space = authority.scope_path().to_vec();

    // 2. The authority signs an audience, and the reader **resolves** which revision is in force.
    let predicate = Predicate::Claim {
        kind: "membership".into(),
        issuer: FOUNDER.into(),
        scope: Scope::new(space.clone(), Vec::<String>::new()),
    };
    let signed = policy_at(founder.keypair(), FOUNDER, &space, 1, &predicate);
    let signers = wisy_engine::verified_signers(&founder.line).unwrap();
    let current = current_audience_policy(&authority, &signers, &[signed], &[], None).unwrap();
    let audience = EffectiveAudience::from(&current);

    // 3. The generation comes from a **signed** head over the audience's own membership family, never
    //    from a number and never from another of the issuer's collections.
    let head = head_of(
        &founder,
        &founder.line,
        1,
        &members(&space),
        5,
        Some("head-4"),
        &["member-a".to_string()],
    );
    let bound = VerifiedCollectionHead::of(&authority, &head).unwrap();
    let generation = audience_generation(&audience, &membership_family(&space), &bound).unwrap();
    assert_eq!(generation.generation(), 5);
    assert_eq!(generation.audience_id(), audience.identity());

    // 4. Bob is attested a member and publishes two device keys.
    let scope = Scope::new(space.clone(), Vec::<String>::new());
    let claim = claim_of(
        founder.keypair(),
        &founder.signer(),
        "membership",
        FOUNDER,
        BOB,
        &scope,
    )
    .unwrap();
    let evidence = Evidence::about(BOB).with(&claim).unwrap();
    let (pairs, packages) = bob.devices(2);
    let devices = verified_devices(&bob.signer(), &packages, &[]).unwrap();

    // 5. The audience admits him, and the token that authorises a wrap comes out of that verdict.
    let recipient = match recipient_standing(
        &AudienceQuestion {
            audience: &audience,
            resource: &space,
            evidence: &evidence,
            now_ms: T0,
        },
        &generation,
        &devices,
        T0,
    ) {
        RecipientStanding::Admitted(r) => r,
        other => panic!("expected admitted, got {other:?}"),
    };
    assert_eq!(recipient.key_ids(), devices.live_key_ids_at(T0));

    // 6. The authority seals an object and wraps its key to every live device.
    let (object, key) = seal_object(
        &authority,
        &generation,
        &founder.signer(),
        &ObjectRef {
            resource: &space,
            object_id: "article-1",
            revision: 1,
            representation: PayloadRepresentation::Inline,
        },
        b"the private body",
    )
    .unwrap();
    let wraps = wrap_for_recipient(&recipient, &object, &key).unwrap();
    assert_eq!(
        distribution(&recipient, &wraps).unwrap(),
        Distribution::Complete {
            delivered: recipient.key_ids()
        }
    );
    assert_eq!(
        envelope_standing(&object, &generation),
        EnvelopeStanding::Current
    );

    // 7. ⇒ and Bob's own device takes the key out and reads the body.
    let mine = &recipient.key_ids()[0];
    let opener = pairs
        .iter()
        .find(|p| content_key_for_device(&object, &wraps, p, &recipient, mine).is_ok())
        .expect("one of bob's devices is the addressed one");
    let recovered = content_key_for_device(&object, &wraps, opener, &recipient, mine).unwrap();
    assert_eq!(
        open_object(&object, &recovered).unwrap(),
        b"the private body"
    );
}
