//! Founding a Space, moving its founding authority, and reading a history that spans the move.
//!
//! ⚠ Until this module existed the Space surface was exercised only from the bindings, which meant
//! every rule was checked once, in JavaScript, against a shape three languages share. The two things
//! it turned out nobody had asked are the two this file opens with.

use super::*;
use crate::types::{
    EngineSpaceFounderTransitionDraft, EngineSpaceManager, EngineSpacePolicy,
    EngineSpacePolicyDraft, EngineSpaceProfileDraft,
};

/// Alice, her Space, and the successor she is going to hand it to.
struct Handover {
    old: Engine,
    new: Engine,
    genesis: crate::types::EngineSpaceGenesis,
    space_id: String,
    /// The two identity records that prove `new` continues `old` — the only evidence that separates
    /// a key that *moved* from a key that was *replaced*.
    previous: EngineIdentityRecord,
    next: EngineIdentityRecord,
}

fn handover() -> Handover {
    let old = engine("did:plc:alice", 1);
    let new = engine("did:plc:alice", 5);
    let rotated_at = "2026-08-21T01:00:00.000Z";

    let previous = old.sign_identity_record("2026-08-20T00:00:00.000Z", None, devices(1, vec![]));
    let next = new.sign_rotated_identity_record(
        rotated_at,
        None,
        rotated_at,
        old.attest_successor(&new.fingerprints().identity, rotated_at),
        devices(2, vec![]),
    );

    let genesis = old.found_space("2026-08-20T00:00:00.000Z").unwrap();
    let space_id = verify_space_genesis(&genesis).unwrap();
    Handover {
        old,
        new,
        genesis,
        space_id,
        previous,
        next,
    }
}

impl Handover {
    /// The transition the old device signs to hand the Space on.
    fn transition(
        &self,
        at_policy: Option<String>,
        at_profile: Option<String>,
        from_profile_seq: u64,
    ) -> crate::types::EngineSpaceFounderTransition {
        self.old
            .sign_space_founder_transition(&EngineSpaceFounderTransitionDraft {
                space_id: self.space_id.clone(),
                prev: None,
                at_policy,
                at_profile,
                from_profile_seq,
                rotated_at: "2026-08-21T01:00:00.000Z".to_string(),
                previous: self.previous.clone(),
                next: self.next.clone(),
            })
            .unwrap()
    }

    /// The account's identity line as a reader would have read it off the DID's own server: every
    /// identity it has been, the one that continues nothing first.
    fn line(&self) -> [EngineIdentityRecord; 2] {
        [self.previous.clone(), self.next.clone()]
    }

    fn policy(&self, by: &Engine, prev: Option<String>, manager: &Engine) -> EngineSpacePolicy {
        by.sign_space_policy(&EngineSpacePolicyDraft {
            space_id: self.space_id.clone(),
            prev,
            updated_at: "2026-08-20T00:00:01.000Z".to_string(),
            managers: vec![EngineSpaceManager {
                did: manager.did().to_string(),
                signing_public: manager.signing_public(),
            }],
        })
        .unwrap()
    }

    fn profile(&self, by: &Engine, seq: u64, name: &str) -> crate::types::EngineSpaceProfile {
        by.sign_space_profile(&EngineSpaceProfileDraft {
            space_id: self.space_id.clone(),
            seq,
            updated_at: "2026-08-20T00:00:02.000Z".to_string(),
            name: name.to_string(),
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
    }
}

#[test]
fn a_policy_written_before_the_transfer_is_still_a_link_after_it() {
    // ⛔⛔ The wrapper measured every link against the founder key **in force today**, whatever
    // parent it was asked about. ⇒ the moment a Space was handed on, every policy its founder had
    // ever written stopped being admissible, and the chain the successor inherited was empty.
    // A succession that erases the history it succeeds is not a succession.
    let h = handover();
    let helper = engine("did:plc:helper", 7);

    let root = h.policy(&h.old, None, &helper);
    let t = h.transition(Some(space_policy_id(&root).unwrap()), None, 1);
    let held = [root.clone()];

    verify_space_policy(
        &root,
        &h.genesis,
        &held,
        std::slice::from_ref(&t),
        &h.line(),
    )
    .expect("the founder held the Space when they wrote it, and still wrote it");

    // And the other half: past the pin, only the successor may write.
    let after_by_old = h.policy(&h.old, Some(space_policy_id(&root).unwrap()), &helper);
    assert!(
        verify_space_policy(
            &after_by_old,
            &h.genesis,
            &held,
            std::slice::from_ref(&t),
            &h.line()
        )
        .is_err(),
        "the retired key may not write the next link",
    );
    let after_by_new = h.policy(&h.new, Some(space_policy_id(&root).unwrap()), &helper);
    verify_space_policy(&after_by_new, &h.genesis, &held, &[t], &h.line())
        .expect("the successor may");
}

#[test]
fn a_transition_names_the_key_the_identity_handed_over_to_and_no_other() {
    // ⛔⛔ This is a continuation of an identity transfer, not a Space marketplace. Left free, the
    // successor key is whatever the signer typed — so a founder could be talked into handing a Space
    // to a key that is nobody's, and a compromised key could hand every Space to its holder while
    // the account's own identity chain says nothing of the kind.
    //
    // ⇒ the record carries the pair, and the engine verifies the handover before it will sign or
    // admit one. The proof is the predecessor's own record: `prevIdentityFp` is a field of the claim
    // making the claim, and one record can never settle a succession.
    let h = handover();
    let stranger = engine("did:plc:alice", 9);
    let unrelated =
        stranger.sign_identity_record("2026-08-21T01:00:00.000Z", None, devices(2, vec![]));

    assert_eq!(
        h.old
            .sign_space_founder_transition(&EngineSpaceFounderTransitionDraft {
                space_id: h.space_id.clone(),
                prev: None,
                at_policy: None,
                at_profile: None,
                from_profile_seq: 1,
                rotated_at: "2026-08-21T01:00:00.000Z".to_string(),
                previous: h.previous.clone(),
                next: unrelated.clone(),
            })
            .err(),
        Some(EngineError::Invalid(
            "this record is a different identity, and claims no handover from the one it continues"
        )),
        "a key with no proved succession from this one is not a successor",
    );

    // ⓘ The positive control, without which the assertion above passes against a signer that
    // refuses everything.
    let real = h.transition(None, None, 1);
    assert_eq!(
        real.next_signing_public,
        h.new.signing_public(),
        "the successor key is read off the proved record, never off a draft field",
    );
    verify_space_founder_transition(&real, &h.genesis, None, &[], &h.line()).unwrap();
}

#[test]
fn a_transition_carrying_a_forged_pair_is_refused_when_it_is_read() {
    // ⚠ Signing checks the pair, and a reader who trusted that would be trusting the signer. The
    // records travel with the record so every reader asks the same question again.
    let h = handover();
    let bob = engine("did:plc:bob", 3);
    let bobs = bob.sign_identity_record("2026-08-20T00:00:00.000Z", None, devices(1, vec![]));

    let mut forged = h.transition(None, None, 1);
    forged.previous = bobs;
    assert!(
        verify_space_founder_transition(&forged, &h.genesis, None, &[], &h.line()).is_err(),
        "the pair is re-verified by every reader, not vouched for by the signature over it",
    );
}

#[test]
fn a_space_with_no_policy_at_all_still_moves() {
    // The commonest Space there is: founded, named, never given a manager. There is no policy to
    // pin, and the successor has to be able to write the first one.
    let h = handover();
    let helper = engine("did:plc:helper", 7);
    let t = h.transition(None, None, 1);

    let first = h.policy(&h.new, None, &helper);
    let held = [first.clone()];
    assert_eq!(
        space_policy_head(&h.genesis, &held, &[t], &h.line()).unwrap(),
        Some(first),
    );
}

#[test]
fn the_line_that_settles_a_rival_is_records_this_engine_proved_and_not_a_caller_s_word() {
    // ⛔⛔ What the previous shape did with two rivals was refuse both — a permanent freeze anybody
    // holding the retired key could impose at will. The authority that settles it is outside these
    // records and already exists: the account's own identity line. So it has to be *proved* here, or
    // an attacker would settle their own rival by supplying the line as well as the claim.
    let h = handover();
    let real = h.transition(None, None, 1);

    // ⛔⛔ The attack in full, and it needs no forgery: whoever holds the retired key can attest a
    // *second* successor to themselves, so both rivals carry a genuine, verifiable handover signed by
    // a key that really did hold this Space. Nothing inside these two records tells them apart.
    let rogue = engine("did:plc:alice", 9);
    let stolen_at = "2026-08-21T02:00:00.000Z";
    let invented = rogue.sign_rotated_identity_record(
        stolen_at,
        None,
        stolen_at,
        h.old
            .attest_successor(&rogue.fingerprints().identity, stolen_at),
        devices(2, vec![]),
    );
    let claim = h
        .old
        .sign_space_founder_transition(&EngineSpaceFounderTransitionDraft {
            space_id: h.space_id.clone(),
            prev: None,
            at_policy: None,
            at_profile: None,
            from_profile_seq: 1,
            rotated_at: stolen_at.to_string(),
            previous: h.previous.clone(),
            next: invented,
        })
        .expect("the retired key can mint a second successor — that is the whole problem");

    for held in [[real.clone(), claim.clone()], [claim.clone(), real.clone()]] {
        let settled = space_founder_chain(&h.genesis, &held, &h.line()).unwrap();
        assert_eq!(settled.chain.len(), 1, "read in either order");
        assert_eq!(
            settled.founder_signing_public,
            h.new.signing_public(),
            "the line the account published is what decides, not the pair of records",
        );
        assert_eq!(settled.standing, "current");
    }

    // ⛔ And with no line to judge against, the answer is not the key in force before the transition
    // — which is the retired one — but that this cannot be read at all.
    assert_eq!(
        space_founder_chain(&h.genesis, std::slice::from_ref(&real), &[]).err(),
        Some(EngineError::Invalid(
            "this space's founding identity line cannot be read from the records held"
        )),
    );

    // ⓘ A line that does not verify is no line: an identity record for Alice's DID that no key of
    // hers ever attested to cannot settle anything, however genuine it looks on its own.
    let unverified = [
        h.previous.clone(),
        rogue.sign_identity_record(stolen_at, None, devices(2, vec![])),
    ];
    assert!(space_founder_chain(&h.genesis, std::slice::from_ref(&real), &unverified).is_err());

    // ⓘ …and a line that does not start at the identity continuing nothing is a *partial* line, which
    // cannot tell "off this account's line" from "further back than I hold".
    assert!(space_founder_chain(
        &h.genesis,
        std::slice::from_ref(&real),
        std::slice::from_ref(&h.next)
    )
    .is_err());

    // ⓘ The positive control for all three: an ordinary Space nobody has moved needs no line, so an
    // unreadable identity does not take every Space down with it.
    let quiet = space_founder_chain(&h.genesis, &[], &[]).unwrap();
    assert!(quiet.chain.is_empty());
    assert_eq!(quiet.standing, "unknown");
    assert_eq!(quiet.founder_signing_public, h.old.signing_public());
}

#[test]
fn a_space_that_has_not_followed_the_account_says_so() {
    // ⚡⚡ The identity moved and the Space's transition was never published — a resumable batch that
    // stopped halfway is exactly this. The key in force is still the old one, and a host that read
    // the chain alone would see a perfectly ordinary Space held by a key the account has retired.
    let h = handover();
    let succession = space_founder_chain(&h.genesis, &[], &h.line()).unwrap();
    assert!(succession.chain.is_empty());
    assert_eq!(
        succession.standing, "incomplete",
        "the Space has not been carried across the handover",
    );
    assert_eq!(succession.founder_signing_public, h.old.signing_public());

    let carried = h.transition(None, None, 1);
    let done = space_founder_chain(&h.genesis, &[carried], &h.line()).unwrap();
    assert_eq!(done.standing, "current");
    assert_eq!(done.founder_signing_public, h.new.signing_public());
}

#[test]
fn the_name_a_space_had_at_the_transfer_is_the_name_it_keeps() {
    // ⛔⛔ `fromProfileSeq` protects every revision *above* the transition and nothing at it. The
    // current revision sits one below, which is still the retired key's to sign — so it publishes a
    // rival at that same seq and the lowest-id tiebreak decides which name the Space wears.
    let h = handover();
    let real = h.profile(&h.old, 4, "Sound Garden");
    let t = h.transition(None, Some(space_profile_ref(&real).unwrap()), 5);

    // ⓘ Grinding the id is a few hundred tries in practice. Asserting the refusal is stronger than
    // asserting a tiebreak, and does not depend on which side won today's hash.
    let rival = h.old.sign_space_profile(&EngineSpaceProfileDraft {
        space_id: h.space_id.clone(),
        seq: 4,
        updated_at: "2026-08-20T00:00:03.000Z".to_string(),
        name: "Seized".to_string(),
        description: None,
        logo: None,
        about: None,
        cover: None,
        accent: None,
        tags: Vec::new(),
        language: None,
        listed: true,
        filing: None,
    });

    verify_space_profile(&real, &h.genesis, None, std::slice::from_ref(&t), &h.line())
        .expect("the pinned revision is the one the retired key really wrote");
    assert!(
        verify_space_profile(&rival, &h.genesis, None, &[t], &h.line()).is_err(),
        "a second revision at the pinned seq is the retired key still writing",
    );
}
