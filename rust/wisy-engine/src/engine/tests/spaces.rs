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
    /// The transition the old device signs to hand the Space on, **accepted by the device it hands
    /// it to** — which is what a published one is.
    fn transition(
        &self,
        at_policy: Option<String>,
        at_profile: Option<String>,
        from_profile_seq: u64,
    ) -> crate::types::EngineSpaceFounderTransition {
        let proposed = self.proposed(at_policy, at_profile, from_profile_seq);
        self.new.accept_space_founder_transition(&proposed).unwrap()
    }

    /// What the retiring device can produce **alone**: a position, not yet a decision.
    fn proposed(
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
    // ⚠ And that successor accepts, so the rival is a complete, dual-signed record too. Nothing about
    // the *form* of these two separates them.
    let claim = rogue.accept_space_founder_transition(&claim).unwrap();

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
fn one_identity_pair_is_not_one_intention_so_both_keys_sign_the_position() {
    // ⛔⛔ Settling by the identity line answers *which successor*, and that was never the whole of the
    // question. Two records can name the same handover, `K0 → K1`, and pin **different positions** —
    // and the position is what decides which display revision the retired key may still have written
    // and which policy link the walk must pass through. The retired key mints those at will.
    //
    // ⇒ the successor signs the whole transcript, so a position it never accepted is not a transition.
    let h = handover();
    let named = h.profile(&h.old, 4, "Sound Garden");
    let real = h.transition(None, Some(space_profile_ref(&named).unwrap()), 5);

    // The rival names the same successor and the same account, and differs only in what it pins.
    let rival = h.proposed(None, None, 99);
    assert_eq!(rival.next_signing_public, real.next_signing_public);
    let refused = verify_space_founder_transition_record(&rival)
        .expect_err("the successor has accepted nothing");
    assert_eq!(
        refused,
        EngineError::Invalid(
            "a space founder transition is not accepted by the key it hands authority to"
        ),
    );

    // ⛔ And it is not on the chain either — held, like any record a reader cannot honour, and never
    // weighed against the one both keys signed.
    for held in [[real.clone(), rival.clone()], [rival.clone(), real.clone()]] {
        let settled = space_founder_chain(&h.genesis, &held, &h.line()).unwrap();
        assert_eq!(settled.chain.len(), 1, "read in either order");
        assert_eq!(settled.chain[0].from_profile_seq, 5);
        assert_eq!(settled.standing, "current");
    }

    // ⚠ A manager cannot stand in for either side. The predecessor is compared against the founder key
    // alone, and the successor against the key on the identity record the handover names — so a third
    // party's acceptance is not an acceptance.
    let helper = engine("did:plc:helper", 7);
    assert!(
        helper.accept_space_founder_transition(&rival).is_err(),
        "only the key the handover hands authority to may accept it",
    );

    // ⓘ The positive control: the device the identity actually moved to can, and what comes back
    // verifies.
    let accepted = h.new.accept_space_founder_transition(&rival).unwrap();
    verify_space_founder_transition_record(&accepted).unwrap();
}

#[test]
fn a_key_the_account_has_retired_cannot_write_a_space_a_new_revision() {
    // ⛔⛔ **The standing was a field in an answer and nothing read it.** The identity moved, the Space
    // was never carried across, and the retired founding key writes a brand-new display revision at
    // any seq it likes: there is no transition to pin anything, so every other rule is satisfied and
    // the record is admissible. ⇒ *incomplete* has to be the answer rather than a note beside one.
    let h = handover();
    let seized = h.profile(&h.old, 9, "Seized");

    let refused = verify_space_profile(&seized, &h.genesis, None, &[], &h.line())
        .expect_err("the account has moved past the key that signed this");
    assert!(
        format!("{refused}").contains("has not followed the account"),
        "unavailable because the succession is incomplete, and it has to say which: {refused}",
    );

    // The same sentence wherever a current-authority decision is taken.
    assert!(space_founder_key(&h.genesis, &[], &h.line()).is_err());
    assert!(space_policy_head(&h.genesis, &[], &[], &h.line()).is_err());
    let helper = engine("did:plc:helper", 7);
    let grab = h.policy(&h.old, None, &helper);
    assert!(verify_space_policy(
        &grab,
        &h.genesis,
        std::slice::from_ref(&grab),
        &[],
        &h.line()
    )
    .is_err());

    // ⓘ The positive control, twice over: carry the Space across and the very same calls answer.
    let t = h.transition(None, None, 1);
    let after = h.profile(&h.new, 9, "Sound Garden");
    verify_space_profile(
        &after,
        &h.genesis,
        None,
        std::slice::from_ref(&t),
        &h.line(),
    )
    .expect("the successor holds the Space");
    assert_eq!(
        space_founder_key(&h.genesis, std::slice::from_ref(&t), &h.line()).unwrap(),
        h.new.signing_public(),
    );
}

#[test]
fn a_space_that_has_followed_only_the_first_of_two_handovers_is_not_current_either() {
    // ⚡⚡ A Space may lag its account by any number of steps, and the key at the end of what it *does*
    // hold is a key the account has retired just as surely as the genesis one. ⇒ the rule is about the
    // standing and not about whether the chain is empty.
    let first = engine("did:plc:alice", 1);
    let second = engine("did:plc:alice", 5);
    let third = engine("did:plc:alice", 6);

    let a = first.sign_identity_record("2026-08-20T00:00:00.000Z", None, devices(1, vec![]));
    let one_at = "2026-08-21T01:00:00.000Z";
    let b = second.sign_rotated_identity_record(
        one_at,
        None,
        one_at,
        first.attest_successor(&second.fingerprints().identity, one_at),
        devices(2, vec![]),
    );
    let two_at = "2026-08-22T01:00:00.000Z";
    let c = third.sign_rotated_identity_record(
        two_at,
        None,
        two_at,
        second.attest_successor(&third.fingerprints().identity, two_at),
        devices(3, vec![]),
    );

    let genesis = first.found_space("2026-08-20T00:00:00.000Z").unwrap();
    let space_id = verify_space_genesis(&genesis).unwrap();
    let draft = |previous: &EngineIdentityRecord, next: &EngineIdentityRecord| {
        EngineSpaceFounderTransitionDraft {
            space_id: space_id.clone(),
            prev: None,
            at_policy: None,
            at_profile: None,
            from_profile_seq: 1,
            rotated_at: one_at.to_string(),
            previous: previous.clone(),
            next: next.clone(),
        }
    };
    let step_one = second
        .accept_space_founder_transition(
            &first.sign_space_founder_transition(&draft(&a, &b)).unwrap(),
        )
        .unwrap();
    let line = [a.clone(), b.clone(), c.clone()];

    let lagging = space_founder_chain(&genesis, std::slice::from_ref(&step_one), &line).unwrap();
    assert_eq!(lagging.standing, "incomplete");
    assert_eq!(lagging.founder_signing_public, second.signing_public());

    // ⛔ And the key at the end of that chain — genuinely the founder authority the Space was handed
    // to — may still write nothing new, because the account has moved past it.
    let by_second = second.sign_space_profile(&EngineSpaceProfileDraft {
        space_id: space_id.clone(),
        seq: 9,
        updated_at: "2026-08-22T02:00:00.000Z".to_string(),
        name: "Written after the account left".to_string(),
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
    assert!(verify_space_profile(
        &by_second,
        &genesis,
        None,
        std::slice::from_ref(&step_one),
        &line
    )
    .is_err());

    // ⓘ Publish the second step and the same record is admissible under the key that now holds it.
    let mut second_step = draft(&b, &c);
    second_step.prev = Some(space_founder_transition_id(&step_one).unwrap());
    second_step.from_profile_seq = 5;
    let step_two = third
        .accept_space_founder_transition(
            &second.sign_space_founder_transition(&second_step).unwrap(),
        )
        .unwrap();
    let carried = [step_one, step_two];
    let caught_up = space_founder_chain(&genesis, &carried, &line).unwrap();
    assert_eq!(caught_up.standing, "current");
    assert_eq!(caught_up.founder_signing_public, third.signing_public());
}

#[test]
fn a_revision_the_succession_dates_is_still_readable_after_the_account_moves_on() {
    // ⚡⚡ The other half, and without it the rule above would take a Space's whole history away the
    // moment its founder changed keys. A revision *below* a transition's pin was written by the key
    // that held the Space then, and it stands however far the account has travelled since.
    //
    // ⛔ It is a separate call because it is a separate question. *What is this Space called now*
    // needs the key in force to be the account's; *what did its founder write while they held it*
    // does not, and one call answering both would be the second answer wearing the first's authority.
    let h = handover();
    let named = h.profile(&h.old, 4, "Sound Garden");
    let t = h.transition(None, Some(space_profile_ref(&named).unwrap()), 5);

    // The account has moved twice and the Space holds one step: incomplete, so the current read is
    // unavailable…
    let third = engine("did:plc:alice", 6);
    let two_at = "2026-08-22T01:00:00.000Z";
    let onwards = third.sign_rotated_identity_record(
        two_at,
        None,
        two_at,
        h.new
            .attest_successor(&third.fingerprints().identity, two_at),
        devices(3, vec![]),
    );
    let line = [h.previous.clone(), h.next.clone(), onwards];
    assert!(
        verify_space_profile(&named, &h.genesis, None, std::slice::from_ref(&t), &line).is_err()
    );

    // …and the history is readable all the same.
    verify_space_profile_historical(&named, &h.genesis, None, std::slice::from_ref(&t), &line)
        .expect("this revision is below the pin, so the key that signed it held the Space then");

    // ⛔ What the historical path is not: a way in for anything the succession does not date. A
    // revision at or above the pin is one nothing here can place on either side of the handover.
    let after = h.profile(&h.old, 5, "Seized");
    assert!(verify_space_profile_historical(
        &after,
        &h.genesis,
        None,
        std::slice::from_ref(&t),
        &line
    )
    .is_err());
    // ⓘ Nor a way to read a Space that holds no transition at all — there, nothing is dated.
    assert!(verify_space_profile_historical(&named, &h.genesis, None, &[], &line).is_err());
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
