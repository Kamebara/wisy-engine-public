//! Founding a Space, moving its founding authority, and reading a history that spans the move.
//!
//! ⚠ Until this module existed the Space surface was exercised only from the bindings, which meant
//! every rule was checked once, in JavaScript, against a shape three languages share. The two things
//! it turned out nobody had asked are the two this file opens with.

use super::*;
use crate::types::{
    EngineSpaceAuthorityFloor, EngineSpaceFounderTransitionDraft, EngineSpaceManager,
    EngineSpacePolicy, EngineSpacePolicyDraft, EngineSpaceProfileDraft,
};

/// Alice, her Space, and the successor she is going to hand it to.
struct Handover {
    old: Account,
    new: Account,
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

    /// The line as it stood **before** the account moved — what a reader that had looked once holds.
    fn line_before(&self) -> [EngineIdentityRecord; 1] {
        [self.previous.clone()]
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

    fn profile(&self, by: &Account, seq: u64, name: &str) -> crate::types::EngineSpaceProfile {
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

    /// What this reader had established while the Space still stood `current`.
    fn floor(
        &self,
        by: &Account,
        profiles: &[crate::types::EngineSpaceProfile],
        policies: &[EngineSpacePolicy],
        succession: &[crate::types::EngineSpaceFounderTransition],
        identity: &[EngineIdentityRecord],
    ) -> EngineSpaceAuthorityFloor {
        let sealed = by
            .seal_space_authority(&self.genesis, profiles, policies, succession, identity)
            .expect("a floor is only ever written from a reading that stands current");
        by.open_space_authority(&sealed).unwrap()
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

    assert_eq!(
        verify_space_policy(
            &root,
            &h.genesis,
            &held,
            std::slice::from_ref(&t),
            &h.line(),
            None,
        )
        .expect("the founder held the Space when they wrote it, and still wrote it"),
        "current",
    );

    // And the other half: past the pin, only the successor may write.
    let after_by_old = h.policy(&h.old, Some(space_policy_id(&root).unwrap()), &helper);
    assert!(
        verify_space_policy(
            &after_by_old,
            &h.genesis,
            &held,
            std::slice::from_ref(&t),
            &h.line(),
            None,
        )
        .is_err(),
        "the retired key may not write the next link",
    );
    let after_by_new = h.policy(&h.new, Some(space_policy_id(&root).unwrap()), &helper);
    verify_space_policy(&after_by_new, &h.genesis, &held, &[t], &h.line(), None)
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
        space_policy_head(&h.genesis, &held, &[t], &h.line(), None).unwrap(),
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
        let settled = space_founder_chain(&h.genesis, &held, &h.line(), None).unwrap();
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
        space_founder_chain(&h.genesis, std::slice::from_ref(&real), &[], None).err(),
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
    assert!(
        space_founder_chain(&h.genesis, std::slice::from_ref(&real), &unverified, None).is_err()
    );

    // ⓘ …and a line that does not start at the identity continuing nothing is a *partial* line, which
    // cannot tell "off this account's line" from "further back than I hold".
    assert!(space_founder_chain(
        &h.genesis,
        std::slice::from_ref(&real),
        std::slice::from_ref(&h.next),
        None,
    )
    .is_err());

    // ⓘ The positive control for all three: an ordinary Space nobody has moved needs no line, so an
    // unreadable identity does not take every Space down with it.
    let quiet = space_founder_chain(&h.genesis, &[], &[], None).unwrap();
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
    let succession = space_founder_chain(&h.genesis, &[], &h.line(), None).unwrap();
    assert!(succession.chain.is_empty());
    assert_eq!(
        succession.standing, "incomplete",
        "the Space has not been carried across the handover",
    );
    assert_eq!(succession.founder_signing_public, h.old.signing_public());

    let carried = h.transition(None, None, 1);
    let done = space_founder_chain(&h.genesis, &[carried], &h.line(), None).unwrap();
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
        let settled = space_founder_chain(&h.genesis, &held, &h.line(), None).unwrap();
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

    let refused = verify_space_profile(&seized, &h.genesis, None, &[], &h.line(), None)
        .expect_err("the account has moved past the key that signed this");
    assert!(
        format!("{refused}").contains("nothing here dates this revision"),
        "refused because nothing places it before the move, and it has to say so: {refused}",
    );

    // ⛔ And the same for the authority chain: under a lag, a link nothing places is a link the
    // retired founding key could be writing today.
    let helper = engine("did:plc:helper", 7);
    let grab = h.policy(&h.old, None, &helper);
    assert!(verify_space_policy(
        &grab,
        &h.genesis,
        std::slice::from_ref(&grab),
        &[],
        &h.line(),
        None,
    )
    .is_err());
    assert_eq!(
        space_policy_head(
            &h.genesis,
            std::slice::from_ref(&grab),
            &[],
            &h.line(),
            None
        )
        .unwrap(),
        None,
        "and it is not the head either",
    );

    // ⛔ Naming the key entitled to write next is refused outright — that is a claim about the
    // account, and the account has moved.
    assert!(space_founder_key(&h.genesis, &[], &h.line(), None).is_err());

    // ⓘ The positive control, twice over: carry the Space across and the very same calls answer.
    let t = h.transition(None, None, 1);
    let after = h.profile(&h.new, 9, "Sound Garden");
    assert_eq!(
        verify_space_profile(
            &after,
            &h.genesis,
            None,
            std::slice::from_ref(&t),
            &h.line(),
            None,
        )
        .expect("the successor holds the Space"),
        "current",
    );
    assert_eq!(
        space_founder_key(&h.genesis, std::slice::from_ref(&t), &h.line(), None).unwrap(),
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

    let lagging =
        space_founder_chain(&genesis, std::slice::from_ref(&step_one), &line, None).unwrap();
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
        &line,
        None,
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
    let caught_up = space_founder_chain(&genesis, &carried, &line, None).unwrap();
    assert_eq!(caught_up.standing, "current");
    assert_eq!(caught_up.founder_signing_public, third.signing_public());
}

#[test]
fn a_revision_the_succession_dates_is_still_readable_after_the_account_moves_on() {
    // ⚡⚡ The other half, and without it the rule above would take a Space's whole history away the
    // moment its founder changed keys. A revision *below* a transition's pin was written by the key
    // that held the Space then, and it stands however far the account has travelled since.
    //
    // ⛔ It is the same call, because a reader asking *what is this Space* should not have to know in
    // advance which of two calls its answer is going to come from. The standing is what differs, and
    // the standing comes back with the answer.
    let h = handover();
    let named = h.profile(&h.old, 4, "Sound Garden");
    let t = h.transition(None, Some(space_profile_ref(&named).unwrap()), 5);

    // The account has moved twice and the Space holds one step: incomplete…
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

    // …and the revision the succession dates is readable all the same, under a word that says so.
    assert_eq!(
        verify_space_profile(
            &named,
            &h.genesis,
            None,
            std::slice::from_ref(&t),
            &line,
            None,
        )
        .expect("this revision is below the pin, so the key that signed it held the Space then"),
        "incomplete",
    );

    // ⛔ What that is not: a way in for anything the succession does not date. A revision at or above
    // the pin is one nothing here can place on either side of the handover.
    let after = h.profile(&h.old, 5, "Seized");
    assert!(verify_space_profile(
        &after,
        &h.genesis,
        None,
        std::slice::from_ref(&t),
        &line,
        None,
    )
    .is_err());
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

    verify_space_profile(
        &real,
        &h.genesis,
        None,
        std::slice::from_ref(&t),
        &h.line(),
        None,
    )
    .expect("the pinned revision is the one the retired key really wrote");
    assert!(
        verify_space_profile(&rival, &h.genesis, None, &[t], &h.line(), None).is_err(),
        "a second revision at the pinned seq is the retired key still writing",
    );
}

#[test]
fn a_space_does_not_go_dark_because_its_founder_s_server_did() {
    // ⛔⛔ **The rule above, taken one step too far, deleted the product.** Requiring a proved identity
    // line before a Space could be *read* meant an identity server that timed out took every Space
    // that account had ever founded off every screen — including ordinary Spaces nobody had moved,
    // whose records were sitting right there, signed and verifiable.
    //
    // ⇒ two questions, and only the second one needs the account: *what was already established* and
    // *who may write now*. A Space outlives its founder, so the first must survive the second going
    // unanswerable.
    let h = handover();
    let helper = engine("did:plc:helper", 7);
    let named = h.profile(&h.old, 4, "Sound Garden");
    let root = h.policy(&h.old, None, &helper);

    // A reader that looked once, while the account's line still read clean.
    let floor = h.floor(
        &h.old,
        std::slice::from_ref(&named),
        std::slice::from_ref(&root),
        &[],
        &h.line_before(),
    );
    assert_eq!(floor.profile_seq, 4);
    assert_eq!(floor.policy_id, Some(space_policy_id(&root).unwrap()));
    assert_eq!(floor.founder_signing_public, h.old.signing_public());

    // Now the founder's server is dark. The genesis never needed it…
    assert_eq!(verify_space_genesis(&h.genesis).unwrap(), h.space_id);
    // …and neither the revision nor the policy is taken away, with or without what was proved before.
    for held in [None, Some(&floor)] {
        assert_eq!(
            verify_space_profile(&named, &h.genesis, None, &[], &[], held)
                .expect("a Space is not erased by an identity server it never asked about"),
            "unknown",
        );
        assert_eq!(
            verify_space_policy(
                &root,
                &h.genesis,
                std::slice::from_ref(&root),
                &[],
                &[],
                held
            )
            .unwrap(),
            "unknown",
        );
        assert_eq!(
            space_policy_head(&h.genesis, std::slice::from_ref(&root), &[], &[], held).unwrap(),
            Some(root.clone()),
        );
        // ⛔ And the other half of the split, which is the half that makes it safe: nothing here is
        // entitled to name a key as the one that may write next.
        let refused = space_founder_key(&h.genesis, &[], &[], held)
            .expect_err("no line, no claim about the account");
        assert!(
            format!("{refused}").contains("identity line was not read"),
            "and it says which of the two it is: {refused}",
        );
    }
}

#[test]
fn a_transition_this_reader_proved_is_not_taken_back_by_withholding_it() {
    // ⛔⛔ **A settled succession is derived from records somebody serves, so withholding one un-settles
    // it.** The reader then falls straight back to the key that transition retired — and the attack
    // needs no forgery, no grinding and no second successor. It is a repository declining to answer.
    //
    // ⇒ what this reader proved is sealed to it and honoured monotonically. It grants nothing: the
    // signed history stays the fallback, and this only stops the fallback being a *downgrade*.
    let h = handover();
    let carried = h.transition(None, None, 1);
    let floor = h.floor(&h.new, &[], &[], std::slice::from_ref(&carried), &h.line());
    assert_eq!(floor.founder_signing_public, h.new.signing_public());

    // The withholding, in full: the transition is gone, and so is the half of the identity line that
    // would have shown the account moving. What is left reads as a perfectly ordinary current Space.
    let without = space_founder_chain(&h.genesis, &[], &h.line_before(), None).unwrap();
    assert_eq!(without.standing, "current");
    assert_eq!(
        without.founder_signing_public,
        h.old.signing_public(),
        "the retired key, back in force, with every signature verifying",
    );
    let seized = h.profile(&h.old, 9, "Seized");
    assert_eq!(
        verify_space_profile(&seized, &h.genesis, None, &[], &h.line_before(), None).unwrap(),
        "current",
    );

    // ⇒ with the floor, the same records are an incomplete chain rather than a shorter one.
    let with = space_founder_chain(&h.genesis, &[], &h.line_before(), Some(&floor)).unwrap();
    assert_eq!(with.standing, "incomplete");
    assert!(space_founder_key(&h.genesis, &[], &h.line_before(), Some(&floor)).is_err());
    assert!(verify_space_profile(
        &seized,
        &h.genesis,
        None,
        &[],
        &h.line_before(),
        Some(&floor)
    )
    .is_err());

    // ⓘ …and it is still a floor and not a verdict: serve the transition again and the Space is
    // current, under the key it was actually handed to.
    let restored = space_founder_chain(
        &h.genesis,
        std::slice::from_ref(&carried),
        &h.line(),
        Some(&floor),
    )
    .unwrap();
    assert_eq!(restored.standing, "current");
    assert_eq!(restored.founder_signing_public, h.new.signing_public());

    // ⚠ A floor proved about another Space bounds nothing here — it is refused rather than ignored.
    let elsewhere = h.old.found_space("2026-08-20T00:00:05.000Z").unwrap();
    assert_eq!(
        space_founder_chain(&elsewhere, &[], &h.line_before(), Some(&floor)).err(),
        Some(EngineError::Invalid(
            "this authority floor was proved about a different space"
        )),
    );
}

#[test]
fn a_floor_is_only_ever_written_from_a_reading_that_stands_current() {
    // ⚡⚡ The floor's whole safety is that it is a photograph of a fully proved state. Written under a
    // lag it would pin a key the account had already retired — permanently, and by the reader's own
    // hand — which is the exact opposite of what it is for.
    let h = handover();
    let named = h.profile(&h.old, 4, "Sound Garden");

    assert!(
        h.old
            .seal_space_authority(
                &h.genesis,
                std::slice::from_ref(&named),
                &[],
                &[],
                &h.line()
            )
            .is_err(),
        "the account has moved and this Space has not: nothing here is proved",
    );
    assert!(
        h.old
            .seal_space_authority(&h.genesis, std::slice::from_ref(&named), &[], &[], &[])
            .is_err(),
        "and an unread line is not a quieter yes",
    );

    // ⓘ The positive control, and the two negatives that make the seal worth having.
    let sealed = h
        .old
        .seal_space_authority(
            &h.genesis,
            std::slice::from_ref(&named),
            &[],
            &[],
            &h.line_before(),
        )
        .unwrap();
    assert_eq!(h.old.open_space_authority(&sealed).unwrap().profile_seq, 4);
    assert!(
        h.new.open_space_authority(&sealed).is_err(),
        "another identity cannot load what this one proved — a floor a host could write would be a \
         host choosing which revisions a retired key gets to have signed",
    );
}

/// ⛔⛔ Two copies of a floor go out of step the moment a device is offline for a transition, and the
/// **older** one is the one an attacker would rather the reader used. So the fold has one direction.
#[test]
fn two_copies_of_a_floor_fold_forwards_and_never_back() {
    let h = handover();
    let root = h.policy(&h.old, None, &h.old);
    let early = h.profile(&h.old, 2, "Sound Garden");
    let later = h.profile(&h.new, 9, "Sound Garden");
    let moved = h.transition(Some(space_policy_id(&root).unwrap()), None, 5);

    // What the device wrote before the account moved, and what the account's repository carries after.
    let behind = h.floor(
        &h.old,
        &[early],
        std::slice::from_ref(&root),
        &[],
        &h.line_before(),
    );
    let ahead = h.floor(
        &h.new,
        &[later],
        std::slice::from_ref(&root),
        std::slice::from_ref(&moved),
        &h.line(),
    );

    let policies = [root];
    let succession = [moved.clone()];
    for pair in [
        [behind.clone(), ahead.clone()],
        [ahead.clone(), behind.clone()],
    ] {
        let merged =
            merge_space_authority_floors(&h.genesis, &policies, &succession, &h.line(), &pair)
                .unwrap()
                .expect("two floors fold to one");
        assert_eq!(
            merged.founder_signing_public,
            h.new.signing_public(),
            "the key furthest along the line decides, whichever order the copies arrived in",
        );
        assert_eq!(
            merged.profile_seq, 9,
            "and a later key holding the space does not un-prove what an earlier one held",
        );
    }

    // ⛔ A floor about a key on no version of this line is a reconciliation the reader cannot make.
    // Refused, so the caller shows the Space unavailable and keeps both copies — never quietly
    // continued on the weaker one.
    let stranger = EngineSpaceAuthorityFloor {
        space_id: h.space_id.clone(),
        founder_signing_public: engine("did:plc:mallory", 9).signing_public(),
        profile_seq: 400,
        policy_id: None,
    };
    let refused = merge_space_authority_floors(
        &h.genesis,
        &policies,
        &succession,
        &h.line(),
        &[ahead, stranger],
    )
    .unwrap_err();
    assert!(
        format!("{refused}").contains("cannot be reconciled"),
        "unexpected refusal: {refused}",
    );
}

/// ⛔⛔ A floor crossing between identities is the one moment it is not re-derived, so what carries it
/// is the same bond the transfer itself stands on — and nothing else does.
#[test]
fn a_floor_crosses_to_a_successor_only_on_the_handover_that_proves_it() {
    let h = handover();
    let named = h.profile(&h.old, 4, "Sound Garden");
    let sealed = h
        .old
        .seal_space_authority(
            &h.genesis,
            std::slice::from_ref(&named),
            &[],
            &[],
            &h.line_before(),
        )
        .unwrap();
    let floor = h.old.open_space_authority(&sealed).unwrap();

    let carried = h
        .new
        .adopt_space_authority(&floor, &h.previous, &h.next)
        .unwrap();
    assert_eq!(
        h.new.open_space_authority(&carried).unwrap(),
        floor,
        "the successor holds what its predecessor proved, unchanged",
    );

    // ⛔ And it is not a signing oracle: two linked records that name somebody else do not get this
    // engine to seal a floor for them.
    let bob_before = engine("did:plc:bob", 2);
    let bob_after = engine("did:plc:bob", 7);
    let rotated_at = "2026-08-21T02:00:00.000Z";
    let bob_previous =
        bob_before.sign_identity_record("2026-08-20T00:00:00.000Z", None, devices(1, vec![]));
    let bob_next = bob_after.sign_rotated_identity_record(
        rotated_at,
        None,
        rotated_at,
        bob_before.attest_successor(&bob_after.fingerprints().identity, rotated_at),
        devices(2, vec![]),
    );
    let refused = h
        .new
        .adopt_space_authority(&floor, &bob_previous, &bob_next)
        .unwrap_err();
    assert!(
        format!("{refused}").contains("name another"),
        "unexpected refusal: {refused}",
    );
    assert!(
        h.old
            .adopt_space_authority(&floor, &h.previous, &h.next)
            .is_err(),
        "and the retiring identity is not the one the handover hands to",
    );
}
