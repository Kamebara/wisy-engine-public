//! **Q32**: does a reader-local exclusion boundary leave two honest readers on the same head?
//!
//! [`super::exclusion`] asserts that the constraint is applied to a delta this engine computed, and
//! that history below the reader's own bound is replayed rather than judged. Both are true. What
//! neither of them asks is the question that decides whether the rule is a *protocol* rule at all:
//!
//! > Two honest readers, the same signed records, the same final rules evidence, different arrival
//! > order. Do they end on the same canonical head?
//!
//! ⛔⛔ **They do not, and this module is the proof.** The whole file exists to hold that
//! counterexample as an executable fact, so the answer cannot be argued about and cannot quietly
//! rot. See [`two_honest_readers_end_on_different_heads`] for the four-step ordering and
//! [`honest_readers_converge_however_the_records_arrive`] for the property it violates — the second
//! is `#[ignore]`d because it is the requirement, not a description of today.
//!
//! ## What is actually wrong
//!
//! [`wisy_protocol::exclusion::Exclusion::Known::binds_from`] is *the first height this reader will
//! judge*, and a reader sets it from **when it happened to learn the exclusion**. That is a local
//! wall-clock fact wearing a height's clothes. Two readers who learned at different moments hold
//! different bounds, and a bound is the whole difference between accepting a record and refusing it
//! — so arrival order becomes durable state, which is the one thing a convergent protocol may never
//! let it become.
//!
//! ⚠ The bound is not gratuitous: without *some* bound, a device restoring from its DNA code walks
//! the chain from genesis and refuses the epoch that lawfully admitted somebody the creator excluded
//! years later — breaking the chain there and losing the whole channel. So the repair is not
//! *remove the bound*; it is **move the bound onto something both readers can read off the records**.
//! Two shapes for that are written up as Q32's options in `DESIGN_REVIEW.md`; picking between them is
//! the owner's, because one of them extends a frozen transcript.

use super::*;

/// The exclusion evidence a reader holds once it has read the creator's record.
fn knows(dids: &[&str], binds_from: u64) -> EngineExclusion {
    EngineExclusion::Known {
        excluded: dids.iter().map(|s| (*s).to_string()).collect(),
        binds_from,
    }
}

/// The evidence a reader holds before the creator has written anything at all.
fn knows_nothing_is_excluded() -> EngineExclusion {
    EngineExclusion::Known {
        excluded: Vec::new(),
        binds_from: 0,
    }
}

/// Alice founds the channel; a successor admits Carol; a third epoch is an ordinary rotation.
struct Records {
    first: EngineBundle,
    second: EngineBundle,
    third: EngineBundle,
    readings: Vec<EngineResolvedIdentity>,
}

fn records() -> Records {
    let mut alice = engine("did:plc:alice", 1);
    let mut carol = engine("did:plc:carol", 4);
    let am = member_of(&mut alice, true);
    let cm = member_of(&mut carol, false);
    let readings = vec![reading_of(&alice, &am), reading_of(&carol, &cm)];
    let first = provision_at(&mut alice, 1, None, vec![am.clone()]);
    // ⓘ Carol mints her own arrival, which is what an `open` door allows and what makes this a
    // record two readers can genuinely receive at different times from different places.
    let second = provision_at(&mut carol, 2, Some(&first), vec![am.clone(), cm.clone()]);
    let third = provision_at(&mut alice, 3, Some(&second), vec![am, cm]);
    Records {
        first,
        second,
        third,
        readings,
    }
}

/// Walk one reader through its own arrival order and report the head it is left on.
///
/// ⓘ A step that the reader refuses is *not* an error here — refusing is the whole behaviour under
/// test. What matters is only where the reader ends up.
fn walk(
    name: &str,
    seed: u8,
    records: &Records,
    steps: Vec<(&EngineBundle, EngineExclusion)>,
) -> u64 {
    let mut reader = engine(name, seed);
    for (bundle, exclusion) in steps {
        let _ = reader.accept_epoch(EngineAcceptParams {
            next: bundle.clone(),
            founded_by: "did:plc:alice".into(),
            resolved: records.readings.clone(),
            exclusion,
        });
    }
    reader
        .channel_head(&chan())
        .map(|head| head.epoch_number)
        .unwrap_or(0)
}

/// ⛔⛔ **Q32's falsifier.** The exact four-step ordering, with nothing unusual in it: no rogue, no
/// forgery, no stale replica, no clock. Two clients of the same honest software, one of which
/// refreshed the creator's record a second earlier than the other.
///
/// 1. both hold head 1;
/// 2. the creator publishes an exclusion of Carol;
/// 3. reader A reads it, then meets candidate 2 — which admits Carol — and refuses it;
/// 4. reader B meets candidate 2 first, accepts it, and reads the exclusion afterwards.
///
/// They now hold **identical signed records** and **identical final rules evidence**, and they are
/// on different heads. B will go on to accept epoch 3 as well; A will not, because for A epoch 3's
/// predecessor does not exist. ⇒ the two have forked permanently over a difference in refresh
/// timing, and there is nothing either can do about it, because neither of them is wrong under the
/// rule as written.
#[test]
fn two_honest_readers_end_on_different_heads() {
    let r = records();

    // A learned the exclusion while holding head 1, so it judges from height 2 up.
    let a = walk(
        "did:plc:reader-a",
        7,
        &r,
        vec![
            (&r.first, knows_nothing_is_excluded()),
            (&r.second, knows(&["did:plc:carol"], 2)),
            (&r.third, knows(&["did:plc:carol"], 2)),
        ],
    );

    // B met the record first. At that moment its evidence said nobody was excluded — truthfully, for
    // its copy of the creator's record. It learned afterwards, holding head 2, so it judges from 3.
    let b = walk(
        "did:plc:reader-b",
        8,
        &r,
        vec![
            (&r.first, knows_nothing_is_excluded()),
            (&r.second, knows_nothing_is_excluded()),
            (&r.third, knows(&["did:plc:carol"], 3)),
        ],
    );

    assert_eq!(a, 1, "A refused the epoch that admits an excluded member");
    assert_eq!(b, 3, "B accepted it before it knew, and never re-judged");
    assert_ne!(
        a, b,
        "Q32: a reader-local bound makes arrival order durable — if this ever passes, the bound was \
         moved onto the records and the ignored property test below should be the live one"
    );
}

/// ⚡ **The same divergence reached from the other end: a fresh device.** A device restoring the
/// account replays the whole chain, and by then the exclusion is the only evidence there is — so its
/// bound is the height it *arrives* at, not a height anybody else ever held. It therefore agrees with
/// neither A nor B, which is worse than the pairwise fork: the account disagrees with itself across
/// its own two devices.
#[test]
fn a_fresh_device_replaying_agrees_with_neither_reader() {
    let r = records();

    // Live reader B, from the test above: on head 3.
    let live = walk(
        "did:plc:reader-b",
        8,
        &r,
        vec![
            (&r.first, knows_nothing_is_excluded()),
            (&r.second, knows_nothing_is_excluded()),
            (&r.third, knows(&["did:plc:carol"], 3)),
        ],
    );

    // The same person's second device, restored today. It replays from genesis knowing only the
    // final rules, and its bound is where it starts judging — everything is new to it, so it judges
    // everything.
    let restored = walk(
        "did:plc:reader-b2",
        9,
        &r,
        vec![
            (&r.first, knows(&["did:plc:carol"], 0)),
            (&r.second, knows(&["did:plc:carol"], 0)),
            (&r.third, knows(&["did:plc:carol"], 0)),
        ],
    );

    assert_eq!(live, 3);
    assert_eq!(
        restored, 1,
        "replaying with the bound at the arrival height refuses the lawful epoch 2"
    );
    assert_ne!(live, restored, "Q32: one account, two devices, two chains");
}

/// ⚠⚠ **And this is why the bound cannot simply be dropped.** The device above lands on head 1 — it
/// did not merely fail to advance, it **lost the channel**: epoch 2 was lawful when it was minted, so
/// refusing it strands every later epoch and every message sealed under them. A membership decision
/// destroying an archive is not an acceptable repair, which is what rules out *judge every height*
/// and forces the boundary to be a real, shared, non-retroactive fact.
#[test]
fn judging_every_height_costs_the_archive_and_not_one_member() {
    let r = records();
    let restored = walk(
        "did:plc:reader-c",
        10,
        &r,
        vec![
            (&r.first, knows(&["did:plc:carol"], 0)),
            (&r.second, knows(&["did:plc:carol"], 0)),
            (&r.third, knows(&["did:plc:carol"], 0)),
        ],
    );
    // Epoch 3 adds nobody and would otherwise be accepted — it is unreachable purely because its
    // predecessor was refused.
    assert_eq!(restored, 1);
}

/// ⛔ **Temporarily unreachable rules do the same thing.** `Unreadable` is the right *safety* answer
/// — it refuses admissions rather than waving them through — but it is another reader-local input,
/// so a creator's server that blinks for one reader and not another forks them exactly as a late
/// refresh does. ⓘ Note the reader that hit the outage stops at 1 and cannot recover by retrying:
/// the record it refused is behind it now.
#[test]
fn a_momentary_outage_forks_two_readers_the_same_way() {
    let r = records();

    let lucky = walk(
        "did:plc:reader-d",
        11,
        &r,
        vec![
            (&r.first, knows_nothing_is_excluded()),
            (&r.second, knows_nothing_is_excluded()),
            (&r.third, knows_nothing_is_excluded()),
        ],
    );
    let unlucky = walk(
        "did:plc:reader-e",
        12,
        &r,
        vec![
            (&r.first, knows_nothing_is_excluded()),
            (&r.second, EngineExclusion::Unreadable),
            (&r.third, EngineExclusion::Unreadable),
        ],
    );

    assert_eq!(lucky, 3);
    assert_eq!(unlucky, 1);
    assert_ne!(lucky, unlucky, "Q32: an outage is durable state too");
}

/// ⓘ **A stale replica is the same shape once more**, and is worth pinning separately because it is
/// the case D5's version pin was built for. The pin stops the *rules* going backwards; it does
/// nothing about the fact that two readers reached the current version at different heights.
#[test]
fn a_stale_replica_forks_two_readers_the_same_way() {
    let r = records();
    let current = walk(
        "did:plc:reader-f",
        13,
        &r,
        vec![
            (&r.first, knows_nothing_is_excluded()),
            (&r.second, knows(&["did:plc:carol"], 2)),
            (&r.third, knows(&["did:plc:carol"], 2)),
        ],
    );
    // Served the version before the exclusion, which is a genuinely signed record.
    let stale = walk(
        "did:plc:reader-g",
        14,
        &r,
        vec![
            (&r.first, knows_nothing_is_excluded()),
            (&r.second, knows_nothing_is_excluded()),
            (&r.third, knows_nothing_is_excluded()),
        ],
    );
    assert_ne!(current, stale);
}

/// ⚡ **Un-exclusion does not heal it.** The creator allows Carol again, so the final evidence for
/// every reader excludes nobody — and the two readers are *still* on different heads, because the
/// refusal already happened and nothing re-judges a record a reader has walked past.
#[test]
fn allowing_them_again_does_not_bring_the_two_readers_back_together() {
    let r = records();
    let refused = walk(
        "did:plc:reader-h",
        15,
        &r,
        vec![
            (&r.first, knows_nothing_is_excluded()),
            (&r.second, knows(&["did:plc:carol"], 2)),
            // The creator has since allowed her again. The evidence is now identical to the other
            // reader's, and it changes nothing: epoch 2 is behind this reader and epoch 3's
            // predecessor is missing.
            (&r.third, knows_nothing_is_excluded()),
        ],
    );
    let accepted = walk(
        "did:plc:reader-i",
        16,
        &r,
        vec![
            (&r.first, knows_nothing_is_excluded()),
            (&r.second, knows_nothing_is_excluded()),
            (&r.third, knows_nothing_is_excluded()),
        ],
    );
    assert_eq!(refused, 1);
    assert_eq!(accepted, 3);
    assert_ne!(
        refused, accepted,
        "Q32: the divergence outlives the disagreement that caused it"
    );
}

/// ⚡ **A contested height inherits the whole problem, twice.** Each candidate is judged separately —
/// which is right — so a reader that refuses one rival and a reader that accepted it disagree about
/// whether the height is contested *at all*, not merely about which record won.
#[test]
fn a_contested_height_diverges_on_whether_it_is_contested() {
    let mut alice = engine("did:plc:alice", 1);
    let mut bob = engine("did:plc:bob", 2);
    let mut carol = engine("did:plc:carol", 4);
    let (am, bm, cm) = (
        member_of(&mut alice, true),
        member_of(&mut bob, false),
        member_of(&mut carol, false),
    );
    let readings = vec![
        reading_of(&alice, &am),
        reading_of(&bob, &bm),
        reading_of(&carol, &cm),
    ];
    let first = provision_at(&mut alice, 1, None, vec![am.clone()]);
    let harmless = provision_at(&mut bob, 2, Some(&first), vec![am.clone(), bm]);
    let rival = provision_at(&mut carol, 2, Some(&first), vec![am, cm]);

    let contested_for = |name: &str, seed: u8, exclusion: EngineExclusion| -> bool {
        let mut reader = engine(name, seed);
        for bundle in [&first, &harmless, &rival] {
            let _ = reader.accept_epoch(EngineAcceptParams {
                next: bundle.clone(),
                founded_by: "did:plc:alice".into(),
                resolved: readings.clone(),
                exclusion: exclusion.clone(),
            });
        }
        reader
            .channel_head(&chan())
            .map(|h| h.contested)
            .unwrap_or(false)
    };

    let knew = contested_for("did:plc:reader-j", 17, knows(&["did:plc:carol"], 2));
    let did_not = contested_for("did:plc:reader-k", 18, knows_nothing_is_excluded());

    assert!(
        !knew,
        "the reader that knew saw one lawful rival and no argument"
    );
    assert!(
        did_not,
        "the reader that did not know saw two rivals and an argument"
    );
}

/// **The property Q32 has to satisfy, stated once.**
///
/// ⛔ `#[ignore]`d deliberately: it is the requirement and it fails today, and a requirement written
/// down is worth more than a requirement deleted because it was red. Run it with
/// `cargo test -p wisy-engine -- --ignored convergence` after either Q32 option is built; it must go
/// green without being edited.
///
/// ⚠⚠ Note what passing it will demand beyond a shared boundary: reader B **accepted** epoch 2
/// before it knew, so converging means B has to be able to *un*-accept it. A canonical head that is
/// a running accumulator can never satisfy this property, whatever the boundary is made of — the
/// head has to be a function of the records and the rules, recomputed when the rules move.
#[test]
#[ignore = "Q32: the requirement, not today's behaviour — see the module docs"]
fn honest_readers_converge_however_the_records_arrive() {
    let r = records();
    let final_rules = knows(&["did:plc:carol"], 0);

    let early = walk(
        "did:plc:reader-x",
        19,
        &r,
        vec![
            (&r.first, final_rules.clone()),
            (&r.second, final_rules.clone()),
            (&r.third, final_rules.clone()),
        ],
    );
    let late = walk(
        "did:plc:reader-y",
        20,
        &r,
        vec![
            (&r.first, knows_nothing_is_excluded()),
            (&r.second, knows_nothing_is_excluded()),
            (&r.third, final_rules),
        ],
    );

    assert_eq!(
        early, late,
        "identical records and identical final rules must give one canonical head"
    );
}
