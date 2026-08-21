//! Quoting across an epoch boundary: the answer is for everybody, the fragment is not.
//!
//! ⚡⚡ **One scene, and every assertion is about who can read what in it.** Alice and Bob talk; Carol
//! joins afterwards; Bob then answers something Alice said before Carol arrived. All three read the
//! answer, because it is an ordinary message on the chain's current tip. Only Alice and Bob read the
//! fragment of Alice's old line inside it, because that is sealed under the epoch it was written in —
//! and Carol is told so in words a client can render as a lock rather than as a fault.

use super::*;

/// The scene: a two-member epoch with a message in it, then a third member, then a reply.
struct Quoting {
    alice: Account,
    bob: Account,
    carol: Account,
    /// Alice's line, written before Carol existed to the channel.
    parent: EngineSealedMessage,
    /// Bob's device on the second epoch, which is what he replies from.
    bobs_key: String,
}

fn scene() -> Quoting {
    let mut alice = engine("did:plc:alice", 1);
    let mut bob = engine("did:plc:bob", 2);
    let mut carol = engine("did:plc:carol", 3);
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

    let first = provision(&mut alice, vec![am.clone(), bm.clone()]);
    for e in [&mut alice, &mut bob, &mut carol] {
        accept(e, &first, readings.clone()).unwrap();
    }
    // ⓘ Carol walks the same genesis and is refused nothing — she simply holds no key of it, which is
    // the whole of forward secrecy on join and the state this test is about.
    assert!(!carol.holds_epoch(&chan(), "chan_epoch_1").unwrap());

    let parent = alice
        .seal_message(
            &chan(),
            &device_of(&first, "did:plc:alice"),
            b"the old line",
        )
        .unwrap();

    let second = provision_at(&mut alice, 2, Some(&first), vec![am, bm, cm]);
    for e in [&mut alice, &mut bob, &mut carol] {
        accept(e, &second, readings.clone()).unwrap();
    }
    assert!(carol.holds_epoch(&chan(), "chan_epoch_2").unwrap());

    let bobs_key = device_of(&second, "did:plc:bob");
    Quoting {
        alice,
        bob,
        carol,
        parent,
        bobs_key,
    }
}

#[test]
fn the_reply_reaches_the_newcomer_and_the_quotation_does_not() {
    let Quoting {
        mut alice,
        mut bob,
        mut carol,
        parent,
        bobs_key,
    } = scene();

    // The reply body is an ordinary message, and the engine puts it where every message goes: the
    // canonical tip, which is the epoch Carol is a member of.
    let body = bob
        .seal_message(&chan(), &bobs_key, b"answering that")
        .unwrap();
    // The quotation is not, and the caller names no epoch: it hands in the message being quoted.
    let quoted = bob
        .seal_quote(&chan(), &bobs_key, &parent, b"the old line")
        .unwrap();

    // ⇒ Everybody reads the answer.
    assert_eq!(
        alice.open_message(&chan(), &body).unwrap(),
        b"answering that"
    );
    assert_eq!(
        carol.open_message(&chan(), &body).unwrap(),
        b"answering that"
    );

    // ⇒ The two who were there read what it is answering.
    assert_eq!(alice.open_quote(&chan(), &quoted).unwrap(), b"the old line");
    assert_eq!(bob.open_quote(&chan(), &quoted).unwrap(), b"the old line");

    // ⛔⛔ And the newcomer is told the truth about it — **encrypted history, not a failure**. A client
    // renders this as a lock; there is nothing to retry, nothing malformed, and nobody to report.
    assert_eq!(
        carol.open_quote(&chan(), &quoted).err(),
        Some(EngineError::EncryptedHistory(
            "this device holds no key of the epoch that message was written in"
        ))
    );

    // ⛔ The plaintext is nowhere on the wire. Asserted rather than assumed, because the whole claim
    // of this shape is that a record and an index carry the fragment as ciphertext and nothing else.
    assert!(!quoted.ciphertext.windows(4).any(|w| w == b"the "));
    assert!(!serde_json::to_string(&quoted).unwrap().contains("old line"));
    // ⓘ And the quotation names no epoch, no branch and no root — only the tag its parent travelled
    // under, which is proof of holding that root rather than a fact about it.
    let on_the_wire = serde_json::to_string(&quoted).unwrap();
    for named in ["chan_epoch_1", "chan_epoch_2"] {
        assert!(!on_the_wire.contains(named), "{on_the_wire}");
    }
}

#[test]
fn a_quotation_of_something_that_was_never_said_is_refused() {
    let Quoting {
        bob,
        parent,
        bobs_key,
        ..
    } = scene();

    // ⛔ A tampered parent. The signature is what says Alice wrote this, and a caller that could quote
    // an unverified message could quote a fabricated one — which would come back to every old member
    // sealed under a real epoch key, which is exactly the shape of a forged citation.
    let mut forged = parent.clone();
    forged.signature[0] ^= 1;
    assert_eq!(
        bob.seal_quote(&chan(), &bobs_key, &forged, b"never said")
            .err(),
        Some(EngineError::Invalid(
            "the quoted message is not signed by the device it says wrote it"
        ))
    );

    // ⛔ A parent from an epoch this device holds no root of — which for a *quoter* is the same
    // sentence a newcomer is told: there is nothing here to quote from.
    let mut elsewhere = parent.clone();
    elsewhere.branch_tag = "not-a-tag-any-root-answers".into();
    assert_eq!(
        bob.seal_quote(&chan(), &bobs_key, &elsewhere, b"nowhere")
            .err(),
        Some(EngineError::EncryptedHistory(
            "this device holds no key of the epoch that message was written in"
        ))
    );

    // ⛔ And a parent offered as another channel's. The lookup is per channel, so a real message of a
    // real epoch does not become quotable by being asked about in the wrong place.
    assert_eq!(
        bob.seal_quote(
            &founded("did:plc:mallory", "hers"),
            &bobs_key,
            &parent,
            b"cross channel"
        )
        .err(),
        Some(EngineError::EncryptedHistory(
            "this device holds no key of the epoch that message was written in"
        ))
    );

    // ⓘ The positive control: the same call with the same device and the honest parent works, so
    // none of the three refusals above is the call simply not functioning.
    assert!(bob.seal_quote(&chan(), &bobs_key, &parent, b"said").is_ok());
}

#[test]
fn a_tampered_quotation_is_a_fault_and_never_a_lock() {
    let Quoting {
        alice,
        bob,
        parent,
        bobs_key,
        ..
    } = scene();
    let quoted = bob
        .seal_quote(&chan(), &bobs_key, &parent, b"the old line")
        .unwrap();

    // ⛔ Rewritten bytes. ⚠⚠ **`Invalid`, never `EncryptedHistory`** — a reader that showed a lock
    // here would be telling somebody *you were not there for this* about a fragment somebody edited.
    let mut torn = quoted.clone();
    *torn.ciphertext.last_mut().unwrap() ^= 1;
    assert_eq!(
        alice.open_quote(&chan(), &torn).err(),
        Some(EngineError::Invalid(
            "this quotation is not signed by the device it says wrote it"
        ))
    );

    // ⛔ Re-attached under a different parent coordinate: signed by Bob's real device or not, the
    // coordinate is bound to the ciphertext, so a fragment cannot be made to answer something else.
    let moved = EngineSealedQuote {
        parent_pos: quoted.parent_pos + 1,
        ..quoted.clone()
    };
    assert!(alice.open_quote(&chan(), &moved).is_err());

    // ⛔ Re-attributed. Bob's signature does not cover Mallory's name, and Mallory is not a member of
    // that epoch either — the first rule that meets it is the epoch's own member set.
    let stolen = EngineSealedQuote {
        author_did: "did:plc:mallory".into(),
        ..quoted.clone()
    };
    assert_eq!(
        alice.open_quote(&chan(), &stolen).err(),
        Some(EngineError::Invalid(
            "that epoch's member set does not name that identity on that device key"
        ))
    );

    // ⇒ And after all of it the honest quotation still opens: nothing above changed any state, which
    // is what makes this whole path safe to expose — no chain, no position, no root takes part.
    assert_eq!(alice.open_quote(&chan(), &quoted).unwrap(), b"the old line");
}

#[test]
fn only_a_member_of_the_quoted_epoch_may_write_a_fragment_under_it() {
    // ⚠⚠ **Carol holds no root, so she could not seal one anyway — that is not the interesting
    // case.** The rule is checked against the *historical* branch rather than the tip, so what it
    // actually decides is the case of somebody who holds the old root and is not named by the old
    // epoch: a device minted afterwards, or one that has been revoked since.
    let Quoting {
        alice,
        parent,
        bobs_key,
        ..
    } = scene();

    // Alice's second-epoch device is her own and holds the first epoch's root; it is simply not the
    // key the first epoch's snapshot named, because `bobs_key` belongs to Bob.
    assert_eq!(
        alice
            .seal_quote(&chan(), &bobs_key, &parent, b"in his name")
            .err(),
        Some(EngineError::Invalid(
            "that epoch's member set does not name that identity on that device key"
        ))
    );

    // ⓘ And a key id this device never minted is refused for a different reason, before any of it.
    assert!(alice
        .seal_quote(&chan(), "not-a-key-of-mine", &parent, b"nobody's")
        .is_err());
}
