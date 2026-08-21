//! Moving a Space's founding authority to another key, without leaving the old one authorised.
//!
//! ## ⚡⚡ Why this record exists at all
//!
//! [`crate::space`] roots a Space's authority in the key that signed its genesis, and puts that key in
//! [`crate::space::space_authority`] **unconditionally** — so that a manager the founder added can
//! never publish a policy that takes the Space away from the person who made it. That rule is right,
//! and it named its own residual in as many words: *a founder cannot resign, and a compromised
//! founding key cannot be rotated out.*
//!
//! ⛔⛔ **A third case turned up that was not on that list: the founder moves their identity.** An
//! account can hand its identity to a successor key ([`crate::identity`]), and channels follow it
//! because channel authority is addressed by DID. A Space's is addressed by *key* — so the account
//! arrives on the new machine still owning its channels and unable to touch a single Space it
//! founded, from any device, for ever. The two halves of the same act had two different answers, and
//! only one of them was written down.
//!
//! ## ⚡⚡ What a transition is, and the one thing it deliberately is not
//!
//! It is a **narrow, signed statement by the founder authority in force** that from here on a named
//! successor key holds it instead. It is not a policy, it names no managers, and no manager can sign
//! one:
//!
//! - ⛔ **Managers cannot cause a succession.** [`verify_space_founder_transition`] compares the
//!   signer against the founder key *alone*, never against
//!   [`crate::space::space_authority`]. A manager who could sign one would be able to hand the Space
//!   to themselves, which is the exact attack the unconditional genesis key exists to prevent — and
//!   restoring it through a side door would be worse than never closing it.
//! - ⛔ **The successor is not added as a manager.** Naming the new key in a policy would be the easy
//!   version of this, and it leaves *both* keys authorised for ever — the precise opposite of what a
//!   transfer after a compromise is for. Here the retired key stops being authority the moment the
//!   transition is held.
//!
//! ## ⚡⚡ How a retired key keeps its past without keeping its future
//!
//! Nothing here is decided by a clock, because a signed timestamp is a claim by the signer.
//! Everything is decided by a **position** the network can check, and both positions already existed:
//!
//! - [`SpaceFounderTransition::from_profile_seq`] — the first display revision the retired key may no
//!   longer sign. A profile below it is still admissible under the old key, so a Space does not lose
//!   its name at the instant its founder moves; one at or above it needs the successor.
//! - [`SpaceFounderTransition::at_policy`] — the authority chain's head at the moment of transition,
//!   named by [`crate::space::space_policy_id`]. Because a policy id covers the parent it names, and
//!   that parent's id covers *its* parent, naming one link **pins the entire chain beneath it**.
//!
//! ⛔⛔ **The pin is not decoration, and without it the whole record would be theatre.** A policy head
//! is a walk that takes the lowest id at each step, so anybody ever authorised at a node can publish a
//! rival successor to that node at any later date. A retired founder key was authority at every node
//! below the transition — so it could fork the chain there, name itself a manager on the new branch,
//! and be back inside [`crate::space::space_authority`] with every rule satisfied. Pinning the prefix
//! makes those nodes unreachable to a rival: the walk is *required* to pass through the link the
//! transition names.
//!
//! ⚠ **The honest residual, stated rather than hidden: a pinned link that is not held makes the head
//! unknown.** [`crate::space::space_policy_head`] answers `None` rather than falling back to a
//! shorter chain, because a shorter chain is exactly the forgery the pin exists to refuse — and
//! *unavailable* has to stay a different sentence from *there is no policy*.
//!
//! ## ⚡⚡ Two successors are settled, never refused
//!
//! A founder who signs two transitions — two machines, one intention, or one of them lost — has
//! forked their own succession, and both are legitimately signed. ⇒ the chain is walked exactly the
//! way the policy chain is: from the root, taking the admissible successor with the **lowest**
//! [`space_founder_transition_id`] at each step. Every reader in the network lands on the same key,
//! whatever order the records arrived in, and a rebuilt index agrees with a live one.
//!
//! ⓘ Which means the loser of a fork is not punished and not remembered. It is simply not on the
//! chain, and the founder may sign another transition on top of the winner.

use crate::framing::transcript;
use crate::info::{space_founder_domain, space_founder_id_domain};
use crate::space::{Result, SpaceRefusal};
use wisy_crypto::encoding::base32_crockford;
use wisy_crypto::hash::sha256;
use wisy_crypto::sign::{verify, Ed25519KeyPair};

/// Founder-transition record schema version.
pub const SPACE_FOUNDER_VERSION: u16 = 1;

/// One step of a Space's founding authority from one key to the next.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpaceFounderTransition {
    /// Schema version.
    pub version: u16,
    /// Which Space this is about.
    pub space_id: String,
    /// The [`space_founder_transition_id`] of the transition this one succeeds, or `None` for the
    /// first. The chain, for the same reason the policy record carries one rather than a `seq`.
    pub prev: Option<String>,
    /// The authority chain's head when this was signed, or `None` if the Space had no policy yet.
    ///
    /// ⛔⛔ **A waypoint the head walk must pass through**, which is what stops the retired key from
    /// forking the chain below this point. See the module note.
    pub at_policy: Option<String>,
    /// The first display revision the retired key may no longer sign.
    ///
    /// ⚡ Set by the signer to one past the highest `seq` they know of, so nothing already published
    /// stops being admissible and nothing new can be signed by the key being retired.
    ///
    /// ⚠ Never decreases along the chain — a later transition that reached backwards would hand the
    /// newest key authority over revisions its predecessors had already settled.
    pub from_profile_seq: u64,
    /// When the signer says they signed it (ISO-8601, opaque here).
    ///
    /// ⚠ Display only, exactly like every other timestamp in this crate. No rule reads it; a
    /// signed clock is a claim by the signer, and both positions above are checkable instead.
    pub rotated_at: String,
    /// The successor's DID, as claimed. ⚠ Display only — authority here is a key.
    pub next_did: String,
    /// The key that becomes the founder authority.
    pub next_signing_public: [u8; 32],
    /// Who signed it, as claimed. Display only.
    pub signer_did: String,
    /// The key that signed. **Must be the founder authority in force**, and nothing else.
    pub signer_signing_public: [u8; 32],
    /// The signature over [`space_founder_transcript`].
    pub signature: [u8; 64],
}

/// The canonical bytes a founder transition's signature covers.
pub fn space_founder_transcript(t: &SpaceFounderTransition) -> Vec<u8> {
    transcript(space_founder_domain())
        .u64(t.version as u64)
        .text(&t.space_id)
        .opt_text(t.prev.as_deref())
        .opt_text(t.at_policy.as_deref())
        .u64(t.from_profile_seq)
        .text(&t.rotated_at)
        .text(&t.next_did)
        .field(&t.next_signing_public)
        .text(&t.signer_did)
        .field(&t.signer_signing_public)
        .into_bytes()
}

/// Sign a founder transition. The signer's own key goes into the transcript, so the record cannot be
/// re-attributed by editing the field beside the signature.
pub fn sign_space_founder_transition(
    signing: &Ed25519KeyPair,
    t: &SpaceFounderTransition,
) -> [u8; 64] {
    let mut with_key = t.clone();
    with_key.signer_signing_public = signing.public_bytes();
    signing.sign(&space_founder_transcript(&with_key))
}

/// A transition's own name — what its successor names as [`SpaceFounderTransition::prev`], and the
/// rkey it is published at.
///
/// ⓘ Crockford Base32, like [`crate::space::space_id`] and [`crate::space::space_policy_id`]: it is an
/// address as well as a value, and one value gets one encoding.
pub fn space_founder_transition_id(t: &SpaceFounderTransition) -> String {
    base32_crockford(&sha256(
        &transcript(space_founder_id_domain())
            .field(&space_founder_transcript(t))
            .field(&t.signature)
            .into_bytes(),
    ))
}

/// Whether a record is a well-formed transition signed by the key it itself carries — with no Space,
/// no genesis and no parent consulted, and returning the Space it names.
///
/// ⚡ The same separation the policy chain has, for the same reason: a successor routinely reaches a
/// reader before the transition it names, and a reader that refuses what it cannot yet place loses it
/// for good. Holding is not honouring — [`space_founder_chain`] decides what is on the chain, every
/// time it is asked.
pub fn verify_space_founder_transition_record(t: &SpaceFounderTransition) -> Result<String> {
    if t.version != SPACE_FOUNDER_VERSION {
        return Err(SpaceRefusal::UnsupportedVersion { claimed: t.version });
    }
    // ⚠ Refused before the signature, because a key handing authority to itself is a well-formed
    // signature over a statement that says nothing — and admitting it would put a no-op link on the
    // chain that a rival could then be measured against.
    if t.next_signing_public == t.signer_signing_public {
        return Err(SpaceRefusal::SucceedsItself);
    }
    verify(
        &t.signer_signing_public,
        &space_founder_transcript(t),
        &t.signature,
    )
    .map_err(|_| SpaceRefusal::NotSignedByItsOwnKey)?;
    Ok(t.space_id.clone())
}

/// Verify a transition as the successor of the parent it names, signed by the founder in force.
///
/// ⛔⛔ **`founder_in_force` is the founder key alone and never an authority set.** Passing
/// [`crate::space::space_authority`] here would let any manager hand the Space to themselves.
pub fn verify_space_founder_transition(
    t: &SpaceFounderTransition,
    space_id: &str,
    founder_in_force: &[u8; 32],
    parent: Option<&SpaceFounderTransition>,
) -> Result<()> {
    let claimed = verify_space_founder_transition_record(t)?;
    if claimed != space_id {
        return Err(SpaceRefusal::WrongSpace {
            claimed,
            expected: space_id.to_string(),
        });
    }

    let expected = parent.map(space_founder_transition_id);
    if t.prev != expected {
        return Err(SpaceRefusal::SuccessionDidNotFollow {
            claimed: t.prev.clone(),
            expected,
        });
    }
    if &t.signer_signing_public != founder_in_force {
        return Err(SpaceRefusal::NotTheFounder);
    }
    let floor = parent.map(|p| p.from_profile_seq).unwrap_or(0);
    if t.from_profile_seq < floor {
        return Err(SpaceRefusal::SuccessionWentBackwards {
            claimed: t.from_profile_seq,
            at_least: floor,
        });
    }
    Ok(())
}

/// The succession in force, computed from every transition held for the Space.
///
/// ⚡⚡ **A walk over the set, never a memory of arrival order** — the same shape as
/// [`crate::space::space_policy_head`], and the same reason. Start at the root, and at each step take
/// the admissible successor with the lowest [`space_founder_transition_id`]. Returned oldest first,
/// so a caller can apply the positions in order.
pub fn space_founder_chain<'a>(
    space_id: &str,
    genesis_key: &[u8; 32],
    held: &'a [SpaceFounderTransition],
) -> Vec<&'a SpaceFounderTransition> {
    let mut chain: Vec<&'a SpaceFounderTransition> = Vec::new();
    let mut founder = *genesis_key;
    // Bounded by the records held, and each step consumes at least one. A cycle is impossible anyway:
    // a transition's id covers the parent it names.
    for _ in 0..held.len() {
        let next = held
            .iter()
            .filter(|c| {
                verify_space_founder_transition(c, space_id, &founder, chain.last().copied())
                    .is_ok()
            })
            .min_by_key(|c| space_founder_transition_id(c));
        match next {
            Some(step) => {
                founder = step.next_signing_public;
                chain.push(step);
            }
            None => break,
        }
    }
    chain
}

/// The founder authority in force: the genesis key until a settled transition moves it.
pub fn space_founder_key(genesis_key: &[u8; 32], chain: &[&SpaceFounderTransition]) -> [u8; 32] {
    chain
        .last()
        .map(|t| t.next_signing_public)
        .unwrap_or(*genesis_key)
}

/// The founder key entitled to sign a display revision at `seq`.
///
/// ⚡ This is the whole of *"historical signatures still verify, future ones do not"*. A revision below
/// a transition's [`SpaceFounderTransition::from_profile_seq`] is measured against the key that held
/// authority then; one at or above it is measured against the successor.
pub fn space_founder_key_at_profile_seq(
    genesis_key: &[u8; 32],
    chain: &[&SpaceFounderTransition],
    seq: u64,
) -> [u8; 32] {
    let mut key = *genesis_key;
    for t in chain {
        if t.from_profile_seq <= seq {
            key = t.next_signing_public;
        }
    }
    key
}

/// Every key that has held this Space's founding authority, genesis first, current last.
///
/// ⚠ **For reading a history, never for deciding a write.** A key in here that is not
/// [`space_founder_key`] is retired: it signed things that still stand, and it may sign nothing more.
pub fn space_founder_line(
    genesis_key: &[u8; 32],
    chain: &[&SpaceFounderTransition],
) -> Vec<[u8; 32]> {
    let mut keys = vec![*genesis_key];
    for t in chain {
        if !keys.contains(&t.next_signing_public) {
            keys.push(t.next_signing_public);
        }
    }
    keys
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::space::{
        sign_space_genesis, space_authority, verify_space_genesis, SpaceGenesis,
        SPACE_GENESIS_VERSION, SPACE_NONCE_LEN,
    };

    fn key(byte: u8) -> Ed25519KeyPair {
        Ed25519KeyPair::from_seed(&[byte; 32])
    }

    fn genesis_by(k: &Ed25519KeyPair) -> SpaceGenesis {
        let nonce = [7u8; SPACE_NONCE_LEN];
        let did = "did:plc:founder";
        SpaceGenesis {
            version: SPACE_GENESIS_VERSION,
            founder_did: did.to_string(),
            created_at: "2026-08-13T00:00:00.000Z".to_string(),
            nonce,
            founder_signing_public: k.public_bytes(),
            signature: sign_space_genesis(
                k,
                SPACE_GENESIS_VERSION,
                did,
                "2026-08-13T00:00:00.000Z",
                &nonce,
            ),
        }
    }

    fn transition(
        signer: &Ed25519KeyPair,
        next: &Ed25519KeyPair,
        space_id: &str,
        parent: Option<&SpaceFounderTransition>,
        from_profile_seq: u64,
        rotated_at: &str,
    ) -> SpaceFounderTransition {
        let mut t = SpaceFounderTransition {
            version: SPACE_FOUNDER_VERSION,
            space_id: space_id.to_string(),
            prev: parent.map(space_founder_transition_id),
            at_policy: None,
            from_profile_seq,
            rotated_at: rotated_at.to_string(),
            next_did: "did:plc:founder".to_string(),
            next_signing_public: next.public_bytes(),
            signer_did: "did:plc:founder".to_string(),
            signer_signing_public: signer.public_bytes(),
            signature: [0u8; 64],
        };
        t.signature = sign_space_founder_transition(signer, &t);
        t
    }

    #[test]
    fn the_founder_hands_authority_on_and_stops_holding_it() {
        let founder = key(1);
        let successor = key(2);
        let g = genesis_by(&founder);
        let id = verify_space_genesis(&g).unwrap();

        let t = transition(
            &founder,
            &successor,
            &id,
            None,
            5,
            "2026-08-21T00:00:00.000Z",
        );
        let held = [t.clone()];
        let chain = space_founder_chain(&id, &g.founder_signing_public, &held);
        assert_eq!(chain.len(), 1);

        let now = space_founder_key(&g.founder_signing_public, &chain);
        assert_eq!(now, successor.public_bytes());
        // ⛔⛔ The whole point: the retired key is not in the authority any more, where before this
        // record existed it was in there unconditionally and for ever.
        let authority = space_authority(&now, None);
        assert!(!authority.contains(&g.founder_signing_public));
        assert!(authority.contains(&successor.public_bytes()));
    }

    #[test]
    fn a_manager_cannot_hand_the_space_to_themselves() {
        // ⛔⛔ The attack the unconditional genesis key existed to stop, arriving through the new door.
        // The signer is compared against the founder key alone, so a manager's signature is not
        // *weakly* authorised here — it is not authorised at all.
        let founder = key(1);
        let manager = key(2);
        let g = genesis_by(&founder);
        let id = verify_space_genesis(&g).unwrap();

        let grab = transition(&manager, &manager, &id, None, 1, "2026-08-21T00:00:00.000Z");
        // Signed by the manager, naming a different successor, so it is well-formed…
        assert_eq!(
            verify_space_founder_transition_record(&grab),
            Err(SpaceRefusal::SucceedsItself)
        );

        let stranger = key(3);
        let grab = transition(
            &manager,
            &stranger,
            &id,
            None,
            1,
            "2026-08-21T00:00:00.000Z",
        );
        assert_eq!(
            verify_space_founder_transition_record(&grab),
            Ok(id.clone())
        );
        // …and still not on the chain.
        assert_eq!(
            verify_space_founder_transition(&grab, &id, &g.founder_signing_public, None),
            Err(SpaceRefusal::NotTheFounder)
        );
        assert!(space_founder_chain(&id, &g.founder_signing_public, &[grab]).is_empty());
    }

    #[test]
    fn a_retired_key_cannot_sign_the_next_transition() {
        let founder = key(1);
        let successor = key(2);
        let stranger = key(3);
        let g = genesis_by(&founder);
        let id = verify_space_genesis(&g).unwrap();

        let first = transition(
            &founder,
            &successor,
            &id,
            None,
            5,
            "2026-08-21T00:00:00.000Z",
        );
        // The old key tries to hand the Space on again, from where it used to stand.
        let again = transition(
            &founder,
            &stranger,
            &id,
            Some(&first),
            6,
            "2026-08-21T01:00:00.000Z",
        );
        let held = [first.clone(), again.clone()];
        let chain = space_founder_chain(&id, &g.founder_signing_public, &held);
        assert_eq!(chain, vec![&first]);
        assert_eq!(
            space_founder_key(&g.founder_signing_public, &chain),
            successor.public_bytes()
        );
    }

    #[test]
    fn a_history_is_still_readable_under_the_key_that_signed_it() {
        // ⚡⚡ The other half of the rule. A revision below the pin is measured against the old key, so
        // moving an identity does not take the Space's name off it until somebody writes a new one.
        let founder = key(1);
        let successor = key(2);
        let g = genesis_by(&founder);
        let id = verify_space_genesis(&g).unwrap();

        let t = transition(
            &founder,
            &successor,
            &id,
            None,
            5,
            "2026-08-21T00:00:00.000Z",
        );
        let held = [t];
        let chain = space_founder_chain(&id, &g.founder_signing_public, &held);

        for seq in 0..5 {
            assert_eq!(
                space_founder_key_at_profile_seq(&g.founder_signing_public, &chain, seq),
                g.founder_signing_public,
                "revision {seq} was signed while the founder still held the Space",
            );
        }
        for seq in 5..8 {
            assert_eq!(
                space_founder_key_at_profile_seq(&g.founder_signing_public, &chain, seq),
                successor.public_bytes(),
                "revision {seq} is past the pin and belongs to the successor",
            );
        }
        assert_eq!(
            space_founder_line(&g.founder_signing_public, &chain),
            vec![g.founder_signing_public, successor.public_bytes()]
        );
    }

    #[test]
    fn a_pin_that_reached_backwards_is_refused() {
        let founder = key(1);
        let second = key(2);
        let third = key(3);
        let g = genesis_by(&founder);
        let id = verify_space_genesis(&g).unwrap();

        let first = transition(&founder, &second, &id, None, 9, "2026-08-21T00:00:00.000Z");
        let backwards = transition(
            &second,
            &third,
            &id,
            Some(&first),
            4,
            "2026-08-21T01:00:00.000Z",
        );
        assert_eq!(
            verify_space_founder_transition(&backwards, &id, &second.public_bytes(), Some(&first)),
            Err(SpaceRefusal::SuccessionWentBackwards {
                claimed: 4,
                at_least: 9
            })
        );
    }

    #[test]
    fn two_successors_land_on_one_key_whichever_order_they_are_read_in() {
        // ⚡⚡ A founder signing twice — two machines, or one of them lost — has forked their own
        // succession, and both signatures are real. Settlement is arithmetic, not arrival order.
        let founder = key(1);
        let g = genesis_by(&founder);
        let id = verify_space_genesis(&g).unwrap();

        let phone = transition(&founder, &key(2), &id, None, 5, "2026-08-21T00:00:00.000Z");
        let laptop = transition(&founder, &key(3), &id, None, 5, "2026-08-21T00:00:01.000Z");
        let winner = if space_founder_transition_id(&phone) < space_founder_transition_id(&laptop) {
            &phone
        } else {
            &laptop
        };

        let forwards = [phone.clone(), laptop.clone()];
        let backwards = [laptop.clone(), phone.clone()];
        assert_eq!(
            space_founder_chain(&id, &g.founder_signing_public, &forwards),
            vec![winner]
        );
        assert_eq!(
            space_founder_chain(&id, &g.founder_signing_public, &backwards),
            vec![winner]
        );
    }

    #[test]
    fn a_transition_for_another_space_is_not_spliced_onto_this_one() {
        let founder = key(1);
        let g = genesis_by(&founder);
        let id = verify_space_genesis(&g).unwrap();

        let elsewhere = transition(
            &founder,
            &key(2),
            "OTHERSPACE",
            None,
            5,
            "2026-08-21T00:00:00.000Z",
        );
        assert!(matches!(
            verify_space_founder_transition(&elsewhere, &id, &g.founder_signing_public, None),
            Err(SpaceRefusal::WrongSpace { .. })
        ));
    }

    #[test]
    fn a_tampered_transition_is_refused_by_its_own_signature() {
        let founder = key(1);
        let g = genesis_by(&founder);
        let id = verify_space_genesis(&g).unwrap();

        let mut edited = transition(&founder, &key(2), &id, None, 5, "2026-08-21T00:00:00.000Z");
        edited.next_signing_public = key(9).public_bytes();
        assert_eq!(
            verify_space_founder_transition_record(&edited),
            Err(SpaceRefusal::NotSignedByItsOwnKey)
        );

        let mut moved = transition(&founder, &key(2), &id, None, 5, "2026-08-21T00:00:00.000Z");
        moved.from_profile_seq = 1;
        assert_eq!(
            verify_space_founder_transition_record(&moved),
            Err(SpaceRefusal::NotSignedByItsOwnKey)
        );
    }

    #[test]
    fn an_unsupported_version_is_refused_by_number() {
        let founder = key(1);
        let g = genesis_by(&founder);
        let id = verify_space_genesis(&g).unwrap();
        let mut t = transition(&founder, &key(2), &id, None, 5, "2026-08-21T00:00:00.000Z");
        t.version = 9;
        assert_eq!(
            verify_space_founder_transition_record(&t),
            Err(SpaceRefusal::UnsupportedVersion { claimed: 9 })
        );
    }
}
