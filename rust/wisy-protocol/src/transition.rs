//! The epoch **acceptance rule**: what makes one epoch the chain's next height, and who it may name.
//!
//! A signature proves that whoever holds a key produced these bytes. It says nothing about whether
//! they were allowed to — an ECDH wrap is addressed to a *published* public key, so a stranger can
//! build a perfectly well-formed epoch for a channel they have never been in. What refuses it is the
//! chain: an epoch's author must appear in the member set of the epoch before it.
//!
//! That rule lived in one predicate per client, which is four implementations of one sentence and
//! exactly the divergence this protocol exists to prevent. It lives here now, and the clients call it.
//!
//! **Three things are checked and a fourth is deliberately not.**
//!
//! - **Height.** The next epoch follows the previous one by number *and* names it, in the same
//!   channel. A record claiming a predecessor it does not follow is not a link in this chain. ⚠ An
//!   epoch id is the channel and the number, so this is a consistency check and **not** a fork
//!   discriminator: two rival bundles at one height name the same predecessor and both pass. Choosing
//!   between them is the caller's, on the rule in `docs/DESIGN_REVIEW.md`.
//! - **Entitlement.** The minter is named by the previous signed member set. ⚠ Whether the signing
//!   key belongs to that DID is the identity record's job and out of band by design.
//! - **Roles.** A continuing member keeps the role the previous set gave them, and a newcomer arrives
//!   as an ordinary member. Without this a member can promote themselves in the act of minting, and
//!   nothing anywhere would refuse it — the writing side carries roles forward correctly today, but
//!   that is the minter being polite rather than a rule a reader enforces.
//! - **Not removals.** A departure comes off the set (D16) and a verifier cannot tell a confirmed
//!   departure from a member whose server was down for one second. Refusing removals would break
//!   every real leave; asserting they are legitimate would be a claim nothing here can support. ⇒
//!   they are **reported in the delta** and judged by the caller, which is the only party that can
//!   have read the leaver's own repository.
//!
//! Separately, [`verify_recipients`] answers the question no layer was asking: **does an epoch's wrap
//! list match the members it names?** The signature covers two *digests*, so a bundle can wrap a key
//! for somebody its own signed member set never mentions and still verify perfectly. Every roster in
//! the system is drawn from the member set, so without this the list on the screen is not the list
//! that can read.

use crate::member_set::{MemberSetEntry, Role};
use std::collections::BTreeMap;

/// The parts of a signed epoch bundle the acceptance rule reads. Everything here is already covered
/// by the bundle signature, so a caller must verify the bundle before asking these questions of it.
pub struct EpochView<'a> {
    /// Channel identifier.
    pub channel_id: &'a str,
    /// This epoch's identifier.
    pub epoch_id: &'a str,
    /// Monotonic epoch number.
    pub epoch_number: u64,
    /// The identifier of the epoch this one claims to follow, or `None` for the genesis epoch.
    pub previous_epoch_id: Option<&'a str>,
    /// DID of whoever minted it.
    pub created_by: &'a str,
    /// The signed instant it was minted at (milliseconds since the Unix epoch).
    ///
    /// ⚠⚠ **This is the instant a device-liveness verdict is relative to** (D43), which is what turns
    /// it from a display field into a checked one: a minter who can choose it can make a recipient
    /// `pending` or `expired` and leave them out while looking honest. The chain check below bounds it
    /// downwards; bounding it upwards is the reader's, who is the only party here with a clock.
    pub created_at: u64,
    /// The signed member-set snapshot.
    pub member_set: &'a [MemberSetEntry],
}

/// What one accepted transition changed, oldest set to newest.
///
/// ⚡ Returned rather than a bare `Ok(())` because *who arrived and who left at this height* is
/// precisely what a caller does next with it — a roster, a join card, a decision about whether a
/// removal was confirmed at source. Computing it a second time in the caller is how two answers to
/// one question start to disagree.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TransitionDelta {
    /// DIDs the new epoch names that the previous one did not, sorted.
    pub added: Vec<String>,
    /// DIDs the previous epoch named that the new one does not, sorted.
    ///
    /// ⚠ **Reported, never validated.** See the module docs: this layer cannot tell a departure from
    /// an outage, and pretending otherwise in either direction is worse than saying so.
    pub removed: Vec<String>,
}

/// Why an epoch is not the chain's next height, or why its recipients do not match its member set.
///
/// Every variant names the specific thing that failed, because "refused" with no reason is how a
/// client ends up showing somebody `NO KEY` for a week with nothing to act on.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Refusal {
    /// The two epochs are not about the same channel.
    NotThisChannel,
    /// The epoch number is not one above the predecessor's.
    NotTheNextNumber {
        /// The number this epoch would have to carry to follow the predecessor.
        expected: u64,
        /// The number it carries.
        claimed: u64,
    },
    /// It does not name the predecessor it is being checked against (or names none at all).
    DoesNotFollowThePredecessor,
    /// The minter is not named by the previous epoch's signed member set.
    MinterNotNamed,
    /// The genesis epoch was not minted by the channel's creator.
    GenesisNotByTheCreator,
    /// The genesis epoch does not name its own creator as a member.
    CreatorNotInGenesis,
    /// The epoch claims to have been minted before the one it follows.
    MintedBeforeItsPredecessor {
        /// The predecessor's signed instant.
        predecessor: u64,
        /// The instant this epoch claims.
        claimed: u64,
    },
    /// A DID appears more than once in a member set.
    DuplicateMember(String),
    /// A continuing member's role changed across the transition.
    RoleChanged(String),
    /// A member the previous epoch did not name arrived as an operator.
    NewcomerIsOperator(String),
    /// A key is wrapped for a DID this epoch's own member set does not name.
    RecipientNotNamed(String),
    /// A member this epoch names has no key wrapped for them.
    MemberNotWrappedFor(String),
    /// The same DID is wrapped for twice.
    DuplicateRecipient(String),
}

impl core::fmt::Display for Refusal {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Refusal::NotThisChannel => write!(f, "it belongs to a different channel"),
            Refusal::NotTheNextNumber { expected, claimed } => {
                write!(f, "it is epoch {claimed}, not {expected}")
            }
            Refusal::DoesNotFollowThePredecessor => {
                write!(f, "it does not name the epoch it is being checked against")
            }
            Refusal::MinterNotNamed => {
                write!(
                    f,
                    "it was minted by somebody the previous epoch did not name"
                )
            }
            Refusal::GenesisNotByTheCreator => {
                write!(f, "the first epoch was not minted by the channel's creator")
            }
            Refusal::CreatorNotInGenesis => {
                write!(f, "the first epoch does not name its own creator")
            }
            Refusal::MintedBeforeItsPredecessor {
                predecessor,
                claimed,
            } => write!(
                f,
                "it is dated {claimed}, before the epoch it follows at {predecessor}"
            ),
            Refusal::DuplicateMember(did) => write!(f, "{did} is named twice in one member set"),
            Refusal::RoleChanged(did) => write!(f, "{did}'s role changed in a mint"),
            Refusal::NewcomerIsOperator(did) => write!(f, "{did} arrived as an operator"),
            Refusal::RecipientNotNamed(did) => {
                write!(
                    f,
                    "a key is wrapped for {did}, whom the member set does not name"
                )
            }
            Refusal::MemberNotWrappedFor(did) => write!(f, "{did} is named but has no wrapped key"),
            Refusal::DuplicateRecipient(did) => write!(f, "{did} is wrapped for more than once"),
        }
    }
}

/// Whether `next` is the chain's height after `previous`, and what it changed.
///
/// Both bundles must already have passed signature and digest verification — this reads the member
/// sets, and a member set nobody checked is a list its epoch's author chose.
pub fn verify_epoch_transition(
    previous: &EpochView,
    next: &EpochView,
) -> Result<TransitionDelta, Refusal> {
    if previous.channel_id != next.channel_id {
        return Err(Refusal::NotThisChannel);
    }
    let expected = previous.epoch_number.saturating_add(1);
    if next.epoch_number != expected {
        return Err(Refusal::NotTheNextNumber {
            expected,
            claimed: next.epoch_number,
        });
    }
    // ⚠⚠ **This does not pick a side in a fork, and an earlier comment here claimed it did.** An
    // epoch identifier is derived from the channel and the height and nothing else, so two competing
    // bundles at one height carry the *same* id and name the same predecessor. What this catches is a
    // record that contradicts itself — no predecessor named, or one belonging to another channel or
    // another height. Binding a successor to the particular bundle it was built on needs a signed
    // hash of that bundle, which no record carries; it is D31's, and a protocol version with it.
    if next.previous_epoch_id != Some(previous.epoch_id) {
        return Err(Refusal::DoesNotFollowThePredecessor);
    }

    // ⚠⚠ Time only moves one way along a chain. Under D43 the signed instant decides which device keys
    // were live, so backdating an epoch is how a minter excludes a recipient whose key had not begun
    // yet — and calls the exclusion honest. ⓘ Equal instants pass: two epochs minted inside one
    // millisecond is a clock's resolution, not a claim.
    if next.created_at < previous.created_at {
        return Err(Refusal::MintedBeforeItsPredecessor {
            predecessor: previous.created_at,
            claimed: next.created_at,
        });
    }

    let before = indexed(previous.member_set)?;
    let after = indexed(next.member_set)?;

    if !before.contains_key(next.created_by) {
        return Err(Refusal::MinterNotNamed);
    }

    let mut added = Vec::new();
    for (did, role) in &after {
        match before.get(did.as_str()) {
            // ⚡ Carried forward, not recomputed. Operator status was decided when the channel began
            // and is part of what a previous author signed; letting each successive minter restate it
            // is the same thing as letting them grant it.
            Some(was) if was != role => return Err(Refusal::RoleChanged(did.clone())),
            Some(_) => {}
            None if *role == Role::Operator => {
                return Err(Refusal::NewcomerIsOperator(did.clone()))
            }
            None => added.push(did.clone()),
        }
    }

    let removed: Vec<String> = before
        .keys()
        .filter(|did| !after.contains_key(*did))
        .cloned()
        .collect();

    // `BTreeMap` iterates in key order, so both lists are already DID-sorted and two clients that
    // agree on the sets agree on the delta byte for byte.
    Ok(TransitionDelta { added, removed })
}

/// Whether a channel's first epoch is one this chain may start from.
///
/// A channel's identifier is the rkey of a record in its creator's own repository, so *who the
/// creator is* is anchored in something no index can move. That is the whole of the genesis rule,
/// plus the one thing it implies and nothing checked: a creator who does not name themselves has
/// minted a channel they cannot mint the next epoch of.
///
/// ⓘ **Not checked: that the genesis epoch names no predecessor.** It would be the tighter rule and
/// it is deliberately absent — a client whose sweep cannot reach epoch 1 walks the chain from the
/// lowest epoch it *found*, and refusing that turns one unreachable repository into a channel
/// nobody can open. The gap is bounded: the record is still the creator's own.
pub fn verify_epoch_genesis(first: &EpochView, creator_did: &str) -> Result<(), Refusal> {
    if first.created_by != creator_did {
        return Err(Refusal::GenesisNotByTheCreator);
    }
    let members = indexed(first.member_set)?;
    if !members.contains_key(creator_did) {
        return Err(Refusal::CreatorNotInGenesis);
    }
    Ok(())
}

/// Whether an epoch's wrap list is exactly the members it names — every one of them once, and nobody
/// else at all.
///
/// ⚡⚡ **The signature does not answer this and cannot.** It covers the member-set hash and the
/// wrapped-keys digest, so a bundle wrapping a key for a stranger hashes and verifies perfectly well;
/// what makes it wrong is that the two lists disagree, and until now nothing compared them. A
/// passenger admitted this way reads everything sealed under the epoch while appearing in no roster,
/// because every roster in the system is drawn from the member set.
///
/// ⚠ **`recipients` is the wrap list only.** An admission gate rides beside the bundle in its own
/// field and is not a recipient here — a gate wrap addressed to a channel's pseudo-member would
/// otherwise look exactly like the passenger this refuses.
pub fn verify_recipients(recipients: &[&str], members: &[MemberSetEntry]) -> Result<(), Refusal> {
    let named = indexed(members)?;
    let mut seen: BTreeMap<&str, ()> = BTreeMap::new();

    for did in recipients {
        if !named.contains_key(*did) {
            return Err(Refusal::RecipientNotNamed((*did).to_string()));
        }
        if seen.insert(*did, ()).is_some() {
            return Err(Refusal::DuplicateRecipient((*did).to_string()));
        }
    }
    for did in named.keys() {
        if !seen.contains_key(did.as_str()) {
            return Err(Refusal::MemberNotWrappedFor(did.clone()));
        }
    }
    Ok(())
}

/// A member set as a DID → role map, refusing a set that names anybody twice.
///
/// A duplicate is refused rather than collapsed: two entries for one DID carrying two roles is a set
/// with two answers, and picking one of them here would make the answer depend on iteration order.
fn indexed(entries: &[MemberSetEntry]) -> Result<BTreeMap<String, Role>, Refusal> {
    let mut map = BTreeMap::new();
    for entry in entries {
        if map.insert(entry.did.clone(), entry.role).is_some() {
            return Err(Refusal::DuplicateMember(entry.did.clone()));
        }
    }
    Ok(map)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(did: &str, role: Role) -> MemberSetEntry {
        MemberSetEntry {
            did: did.to_string(),
            ecdh_fp: format!("{did}-ecdh"),
            mlkem_fp: String::new(),
            role,
        }
    }

    fn view<'a>(
        number: u64,
        previous: Option<&'a str>,
        created_by: &'a str,
        members: &'a [MemberSetEntry],
    ) -> EpochView<'a> {
        EpochView {
            channel_id: "chan",
            epoch_id: match number {
                1 => "chan_epoch_1",
                2 => "chan_epoch_2",
                3 => "chan_epoch_3",
                _ => "chan_epoch_n",
            },
            epoch_number: number,
            previous_epoch_id: previous,
            created_by,
            // Every epoch a millisecond after the one before it, so a test that cares about time says
            // so by overriding this and no other test has to think about it.
            created_at: 1_721_800_000_000 + number,
            member_set: members,
        }
    }

    #[test]
    fn an_epoch_dated_before_the_one_it_follows_is_refused() {
        let members = [entry("did:plc:aaa", Role::Operator)];
        let previous = view(1, None, "did:plc:aaa", &members);
        let mut next = view(2, Some("chan_epoch_1"), "did:plc:aaa", &members);
        // The positive control is the same pair untouched, which every other test here relies on.
        assert!(verify_epoch_transition(&previous, &next).is_ok());

        next.created_at = previous.created_at - 1;
        assert_eq!(
            verify_epoch_transition(&previous, &next),
            Err(Refusal::MintedBeforeItsPredecessor {
                predecessor: previous.created_at,
                claimed: previous.created_at - 1,
            })
        );

        // ⓘ Equal is fine: two epochs inside one millisecond is a clock's resolution, not a claim.
        next.created_at = previous.created_at;
        assert!(verify_epoch_transition(&previous, &next).is_ok());
    }

    #[test]
    fn an_ordinary_admission_is_accepted_and_reports_the_newcomer() {
        let before = [
            entry("did:plc:aaa", Role::Operator),
            entry("did:plc:bbb", Role::Member),
        ];
        let after = [
            entry("did:plc:aaa", Role::Operator),
            entry("did:plc:bbb", Role::Member),
            entry("did:plc:ccc", Role::Member),
        ];
        let delta = verify_epoch_transition(
            &view(1, None, "did:plc:aaa", &before),
            &view(2, Some("chan_epoch_1"), "did:plc:bbb", &after),
        )
        .unwrap();
        assert_eq!(delta.added, vec!["did:plc:ccc".to_string()]);
        assert!(delta.removed.is_empty());
    }

    #[test]
    fn a_stranger_may_not_mint() {
        let before = [entry("did:plc:aaa", Role::Member)];
        let after = [
            entry("did:plc:aaa", Role::Member),
            entry("did:plc:zzz", Role::Member),
        ];
        assert_eq!(
            verify_epoch_transition(
                &view(1, None, "did:plc:aaa", &before),
                &view(2, Some("chan_epoch_1"), "did:plc:zzz", &after),
            ),
            Err(Refusal::MinterNotNamed)
        );
    }

    #[test]
    fn a_member_may_not_promote_themselves_in_a_mint() {
        let before = [
            entry("did:plc:aaa", Role::Operator),
            entry("did:plc:bbb", Role::Member),
        ];
        let after = [
            entry("did:plc:aaa", Role::Operator),
            entry("did:plc:bbb", Role::Operator),
        ];
        assert_eq!(
            verify_epoch_transition(
                &view(1, None, "did:plc:aaa", &before),
                &view(2, Some("chan_epoch_1"), "did:plc:bbb", &after),
            ),
            Err(Refusal::RoleChanged("did:plc:bbb".into()))
        );
    }

    #[test]
    fn an_operator_may_not_be_demoted_in_a_mint_either() {
        let before = [
            entry("did:plc:aaa", Role::Operator),
            entry("did:plc:bbb", Role::Member),
        ];
        let after = [
            entry("did:plc:aaa", Role::Member),
            entry("did:plc:bbb", Role::Member),
        ];
        assert_eq!(
            verify_epoch_transition(
                &view(1, None, "did:plc:aaa", &before),
                &view(2, Some("chan_epoch_1"), "did:plc:bbb", &after),
            ),
            Err(Refusal::RoleChanged("did:plc:aaa".into()))
        );
    }

    #[test]
    fn a_newcomer_never_arrives_as_an_operator() {
        let before = [entry("did:plc:aaa", Role::Operator)];
        let after = [
            entry("did:plc:aaa", Role::Operator),
            entry("did:plc:ccc", Role::Operator),
        ];
        assert_eq!(
            verify_epoch_transition(
                &view(1, None, "did:plc:aaa", &before),
                &view(2, Some("chan_epoch_1"), "did:plc:aaa", &after),
            ),
            Err(Refusal::NewcomerIsOperator("did:plc:ccc".into()))
        );
    }

    #[test]
    fn a_departure_is_reported_and_not_refused() {
        let before = [
            entry("did:plc:aaa", Role::Member),
            entry("did:plc:bbb", Role::Member),
        ];
        let after = [entry("did:plc:aaa", Role::Member)];
        let delta = verify_epoch_transition(
            &view(1, None, "did:plc:aaa", &before),
            &view(2, Some("chan_epoch_1"), "did:plc:aaa", &after),
        )
        .unwrap();
        assert_eq!(delta.removed, vec!["did:plc:bbb".to_string()]);
        assert!(delta.added.is_empty());
    }

    #[test]
    fn a_height_must_follow_the_predecessor_by_number_and_by_name() {
        let members = [entry("did:plc:aaa", Role::Member)];
        assert_eq!(
            verify_epoch_transition(
                &view(1, None, "did:plc:aaa", &members),
                &view(3, Some("chan_epoch_1"), "did:plc:aaa", &members),
            ),
            Err(Refusal::NotTheNextNumber {
                expected: 2,
                claimed: 3
            })
        );
        // Right number, wrong predecessor: the fork case a number alone cannot see.
        assert_eq!(
            verify_epoch_transition(
                &view(1, None, "did:plc:aaa", &members),
                &view(2, Some("other_epoch_1"), "did:plc:aaa", &members),
            ),
            Err(Refusal::DoesNotFollowThePredecessor)
        );
    }

    #[test]
    fn another_channels_epoch_is_never_this_chains_next_height() {
        let members = [entry("did:plc:aaa", Role::Member)];
        let mut elsewhere = view(2, Some("chan_epoch_1"), "did:plc:aaa", &members);
        elsewhere.channel_id = "other";
        assert_eq!(
            verify_epoch_transition(&view(1, None, "did:plc:aaa", &members), &elsewhere),
            Err(Refusal::NotThisChannel)
        );
    }

    #[test]
    fn a_member_set_naming_somebody_twice_is_refused() {
        let before = [entry("did:plc:aaa", Role::Member)];
        let after = [
            entry("did:plc:aaa", Role::Member),
            entry("did:plc:aaa", Role::Operator),
        ];
        assert_eq!(
            verify_epoch_transition(
                &view(1, None, "did:plc:aaa", &before),
                &view(2, Some("chan_epoch_1"), "did:plc:aaa", &after),
            ),
            Err(Refusal::DuplicateMember("did:plc:aaa".into()))
        );
    }

    #[test]
    fn genesis_is_the_creators_and_names_them() {
        let members = [entry("did:plc:aaa", Role::Operator)];
        assert!(
            verify_epoch_genesis(&view(1, None, "did:plc:aaa", &members), "did:plc:aaa").is_ok()
        );
        assert_eq!(
            verify_epoch_genesis(&view(1, None, "did:plc:bbb", &members), "did:plc:aaa"),
            Err(Refusal::GenesisNotByTheCreator)
        );
        let without = [entry("did:plc:bbb", Role::Member)];
        assert_eq!(
            verify_epoch_genesis(&view(1, None, "did:plc:aaa", &without), "did:plc:aaa"),
            Err(Refusal::CreatorNotInGenesis)
        );
    }

    #[test]
    fn recipients_are_exactly_the_members() {
        let members = [
            entry("did:plc:aaa", Role::Member),
            entry("did:plc:bbb", Role::Member),
        ];
        assert!(verify_recipients(&["did:plc:bbb", "did:plc:aaa"], &members).is_ok());
    }

    #[test]
    fn a_passenger_the_member_set_does_not_name_is_refused() {
        let members = [entry("did:plc:aaa", Role::Member)];
        assert_eq!(
            verify_recipients(&["did:plc:aaa", "did:plc:zzz"], &members),
            Err(Refusal::RecipientNotNamed("did:plc:zzz".into()))
        );
    }

    #[test]
    fn a_named_member_with_no_wrapped_key_is_refused() {
        let members = [
            entry("did:plc:aaa", Role::Member),
            entry("did:plc:bbb", Role::Member),
        ];
        assert_eq!(
            verify_recipients(&["did:plc:aaa"], &members),
            Err(Refusal::MemberNotWrappedFor("did:plc:bbb".into()))
        );
    }

    #[test]
    fn the_same_recipient_twice_is_refused() {
        let members = [entry("did:plc:aaa", Role::Member)];
        assert_eq!(
            verify_recipients(&["did:plc:aaa", "did:plc:aaa"], &members),
            Err(Refusal::DuplicateRecipient("did:plc:aaa".into()))
        );
    }
}
