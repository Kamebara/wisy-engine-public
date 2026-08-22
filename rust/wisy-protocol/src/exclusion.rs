//! **Durable denial**: the rule that stops a removal healing itself on the next round.
//!
//! [`crate::transition`] answers *is this epoch the chain's next height, and was its minter entitled
//! to mint it*. It deliberately does not answer *should this person be in it* — see
//! [`TransitionDelta::removed`], which is reported and never validated, because this layer cannot
//! tell a confirmed departure from a server that was down for a second.
//!
//! ⛔⛔ **That asymmetry had a hole on the other side.** A removal is expressed by *omitting* somebody
//! from the next member set, and every reader accepts an omission. So taking a member off a roster
//! removed them from exactly one epoch: the arithmetic every client admits by is `waiting = members −
//! head.memberSet`, and a removed member's own membership record still says `active` while they are
//! no longer in the signed set — which makes them **arithmetically indistinguishable from a
//! newcomer**. The next honest mint let them straight back in, and nothing anywhere was wrong.
//!
//! ⇒ D3: the channel's creator names excluded DIDs on the channel record — a record only they can
//! write, in their own repository, so the denial is durable with no new record type and no new
//! signal. This module is the half a **reader** enforces: a candidate epoch that *adds* an excluded
//! DID is refused, so a rogue or out-of-date minter cannot readmit somebody by choosing a different
//! client. The other half — leaving them out when minting — is the writer's, and both now stand on
//! the one set.
//!
//! ⚡⚡ **It is judged against the delta the transition rule computed, never against a set the caller
//! worked out.** Who an epoch adds is `next.memberSet − previous.memberSet`, and a caller that
//! computed it itself would be a second implementation of the one thing this crate exists to compute
//! — and one an attacker only has to find a disagreement with.
//!
//! ## Two things it deliberately is not
//!
//! - **Not a verdict on the head.** An excluded member already inside the current member set does
//!   *not* invalidate that epoch. They arrived when the rules allowed it, or before the exclusion was
//!   written; refusing the head over it would take the whole channel away from everybody to punish
//!   one person. What their presence means is that a rotation is **owed** — see
//!   [`rotation_owed_for`] — and the answer is the next mint, not a refusal.
//! - **Not retroactive.** [`Exclusion::Known::binds_from`] is the epoch number the reader first knew
//!   the exclusion at, and everything below it is history this reader is replaying rather than
//!   deciding about. ⚠⚠ Without that bound a device restoring an account would refuse the very epoch
//!   that admitted the person the creator excluded *later*, break the chain at that height, and lose
//!   the channel — a rule that destroys the archive to enforce a membership decision.
//!
//! ## ⛔⛔ The bound is reader-local, and that is falsified — Q32
//!
//! `binds_from` was reader-local **on purpose**, on the reasoning that dating the exclusion on the
//! record would let a creator name a past height and revoke a chain everybody had accepted. That
//! reasoning still stands against *creator-dated* boundaries. It does not rescue this one.
//!
//! ⇒ **A reader-local bound makes arrival order durable state**, and
//! `wisy_engine::engine::tests::convergence` holds the executable counterexample: two honest readers
//! of the same honest software, the same signed records and the same final rules evidence, ending on
//! **different canonical heads** because one refreshed the creator's record a second before the
//! other. Seven orderings fork — a late refresh, a fresh device replaying, a one-minute outage, a
//! stale replica, a contested height, and an un-exclusion that heals none of it.
//!
//! ⚠ So this module's rule is sound about *what* to refuse and unsettled about *from where*. The
//! boundary has to become something both readers read off the records; the two shapes for that are
//! Q32's options in `DESIGN_REVIEW.md`, and choosing between them is the owner's because one extends
//! a frozen transcript. ⛔ Until then nothing downstream should treat `binds_from` as a settled
//! protocol input — see `wisy-web`, which deliberately does not pass this constraint yet.
//!
//! ## Unreadable is not permissive
//!
//! [`Exclusion::Unreadable`] refuses **any** epoch that adds anybody. A reader that treated *I could
//! not ask* as *nobody is excluded* would hand an excluded member a fresh key on the creator's first
//! bad minute, which is precisely the minute an attacker arranges. ⓘ It still accepts epochs that add
//! nobody, so ordinary reading of a quiet channel survives an unreachable channel record.

use crate::transition::{Refusal, TransitionDelta};

/// What a reader established about a channel's exclusion rules, and the authority it is judged by.
///
/// ⚠⚠ **There is no `None`.** An absent constraint would be a field a caller can forget, and a
/// forgotten security rule reads exactly like a satisfied one — so the *unreadable* case is a value
/// a caller has to state, and stating it is a refusal rather than a pass.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Exclusion<'a> {
    /// The reader read the channel's rules, or holds a pinned copy of them.
    Known {
        /// The DIDs the channel's creator excludes.
        excluded: &'a [String],
        /// The first epoch number this reader will judge. Epochs below it are replayed history.
        binds_from: u64,
    },
    /// The reader could not establish the rules at all.
    Unreadable,
}

impl Exclusion<'_> {
    /// The empty constraint: rules read, and they exclude nobody.
    ///
    /// ⓘ Behaviourally identical to the protocol before this rule existed, which is what makes it the
    /// right value for a channel whose creator has never excluded anyone.
    pub const NOBODY: Exclusion<'static> = Exclusion::Known {
        excluded: &[],
        binds_from: 0,
    };
}

/// Whether one transition may be accepted, given what its reader knows about who is excluded.
///
/// `next_number` is the candidate's own epoch number, and `delta` is what
/// [`crate::transition::verify_epoch_transition`] computed for it — the caller passes the value it
/// got back, not one of its own.
pub fn admits_nobody_excluded(
    next_number: u64,
    delta: &TransitionDelta,
    exclusion: &Exclusion,
) -> Result<(), Refusal> {
    // ⓘ An epoch that adds nobody cannot admit anybody, so it is out of this rule's reach entirely —
    // including under `Unreadable`. A rotation, a departure and an ordinary re-key all land here.
    if delta.added.is_empty() {
        return Ok(());
    }
    match exclusion {
        Exclusion::Unreadable => Err(Refusal::ExclusionRulesUnreadable),
        Exclusion::Known {
            excluded,
            binds_from,
        } => {
            if next_number < *binds_from {
                return Ok(());
            }
            match delta.added.iter().find(|did| excluded.contains(did)) {
                // ⓘ The first in sorted order, deterministically — the delta is sorted, so two readers
                // refusing the same record name the same person.
                Some(did) => Err(Refusal::AdmitsAnExcludedMember(did.clone())),
                None => Ok(()),
            }
        }
    }
}

/// Which members of a signed member set the channel's rules exclude — the **rotation owed**, not a
/// refusal.
///
/// ⚡ A creator excluding somebody already inside the channel changes nothing about the epochs that
/// exist; it states what the next one must look like. A surface reads this to say so, and the answer
/// is a mint.
pub fn rotation_owed_for(members: &[String], excluded: &[String]) -> Vec<String> {
    let mut owed: Vec<String> = members
        .iter()
        .filter(|did| excluded.contains(did))
        .cloned()
        .collect();
    owed.sort();
    owed.dedup();
    owed
}

#[cfg(test)]
mod tests {
    use super::*;

    fn delta(added: &[&str]) -> TransitionDelta {
        TransitionDelta {
            added: added.iter().map(|s| (*s).to_string()).collect(),
            removed: Vec::new(),
        }
    }

    fn excluded(dids: &[&str]) -> Vec<String> {
        dids.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn an_excluded_newcomer_is_refused_at_acceptance() {
        let out = excluded(&["did:plc:out"]);
        let answer = admits_nobody_excluded(
            7,
            &delta(&["did:plc:out"]),
            &Exclusion::Known {
                excluded: &out,
                binds_from: 5,
            },
        );
        assert_eq!(
            answer,
            Err(Refusal::AdmitsAnExcludedMember("did:plc:out".to_string()))
        );
    }

    #[test]
    fn an_epoch_that_adds_nobody_is_never_this_rules_business() {
        let out = excluded(&["did:plc:out"]);
        // The excluded member is still in the head; this epoch merely rotates. Accepted.
        assert_eq!(
            admits_nobody_excluded(
                7,
                &delta(&[]),
                &Exclusion::Known {
                    excluded: &out,
                    binds_from: 0
                }
            ),
            Ok(())
        );
        // And the same under an unreadable constraint: refusing here would stop a quiet channel
        // being read at all whenever the creator's server blinked.
        assert_eq!(
            admits_nobody_excluded(7, &delta(&[]), &Exclusion::Unreadable),
            Ok(())
        );
    }

    #[test]
    fn history_below_the_bound_is_replayed_rather_than_judged() {
        let out = excluded(&["did:plc:out"]);
        let known = Exclusion::Known {
            excluded: &out,
            binds_from: 9,
        };
        // Epoch 4 admitted them long before the creator excluded them. A restoring device must be
        // able to walk through it, or the channel is lost to enforce a decision about one member.
        assert_eq!(
            admits_nobody_excluded(4, &delta(&["did:plc:out"]), &known),
            Ok(())
        );
        // The very next candidate this reader is actually deciding about is refused.
        assert!(admits_nobody_excluded(9, &delta(&["did:plc:out"]), &known).is_err());
    }

    #[test]
    fn unreadable_rules_stop_an_admission_rather_than_waving_it_through() {
        assert_eq!(
            admits_nobody_excluded(3, &delta(&["did:plc:new"]), &Exclusion::Unreadable),
            Err(Refusal::ExclusionRulesUnreadable)
        );
    }

    #[test]
    fn an_empty_exclusion_is_the_protocol_as_it_was() {
        assert_eq!(
            admits_nobody_excluded(1, &delta(&["did:plc:a", "did:plc:b"]), &Exclusion::NOBODY),
            Ok(())
        );
    }

    #[test]
    fn the_refusal_names_the_first_excluded_did_in_sorted_order() {
        let out = excluded(&["did:plc:b", "did:plc:c"]);
        assert_eq!(
            admits_nobody_excluded(
                2,
                &delta(&["did:plc:a", "did:plc:b", "did:plc:c"]),
                &Exclusion::Known {
                    excluded: &out,
                    binds_from: 0
                }
            ),
            Err(Refusal::AdmitsAnExcludedMember("did:plc:b".to_string()))
        );
    }

    #[test]
    fn a_present_member_is_a_rotation_owed_and_not_a_refusal() {
        let members = excluded(&["did:plc:a", "did:plc:out", "did:plc:z"]);
        let out = excluded(&["did:plc:out", "did:plc:absent"]);
        assert_eq!(rotation_owed_for(&members, &out), vec!["did:plc:out"]);
        assert!(rotation_owed_for(&members, &[]).is_empty());
    }
}
