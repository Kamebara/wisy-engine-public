//! **Durable denial**: the rule that stops a removal healing itself on the next round.
//!
//! [`crate::transition`] answers *is this epoch the chain's next height, and was its minter entitled
//! to mint it*. It deliberately does not answer *should this person be in it* — see
//! [`crate::transition::TransitionDelta::removed`], which is reported and never validated, because
//! that layer cannot tell a confirmed departure from a server that was down for a second.
//!
//! ⛔⛔ **That asymmetry had a hole on the other side.** A removal is expressed by *omitting* somebody
//! from the next member set, and every reader accepts an omission. So taking a member off a roster
//! removed them from exactly one epoch: the arithmetic every client admits by is `waiting = members −
//! head.memberSet`, and a removed member's own membership record still says `active` while they are
//! no longer in the signed set — which makes them **arithmetically indistinguishable from a
//! newcomer**. The next honest mint let them straight back in, and nothing anywhere was wrong.
//!
//! ## ⛔⛔ Where the set lives, and why it moved — Q32
//!
//! D3 put it on the **creator's channel record**: a record only they can write, in their own
//! repository, so the denial was durable with no new record type. What that shape could not answer is
//! *which heights the list governs*. The answer shipped was reader-local — the first height each
//! reader happened to learn the exclusion at — and it is **falsified**:
//!
//! ⇒ **a reader-local bound makes arrival order durable state.** Two honest readers, the same signed
//! records, the same final rules evidence, and **different canonical heads**, because one refreshed a
//! record a second before the other. Seven orderings forked; an eighth showed that simply judging
//! every height costs the *archive* rather than one member, because a replaying device would refuse
//! the epoch that lawfully admitted somebody before the exclusion existed and lose everything above
//! it. ⓘ `wisy_engine::engine::tests::convergence` still holds the whole counterexample, now as the
//! acceptance test this rule passes.
//!
//! ⚡⚡ **So the set is a field of the signed policy** ([`crate::policy::Policy::excluded`], written
//! from [`crate::PROTOCOL_VERSION_EXCLUSION`]) and the boundary question does not exist. A candidate
//! is judged by the exclusion set **it itself publishes**, over the member set **it itself results
//! in** — both inside one artefact, both under one signature, both in front of every reader that has
//! the record at all. There is nothing left for arrival order, a cache, a device's age, a creator's
//! server or a replay direction to be an input to.
//!
//! ## What this costs, stated
//!
//! - **A kick is a mint.** One signed successor removes the member, publishes the rules that refuse
//!   them and draws a fresh root — removal and rekey in one transition, with no owed second step for
//!   anybody to forget or for a surface to lie about.
//! - **Only a policy authority may do it.** Adding *or* removing a DID here is a policy change like
//!   any other, so it is [`crate::policy::Policy::may_change_policy`] that governs it, measured on
//!   the **predecessor**. An ordinary rotation carries the list forward unchanged or it is refused as
//!   a rules change nobody authorised.
//! - **Past epochs stay valid.** Each was judged against the policy it carried. A list written at
//!   height 9 says nothing about height 4, which is what makes a full replay from genesis land on the
//!   same head as a live reader that never left.
//!
//! ## Two things it deliberately is not
//!
//! - **Not an admission.** Taking a DID *out* of the list lifts a refusal and does nothing else: no
//!   membership is restored, no key is delivered, and the door is still whatever `join` says.
//! - **Not retroactive.** Nothing here reaches an epoch that already exists. The list governs the
//!   epoch carrying it and every successor that inherits it, and history below is replayed rather
//!   than re-judged — the same protection the falsified bound was reaching for, obtained from the
//!   records instead of from the reader's clock.

use crate::policy::Policy;
use crate::transition::Refusal;
use crate::PROTOCOL_VERSION_EXCLUSION;

/// Whether an epoch's own policy is consistent with its own membership, and with the version it was
/// signed under.
///
/// ⚡ The whole of the reader's half of D3, and it takes **one epoch** — the candidate. `member_dids`
/// is that epoch's resulting member set, `policy` is the policy it publishes, and `protocol_version`
/// is the version its own header declares.
///
/// ⚠⚠ *Remains in* and *is added to* are the same refusal here, deliberately. The distinction needed a
/// predecessor to compute a delta against, and a rule that needed one would be a rule two readers
/// could hold different predecessors for at a contested height.
pub fn policy_and_membership_agree(
    policy: &Policy,
    protocol_version: u16,
    member_dids: &[String],
) -> Result<(), Refusal> {
    if policy.excluded.is_empty() {
        return Ok(());
    }
    // ⛔⛔ **Half of the version matrix, and the half an attacker reaches for.** Below
    // [`PROTOCOL_VERSION_EXCLUSION`] this list is outside the transcript, so it is a list **nobody
    // signed** — whoever hosts the record could have written it, and it would refuse members on their
    // say-so. ⚠ Refused rather than ignored: silently dropping it would let a creator believe a kick
    // had happened. (The other half — a version claiming a shape it does not carry — cannot be stated
    // as a rule at all, because an empty list is a legitimate protocol-6 policy.)
    if protocol_version < PROTOCOL_VERSION_EXCLUSION {
        return Err(Refusal::ExclusionPredatesItsVersion);
    }
    if !policy.exclusion_is_canonical() {
        return Err(Refusal::ExclusionNotCanonical);
    }
    // ⓘ The first in the candidate's own sorted order, so two readers refusing one record name the
    // same person.
    match member_dids.iter().find(|did| policy.excluded.contains(did)) {
        Some(did) => Err(Refusal::ExcludedMemberIsInTheSet(did.clone())),
        None => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SUPPORTED_EPOCH_VERSIONS;

    /// The version an exclusion is signed under. Every call below states one, because *which version*
    /// is now half of what this function decides.
    const P6: u16 = PROTOCOL_VERSION_EXCLUSION;

    fn dids(names: &[&str]) -> Vec<String> {
        names.iter().map(|s| (*s).to_string()).collect()
    }

    fn refusing(excluded: &[&str]) -> Policy {
        Policy {
            excluded: dids(excluded),
            ..Policy::unrestricted()
        }
    }

    #[test]
    fn an_epoch_that_keeps_somebody_it_refuses_is_refused() {
        let members = dids(&["did:plc:a", "did:plc:out"]);
        assert_eq!(
            policy_and_membership_agree(&refusing(&["did:plc:out"]), P6, &members),
            Err(Refusal::ExcludedMemberIsInTheSet("did:plc:out".to_string()))
        );
    }

    #[test]
    fn the_same_answer_however_the_member_arrived() {
        // ⚡ The point of Q32's repair: this function is handed one epoch, so *newcomer* and *carried
        // forward* are not distinguishable from here and do not need to be. Two readers holding
        // different predecessors at a contested height still answer identically.
        let arriving = dids(&["did:plc:out"]);
        assert!(policy_and_membership_agree(&refusing(&["did:plc:out"]), P6, &arriving).is_err());
    }

    #[test]
    fn an_epoch_that_refuses_nobody_is_the_protocol_as_it_was() {
        let members = dids(&["did:plc:a", "did:plc:b"]);
        // ⚡ Under **5**, deliberately: a channel that excludes nobody is not asking for the new shape
        // and must not be dragged onto it. This is the assertion that keeps every existing client
        // reading every ordinary rekey.
        assert_eq!(
            policy_and_membership_agree(&Policy::unrestricted(), 5, &members),
            Ok(())
        );
        assert_eq!(
            policy_and_membership_agree(&refusing(&["did:plc:elsewhere"]), P6, &members),
            Ok(())
        );
    }

    #[test]
    fn an_unsorted_or_repeated_list_is_refused_rather_than_tidied() {
        let members = dids(&["did:plc:a"]);
        for written in [
            dids(&["did:plc:z", "did:plc:b"]),
            dids(&["did:plc:b", "did:plc:b"]),
        ] {
            let policy = Policy {
                excluded: written,
                ..Policy::unrestricted()
            };
            assert_eq!(
                policy_and_membership_agree(&policy, P6, &members),
                Err(Refusal::ExclusionNotCanonical)
            );
        }
    }

    #[test]
    fn a_list_below_the_version_that_signs_it_is_refused() {
        // ⛔ Protocol 5 carrying an exclusion: the field is outside that transcript, so nobody signed
        // it. This is the downgrade an attacker writes, and it is a refusal rather than a shrug.
        assert_eq!(
            policy_and_membership_agree(&refusing(&["did:plc:out"]), 5, &dids(&["did:plc:a"])),
            Err(Refusal::ExclusionPredatesItsVersion)
        );
    }

    #[test]
    fn the_version_that_signs_it_is_one_this_build_can_read() {
        // ⚠ A guard on the constants themselves: an exclusion version this build did not verify would
        // be a field this crate writes and refuses to read.
        assert!(SUPPORTED_EPOCH_VERSIONS.contains(&PROTOCOL_VERSION_EXCLUSION));
        assert!(SUPPORTED_EPOCH_VERSIONS.contains(&5));
    }

    #[test]
    fn the_refusal_names_the_first_excluded_did_in_the_candidates_own_order() {
        let members = dids(&["did:plc:a", "did:plc:b", "did:plc:c"]);
        assert_eq!(
            policy_and_membership_agree(&refusing(&["did:plc:b", "did:plc:c"]), P6, &members),
            Err(Refusal::ExcludedMemberIsInTheSet("did:plc:b".to_string()))
        );
    }
}
