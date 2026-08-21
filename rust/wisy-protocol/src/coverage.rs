//! D43: who an epoch had to be wrapped for, and what a minter must say about anyone it skipped.
//!
//! ⚡⚡ **Coverage is per key, never per member.** Once the recipient is a device key
//! ([`crate::device`]), "Bob got a wrap" stops being a fact — Bob's phone got one and Bob's laptop did
//! not, and Bob reads the channel on one device and sees `NO KEY` on the other. A per-member boolean
//! cannot express that, so the rule below is written over key ids and the member set only supplies the
//! population.
//!
//! **The two lists, and why an omission has to be signed.** A minter states what it read
//! ([`DeviceSnapshot`]) and states, separately, anyone it could not address ([`NotWrapped`]). An
//! omission that speaks for itself is indistinguishable from a minter that simply did not look, and
//! *"I did not see it"* is not a fact anybody can check. ⚠⚠ **There is exactly one reason to be in the
//! `notWrapped` list and it is not modelled as a field** — a member with no live device key at all.
//! There is deliberately no `unreachable`: a minter whose fetch failed has no record to cite, so it
//! *cannot build the entry* and stalls instead of writing down a claim about somebody else's server.
//! That is how *"an unanswered PDS is not a cryptographic fact"* becomes the shape of the record
//! rather than a rule to remember.
//!
//! **⚠⚠ Nothing here is a freshness check, and there is no such thing.** A cited `identityRecordId` fixes
//! *the authoritative snapshot for this transition* and proves nothing whatever about a newer record
//! existing — no artefact can prove the absence of a later one. What [`verify_device_coverage`]
//! enforces instead is a **ratchet**: a cited `identitySeq` may never go below what an earlier epoch
//! already cited, so the floor only rises and it propagates down the chain
//! ([`raise_seq_floor`]). ⇒ a member starved by a stale snapshot escapes **alone**: publish the
//! new sequence and mint the next epoch yourself, citing your own current record. That works because
//! minting `N+1` never reads the key of `N`, and because being `notWrapped` leaves you unwrapped
//! rather than removed. ⚡ **The party with the motive is the party with the standing.**
//!
//! **⚠⚠ A ratchet moves on what a reader established, never on what a bundle claimed.** The number the
//! floor rises to is the most dangerous number in this module: it is the one value here that outlives
//! the epoch carrying it, so a lie about it is permanent while a lie about anything else costs one
//! transition. ⇒ the cited sequence is checked against the record it cites, and the floor can only be
//! raised from a [`VerifiedCoverage`] — a value this module alone can build. Unguarded, a minter cites
//! a real old record, writes `u64::MAX` beside it, and every honest snapshot afterwards is stale for
//! ever.
//!
//! **⚠ `unverifiable` is a state, never a refusal.** A reader that cannot resolve a cited record has not
//! found a fault; it has failed to look — and an offline client that refused every epoch would be
//! useless, so this stays an acceptance. But [`ResolvedIdentity::Unverifiable`] is carried all the way
//! into the **result**, because *cannot check* becoming *checked* needs no lie to happen: an `Ok(())`
//! is enough. That is why success here is not `()`.

use crate::member_set::MemberSetEntry;
use std::collections::{BTreeMap, BTreeSet};

/// The single reason a member may be absent from an epoch's wrap list, as it appears on the wire.
///
/// ⚡ A constant rather than a field. A `reason` field with one legal value is a field that invites a
/// second one, and the second one is always `unreachable` — the claim this whole design refuses to let
/// a minter make about somebody else's server.
pub const NOT_WRAPPED_REASON: &str = "no-live-device";

/// One wrap in an epoch bundle, addressed to a device key rather than to a person.
///
/// ⚡⚡ **There is deliberately no `device_id` here, and the DID stays.** A key id is a hash of a package
/// that already names both, so each of them on the wire is a copy that can only ever *disagree* with
/// what it copies. The DID earns its place anyway: the checks below read it with nothing fetched, and
/// a wrap filed under Alice's snapshot while claiming to be Bob's is caught offline. A device id earns
/// nothing — it was carried so a client could say *"your laptop was not covered"*, and a device that
/// was not covered **has no wrap here to carry it**. ⇒ the label comes from the identity record, from
/// the same reader that had to fetch it to know there was a laptop at all.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeviceRecipient<'a> {
    /// DID of the member who owns the addressed device.
    pub did: &'a str,
    /// The addressed device key id.
    pub key_id: &'a str,
}

/// What a minter says it read about one member's devices, and where it read it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeviceSnapshot<'a> {
    /// The member this is about.
    pub did: &'a str,
    /// Record id of the identity record the minter used. ⚠ Authority for *this* transition, and never
    /// evidence that no newer record exists.
    pub identity_record_id: &'a str,
    /// The `identitySeq` that record carried.
    pub identity_seq: u64,
    /// The live key ids the minter saw in it, and therefore the ones it is obliged to wrap for.
    pub key_ids: &'a [&'a str],
}

/// A member the minter could not address at all, and the record that says so.
///
/// ⚡ No `reason` field — see [`NOT_WRAPPED_REASON`]. The entry can only be built by somebody who
/// actually read a record, which is the whole of its evidential value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NotWrapped<'a> {
    /// The member who received nothing.
    pub did: &'a str,
    /// Record id of the identity record that had no live key in it.
    pub identity_record_id: &'a str,
    /// The `identitySeq` that record carried.
    pub identity_seq: u64,
}

/// The parts of a signed epoch bundle this rule reads. All of it is covered by the bundle signature,
/// so a caller verifies the bundle first and asks these questions of it second.
pub struct CoverageView<'a> {
    /// The signed member-set snapshot.
    pub members: &'a [MemberSetEntry],
    /// Every wrap the bundle carries.
    pub recipients: &'a [DeviceRecipient<'a>],
    /// What the minter says it read, per member.
    pub snapshots: &'a [DeviceSnapshot<'a>],
    /// Who it could not address, per member.
    pub not_wrapped: &'a [NotWrapped<'a>],
}

/// What a reader found when it went to the cited record itself.
///
/// ⚡ The minter's claim and the reader's finding are **two different things**, and collapsing them is
/// how a bundle gets to grade its own homework. [`DeviceSnapshot::key_ids`] is what the minter says was
/// live; this is what the reader verified.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResolvedIdentity<'a> {
    /// The record was fetched, its signature and device set verified, and these are the key ids that
    /// were live at the epoch's own signed instant.
    Seen {
        /// Record id of the record the reader actually fetched.
        ///
        /// ⚠ Carried so the rule can tell **which question was answered**. Reading the member's
        /// *latest* record instead of the cited one is a different question, and citing an older
        /// record is legitimate here — so the two can differ without anybody having lied.
        identity_record_id: &'a str,
        /// The `identitySeq` the resolved record actually carries.
        identity_seq: u64,
        /// The key ids live at the epoch's signed `created_at`, sorted.
        live_key_ids: &'a [&'a str],
        /// The Ed25519 signing key that record publishes.
        ///
        /// ⚡⚡ Here rather than in an argument of its own, because it comes from the same fetch. A
        /// record binds a DID to its signing key **inside one signature**, so a reader that resolved
        /// it for the rule below is already holding what [`verify_minter_key`] needs — and a second
        /// way to supply it is a second thing a caller can get wrong.
        signing_public: &'a [u8; 32],
    },
    /// The record could not be resolved. ⚠ **Not a fault and not a pass** — every check that needs this
    /// member is skipped, and the caller is told which ones by getting no verdict about them.
    Unverifiable,
}

/// Why an epoch's device coverage is not admissible.
///
/// Every variant names a person and, where it can, a device — a refusal a client can only render as
/// "something is wrong" is a refusal nobody can act on.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum CoverageRefusal {
    /// A wrap is addressed to a device the epoch's own snapshot for that member does not list, or to a
    /// DID the member set does not name.
    RecipientDeviceNotNamed {
        /// The member the wrap claims to be for.
        did: String,
        /// The key id it addresses.
        key_id: String,
    },
    /// A key the minter itself listed as live has no wrap.
    DeviceNotWrappedFor {
        /// The member who is short a device.
        did: String,
        /// The key id nothing was addressed to.
        key_id: String,
    },
    /// The same device key is wrapped for twice.
    DuplicateDeviceRecipient {
        /// The member.
        did: String,
        /// The key id addressed more than once.
        key_id: String,
    },
    /// A wrap is addressed to a key that was not live at the epoch's signed instant — revoked,
    /// expired, or not yet begun.
    RevokedDeviceWrapped {
        /// The member.
        did: String,
        /// The key id that should not have been a recipient.
        key_id: String,
    },
    /// A member was declared unaddressable while their own record had a live key.
    UnjustifiedNotWrapped {
        /// The member the minter claimed it could not reach.
        did: String,
    },
    /// A cited `identitySeq` is not the one the cited record carries.
    ///
    /// ⚡⚡ The ratchet's own forgery. Every other lie in this module costs one transition; this one is
    /// permanent, because the floor it raises outlives the epoch that raised it.
    SequenceIsNotTheRecords {
        /// The member.
        did: String,
        /// The sequence the epoch writes down.
        claimed: u64,
        /// The sequence the record it cites actually carries.
        actual: u64,
    },
    /// A cited `identitySeq` is below one an earlier epoch already cited for the same member.
    StaleIdentitySnapshot {
        /// The member.
        did: String,
        /// The floor already established by the chain.
        floor: u64,
        /// The sequence this epoch cites.
        cited: u64,
    },
    /// A member is neither covered by a snapshot nor accounted for as unaddressable.
    IncompleteDeviceCoverage {
        /// The member nobody said anything about.
        did: String,
    },
    /// A member appears in both lists, or twice in one of them.
    ContradictoryDeviceClaim {
        /// The member claimed about twice.
        did: String,
    },
    /// The epoch makes a device claim about somebody its own member set does not name.
    ClaimAboutANonMember {
        /// The stranger the epoch has an opinion about.
        did: String,
    },
    /// The bundle's signing key is not the one `createdBy`'s own identity record publishes.
    MinterKeyIsNotTheirs {
        /// The DID the bundle claims minted it.
        did: String,
    },
}

impl CoverageRefusal {
    /// The same objection with no DID or key id in it — the sentence a binding hands a host. See
    /// [`crate::transition::Refusal::reason`] for why it lives beside the variant.
    pub fn reason(&self) -> &'static str {
        match self {
            CoverageRefusal::RecipientDeviceNotNamed { .. } => {
                "a key is wrapped for a device this epoch does not list"
            }
            CoverageRefusal::DeviceNotWrappedFor { .. } => {
                "a device this epoch lists as live has no wrapped key"
            }
            CoverageRefusal::DuplicateDeviceRecipient { .. } => {
                "a device key is wrapped for more than once"
            }
            CoverageRefusal::ContradictoryDeviceClaim { .. } => "a member is claimed about twice",
            CoverageRefusal::ClaimAboutANonMember { .. } => {
                "the epoch claims something about a non-member"
            }
            CoverageRefusal::IncompleteDeviceCoverage { .. } => {
                "a member of the epoch is claimed about in neither list"
            }
            CoverageRefusal::RevokedDeviceWrapped { .. } => {
                "a key is wrapped for a device that was not live"
            }
            CoverageRefusal::UnjustifiedNotWrapped { .. } => {
                "a member was called unaddressable while their record had a live key"
            }
            CoverageRefusal::SequenceIsNotTheRecords { .. } => {
                "a cited identity sequence is not the one that record carries"
            }
            CoverageRefusal::StaleIdentitySnapshot { .. } => {
                "it cites an identity record older than one the chain already cited"
            }
            CoverageRefusal::MinterKeyIsNotTheirs { .. } => {
                "the bundle's signing key is not the one its minter publishes"
            }
        }
    }
}

impl core::fmt::Display for CoverageRefusal {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            CoverageRefusal::RecipientDeviceNotNamed { did, key_id } => write!(
                f,
                "a key is wrapped to {key_id}, which this epoch never says belongs to {did}"
            ),
            CoverageRefusal::DeviceNotWrappedFor { did, key_id } => {
                write!(
                    f,
                    "{did}'s device {key_id} was listed as live and got no key"
                )
            }
            CoverageRefusal::DuplicateDeviceRecipient { did, key_id } => {
                write!(f, "{did}'s device {key_id} is wrapped for more than once")
            }
            CoverageRefusal::RevokedDeviceWrapped { did, key_id } => write!(
                f,
                "{did}'s device {key_id} was not live when this epoch was made"
            ),
            CoverageRefusal::UnjustifiedNotWrapped { did } => write!(
                f,
                "{did} was written off as unreachable, and their own record has a live device"
            ),
            CoverageRefusal::SequenceIsNotTheRecords {
                did,
                claimed,
                actual,
            } => write!(
                f,
                "this epoch puts {did}'s record at sequence {claimed}, and the record it cites is at {actual}"
            ),
            CoverageRefusal::StaleIdentitySnapshot { did, floor, cited } => write!(
                f,
                "this epoch cites sequence {cited} for {did}, and the chain already reached {floor}"
            ),
            CoverageRefusal::IncompleteDeviceCoverage { did } => {
                write!(f, "this epoch says nothing at all about {did}")
            }
            CoverageRefusal::ContradictoryDeviceClaim { did } => {
                write!(f, "this epoch makes two different claims about {did}")
            }
            CoverageRefusal::ClaimAboutANonMember { did } => write!(
                f,
                "this epoch describes {did}'s devices, and does not name them as a member"
            ),
            CoverageRefusal::MinterKeyIsNotTheirs { did } => write!(
                f,
                "this epoch says {did} minted it, and it is not signed with {did}'s key"
            ),
        }
    }
}

/// What a reader **established** about an accepted epoch — as opposed to what the epoch said.
///
/// ⚡⚡ **This is why success is not `()`.** An `Ok(())` from a verifier that resolved nothing is
/// indistinguishable from one that resolved everything, and the difference is the whole of D43. Only
/// [`verify_device_coverage`] can build this value, and only this value can move a floor
/// ([`raise_seq_floor`]) — so a caller cannot ratchet on a claim by mistake, because it never holds one
/// in a shape the ratchet accepts.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VerifiedCoverage {
    confirmed: BTreeMap<String, u64>,
    unverified: Vec<String>,
}

impl VerifiedCoverage {
    /// Members whose cited record the reader fetched and agreed with, and the sequence it carried.
    pub fn confirmed(&self) -> &BTreeMap<String, u64> {
        &self.confirmed
    }

    /// Members the reader could not resolve, sorted.
    ///
    /// ⚠ Nothing about these has been checked in **either** direction — the epoch was accepted on what
    /// its own bytes prove, and the rest is outstanding. A caller that wants a stricter policy than
    /// "accept and remember what is unsettled" enforces it here; the rule below will not choose for it.
    pub fn unverified(&self) -> &[String] {
        &self.unverified
    }
}

/// Whether an epoch covered every device it was obliged to, and accounted honestly for the rest.
///
/// `resolved` is what the *reader* found for each cited record, keyed by DID; a member absent from it is
/// treated as [`ResolvedIdentity::Unverifiable`]. `floor` is the highest `identitySeq` the chain has
/// already cited per member — see [`raise_seq_floor`], and note that an empty floor is correct for the
/// genesis epoch and wrong for anything else.
///
/// The order below is deliberate: everything checkable from the bundle alone runs before anything that
/// needs the network, so a client offline on a train still refuses a malformed epoch rather than
/// deferring the whole verdict.
pub fn verify_device_coverage(
    view: &CoverageView,
    resolved: &BTreeMap<&str, ResolvedIdentity>,
    floor: &BTreeMap<String, u64>,
) -> Result<VerifiedCoverage, CoverageRefusal> {
    // 1 · Each member is claimed about exactly once, in exactly one of the two lists.
    let mut claimed: BTreeMap<&str, (&str, u64)> = BTreeMap::new();
    let mut unaddressable: BTreeSet<&str> = BTreeSet::new();
    for s in view.snapshots {
        if claimed
            .insert(s.did, (s.identity_record_id, s.identity_seq))
            .is_some()
        {
            return Err(CoverageRefusal::ContradictoryDeviceClaim {
                did: s.did.to_string(),
            });
        }
    }
    for n in view.not_wrapped {
        if claimed
            .insert(n.did, (n.identity_record_id, n.identity_seq))
            .is_some()
        {
            return Err(CoverageRefusal::ContradictoryDeviceClaim {
                did: n.did.to_string(),
            });
        }
        unaddressable.insert(n.did);
    }

    let members: BTreeSet<&str> = view.members.iter().map(|m| m.did.as_str()).collect();
    for did in &members {
        if !claimed.contains_key(did) {
            return Err(CoverageRefusal::IncompleteDeviceCoverage {
                did: (*did).to_string(),
            });
        }
    }
    // ⚡ And nobody outside the member set may be claimed about either. A snapshot for a stranger is
    // the passenger attack wearing this phase's clothes: it would make their key ids "named", and the
    // recipient check below reads exactly that.
    for did in claimed.keys() {
        if !members.contains(did) {
            return Err(CoverageRefusal::ClaimAboutANonMember {
                did: (*did).to_string(),
            });
        }
    }

    // 2 · Every wrap is addressed to a key this epoch itself says belongs to that member, once.
    let listed: BTreeMap<&str, BTreeSet<&str>> = view
        .snapshots
        .iter()
        .map(|s| (s.did, s.key_ids.iter().copied().collect()))
        .collect();
    let mut addressed: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for r in view.recipients {
        if !listed.get(r.did).is_some_and(|ids| ids.contains(r.key_id)) {
            return Err(CoverageRefusal::RecipientDeviceNotNamed {
                did: r.did.to_string(),
                key_id: r.key_id.to_string(),
            });
        }
        if !addressed.entry(r.did).or_default().insert(r.key_id) {
            return Err(CoverageRefusal::DuplicateDeviceRecipient {
                did: r.did.to_string(),
                key_id: r.key_id.to_string(),
            });
        }
    }

    // 3 · And every key it listed got one. ⚠⚠ This is the obligation, and it is per key id: a member
    // with two devices and one wrap fails here, which a per-member boolean would call a success.
    for s in view.snapshots {
        for key_id in s.key_ids {
            if !addressed.get(s.did).is_some_and(|a| a.contains(key_id)) {
                return Err(CoverageRefusal::DeviceNotWrappedFor {
                    did: s.did.to_string(),
                    key_id: (*key_id).to_string(),
                });
            }
        }
    }
    // A member written off as unaddressable cannot also have been addressed.
    for did in &unaddressable {
        if addressed.contains_key(did) {
            return Err(CoverageRefusal::ContradictoryDeviceClaim {
                did: (*did).to_string(),
            });
        }
    }

    // 4 · The ratchet. ⚠ A floor with no entry for a member is not a low floor, it is no floor — the
    // first epoch to cite somebody establishes theirs.
    for (did, (_, seq)) in &claimed {
        if let Some(established) = floor.get(*did) {
            if seq < established {
                return Err(CoverageRefusal::StaleIdentitySnapshot {
                    did: (*did).to_string(),
                    floor: *established,
                    cited: *seq,
                });
            }
        }
    }

    // 5 · Last, and only for the members a reader actually resolved: does the record agree with what
    // the minter said it saw? ⚠ `Unverifiable` skips the member's checks — cannot check is not checked
    // — but it is *named in the result* rather than skipped in silence.
    let mut confirmed: BTreeMap<String, u64> = BTreeMap::new();
    let mut unverified: Vec<String> = Vec::new();
    for (did, (cited, seq)) in &claimed {
        let Some(ResolvedIdentity::Seen {
            identity_record_id,
            identity_seq,
            live_key_ids,
            ..
        }) = resolved.get(*did)
        else {
            unverified.push((*did).to_string());
            continue;
        };
        // ⚠ A reader that fetched something other than the cited record answered a different question,
        // and an answer to a different question is not an answer. It is not a refusal either: the
        // minter is entitled to cite an older record, so a disagreement here accuses nobody.
        if identity_record_id != cited {
            unverified.push((*did).to_string());
            continue;
        }
        // ⚡⚡ The sequence is checked against the record that carries it, because the sequence is the
        // one number here that outlives its epoch.
        if identity_seq != seq {
            return Err(CoverageRefusal::SequenceIsNotTheRecords {
                did: (*did).to_string(),
                claimed: *seq,
                actual: *identity_seq,
            });
        }
        let live: BTreeSet<&str> = live_key_ids.iter().copied().collect();

        if unaddressable.contains(did) {
            if !live.is_empty() {
                return Err(CoverageRefusal::UnjustifiedNotWrapped {
                    did: (*did).to_string(),
                });
            }
        } else {
            // A wrap addressed to a key the record does not have live: revoked, expired, or never
            // begun. ⓘ The converse — a live key the minter's snapshot omits — is *not* refused here.
            // The minter read an older record, which D43 permits and the ratchet bounds; refusing it
            // would be the freshness check that cannot exist.
            for key_id in addressed.get(*did).into_iter().flatten() {
                if !live.contains(key_id) {
                    return Err(CoverageRefusal::RevokedDeviceWrapped {
                        did: (*did).to_string(),
                        key_id: (*key_id).to_string(),
                    });
                }
            }
        }
        confirmed.insert((*did).to_string(), *seq);
    }

    Ok(VerifiedCoverage {
        confirmed,
        unverified,
    })
}

/// Raise the chain's per-member sequence floor with what a reader confirmed.
///
/// ⚡ Called for every accepted epoch as a chain is walked, oldest first. The floor is the *whole* of
/// D43's protection against a stale snapshot: one epoch citing sequence `N` pins `N` for every epoch
/// after it, and nothing can ever lower it again.
///
/// ⚠⚠ It takes a [`VerifiedCoverage`] and not a [`CoverageView`] on purpose. A floor raised from a
/// claim is a claim nobody can ever withdraw — and the reader who could not check it is exactly the
/// reader with no way to notice. ⇒ a reader that resolved nothing raises nothing, which is the honest
/// outcome: it has learned nothing to ratchet on.
pub fn raise_seq_floor(floor: &mut BTreeMap<String, u64>, verified: &VerifiedCoverage) {
    for (did, seq) in &verified.confirmed {
        let slot = floor.entry(did.clone()).or_insert(*seq);
        *slot = (*slot).max(*seq);
    }
}

/// The minter's own DID, proven to be the one whose signing key made the bundle.
///
/// ⚡⚡ **The engine has to answer this, because the alternative is four clients answering it.** The
/// chain proves the minter was a member and the signature proves *somebody holding this key* produced
/// the bytes — and until those two are joined, an ex-member with any valid signing key mints epochs
/// that every acceptance check passes. The join is cheap: a member's identity record carries their DID
/// and their keys **inside one signature**, so whoever resolved the record for the coverage check
/// above already holds all of them.
///
/// ⚡⚡ **`acting` is the identity key *and every live device key*, and that widening is the whole of
/// delegated minting.** It used to be one key, which meant every act of an account had to come from
/// the machine holding the DNA-derived identity key — so a second browser could receive epochs and
/// mint none. The set comes from [`crate::delegation::acting_keys`], evaluated at the **bundle's own
/// signed instant**, so a device that was revoked before the epoch it signed is not in it. ⚠ The
/// caller passes what it *verified*, never what the bundle claimed.
pub fn verify_minter_key(
    created_by: &str,
    bundle_signing_public: &[u8; 32],
    minters_record_did: &str,
    acting: &[[u8; 32]],
) -> Result<(), CoverageRefusal> {
    if created_by == minters_record_did && acting.contains(bundle_signing_public) {
        return Ok(());
    }
    Err(CoverageRefusal::MinterKeyIsNotTheirs {
        did: created_by.to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::member_set::Role;

    fn member(did: &str) -> MemberSetEntry {
        MemberSetEntry {
            did: did.to_string(),
            role: Role::Member,
        }
    }

    fn members() -> Vec<MemberSetEntry> {
        vec![member("did:plc:alice"), member("did:plc:bob")]
    }

    const ALICE_PHONE: &str = "alice-phone-key";
    const BOB_PHONE: &str = "bob-phone-key";
    const BOB_LAPTOP: &str = "bob-laptop-key";
    const RECORD_ID: &str = "whatever-record-id";

    fn snapshot_at<'a>(
        did: &'a str,
        record_id: &'a str,
        seq: u64,
        key_ids: &'a [&'a str],
    ) -> DeviceSnapshot<'a> {
        DeviceSnapshot {
            did,
            identity_record_id: record_id,
            identity_seq: seq,
            key_ids,
        }
    }

    fn snapshot<'a>(did: &'a str, seq: u64, key_ids: &'a [&'a str]) -> DeviceSnapshot<'a> {
        snapshot_at(did, RECORD_ID, seq, key_ids)
    }

    fn recipient<'a>(did: &'a str, key_id: &'a str) -> DeviceRecipient<'a> {
        DeviceRecipient { did, key_id }
    }

    fn unverified_names(v: &VerifiedCoverage) -> Vec<&str> {
        v.unverified().iter().map(String::as_str).collect()
    }

    /// The honest epoch every test below deviates from by exactly one thing.
    fn healthy<'a>(
        members: &'a [MemberSetEntry],
        snapshots: &'a [DeviceSnapshot<'a>],
        recipients: &'a [DeviceRecipient<'a>],
    ) -> CoverageView<'a> {
        CoverageView {
            members,
            recipients,
            snapshots,
            not_wrapped: &[],
        }
    }

    const SIGNING: [u8; 32] = [9u8; 32];

    fn seen_at<'a>(record_id: &'a str, seq: u64, live: &'a [&'a str]) -> ResolvedIdentity<'a> {
        ResolvedIdentity::Seen {
            identity_record_id: record_id,
            identity_seq: seq,
            live_key_ids: live,
            signing_public: &SIGNING,
        }
    }

    fn seen<'a>(seq: u64, live: &'a [&'a str]) -> ResolvedIdentity<'a> {
        seen_at(RECORD_ID, seq, live)
    }

    #[test]
    fn a_fully_covered_epoch_is_accepted() {
        let members = members();
        let alice_keys = [ALICE_PHONE];
        let bob_keys = [BOB_PHONE, BOB_LAPTOP];
        let snapshots = [
            snapshot("did:plc:alice", 3, &alice_keys),
            snapshot("did:plc:bob", 7, &bob_keys),
        ];
        let recipients = [
            recipient("did:plc:alice", ALICE_PHONE),
            recipient("did:plc:bob", BOB_PHONE),
            recipient("did:plc:bob", BOB_LAPTOP),
        ];
        let view = healthy(&members, &snapshots, &recipients);
        let resolved = BTreeMap::from([
            ("did:plc:alice", seen(3, &alice_keys)),
            ("did:plc:bob", seen(7, &bob_keys)),
        ]);
        let update = verify_device_coverage(&view, &resolved, &BTreeMap::new()).unwrap();
        assert_eq!(
            update.confirmed(),
            &BTreeMap::from([
                ("did:plc:alice".to_string(), 3u64),
                ("did:plc:bob".to_string(), 7u64),
            ])
        );
        assert!(update.unverified().is_empty());
    }

    #[test]
    fn one_device_of_two_is_not_coverage() {
        // ⚡⚡ The test the whole module exists for: a per-member boolean calls this a success, and Bob
        // reads the channel on his phone while his laptop shows nothing for ever.
        let members = members();
        let alice_keys = [ALICE_PHONE];
        let bob_keys = [BOB_PHONE, BOB_LAPTOP];
        let snapshots = [
            snapshot("did:plc:alice", 3, &alice_keys),
            snapshot("did:plc:bob", 7, &bob_keys),
        ];
        let recipients = [
            recipient("did:plc:alice", ALICE_PHONE),
            recipient("did:plc:bob", BOB_PHONE),
        ];
        let view = healthy(&members, &snapshots, &recipients);
        assert_eq!(
            verify_device_coverage(&view, &BTreeMap::new(), &BTreeMap::new()),
            Err(CoverageRefusal::DeviceNotWrappedFor {
                did: "did:plc:bob".into(),
                key_id: BOB_LAPTOP.into(),
            })
        );
    }

    #[test]
    fn a_wrap_to_a_device_the_epoch_never_named_is_refused() {
        let members = members();
        let alice_keys = [ALICE_PHONE];
        let bob_keys = [BOB_PHONE];
        let snapshots = [
            snapshot("did:plc:alice", 3, &alice_keys),
            snapshot("did:plc:bob", 7, &bob_keys),
        ];
        let recipients = [
            recipient("did:plc:alice", ALICE_PHONE),
            recipient("did:plc:bob", BOB_PHONE),
            recipient("did:plc:bob", "a-key-nobody-published"),
        ];
        let view = healthy(&members, &snapshots, &recipients);
        assert_eq!(
            verify_device_coverage(&view, &BTreeMap::new(), &BTreeMap::new()),
            Err(CoverageRefusal::RecipientDeviceNotNamed {
                did: "did:plc:bob".into(),
                key_id: "a-key-nobody-published".into(),
            })
        );
    }

    #[test]
    fn a_snapshot_for_a_stranger_cannot_smuggle_a_recipient_in() {
        // The passenger attack in this phase's clothes: name a non-member in the snapshot list and
        // their key ids become "listed", which is exactly what the recipient check reads.
        let members = members();
        let alice_keys = [ALICE_PHONE];
        let bob_keys = [BOB_PHONE];
        let mallory_keys = ["mallory-key"];
        let snapshots = [
            snapshot("did:plc:alice", 3, &alice_keys),
            snapshot("did:plc:bob", 7, &bob_keys),
            snapshot("did:plc:mallory", 1, &mallory_keys),
        ];
        let recipients = [
            recipient("did:plc:alice", ALICE_PHONE),
            recipient("did:plc:bob", BOB_PHONE),
            recipient("did:plc:mallory", "mallory-key"),
        ];
        let view = healthy(&members, &snapshots, &recipients);
        assert_eq!(
            verify_device_coverage(&view, &BTreeMap::new(), &BTreeMap::new()),
            Err(CoverageRefusal::ClaimAboutANonMember {
                did: "did:plc:mallory".into(),
            })
        );
    }

    #[test]
    fn saying_nothing_about_a_member_is_refused() {
        let members = members();
        let alice_keys = [ALICE_PHONE];
        let snapshots = [snapshot("did:plc:alice", 3, &alice_keys)];
        let recipients = [recipient("did:plc:alice", ALICE_PHONE)];
        let view = healthy(&members, &snapshots, &recipients);
        assert_eq!(
            verify_device_coverage(&view, &BTreeMap::new(), &BTreeMap::new()),
            Err(CoverageRefusal::IncompleteDeviceCoverage {
                did: "did:plc:bob".into(),
            })
        );
    }

    #[test]
    fn the_same_device_twice_is_refused() {
        let members = members();
        let alice_keys = [ALICE_PHONE];
        let bob_keys = [BOB_PHONE];
        let snapshots = [
            snapshot("did:plc:alice", 3, &alice_keys),
            snapshot("did:plc:bob", 7, &bob_keys),
        ];
        let recipients = [
            recipient("did:plc:alice", ALICE_PHONE),
            recipient("did:plc:bob", BOB_PHONE),
            recipient("did:plc:bob", BOB_PHONE),
        ];
        let view = healthy(&members, &snapshots, &recipients);
        assert_eq!(
            verify_device_coverage(&view, &BTreeMap::new(), &BTreeMap::new()),
            Err(CoverageRefusal::DuplicateDeviceRecipient {
                did: "did:plc:bob".into(),
                key_id: BOB_PHONE.into(),
            })
        );
    }

    #[test]
    fn writing_a_member_off_while_they_have_a_live_key_is_refused() {
        let members = members();
        let alice_keys = [ALICE_PHONE];
        let bob_keys = [BOB_PHONE];
        let snapshots = [snapshot("did:plc:alice", 3, &alice_keys)];
        let recipients = [recipient("did:plc:alice", ALICE_PHONE)];
        let view = CoverageView {
            members: &members,
            recipients: &recipients,
            snapshots: &snapshots,
            not_wrapped: &[NotWrapped {
                did: "did:plc:bob",
                identity_record_id: RECORD_ID,
                identity_seq: 7,
            }],
        };
        // The positive control is the same epoch against a Bob who really has no live key: it passes.
        let empty: [&str; 0] = [];
        let honest = BTreeMap::from([
            ("did:plc:alice", seen(3, &alice_keys)),
            ("did:plc:bob", seen(7, &empty)),
        ]);
        assert!(verify_device_coverage(&view, &honest, &BTreeMap::new()).is_ok());

        let lying = BTreeMap::from([
            ("did:plc:alice", seen(3, &alice_keys)),
            ("did:plc:bob", seen(7, &bob_keys)),
        ]);
        assert_eq!(
            verify_device_coverage(&view, &lying, &BTreeMap::new()),
            Err(CoverageRefusal::UnjustifiedNotWrapped {
                did: "did:plc:bob".into(),
            })
        );
    }

    #[test]
    fn a_wrap_to_a_revoked_key_is_refused_but_only_by_a_reader_who_looked() {
        let members = members();
        let alice_keys = [ALICE_PHONE];
        let bob_keys = [BOB_PHONE];
        let snapshots = [
            snapshot("did:plc:alice", 3, &alice_keys),
            snapshot("did:plc:bob", 7, &bob_keys),
        ];
        let recipients = [
            recipient("did:plc:alice", ALICE_PHONE),
            recipient("did:plc:bob", BOB_PHONE),
        ];
        let view = healthy(&members, &snapshots, &recipients);

        // ⚠ Unresolved: no verdict about Bob at all. Cannot check is not checked — and the epoch is
        // accepted while saying so out loud, which is the whole difference between this and `Ok(())`.
        let update = verify_device_coverage(&view, &BTreeMap::new(), &BTreeMap::new()).unwrap();
        assert_eq!(unverified_names(&update), ["did:plc:alice", "did:plc:bob"]);
        assert!(update.confirmed().is_empty());

        let empty: [&str; 0] = [];
        let resolved = BTreeMap::from([
            ("did:plc:alice", seen(3, &alice_keys)),
            ("did:plc:bob", seen(7, &empty)),
        ]);
        assert_eq!(
            verify_device_coverage(&view, &resolved, &BTreeMap::new()),
            Err(CoverageRefusal::RevokedDeviceWrapped {
                did: "did:plc:bob".into(),
                key_id: BOB_PHONE.into(),
            })
        );
    }

    #[test]
    fn an_older_snapshot_than_the_chain_already_cited_is_refused() {
        let members = members();
        let alice_keys = [ALICE_PHONE];
        let bob_keys = [BOB_PHONE];
        let snapshots = [
            snapshot("did:plc:alice", 3, &alice_keys),
            snapshot("did:plc:bob", 5, &bob_keys),
        ];
        let recipients = [
            recipient("did:plc:alice", ALICE_PHONE),
            recipient("did:plc:bob", BOB_PHONE),
        ];
        let view = healthy(&members, &snapshots, &recipients);

        // At the floor exactly, it passes — the ratchet refuses going *down*, never standing still.
        let level = BTreeMap::from([("did:plc:bob".to_string(), 5u64)]);
        assert!(verify_device_coverage(&view, &BTreeMap::new(), &level).is_ok());

        let higher = BTreeMap::from([("did:plc:bob".to_string(), 6u64)]);
        assert_eq!(
            verify_device_coverage(&view, &BTreeMap::new(), &higher),
            Err(CoverageRefusal::StaleIdentitySnapshot {
                did: "did:plc:bob".into(),
                floor: 6,
                cited: 5,
            })
        );
    }

    #[test]
    fn the_floor_only_rises_and_propagates() {
        let members = members();
        let alice_keys = [ALICE_PHONE];
        let bob_keys = [BOB_PHONE];
        let recipients = [
            recipient("did:plc:alice", ALICE_PHONE),
            recipient("did:plc:bob", BOB_PHONE),
        ];
        let mut floor = BTreeMap::new();

        let high = [
            snapshot("did:plc:alice", 3, &alice_keys),
            snapshot_at("did:plc:bob", "bafy-bob-9", 9, &bob_keys),
        ];
        let read_high = BTreeMap::from([
            ("did:plc:alice", seen(3, &alice_keys)),
            ("did:plc:bob", seen_at("bafy-bob-9", 9, &bob_keys)),
        ]);
        let update =
            verify_device_coverage(&healthy(&members, &high, &recipients), &read_high, &floor)
                .unwrap();
        raise_seq_floor(&mut floor, &update);
        assert_eq!(floor.get("did:plc:bob"), Some(&9));

        // A confirmed reading of a *lower* sequence cannot pull it back down.
        let low = [
            snapshot("did:plc:alice", 3, &alice_keys),
            snapshot_at("did:plc:bob", "bafy-bob-4", 4, &bob_keys),
        ];
        let read_low = BTreeMap::from([
            ("did:plc:alice", seen(3, &alice_keys)),
            ("did:plc:bob", seen_at("bafy-bob-4", 4, &bob_keys)),
        ]);
        let update = verify_device_coverage(
            &healthy(&members, &low, &recipients),
            &read_low,
            &BTreeMap::new(),
        )
        .unwrap();
        raise_seq_floor(&mut floor, &update);
        assert_eq!(floor.get("did:plc:bob"), Some(&9));
    }

    #[test]
    fn a_sequence_the_cited_record_does_not_carry_is_refused() {
        // ⚡⚡ Ratchet poisoning. Cite a real record, write a sequence beside it that the record does
        // not carry, and the floor rises somewhere the truth can never reach — every honest snapshot
        // for that member afterwards is stale, for ever, and nobody can mint again.
        let members = members();
        let alice_keys = [ALICE_PHONE];
        let bob_keys = [BOB_PHONE];
        let recipients = [
            recipient("did:plc:alice", ALICE_PHONE),
            recipient("did:plc:bob", BOB_PHONE),
        ];
        let resolved = BTreeMap::from([
            ("did:plc:alice", seen(3, &alice_keys)),
            ("did:plc:bob", seen(7, &bob_keys)),
        ]);

        // The positive control: the same epoch citing the sequence the record really carries.
        let honest = [
            snapshot("did:plc:alice", 3, &alice_keys),
            snapshot("did:plc:bob", 7, &bob_keys),
        ];
        assert!(verify_device_coverage(
            &healthy(&members, &honest, &recipients),
            &resolved,
            &BTreeMap::new()
        )
        .is_ok());

        let poisoned = [
            snapshot("did:plc:alice", 3, &alice_keys),
            snapshot("did:plc:bob", u64::MAX, &bob_keys),
        ];
        assert_eq!(
            verify_device_coverage(
                &healthy(&members, &poisoned, &recipients),
                &resolved,
                &BTreeMap::new()
            ),
            Err(CoverageRefusal::SequenceIsNotTheRecords {
                did: "did:plc:bob".into(),
                claimed: u64::MAX,
                actual: 7,
            })
        );
    }

    #[test]
    fn an_unresolved_claim_cannot_move_the_floor() {
        // ⚠⚠ The other half of the same attack, and the more dangerous half: a reader that checked
        // nothing must ratchet on nothing. Otherwise the number it could not check becomes the number
        // it can never lower — and it is precisely the reader who did not look who cannot notice.
        let members = members();
        let alice_keys = [ALICE_PHONE];
        let bob_keys = [BOB_PHONE];
        let snapshots = [
            snapshot("did:plc:alice", 3, &alice_keys),
            snapshot("did:plc:bob", u64::MAX, &bob_keys),
        ];
        let recipients = [
            recipient("did:plc:alice", ALICE_PHONE),
            recipient("did:plc:bob", BOB_PHONE),
        ];
        let view = healthy(&members, &snapshots, &recipients);

        let mut floor = BTreeMap::new();
        let update = verify_device_coverage(&view, &BTreeMap::new(), &floor).unwrap();
        assert!(update.confirmed().is_empty());
        raise_seq_floor(&mut floor, &update);
        assert!(floor.is_empty());

        // And in front of a reader who did look, the same epoch is refused outright.
        let resolved = BTreeMap::from([
            ("did:plc:alice", seen(3, &alice_keys)),
            ("did:plc:bob", seen(7, &bob_keys)),
        ]);
        assert!(verify_device_coverage(&view, &resolved, &floor).is_err());
    }

    #[test]
    fn a_reading_of_a_different_record_is_not_an_answer() {
        // A reader holding the member's *latest* record has answered a different question than the one
        // the epoch asked. ⚡ Citing an older record is legitimate, so this accuses nobody — it leaves
        // the claim unsettled, and an unsettled claim moves no floor.
        let members = members();
        let alice_keys = [ALICE_PHONE];
        let bob_old = [BOB_PHONE];
        let bob_new = [BOB_PHONE, BOB_LAPTOP];
        let snapshots = [
            snapshot("did:plc:alice", 3, &alice_keys),
            snapshot_at("did:plc:bob", "bafy-bob-old", 4, &bob_old),
        ];
        let recipients = [
            recipient("did:plc:alice", ALICE_PHONE),
            recipient("did:plc:bob", BOB_PHONE),
        ];
        let elsewhere = BTreeMap::from([
            ("did:plc:alice", seen(3, &alice_keys)),
            ("did:plc:bob", seen_at("bafy-bob-new", 12, &bob_new)),
        ]);
        let update = verify_device_coverage(
            &healthy(&members, &snapshots, &recipients),
            &elsewhere,
            &BTreeMap::new(),
        )
        .unwrap();
        assert_eq!(unverified_names(&update), ["did:plc:bob"]);
        assert!(!update.confirmed().contains_key("did:plc:bob"));
    }

    #[test]
    fn a_starved_member_escapes_by_minting_the_next_epoch_themselves() {
        // ⚡ D43's whole answer to starvation, as a test. Bob's new devices are ignored by a minter
        // citing an old snapshot; Bob then mints, cites his own current record, and from that height
        // on the floor is his — every later epoch that tried the old snapshot is refused.
        let members = members();
        let alice_keys = [ALICE_PHONE];
        let bob_old = [BOB_PHONE];
        let bob_new = [BOB_PHONE, BOB_LAPTOP];
        let mut floor = BTreeMap::new();

        let starving = [
            snapshot("did:plc:alice", 3, &alice_keys),
            snapshot_at("did:plc:bob", "bafy-bob-old", 4, &bob_old),
        ];
        let thin = [
            recipient("did:plc:alice", ALICE_PHONE),
            recipient("did:plc:bob", BOB_PHONE),
        ];
        let starved = healthy(&members, &starving, &thin);
        let old_records = BTreeMap::from([
            ("did:plc:alice", seen(3, &alice_keys)),
            ("did:plc:bob", seen_at("bafy-bob-old", 4, &bob_old)),
        ]);
        // ⚠ It is *accepted* — a stale snapshot is not a forgery, and refusing it would be the
        // freshness check that cannot exist.
        let update = verify_device_coverage(&starved, &old_records, &floor).unwrap();
        raise_seq_floor(&mut floor, &update);

        let bobs_own = [
            snapshot("did:plc:alice", 3, &alice_keys),
            snapshot_at("did:plc:bob", "bafy-bob-new", 12, &bob_new),
        ];
        let full = [
            recipient("did:plc:alice", ALICE_PHONE),
            recipient("did:plc:bob", BOB_PHONE),
            recipient("did:plc:bob", BOB_LAPTOP),
        ];
        let escape = healthy(&members, &bobs_own, &full);
        let new_records = BTreeMap::from([
            ("did:plc:alice", seen(3, &alice_keys)),
            ("did:plc:bob", seen_at("bafy-bob-new", 12, &bob_new)),
        ]);
        let update = verify_device_coverage(&escape, &new_records, &floor).unwrap();
        raise_seq_floor(&mut floor, &update);

        // And now the old snapshot is dead for everybody, not only for Bob. ⚠ For everybody who
        // *looked*: the floor is a fact a reader learned, so a reader who resolved nothing carries no
        // floor and is starved along with Bob until it does.
        assert_eq!(
            verify_device_coverage(&starved, &old_records, &floor),
            Err(CoverageRefusal::StaleIdentitySnapshot {
                did: "did:plc:bob".into(),
                floor: 12,
                cited: 4,
            })
        );
    }

    #[test]
    fn a_member_cannot_be_in_both_lists() {
        let members = members();
        let alice_keys = [ALICE_PHONE];
        let bob_keys = [BOB_PHONE];
        let snapshots = [
            snapshot("did:plc:alice", 3, &alice_keys),
            snapshot("did:plc:bob", 7, &bob_keys),
        ];
        let recipients = [
            recipient("did:plc:alice", ALICE_PHONE),
            recipient("did:plc:bob", BOB_PHONE),
        ];
        let view = CoverageView {
            members: &members,
            recipients: &recipients,
            snapshots: &snapshots,
            not_wrapped: &[NotWrapped {
                did: "did:plc:bob",
                identity_record_id: "bafy-bob",
                identity_seq: 7,
            }],
        };
        assert_eq!(
            verify_device_coverage(&view, &BTreeMap::new(), &BTreeMap::new()),
            Err(CoverageRefusal::ContradictoryDeviceClaim {
                did: "did:plc:bob".into(),
            })
        );
    }

    #[test]
    fn the_minters_key_must_be_one_of_the_minters_own() {
        let mine = [1u8; 32];
        let my_laptop = [3u8; 32];
        let stranger = [2u8; 32];
        let acting = [mine, my_laptop];
        assert_eq!(
            verify_minter_key("did:plc:alice", &mine, "did:plc:alice", &acting),
            Ok(())
        );
        // ⚡⚡ Delegated minting, in one line: a device key of the account's is as good as the identity
        // key, and the reader learned both from the same signed record.
        assert_eq!(
            verify_minter_key("did:plc:alice", &my_laptop, "did:plc:alice", &acting),
            Ok(())
        );
        // Right person, wrong key — an ex-member with any valid signing key would otherwise mint.
        assert!(verify_minter_key("did:plc:alice", &stranger, "did:plc:alice", &acting).is_err());
        // ⛔ And a device the caller left out of the acting set — revoked, expired, not yet begun —
        // is refused exactly like a stranger, which is what makes a withdrawal reach authority.
        assert!(verify_minter_key("did:plc:alice", &my_laptop, "did:plc:alice", &[mine]).is_err());
        // Right key, wrong name.
        assert!(verify_minter_key("did:plc:alice", &mine, "did:plc:bob", &acting).is_err());
    }
}
