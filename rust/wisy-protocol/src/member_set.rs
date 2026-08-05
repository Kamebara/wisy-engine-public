//! The deterministic, signed member-set snapshot — who was in the channel, and in what role.
//!
//! Every client must compute the SAME bytes for the same membership, so a transition can be judged
//! against a signed hash rather than a mutable registry. Entries are sorted by DID and the canonical
//! form is hashed with SHA-256.
//!
//! ⚡⚡ **An entry is a DID and a role, and nothing about keys.** Until protocol 5 it also bound the
//! member's identity ECDH and ML-KEM fingerprints, and that was load-bearing for exactly one reason:
//! the wrap recipient *was* the identity key, so pinning the fingerprint into the signed set is what
//! stopped a minter from wrapping to a key of its own choosing and calling it Bob's. D33 moved the
//! recipient to a device key and D43 moved the authority with it — a member's keys are now stated by
//! the epoch's own `deviceSnapshot`, as `(did, identityCid, identitySeq, keyIds)` under the same
//! signature. ⇒ the fingerprints here answer no question any verifier still asks, and an ML-KEM
//! fingerprint that is now always empty is worse than absent: a permanently blank field in a canonical
//! form is a field two implementations can disagree about the encoding of.
//!
//! ⓘ The canonical form is a [`crate::framing`] transcript rather than a pipe-joined string, for the
//! reason D39.1 gives about labels: a separator works by being remembered, and a length prefix does not
//! have to be. Nothing could carry a `|` here — DIDs and Base64 have none — which is precisely the kind
//! of quiet assumption the break is the moment to stop making.

use crate::framing::transcript;
use wisy_crypto::hash::sha256_b64;

/// The domain the member-set hash is taken over.
///
/// ⬜ Already `wisy|v5|`, and it joins [`crate::info::LABELS`] with the other signing-transcript
/// domains — same class of thing, and since D39.1 the same encoder.
const MEMBER_SET_DOMAIN: &str = "wisy|v5|member-set";

/// A member's role within a channel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    /// Channel operator.
    Operator,
    /// Ordinary member.
    Member,
}

impl Role {
    /// The canonical wire token for this role.
    ///
    /// ⚡ On the type that owns it, like every other wire token in this crate ([`crate::policy`]): a
    /// token written in two places is a token two people can change one of.
    pub fn as_wire(self) -> &'static str {
        match self {
            Role::Operator => "operator",
            Role::Member => "member",
        }
    }
}

/// One entry of the deterministic member-set snapshot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MemberSetEntry {
    /// The member's DID.
    pub did: String,
    /// The member's role.
    pub role: Role,
}

/// Canonicalise a membership into the sorted snapshot and its Base64 SHA-256 hash.
///
/// ⓘ This is the **minter's** entry point and it sorts; [`member_set_hash`] is the verifier's and does
/// not. Two functions rather than one because that difference is the check: a list that arrives out of
/// order is refused, not quietly repaired.
pub fn compute_member_set(members: &[MemberSetEntry]) -> (Vec<MemberSetEntry>, String) {
    let mut entries = members.to_vec();
    entries.sort_by(|a, b| a.did.cmp(&b.did));
    let hash = member_set_hash(&entries);
    (entries, hash)
}

/// Whether a snapshot is in the only order its hash means anything in.
///
/// ⚡⚡ **Recomputing the hash proves the list was not swapped for another one; it cannot prove the
/// list is canonical.** [`member_set_hash`] hashes the entries as they arrive, so a minter that sorts
/// nothing and hashes what it published produces a bundle every signature and digest check passes —
/// the recomputation only ever agrees with itself. Order is a separate assertion or it is not made at
/// all.
///
/// ⚠⚠ And it is asserted **strictly**, `did[i] < did[i+1]`, which also rules out one DID appearing
/// twice. That is the fault worth naming: a set listing Alice as `member` and again as `operator`
/// gives two answers to a question every admission rule asks once, and which answer a verifier reaches
/// first is an implementation detail rather than a rule.
pub fn is_canonical(entries: &[MemberSetEntry]) -> bool {
    entries.windows(2).all(|pair| pair[0].did < pair[1].did)
}

/// The Base64 SHA-256 of a snapshot that already exists.
///
/// A verifier is handed the snapshot and the signed hash as two separate things, and the signature
/// covers only the hash. Recomputing it here is what stops a member set from being swapped for
/// another one under a signature that still checks out.
///
/// The entries are hashed in the order given, deliberately: an honest list is DID-sorted, so a list
/// that arrives out of order under a signature made over the *sorted* hash is refused rather than
/// quietly repaired. ⚠ That is the only unsorted list this catches — see [`is_canonical`] for the one
/// it cannot.
pub fn member_set_hash(entries: &[MemberSetEntry]) -> String {
    let mut w = transcript(MEMBER_SET_DOMAIN).u64(entries.len() as u64);
    for e in entries {
        w = w.text(&e.did).text(e.role.as_wire());
    }
    sha256_b64(&w.into_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn member(did: &str) -> MemberSetEntry {
        MemberSetEntry {
            did: did.to_string(),
            role: Role::Member,
        }
    }

    #[test]
    fn ordering_is_deterministic_regardless_of_input_order() {
        let forward = compute_member_set(&[member("did:plc:aaa"), member("did:plc:bbb")]);
        let reversed = compute_member_set(&[member("did:plc:bbb"), member("did:plc:aaa")]);
        assert_eq!(forward.1, reversed.1);
        assert_eq!(forward.0[0].did, "did:plc:aaa");
    }

    #[test]
    fn an_empty_set_is_a_stated_case_and_not_an_empty_string() {
        // ⓘ It used to hash the empty string, i.e. SHA-256("") — a value anybody can produce without
        // knowing what it is about. Under the transcript an empty set says *this domain, zero members*.
        let (entries, hash) = compute_member_set(&[]);
        assert!(entries.is_empty());
        assert_ne!(hash, sha256_b64(b""));
        assert_eq!(hash, member_set_hash(&[]));
    }

    #[test]
    fn the_role_changes_the_hash() {
        let base = compute_member_set(&[member("did:plc:aaa")]).1;
        let operator = MemberSetEntry {
            did: "did:plc:aaa".into(),
            role: Role::Operator,
        };
        assert_ne!(compute_member_set(&[operator]).1, base);
    }

    #[test]
    fn a_did_cannot_borrow_its_neighbours_bytes() {
        // ⚡⚡ The property the framing buys, stated over the thing it protects. Under the old
        // pipe-joined form these two sets differed only in where a boundary was drawn; both wrote the
        // same characters in the same order, and the hash could not tell them apart if a DID were ever
        // able to contain the separator. It cannot — which is why this was an assumption rather than a
        // check, and why the break is the moment to make it neither.
        let split = compute_member_set(&[member("did:plc:aaa"), member("did:plc:bbb")]).1;
        let joined = compute_member_set(&[member("did:plc:aaadid:plc:bbb")]).1;
        assert_ne!(split, joined);
    }

    #[test]
    fn the_verifier_does_not_repair_an_unsorted_list() {
        let sorted = compute_member_set(&[member("did:plc:aaa"), member("did:plc:bbb")]).1;
        let arrived = [member("did:plc:bbb"), member("did:plc:aaa")];
        assert_ne!(member_set_hash(&arrived), sorted);
    }

    #[test]
    fn an_unsorted_list_hashed_by_its_own_author_still_agrees_with_itself() {
        // ⚡⚡ Why `is_canonical` has to exist. The hash catches a list swapped *under* a signature; it
        // cannot catch a minter that never sorted, because that minter signs the hash of what it
        // published and the recomputation reproduces it exactly.
        let arrived = [member("did:plc:bbb"), member("did:plc:aaa")];
        assert_eq!(member_set_hash(&arrived), member_set_hash(&arrived));
        assert!(!is_canonical(&arrived));
        assert!(is_canonical(&compute_member_set(&arrived).0));
    }

    #[test]
    fn one_did_cannot_hold_two_roles() {
        let twice = [
            member("did:plc:aaa"),
            MemberSetEntry {
                did: "did:plc:aaa".into(),
                role: Role::Operator,
            },
        ];
        // Sorted by DID and still not canonical: strict order is what makes a duplicate expressible
        // only as a fault. ⓘ `compute_member_set` cannot repair this one either — sorting a duplicate
        // leaves a duplicate, which is why the check is on the verifier's side.
        assert!(!is_canonical(&twice));
        assert!(!is_canonical(&compute_member_set(&twice).0));
    }

    #[test]
    fn a_set_of_one_and_a_set_of_none_are_canonical() {
        assert!(is_canonical(&[]));
        assert!(is_canonical(&[member("did:plc:aaa")]));
    }
}
