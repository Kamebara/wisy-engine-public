//! The deterministic, signed member-set snapshot — the epoch recipient authority.
//!
//! Every client must compute the SAME bytes for the same membership, so the epoch wrap set can be
//! anchored to a signed hash rather than a mutable registry. Entries are sorted by DID and each binds
//! the member's ECDH and ML-KEM fingerprints plus role; the canonical join is hashed with SHA-256.
//!
//! Ported from `computeMemberSet` in the reference client. DIDs are ASCII, so Rust's byte-wise sort
//! matches the reference's JavaScript string sort exactly.

use wisy_crypto::hash::sha256_b64;

/// A member's role within a channel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    /// Channel operator.
    Operator,
    /// Ordinary member.
    Member,
}

impl Role {
    fn as_str(self) -> &'static str {
        match self {
            Role::Operator => "operator",
            Role::Member => "member",
        }
    }
}

/// A member as seen when building the set — with the raw public keys the fingerprints hash over.
#[derive(Clone)]
pub struct MemberDescriptor {
    /// The member's DID.
    pub did: String,
    /// Raw uncompressed SEC1 ECDH public point (65 bytes).
    pub ecdh_public: Vec<u8>,
    /// Raw ML-KEM-768 public key bytes, if the member has published one.
    pub mlkem_public: Option<Vec<u8>>,
    /// The member's role.
    pub role: Role,
}

/// One entry of the deterministic member-set snapshot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MemberSetEntry {
    /// The member's DID.
    pub did: String,
    /// Base64 SHA-256 fingerprint of the ECDH public point.
    pub ecdh_fp: String,
    /// Base64 SHA-256 fingerprint of the ML-KEM public key, or empty if none.
    pub mlkem_fp: String,
    /// The member's role.
    pub role: Role,
}

/// Build the sorted member-set snapshot and its Base64 SHA-256 hash.
pub fn compute_member_set(members: &[MemberDescriptor]) -> (Vec<MemberSetEntry>, String) {
    let mut entries: Vec<MemberSetEntry> = members
        .iter()
        .map(|m| MemberSetEntry {
            did: m.did.clone(),
            ecdh_fp: sha256_b64(&m.ecdh_public),
            mlkem_fp: match &m.mlkem_public {
                Some(pk) => sha256_b64(pk),
                None => String::new(),
            },
            role: m.role,
        })
        .collect();
    entries.sort_by(|a, b| a.did.cmp(&b.did));

    let hash = member_set_hash(&entries);
    (entries, hash)
}

/// The Base64 SHA-256 of a snapshot that already exists.
///
/// A verifier is handed the snapshot and the signed hash as two separate things, and the signature
/// covers only the hash. Recomputing it here is what stops a member set from being swapped for
/// another one under a signature that still checks out.
///
/// The entries are hashed in the order given, deliberately: the canonical form is DID-sorted, so a
/// list that arrives out of order produces a different hash and is refused rather than quietly
/// repaired.
pub fn member_set_hash(entries: &[MemberSetEntry]) -> String {
    let canonical = entries
        .iter()
        .map(|e| format!("{}|{}|{}|{}", e.did, e.ecdh_fp, e.mlkem_fp, e.role.as_str()))
        .collect::<Vec<_>>()
        .join("\n");
    sha256_b64(canonical.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn member(did: &str, ecdh_byte: u8) -> MemberDescriptor {
        MemberDescriptor {
            did: did.to_string(),
            ecdh_public: vec![ecdh_byte; 65],
            mlkem_public: None,
            role: Role::Member,
        }
    }

    #[test]
    fn empty_set_hashes_empty_string() {
        // Canonical form of an empty set is "", so the hash is SHA-256("") in Base64.
        let (entries, hash) = compute_member_set(&[]);
        assert!(entries.is_empty());
        assert_eq!(hash, "47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=");
    }

    #[test]
    fn ordering_is_deterministic_regardless_of_input_order() {
        let forward = compute_member_set(&[member("did:plc:aaa", 1), member("did:plc:bbb", 2)]);
        let reversed = compute_member_set(&[member("did:plc:bbb", 2), member("did:plc:aaa", 1)]);
        assert_eq!(forward.1, reversed.1);
        assert_eq!(forward.0[0].did, "did:plc:aaa");
    }

    #[test]
    fn role_and_mlkem_change_the_hash() {
        let base = compute_member_set(&[member("did:plc:aaa", 1)]).1;

        let mut operator = member("did:plc:aaa", 1);
        operator.role = Role::Operator;
        assert_ne!(compute_member_set(&[operator]).1, base);

        let mut with_kem = member("did:plc:aaa", 1);
        with_kem.mlkem_public = Some(vec![9u8; 1184]);
        assert_ne!(compute_member_set(&[with_kem]).1, base);
    }
}
