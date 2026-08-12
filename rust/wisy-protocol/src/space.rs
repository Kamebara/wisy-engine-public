//! Spaces: a place whose name is computed from what its founder signed, so every copy of that
//! signature recomputes the same name.
//!
//! ## ⚡⚡ The one property everything here exists for
//!
//! **A Space's identity is its founding signature, and nothing else.** Not a row in an index, not an
//! address in a repository, not a domain, not a slug, and not whether its founder is still around.
//! `space_id` is a domain-separated hash of the immutable transcript the founder signed — so anybody
//! holding those bytes derives the same id, and a *copy* of the record is therefore evidence the
//! Space exists rather than a claim that it does.
//!
//! ⇒ that is what makes replication possible at all. A Space's genesis is written first into its
//! creator's repository and then, byte for byte, into the repository of everyone who takes part. Each
//! copy re-derives the id, re-checks the signature, and stands on its own. Losing the founder's copy
//! costs a Space nothing; losing every copy makes it **unavailable**, which is a different sentence
//! from deleted and must never be answered as one.
//!
//! ⛔ The previous scheme named a Space `<founderDid>~<rkey>` — derived from *where the record sat*.
//! That name cannot be recomputed from a copy, so a copy could not prove it was a copy, so nothing
//! but the founder's own repository (or an index's residual row) could ever attest that the Space
//! existed. There is no migration: an id in the old form is not a Space id here.
//!
//! ## What is signed, and what is not
//!
//! - **Genesis** is immutable. It carries no name, no logo and no configuration, precisely because
//!   those change and the id must not. What it carries is who founded it, when they said they did, a
//!   nonce, and the key that signed the whole thing.
//! - **Profile** is the mutable display record — name, description, logo — under a monotonic `seq`.
//! - **Policy** is the authority record: which keys may speak for the Space. Rooted at the genesis
//!   key, and every later policy is signed by a key the previous one authorised.
//!
//! ## ⚡⚡ Authority is a key, never a DID
//!
//! Every rule below compares **signing keys**, and no rule anywhere resolves a DID. A forged genesis
//! naming somebody else's DID in its `founder_did` field is not an attack on that person's Space — it
//! is *a different Space*, because the id is a hash of the whole transcript including the key that
//! signed it, and the two ids cannot collide. ⇒ `founder_did` is a display fact about the founder's
//! own claim, and it is never an input to a decision here.
//!
//! ⓘ Which means a verifier needs no network. A host that wants to show *and this really is that
//! person* compares the genesis key against the DID's published identity record, exactly as it does
//! everywhere else — a separate question, with a separate answer, that no rule here depends on.

use crate::framing::transcript;
use crate::info::{
    space_genesis_domain, space_id_domain, space_policy_domain, space_profile_domain,
};
use wisy_crypto::encoding::base32_crockford;
use wisy_crypto::hash::sha256;
use wisy_crypto::sign::{verify, Ed25519KeyPair};

/// Genesis record schema version. Bumped only on a shape change — and a shape change is a new id for
/// every Space written under it, since the version is inside the transcript the id hashes.
pub const SPACE_GENESIS_VERSION: u16 = 1;
/// Profile record schema version.
pub const SPACE_PROFILE_VERSION: u16 = 1;
/// Policy record schema version.
pub const SPACE_POLICY_VERSION: u16 = 1;

/// Bytes of founding entropy.
///
/// ⚡ It is what stops two Spaces founded by one account in the same second from being one Space. The
/// id is a hash of the transcript, and every other field in that transcript is something the founder
/// might legitimately repeat.
pub const SPACE_NONCE_LEN: usize = 16;

/// Most managers a policy may name — a bound so that verifying one is work an implementation chose
/// rather than work its author's record chose for it.
pub const MAX_SPACE_MANAGERS: usize = 64;

/// A Space's founding record: immutable, self-naming, and freely copyable.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpaceGenesis {
    /// Schema version.
    pub version: u16,
    /// The founder's DID, as they claimed it. ⚠ Display only — see the module note on authority.
    pub founder_did: String,
    /// When the founder says they founded it (an ISO-8601 string, opaque here).
    pub created_at: String,
    /// Founding entropy.
    pub nonce: [u8; SPACE_NONCE_LEN],
    /// The Ed25519 key that signed this genesis, raw. **The root of the Space's authority.**
    pub founder_signing_public: [u8; 32],
    /// The founder's signature over [`space_genesis_transcript`].
    pub signature: [u8; 64],
}

/// One key a policy authorises to speak for a Space.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpaceManager {
    /// The manager's DID. ⚠ Display only, exactly as [`SpaceGenesis::founder_did`] is.
    pub did: String,
    /// The Ed25519 key that decides. This is the field every rule reads.
    pub signing_public: [u8; 32],
}

/// The mutable display record: what a person reads when they arrive.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpaceProfile {
    /// Schema version.
    pub version: u16,
    /// Which Space this is about.
    pub space_id: String,
    /// Monotonic revision. A profile replaces one already held only when this is strictly greater.
    pub seq: u64,
    /// When the signer says they wrote it (ISO-8601, opaque).
    pub updated_at: String,
    /// The Space's name.
    pub name: String,
    /// A short description.
    pub description: Option<String>,
    /// A logo reference (a blob CID or URL, opaque here).
    pub logo: Option<String>,
    /// Who signed it, as they claimed. Display only.
    pub signer_did: String,
    /// The key that signed it. This is what is measured against the Space's authority.
    pub signer_signing_public: [u8; 32],
    /// The signature over [`space_profile_transcript`].
    pub signature: [u8; 64],
}

/// The authority record: which keys may speak for a Space.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpacePolicy {
    /// Schema version.
    pub version: u16,
    /// Which Space this is about.
    pub space_id: String,
    /// Monotonic revision, on its own ladder — a policy and a profile do not share a counter.
    pub seq: u64,
    /// When the signer says they wrote it (ISO-8601, opaque).
    pub updated_at: String,
    /// The keys this policy authorises, besides the genesis key, which is authorised by construction.
    pub managers: Vec<SpaceManager>,
    /// Who signed it, as they claimed. Display only.
    pub signer_did: String,
    /// The key that signed it.
    pub signer_signing_public: [u8; 32],
    /// The signature over [`space_policy_transcript`].
    pub signature: [u8; 64],
}

/// Why a Space record is not admissible.
///
/// ⚡ Named rather than coarse, because each of these is a **different thing to tell somebody**: a
/// mangled byte and a stranger's signature both fail a verification, and only one of them means the
/// record was addressed to a different Space.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum SpaceRefusal {
    /// The signature does not verify under the key the record itself carries.
    NotSignedByItsOwnKey,
    /// A record schema version this implementation does not serve.
    UnsupportedVersion {
        /// The version the record claims.
        claimed: u16,
    },
    /// The record names a Space other than the one it was read for.
    WrongSpace {
        /// The id the record names.
        claimed: String,
        /// The id it was checked against.
        expected: String,
    },
    /// The signing key is not one this Space's authority names.
    NotAuthorised,
    /// The revision does not advance on the one already held.
    ///
    /// ⚠ Equal is refused as well as lower. Two different records at one `seq` are a contradiction by
    /// their own author, and quietly preferring whichever arrived second is how an index answers a
    /// question its own data does not settle.
    SequenceDidNotAdvance {
        /// The revision the record claims.
        claimed: u64,
        /// The revision already held.
        held: u64,
    },
    /// The policy names more managers than [`MAX_SPACE_MANAGERS`].
    TooManyManagers {
        /// How many it names.
        count: usize,
    },
}

impl SpaceRefusal {
    /// The same objection with no value in it — the sentence a binding hands a host.
    pub fn reason(&self) -> &'static str {
        match self {
            SpaceRefusal::NotSignedByItsOwnKey => "a space record is not signed by its own key",
            SpaceRefusal::UnsupportedVersion { .. } => {
                "a space record claims an unsupported version"
            }
            SpaceRefusal::WrongSpace { .. } => "a space record belongs to a different space",
            SpaceRefusal::NotAuthorised => {
                "a space record is signed by a key this space does not authorise"
            }
            SpaceRefusal::SequenceDidNotAdvance { .. } => {
                "a space record does not advance on the one held"
            }
            SpaceRefusal::TooManyManagers { .. } => {
                "a space policy names more managers than the protocol allows"
            }
        }
    }
}

impl core::fmt::Display for SpaceRefusal {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            SpaceRefusal::NotSignedByItsOwnKey => f.write_str(self.reason()),
            SpaceRefusal::UnsupportedVersion { claimed } => {
                write!(f, "space record version {claimed} is not served")
            }
            SpaceRefusal::WrongSpace { claimed, expected } => {
                write!(f, "space record names {claimed}, read for {expected}")
            }
            SpaceRefusal::NotAuthorised => f.write_str(self.reason()),
            SpaceRefusal::SequenceDidNotAdvance { claimed, held } => {
                write!(f, "space record seq {claimed} does not advance on {held}")
            }
            SpaceRefusal::TooManyManagers { count } => {
                write!(f, "space policy names {count} managers")
            }
        }
    }
}

impl std::error::Error for SpaceRefusal {}

/// Convenience alias for the results in this module.
pub type Result<T> = core::result::Result<T, SpaceRefusal>;

// --- genesis -----------------------------------------------------------------

/// The canonical bytes a Space's founding signature covers.
///
/// ⚠⚠ **Frozen.** Every field here is inside the id, so adding, removing or reordering one renames
/// every Space that has ever existed. That is the cost the immutability is worth paying: everything
/// that could sensibly want to change lives in the profile or the policy instead.
pub fn space_genesis_transcript(
    version: u16,
    founder_did: &str,
    created_at: &str,
    nonce: &[u8; SPACE_NONCE_LEN],
    founder_signing_public: &[u8; 32],
) -> Vec<u8> {
    transcript(space_genesis_domain())
        .u64(version as u64)
        .text(founder_did)
        .text(created_at)
        .field(nonce)
        .field(founder_signing_public)
        .into_bytes()
}

/// The transcript of one genesis value.
fn genesis_bytes(g: &SpaceGenesis) -> Vec<u8> {
    space_genesis_transcript(
        g.version,
        &g.founder_did,
        &g.created_at,
        &g.nonce,
        &g.founder_signing_public,
    )
}

/// A Space's durable id: a domain-separated hash of its own signed genesis transcript.
///
/// ⓘ **Crockford Base32, where the engine's other derived ids are Base64.** A record id travels
/// inside JSON; a Space id travels inside a URL and gets read aloud, and standard Base64's `/` ends a
/// path segment. One value, one encoding — the id is never re-encoded anywhere.
pub fn space_id(signed_genesis_transcript: &[u8]) -> String {
    base32_crockford(&sha256(
        &transcript(space_id_domain())
            .field(signed_genesis_transcript)
            .into_bytes(),
    ))
}

/// Sign a Space's genesis.
pub fn sign_space_genesis(
    signing: &Ed25519KeyPair,
    version: u16,
    founder_did: &str,
    created_at: &str,
    nonce: &[u8; SPACE_NONCE_LEN],
) -> [u8; 64] {
    signing.sign(&space_genesis_transcript(
        version,
        founder_did,
        created_at,
        nonce,
        &signing.public_bytes(),
    ))
}

/// Verify a genesis and return the Space id it derives to.
///
/// ⚡⚡ **This is the whole of what a replica has to satisfy.** It reads no index, resolves no DID and
/// asks no server, so a copy found in a stranger's repository is as good as the founder's own — which
/// is the only reason a Space can outlive the account that started it.
pub fn verify_space_genesis(g: &SpaceGenesis) -> Result<String> {
    if g.version != SPACE_GENESIS_VERSION {
        return Err(SpaceRefusal::UnsupportedVersion { claimed: g.version });
    }
    let bytes = genesis_bytes(g);
    verify(&g.founder_signing_public, &bytes, &g.signature)
        .map_err(|_| SpaceRefusal::NotSignedByItsOwnKey)?;
    Ok(space_id(&bytes))
}

// --- profile -----------------------------------------------------------------

/// The canonical bytes a Space profile's signature covers.
pub fn space_profile_transcript(p: &SpaceProfile) -> Vec<u8> {
    transcript(space_profile_domain())
        .u64(p.version as u64)
        .text(&p.space_id)
        .u64(p.seq)
        .text(&p.updated_at)
        .text(&p.name)
        .opt_text(p.description.as_deref())
        .opt_text(p.logo.as_deref())
        .text(&p.signer_did)
        .field(&p.signer_signing_public)
        .into_bytes()
}

/// Sign a Space profile. The signer's own key is written into the transcript, so a record cannot be
/// re-attributed by editing the field beside the signature.
pub fn sign_space_profile(signing: &Ed25519KeyPair, p: &SpaceProfile) -> [u8; 64] {
    let mut with_key = p.clone();
    with_key.signer_signing_public = signing.public_bytes();
    signing.sign(&space_profile_transcript(&with_key))
}

/// Verify a Space profile against a Space's id and its current authority.
///
/// `held` is the `seq` of the profile already accepted for this Space, if any.
pub fn verify_space_profile(
    p: &SpaceProfile,
    space_id: &str,
    authority: &[[u8; 32]],
    held: Option<u64>,
) -> Result<()> {
    if p.version != SPACE_PROFILE_VERSION {
        return Err(SpaceRefusal::UnsupportedVersion { claimed: p.version });
    }
    if p.space_id != space_id {
        return Err(SpaceRefusal::WrongSpace {
            claimed: p.space_id.clone(),
            expected: space_id.to_string(),
        });
    }
    verify(
        &p.signer_signing_public,
        &space_profile_transcript(p),
        &p.signature,
    )
    .map_err(|_| SpaceRefusal::NotSignedByItsOwnKey)?;
    if !authority.contains(&p.signer_signing_public) {
        return Err(SpaceRefusal::NotAuthorised);
    }
    advances(p.seq, held)
}

// --- policy ------------------------------------------------------------------

/// The canonical bytes a Space policy's signature covers.
///
/// ⓘ Managers are sorted by key, so two clients holding one manager list sign the same bytes whatever
/// order they assembled it in — the same reason an identity record sorts its device list.
pub fn space_policy_transcript(p: &SpacePolicy) -> Vec<u8> {
    let mut managers: Vec<&SpaceManager> = p.managers.iter().collect();
    managers.sort_by_key(|m| m.signing_public);

    let mut w = transcript(space_policy_domain())
        .u64(p.version as u64)
        .text(&p.space_id)
        .u64(p.seq)
        .text(&p.updated_at)
        .text(&p.signer_did)
        .field(&p.signer_signing_public)
        .u64(managers.len() as u64);
    for m in managers {
        w = w.text(&m.did).field(&m.signing_public);
    }
    w.into_bytes()
}

/// Sign a Space policy.
pub fn sign_space_policy(signing: &Ed25519KeyPair, p: &SpacePolicy) -> [u8; 64] {
    let mut with_key = p.clone();
    with_key.signer_signing_public = signing.public_bytes();
    signing.sign(&space_policy_transcript(&with_key))
}

/// The keys a Space authorises: the genesis key, plus whatever its current verified policy names.
///
/// ⚡⚡ **The genesis key is in here unconditionally, and that is the succession rule, not an
/// oversight.** A policy that dropped the founder's own key could be published by a manager the
/// founder had added — which would be an account taking a Space away from the person who made it, and
/// nothing on the network could undo it. ⚠ The honest residual: a founder therefore cannot resign,
/// and a compromised founding key cannot be rotated out. Both need a signed transition the founder
/// themself authors, and that is a later record, not a policy field.
pub fn space_authority(genesis_key: &[u8; 32], policy: Option<&SpacePolicy>) -> Vec<[u8; 32]> {
    let mut keys = vec![*genesis_key];
    if let Some(p) = policy {
        for m in &p.managers {
            if !keys.contains(&m.signing_public) {
                keys.push(m.signing_public);
            }
        }
    }
    keys
}

/// Verify a Space policy against the Space's genesis key and the policy currently held.
///
/// A policy is admissible when it is signed by a key the **previous** policy authorised — which, at
/// the root, is the genesis key alone. That is the chain: authority is only ever handed on by
/// somebody who already had it.
pub fn verify_space_policy(
    p: &SpacePolicy,
    space_id: &str,
    genesis_key: &[u8; 32],
    previous: Option<&SpacePolicy>,
) -> Result<()> {
    if p.version != SPACE_POLICY_VERSION {
        return Err(SpaceRefusal::UnsupportedVersion { claimed: p.version });
    }
    if p.space_id != space_id {
        return Err(SpaceRefusal::WrongSpace {
            claimed: p.space_id.clone(),
            expected: space_id.to_string(),
        });
    }
    if p.managers.len() > MAX_SPACE_MANAGERS {
        return Err(SpaceRefusal::TooManyManagers {
            count: p.managers.len(),
        });
    }
    verify(
        &p.signer_signing_public,
        &space_policy_transcript(p),
        &p.signature,
    )
    .map_err(|_| SpaceRefusal::NotSignedByItsOwnKey)?;
    if !space_authority(genesis_key, previous).contains(&p.signer_signing_public) {
        return Err(SpaceRefusal::NotAuthorised);
    }
    advances(p.seq, previous.map(|q| q.seq))
}

fn advances(claimed: u64, held: Option<u64>) -> Result<()> {
    match held {
        Some(held) if claimed <= held => Err(SpaceRefusal::SequenceDidNotAdvance { claimed, held }),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(byte: u8) -> Ed25519KeyPair {
        Ed25519KeyPair::from_seed(&[byte; 32])
    }

    fn genesis_by(k: &Ed25519KeyPair, did: &str) -> SpaceGenesis {
        let nonce = [7u8; SPACE_NONCE_LEN];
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

    fn profile_for(k: &Ed25519KeyPair, space_id: &str, seq: u64, name: &str) -> SpaceProfile {
        let mut p = SpaceProfile {
            version: SPACE_PROFILE_VERSION,
            space_id: space_id.to_string(),
            seq,
            updated_at: "2026-08-13T00:00:01.000Z".to_string(),
            name: name.to_string(),
            description: None,
            logo: None,
            signer_did: "did:plc:founder".to_string(),
            signer_signing_public: k.public_bytes(),
            signature: [0u8; 64],
        };
        p.signature = sign_space_profile(k, &p);
        p
    }

    fn policy_for(
        k: &Ed25519KeyPair,
        space_id: &str,
        seq: u64,
        managers: Vec<SpaceManager>,
    ) -> SpacePolicy {
        let mut p = SpacePolicy {
            version: SPACE_POLICY_VERSION,
            space_id: space_id.to_string(),
            seq,
            updated_at: "2026-08-13T00:00:02.000Z".to_string(),
            managers,
            signer_did: "did:plc:founder".to_string(),
            signer_signing_public: k.public_bytes(),
            signature: [0u8; 64],
        };
        p.signature = sign_space_policy(k, &p);
        p
    }

    #[test]
    fn the_id_is_a_function_of_the_signed_bytes_and_of_nothing_else() {
        // ⚡⚡ The property replication rests on: two readers holding the same signature, in different
        // repositories, at different addresses, derive one id.
        let k = key(1);
        let g = genesis_by(&k, "did:plc:founder");
        let founder_copy = verify_space_genesis(&g).unwrap();
        let participant_copy = verify_space_genesis(&g.clone()).unwrap();
        assert_eq!(founder_copy, participant_copy);
        assert_eq!(founder_copy, space_id(&genesis_bytes(&g)));
    }

    #[test]
    fn one_flipped_byte_is_refused_rather_than_renamed() {
        let k = key(1);
        let mut g = genesis_by(&k, "did:plc:founder");
        g.created_at = "2026-08-13T00:00:00.001Z".to_string();
        assert_eq!(
            verify_space_genesis(&g),
            Err(SpaceRefusal::NotSignedByItsOwnKey)
        );
    }

    #[test]
    fn a_stranger_naming_the_founder_founds_a_different_space() {
        // ⚡⚡ The reason no rule here resolves a DID. Copying somebody's `founder_did` produces its own
        // id, so the forgery cannot land on the Space it is impersonating.
        let real = genesis_by(&key(1), "did:plc:founder");
        let forged = genesis_by(&key(2), "did:plc:founder");
        assert_ne!(
            verify_space_genesis(&real).unwrap(),
            verify_space_genesis(&forged).unwrap()
        );
    }

    #[test]
    fn the_nonce_separates_two_spaces_founded_in_one_instant() {
        let k = key(1);
        let a = genesis_by(&k, "did:plc:founder");
        let mut b = a.clone();
        b.nonce = [9u8; SPACE_NONCE_LEN];
        b.signature = sign_space_genesis(&k, b.version, &b.founder_did, &b.created_at, &b.nonce);
        assert_ne!(
            verify_space_genesis(&a).unwrap(),
            verify_space_genesis(&b).unwrap()
        );
    }

    #[test]
    fn a_profile_needs_the_space_and_the_authority_it_names() {
        let founder = key(1);
        let stranger = key(2);
        let g = genesis_by(&founder, "did:plc:founder");
        let id = verify_space_genesis(&g).unwrap();
        let authority = space_authority(&g.founder_signing_public, None);

        let good = profile_for(&founder, &id, 1, "Kamebara");
        assert_eq!(verify_space_profile(&good, &id, &authority, None), Ok(()));

        let outsider = profile_for(&stranger, &id, 1, "Kamebara");
        assert_eq!(
            verify_space_profile(&outsider, &id, &authority, None),
            Err(SpaceRefusal::NotAuthorised)
        );

        let elsewhere = profile_for(&founder, "OTHERSPACE", 1, "Kamebara");
        assert!(matches!(
            verify_space_profile(&elsewhere, &id, &authority, None),
            Err(SpaceRefusal::WrongSpace { .. })
        ));
    }

    #[test]
    fn a_profile_at_a_sequence_already_held_is_refused() {
        let founder = key(1);
        let g = genesis_by(&founder, "did:plc:founder");
        let id = verify_space_genesis(&g).unwrap();
        let authority = space_authority(&g.founder_signing_public, None);
        let p = profile_for(&founder, &id, 4, "Kamebara");
        assert!(matches!(
            verify_space_profile(&p, &id, &authority, Some(4)),
            Err(SpaceRefusal::SequenceDidNotAdvance { .. })
        ));
        assert_eq!(verify_space_profile(&p, &id, &authority, Some(3)), Ok(()));
    }

    #[test]
    fn authority_is_handed_on_only_by_somebody_who_had_it() {
        let founder = key(1);
        let manager = key(2);
        let stranger = key(3);
        let g = genesis_by(&founder, "did:plc:founder");
        let id = verify_space_genesis(&g).unwrap();

        // A stranger cannot write the first policy.
        let usurped = policy_for(&stranger, &id, 1, vec![]);
        assert_eq!(
            verify_space_policy(&usurped, &id, &g.founder_signing_public, None),
            Err(SpaceRefusal::NotAuthorised)
        );

        // The founder can, and it admits a manager.
        let first = policy_for(
            &founder,
            &id,
            1,
            vec![SpaceManager {
                did: "did:plc:manager".to_string(),
                signing_public: manager.public_bytes(),
            }],
        );
        assert_eq!(
            verify_space_policy(&first, &id, &g.founder_signing_public, None),
            Ok(())
        );

        // The manager can now write a profile, and the next policy.
        let authority = space_authority(&g.founder_signing_public, Some(&first));
        let by_manager = profile_for(&manager, &id, 1, "Kamebara");
        assert_eq!(
            verify_space_profile(&by_manager, &id, &authority, None),
            Ok(())
        );
        let second = policy_for(&manager, &id, 2, vec![]);
        assert_eq!(
            verify_space_policy(&second, &id, &g.founder_signing_public, Some(&first)),
            Ok(())
        );
    }

    #[test]
    fn the_founding_key_cannot_be_dropped_by_a_policy() {
        // ⚡ Stated as a test because the alternative is silent: a manager publishing a policy that
        // omits the founder would otherwise take the Space away from the person who made it.
        let founder = key(1);
        let manager = key(2);
        let g = genesis_by(&founder, "did:plc:founder");
        let id = verify_space_genesis(&g).unwrap();
        let purge = policy_for(
            &manager,
            &id,
            2,
            vec![SpaceManager {
                did: "did:plc:manager".to_string(),
                signing_public: manager.public_bytes(),
            }],
        );
        assert!(space_authority(&g.founder_signing_public, Some(&purge))
            .contains(&g.founder_signing_public));
    }

    #[test]
    fn a_manager_list_signs_the_same_bytes_in_any_order() {
        let founder = key(1);
        let g = genesis_by(&founder, "did:plc:founder");
        let id = verify_space_genesis(&g).unwrap();
        let a = SpaceManager {
            did: "did:plc:a".to_string(),
            signing_public: key(4).public_bytes(),
        };
        let b = SpaceManager {
            did: "did:plc:b".to_string(),
            signing_public: key(5).public_bytes(),
        };
        let one = policy_for(&founder, &id, 1, vec![a.clone(), b.clone()]);
        let other = policy_for(&founder, &id, 1, vec![b, a]);
        assert_eq!(
            space_policy_transcript(&one),
            space_policy_transcript(&other)
        );
    }

    #[test]
    fn the_genesis_transcript_is_written_out_to_the_byte() {
        // ⚠⚠ By hand rather than through the encoder, so this fails if the framing moves instead of
        // agreeing with it. These bytes are every Space's name.
        let k = key(1);
        let nonce = [7u8; SPACE_NONCE_LEN];
        let f = |b: &[u8]| {
            let mut out = (b.len() as u32).to_le_bytes().to_vec();
            out.extend_from_slice(b);
            out
        };
        let want: Vec<u8> = [
            f(space_genesis_domain().as_bytes()),
            1u64.to_le_bytes().to_vec(),
            f(b"did:plc:founder"),
            f(b"2026-08-13T00:00:00.000Z"),
            f(&nonce),
            f(&k.public_bytes()),
        ]
        .concat();
        assert_eq!(
            space_genesis_transcript(
                1,
                "did:plc:founder",
                "2026-08-13T00:00:00.000Z",
                &nonce,
                &k.public_bytes()
            ),
            want
        );
        assert_eq!(space_id(&want).len(), 52);
    }

    #[test]
    fn an_unsupported_version_is_refused_by_number() {
        let k = key(1);
        let mut g = genesis_by(&k, "did:plc:founder");
        g.version = 2;
        assert_eq!(
            verify_space_genesis(&g),
            Err(SpaceRefusal::UnsupportedVersion { claimed: 2 })
        );
    }
}
