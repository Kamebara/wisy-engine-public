//! One account's signed statement of **what a collection of its own currently contains**.
//!
//! ## ⛔⛔ What this buys, and the far larger thing it does not
//!
//! Without a head, a reader holding one record knows that record exists and nothing else. It cannot
//! tell *the issuer published one statement* from *the issuer published forty and I was served one* —
//! so a definitive negative is unreachable and a rollback is invisible. A head fixes the first: the
//! commitment says how many there are and which, so an index that quietly drops records stops being
//! able to do it silently.
//!
//! ⛔⛔ **It does not fix the second, and the round that first drafted it claimed it did.** *This is
//! current* and *this was current* are the same bytes: revision 1 is the head to a reader holding only
//! revision 1 and history to a reader holding revision 2, and no field the issuer writes changes that,
//! because the issuer chooses every field. ⇒ the answer comes from the reader's **set**, and a head
//! moves trust-on-first-observation onto the head rather than removing it. Measured, `tests/heads.rs`.
//!
//! ⇒ [`crate::authz::CollectionHead`] therefore ships **with** a reader-side floor
//! ([[Q38]]'s ruling: automatic TOFU), and the type that a resolver hands back says out loud whether
//! this was a first sight or a position the reader had already established. Hiding that difference in
//! an `Ok` is what the whole ruling refuses.
//!
//! ## ⚡ The transcript, field by field
//!
//! | | why it is in the signature |
//! |---|---|
//! | `owner` | otherwise anybody's head is everybody's |
//! | `collection` as a path | otherwise a head over one collection speaks for a sibling — the `space:abcd` inside `space:abc` fault |
//! | `revision` | the monotonic position a floor compares |
//! | `previous` | otherwise two heads at one revision are indistinguishable from a chain; naming the predecessor makes a gap detectable |
//! | `live_set` + `count` | what the collection contains, and how much of it — a commitment without a count cannot be checked against an enumeration that is merely *short* |
//! | `signer_record_id` + `signer_seq` | which position of the account's identity line signed, so a reader can bind it to a proved signer rather than to a key it was handed |
//! | `representation` | ⇒ see below |
//! | `v` | otherwise a build that does not implement the rule judges under it anyway |
//!
//! ⛔ **No timestamp anywhere.** A `rotatedAt` is a claim by the signer, and this workspace has one
//! rule about that: a position is signed and checkable, a wall clock is somebody's assertion about
//! their own authority.
//!
//! ## ⚡⚡ Public and sealed are one commitment, not two schemes
//!
//! [`HeadRepresentation`] says whether the ids the commitment was computed over are the collection's
//! plain names or its sealed ones. It is **in the transcript** and it changes nothing else: the
//! commitment function is the same, the count is the same, the verification is the same. A reader
//! holding a sealed collection recomputes exactly as a reader holding a public one, over the strings
//! it can actually see.
//!
//! ⚠ The marker is there so the two can never be silently compared — a sealed head and a public head
//! over *the same* collection commit to different id strings, and a reader that folded them would read
//! *these do not match* as tampering.
//!
//! ## ⓘ What this is not
//!
//! **Not a wire schema.** No record name, no NSID, no serialisation, no field order anybody outside
//! this workspace has agreed to — exactly as [`super::Claim`], [`super::Grant`] and
//! [`super::PolicyStatement`] are, and it stays that way until [[Q34]] rules on names.

use super::{check_text, check_version, AuthzRefusal, MAX_SCOPE_DEPTH};
use crate::framing::transcript;
use crate::info::{authz_head_domain, authz_head_id_domain, authz_live_set_domain};
use crate::wire::derived_id;
use wisy_crypto::error::Result as CryptoResult;
use wisy_crypto::sign::{verify, Ed25519KeyPair};

/// The most ids one collection head may commit to in this build.
///
/// ⚠ A bound rather than a convention: the commitment is computed over input somebody else wrote, and
/// a verifier that walks an unbounded list is a verifier whose cost an author picks.
pub const MAX_LIVE_SET: usize = 4096;

/// Whether a head's ids are the collection's plain names or its sealed ones.
///
/// ⚡ Versioned by being a closed enum in the transcript rather than a free integer: a marker a caller
/// can invent is a marker that means whatever the caller needed it to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HeadRepresentation {
    /// The ids are readable by anyone who can list the collection.
    Public,
    /// The ids are sealed, and only a holder of the collection's field key can compute them.
    Sealed,
}

impl HeadRepresentation {
    fn tag(self) -> u64 {
        match self {
            HeadRepresentation::Public => 0,
            HeadRepresentation::Sealed => 1,
        }
    }
}

/// A commitment over the canonical live set of a collection.
///
/// ⚡⚡ **Sorted and de-duplicated here rather than expected of the caller**, and this is the one place
/// in the workspace where canonicalising input is right instead of wrong. Elsewhere a verifier that
/// sorts decides what a signature covered *after* it was made ([`crate::policy::Policy::excluded`]).
/// Here the commitment **is** the canonical form: it is defined as a function of a set, so two readers
/// holding the same members must reach one root however their server chose to list them. A rule
/// requiring the caller to sort would be a rule that fails silently the first time a page arrived in a
/// different order.
///
/// ⓘ The count goes in first, so a prefix of one set can never encode as another whole set.
pub fn live_set_commitment(ids: &[String]) -> [u8; 32] {
    let mut canonical: Vec<&str> = ids.iter().map(String::as_str).collect();
    canonical.sort_unstable();
    canonical.dedup();
    let bytes = canonical
        .iter()
        .fold(
            transcript(authz_live_set_domain()).u64(canonical.len() as u64),
            |w, id| w.text(id),
        )
        .into_bytes();
    wisy_crypto::hash::sha256(&bytes)
}

/// A signed statement about what one collection currently contains.
pub struct CollectionHead<'a> {
    /// Format version — see [`super::AUTHZ_VERSION`].
    pub v: u16,
    /// The account whose collection this is. ⚠ A string on the record; whether the key that signed it
    /// is that account's is settled by [`wisy_engine`]'s identity walk, never here.
    pub owner: &'a str,
    /// Which collection, outermost segment first.
    pub collection: &'a [String],
    /// The monotonic position of this head.
    pub revision: u64,
    /// The derived id of the head this one continues, or `None` for a collection's first.
    ///
    /// ⚡ Naming the predecessor is what makes a **gap** visible. Without it, revision 5 arriving after
    /// revision 3 is indistinguishable from a chain a reader has seen all of.
    pub previous: Option<&'a str>,
    /// The commitment over the live set — see [`live_set_commitment`].
    pub live_set: &'a [u8; 32],
    /// How many ids that commitment was computed over, after de-duplication.
    pub count: u64,
    /// The derived id of the identity record whose key signed this.
    pub signer_record_id: &'a str,
    /// That record's position in the account's identity line.
    pub signer_seq: u64,
    /// Whether the committed ids are public or sealed.
    pub representation: HeadRepresentation,
    /// Which signing-authority rule the signature is judged under, or `None`.
    pub authority_version: Option<u16>,
}

/// Whether a head is a shape this build reads, judged before any signature.
///
/// ⚠ Version, then shape — the Q32.4 order. A reader that checked the signature first would report a
/// record written to a newer rule as a forgery.
pub fn check_head(h: &CollectionHead) -> Result<(), AuthzRefusal> {
    check_version(h.v)?;
    check_text("head.owner", h.owner)?;
    if h.collection.is_empty() || h.collection.len() > MAX_SCOPE_DEPTH {
        return Err(AuthzRefusal::ScopeTooLarge);
    }
    for segment in h.collection {
        check_text("head.collection", segment)?;
    }
    if let Some(previous) = h.previous {
        check_text("head.previous", previous)?;
    }
    check_text("head.signerRecordId", h.signer_record_id)?;
    if h.count > MAX_LIVE_SET as u64 {
        return Err(AuthzRefusal::ScopeTooLarge);
    }
    // ⛔ Revision 1 continues nothing and every later revision continues something. Without this a
    // chain can be re-rooted at any height, which is exactly the gap `previous` exists to expose.
    match (h.revision, h.previous) {
        (0, _) => Err(AuthzRefusal::Malformed("head.revision")),
        (1, Some(_)) => Err(AuthzRefusal::Malformed("head.previous")),
        (1, None) => Ok(()),
        (_, None) => Err(AuthzRefusal::Malformed("head.previous")),
        (_, Some(_)) => Ok(()),
    }
}

/// The bytes a collection head's signature covers.
pub fn head_signing_transcript(h: &CollectionHead) -> Vec<u8> {
    transcript(authz_head_domain())
        .u64(h.v as u64)
        .text(h.owner)
        .texts(h.collection)
        .u64(h.revision)
        .opt_text(h.previous)
        .field(h.live_set)
        .u64(h.count)
        .text(h.signer_record_id)
        .u64(h.signer_seq)
        .u64(h.representation.tag())
        .declared_authority(h.authority_version)
        .into_bytes()
}

/// A head's derived name. ⚡ Computed, never supplied — [[D64]]'s first clause.
pub fn head_id(h: &CollectionHead) -> String {
    derived_id(authz_head_id_domain(), &head_signing_transcript(h))
}

/// Sign a collection head with the owner's key.
pub fn sign_head(signing: &Ed25519KeyPair, h: &CollectionHead) -> [u8; 64] {
    signing.sign(&head_signing_transcript(h))
}

/// Check a head's **raw signature** and nothing else.
pub fn check_head_signature(
    signer_public: &[u8; 32],
    h: &CollectionHead,
    signature: &[u8; 64],
) -> CryptoResult<()> {
    verify(signer_public, &head_signing_transcript(h), signature)
}

/// A head whose signature verified under one key.
///
/// ⛔⛔ **Signature-checked is not owner-proved**, exactly as [`super::SignatureCheckedPolicy`] is not.
/// [`Self::owner`] is a string the record chose and [`Self::signer_key`] is what actually signed;
/// comparing them is `wisy_engine`'s, because that is where identity records are verified. ⇒ nothing
/// here is authority evidence, and nothing here can earn a definitive negative.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignatureCheckedHead {
    id: String,
    owner: String,
    collection: Vec<String>,
    revision: u64,
    previous: Option<String>,
    live_set: [u8; 32],
    count: u64,
    signer_record_id: String,
    signer_seq: u64,
    representation: HeadRepresentation,
    signer_key: [u8; 32],
}

impl SignatureCheckedHead {
    /// This head's derived name — what its successor names as `previous`.
    pub fn id(&self) -> &str {
        &self.id
    }
    /// Who the record **says** owns the collection. ⚠ Compare [`Self::signer_key`], never this, when
    /// the question is authority.
    pub fn owner(&self) -> &str {
        &self.owner
    }
    /// Which collection.
    pub fn collection(&self) -> &[String] {
        &self.collection
    }
    /// The monotonic position.
    pub fn revision(&self) -> u64 {
        self.revision
    }
    /// The head this one continues.
    pub fn previous(&self) -> Option<&str> {
        self.previous.as_deref()
    }
    /// The live-set commitment.
    pub fn live_set(&self) -> &[u8; 32] {
        &self.live_set
    }
    /// How many ids it commits to.
    pub fn count(&self) -> u64 {
        self.count
    }
    /// The identity record whose key signed it.
    pub fn signer_record_id(&self) -> &str {
        &self.signer_record_id
    }
    /// That record's position in the owner's line.
    pub fn signer_seq(&self) -> u64 {
        self.signer_seq
    }
    /// Whether the committed ids are public or sealed.
    pub fn representation(&self) -> HeadRepresentation {
        self.representation
    }
    /// The key the signature actually verified under.
    pub fn signer_key(&self) -> &[u8; 32] {
        &self.signer_key
    }

    /// Whether an enumeration a reader holds is **exactly** what this head commits to.
    ///
    /// ⛔⛔ **Both halves, and the count is not redundant.** The commitment is over a de-duplicated
    /// set, so a reader that enumerated the same id twice and missed another one reaches a *shorter*
    /// canonical set — and a check that only compared roots would already have caught that. What the
    /// count catches is the reverse mistake: it says what the issuer believed the size was, so a head
    /// whose commitment and count disagree is refused rather than quietly believed. ⓘ Both are in the
    /// signature, so neither can be adjusted to fit the other after the fact.
    pub fn covers(&self, enumerated: &[String]) -> bool {
        if enumerated.len() > MAX_LIVE_SET {
            return false;
        }
        let mut canonical: Vec<&str> = enumerated.iter().map(String::as_str).collect();
        canonical.sort_unstable();
        canonical.dedup();
        canonical.len() as u64 == self.count && live_set_commitment(enumerated) == self.live_set
    }
}

/// Turn a signed head plus the ids a reader actually enumerated into a coverage proof.
///
/// ⚡⚡ **This is the coverage witness, and there is deliberately no second record family behind it.**
/// [[Q34]]'s ruling: a witness is a *derived bundle* — a head somebody signed, plus the material a
/// verifier recomputes from — and never an independent authority statement. So nothing new is
/// published to make a negative provable; a reader that already fetched the collection and its head
/// holds everything the proof is made of.
///
/// ⓘ v1 recomputes the whole canonical enumeration. A compact non-membership proof can replace that
/// later without changing one line of authority semantics, because the semantics are *this head
/// commits to this set* and the mechanism of checking it is not in any signature.
///
/// ⛔ Refused, not silently weakened, when the enumeration and the head disagree: a witness that is
/// *nearly* complete is exactly the thing that must not earn a definitive negative.
pub fn coverage_unit(
    head: &SignatureCheckedHead,
    kind: impl Into<String>,
    domain: super::CoverageDomain,
    enumerated: &[String],
) -> Result<super::CoverageUnit, AuthzRefusal> {
    if let super::CoverageDomain::Within(scope) = &domain {
        scope.check()?;
    }
    if !head.covers(enumerated) {
        return Err(AuthzRefusal::MissingEvidence(
            "an enumeration matching this head's commitment and count",
        ));
    }
    Ok(super::CoverageUnit {
        issuer: head.owner.clone(),
        kind: kind.into(),
        domain,
        revision: head.revision,
        root: head.live_set,
    })
}

/// Read a head, check its signature under one key, and bind the fields to it.
///
/// ⓘ No window and no `now_ms`: a head is not a document with a validity period. *Which head is in
/// force* is a comparison against other heads and against the reader's own floor, and putting an
/// expiry on it would mean a collection stopped having contents when nobody re-signed it.
pub fn check_head_artefact(
    h: &CollectionHead,
    signature: &[u8; 64],
    signer_key: &[u8; 32],
) -> Result<SignatureCheckedHead, AuthzRefusal> {
    check_head(h)?;
    check_head_signature(signer_key, h, signature).map_err(|_| AuthzRefusal::SignatureInvalid)?;
    Ok(SignatureCheckedHead {
        id: head_id(h),
        owner: h.owner.to_string(),
        collection: h.collection.to_vec(),
        revision: h.revision,
        previous: h.previous.map(str::to_string),
        live_set: *h.live_set,
        count: h.count,
        signer_record_id: h.signer_record_id.to_string(),
        signer_seq: h.signer_seq,
        representation: h.representation,
        signer_key: *signer_key,
    })
}
