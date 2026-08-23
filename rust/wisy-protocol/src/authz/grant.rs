//! A scoped permission that can be passed on, and the walk that says whether it lawfully was.
//!
//! ⚡⚡ **The whole security of a delegation chain is that every link is checked against the link above
//! it, and the root against an authority the caller established.** Nothing in the chain names its own
//! authority: a record asserting *I am rooted at the Space authority* is a record asserting its own
//! validity, which is the shape [[D64]] took names off records for. The caller passes in the key it has
//! **verified** holds the root, and this walk answers whether the chain reaches it without widening.
//!
//! ## ⛔⛔ Four ways a chain widens, and each is a separate refusal
//!
//! | | refused as |
//! |---|---|
//! | a child names a resource outside its parent's | [`AuthzRefusal::ScopeNotNarrowed`] |
//! | a child passes on an action its parent does not hold | [`AuthzRefusal::ActionNotHeld`] |
//! | a child is valid outside its parent's window | [`AuthzRefusal::WindowNotNarrowed`] |
//! | a child permits more onward delegation than it was given | [`AuthzRefusal::DelegationTooDeep`] |
//!
//! ⚡ Read together they are one sentence — **a delegate hands on some of what they hold, for some of
//! the time they hold it, and never more than once further than they were allowed.** The four are
//! separate because a person shown one of them can fix it, and a person shown *invalid* cannot.
//!
//! ## ⚠⚠ The bound that is not the issuer's to set
//!
//! [`Grant::max_depth`] is what an issuer permits. [`super::MAX_DELEGATION_DEPTH`] is what this build
//! will walk regardless. A limit stated only by the record is a limit the attacker writes, and a
//! thousand-link chain is a denial of service performed with a valid signature at every step.

use super::{check_text, check_version, check_window, AuthzRefusal, Scope, MAX_DELEGATION_DEPTH};
use crate::framing::transcript;
use crate::info::{authz_grant_domain, authz_grant_id_domain};
use crate::wire::derived_id;
// ⓘ Aliased — see [`super::claim`]'s note. This module answers in [`AuthzRefusal`]; only the raw
// signature check answers in `CryptoError`, and the two must not share a name.
use wisy_crypto::error::Result as CryptoResult;
use wisy_crypto::sign::{verify, Ed25519KeyPair};

/// A scoped permission held by one party, issued by another.
pub struct Grant<'a> {
    /// Format version — see [`super::AUTHZ_VERSION`].
    pub v: u16,
    /// Who is granting.
    pub issuer: &'a str,
    /// Who now holds it.
    pub subject: &'a str,
    /// What they hold, and where.
    pub scope: &'a Scope,
    /// When it takes effect.
    pub not_before: u64,
    /// When it stops, exclusive.
    pub not_after: u64,
    /// How many further delegations this permits beneath it. `0` means *hold it, pass on nothing*.
    pub max_depth: u8,
    /// The grant this was delegated from, by its derived id, or `None` for a root.
    ///
    /// ⚠⚠ **A root is a grant with no parent, and that is a claim this module refuses to evaluate on
    /// its own.** Whether the root's issuer is the authority for that resource is the caller's, and it
    /// is passed in as a verified key — see [`verify_delegation_chain`].
    pub parent: Option<&'a str>,
    /// Which signing-authority rule the issuer's signature is judged under, or `None` for the
    /// identity-only rule.
    pub authority_version: Option<u16>,
}

/// Whether a grant is a shape this build reads, judged before any signature.
pub fn check_grant(g: &Grant) -> Result<(), AuthzRefusal> {
    check_version(g.v)?;
    check_text("grant.issuer", g.issuer)?;
    check_text("grant.subject", g.subject)?;
    if let Some(id) = g.parent {
        check_text("grant.parent", id)?;
    }
    g.scope.check()?;
    if g.max_depth as usize > MAX_DELEGATION_DEPTH {
        return Err(AuthzRefusal::DelegationTooDeep);
    }
    check_window(g.not_before, g.not_after)
}

/// The bytes a grant's signature covers.
pub fn grant_signing_transcript(g: &Grant) -> Vec<u8> {
    let w = transcript(authz_grant_domain())
        .u64(g.v as u64)
        .text(g.issuer)
        .text(g.subject);
    let w = g.scope.write(w);
    w.u64(g.not_before)
        .u64(g.not_after)
        .u64(g.max_depth as u64)
        .opt_text(g.parent)
        .declared_authority(g.authority_version)
        .into_bytes()
}

/// A grant's derived name. ⚡ Computed, never supplied.
pub fn grant_id(g: &Grant) -> String {
    derived_id(authz_grant_id_domain(), &grant_signing_transcript(g))
}

/// Sign a grant with the issuer's key.
pub fn sign_grant(signing: &Ed25519KeyPair, g: &Grant) -> [u8; 64] {
    signing.sign(&grant_signing_transcript(g))
}

/// Check a grant's **raw signature** against a key, and nothing else.
///
/// ⛔ Not authorisation evidence — see [`super::check_claim_signature`] for why the name says so.
pub fn check_grant_signature(
    issuer_public: &[u8; 32],
    g: &Grant,
    signature: &[u8; 64],
) -> CryptoResult<()> {
    verify(issuer_public, &grant_signing_transcript(g), signature)
}

/// One link of a chain, as the caller holds it: the grant, its signature, and the key that made it.
///
/// ⚠⚠ **The key is supplied per link and is not derived from the record.** Each issuer's admissible
/// keys are resolved by the caller from that account's verified identity record, at the link's own
/// instant, through [`crate::delegation::keys_under`] — this module would otherwise be deciding whose
/// key is whose from a string a record chose.
pub struct ChainLink<'a> {
    /// The grant.
    pub grant: &'a Grant<'a>,
    /// Its signature.
    pub signature: &'a [u8; 64],
    /// The key the caller verified may sign for [`Grant::issuer`].
    pub issuer_public: &'a [u8; 32],
}

/// Which DID a link **says** issued it, and which key its signature actually verified under.
///
/// ⚡ The pair is carried out of the walk rather than checked inside it, because binding a key to a DID
/// needs identity records this crate does not read. ⇒ the layer that holds those compares the two.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinkIssuer {
    /// The DID on the record.
    pub did: String,
    /// The key the signature verified under.
    pub signing_public: [u8; 32],
}

/// What a chain's signatures and narrowing prove — and **not** who issued it.
///
/// ⛔⛔ **Renamed from `VerifiedGrant`, because only the root's key was ever bound to anybody.** The
/// walk compared the root link's key against the authority's and every link below it against nothing:
/// `Grant::issuer` was a string and `ChainLink::issuer_public` was the caller's argument. So a chain
/// the founder had delegated to Bob was extended by writing `issuer: "did:plc:bob"` on a second link
/// and signing it yourself — `tests/bypasses.rs`, green before this round.
///
/// ⇒ [`Self::issuers`] carries every link's claimed DID beside the key that actually signed it, and
/// `wisy_social::verified_grant` is where each pair meets a proved signer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignatureCheckedGrant {
    subject: String,
    scope: Scope,
    not_before: u64,
    not_after: u64,
    id: String,
    remaining_depth: u8,
    issuers: Vec<LinkIssuer>,
}

impl SignatureCheckedGrant {
    /// Every link's claimed issuer and the key its signature verified under, root first.
    pub fn issuers(&self) -> &[LinkIssuer] {
        &self.issuers
    }
    /// Who ends up holding it.
    pub fn subject(&self) -> &str {
        &self.subject
    }
    /// What they hold — **the narrowest scope in the chain**, never the root's.
    pub fn scope(&self) -> &Scope {
        &self.scope
    }
    /// The window all links agree on.
    pub fn not_before(&self) -> u64 {
        self.not_before
    }
    /// The end of that window, exclusive.
    pub fn not_after(&self) -> u64 {
        self.not_after
    }
    /// The id of the last link, which is what a further delegation names as its parent.
    pub fn id(&self) -> &str {
        &self.id
    }
    /// How many further delegations the last link permits.
    pub fn remaining_depth(&self) -> u8 {
        self.remaining_depth
    }
}

/// Walk a delegation chain, root first, and say what its **signatures and narrowing** prove.
///
/// ⛔⛔ **Not authorisation, and the name says so.** `root_key` is a raw key, exactly as it looks: this
/// function has no way to know whose it is, and the sealed `RootAuthority` trait that used to stand
/// here was solving the wrong half of the problem. It made the *root* unforgeable and left every link
/// below it bound to nothing, which is the hole `tests/bypasses.rs` measured. ⇒ the authority question
/// is asked once, by `wisy_social::verified_grant`, over a chain this has already walked.
///
/// ⚠⚠ **The root's scope is checked against `root_scope`, and that is what keeps a chain
/// resource-bound.** A root grant over one resource presented under an authority for another is not a
/// weaker proof, it is a proof about something else — refused as [`AuthzRefusal::ScopeNotNarrowed`].
///
/// ⚡⚡ **Every link is checked in one forward pass and nothing is revisited.** The cycle case is a
/// repeated id, which a pass over a bounded chain sees for free — there is no graph here to traverse
/// and therefore no traversal to get wrong.
pub fn check_delegation_chain(
    chain: &[ChainLink],
    root_key: &[u8; 32],
    root_scope: &[String],
    now_ms: u64,
) -> Result<SignatureCheckedGrant, AuthzRefusal> {
    if chain.is_empty() {
        return Err(AuthzRefusal::MissingEvidence("delegation chain"));
    }
    if chain.len() > MAX_DELEGATION_DEPTH {
        return Err(AuthzRefusal::DelegationTooDeep);
    }

    let mut issuers: Vec<LinkIssuer> = Vec::with_capacity(chain.len());
    let mut seen: Vec<String> = Vec::with_capacity(chain.len());
    let mut previous: Option<(String, &Grant)> = None;

    for (index, link) in chain.iter().enumerate() {
        let g = link.grant;
        check_grant(g)?;

        // ⚡ Structure before cryptography, always. A malformed record is not a forged one, and a
        // reader that says *bad signature* about a shape it never parsed is making a claim about the
        // author it has no basis for — the whole of what Q32.4 measured.
        match &previous {
            None => {
                if g.parent.is_some() {
                    return Err(AuthzRefusal::ChainBroken);
                }
                // ⛔ The root's issuer is the only party in the chain nobody above vouches for, so
                // this is the one link judged against a fact from outside it.
                if link.issuer_public != root_key {
                    return Err(AuthzRefusal::IssuerIsNotTheParentSubject);
                }
                // ⚠⚠ And the resource has to be one that root actually holds. Without this a proved
                // authority is a *universal* one: whoever speaks for any Space could root a chain over
                // any other, and every signature in it would verify.
                let held = Scope::new(root_scope.to_vec(), g.scope.actions.clone());
                if let Some(refusal) = g.scope.narrowing_refusal(&held) {
                    return Err(refusal);
                }
            }
            Some((parent_id, parent)) => {
                if g.parent != Some(parent_id.as_str()) {
                    return Err(AuthzRefusal::ChainBroken);
                }
                // ⚠⚠ **The delegate is the next issuer, and this is the check that makes a chain a
                // chain.** Without it any signed grant naming the right parent id would splice in.
                if g.issuer != parent.subject {
                    return Err(AuthzRefusal::IssuerIsNotTheParentSubject);
                }
                if let Some(refusal) = g.scope.narrowing_refusal(parent.scope) {
                    return Err(refusal);
                }
                if g.not_before < parent.not_before || g.not_after > parent.not_after {
                    return Err(AuthzRefusal::WindowNotNarrowed);
                }
                // ⓘ Strictly less: each hop spends one. A child permitting as much as its parent
                // would make `max_depth` a value that never decreases, which is not a depth.
                if parent.max_depth == 0 || g.max_depth >= parent.max_depth {
                    return Err(AuthzRefusal::DelegationTooDeep);
                }
            }
        }

        super::check_live(g.not_before, g.not_after, now_ms)?;
        // ⛔⛔ **`SignatureInvalid`, and it used to be `Malformed("grant.signature")`.** A shape this
        // build could not read and a signature that does not verify are two different facts about two
        // different parties, and reporting a forgery as a parse error is how one gets missed.
        check_grant_signature(link.issuer_public, g, link.signature)
            .map_err(|_| AuthzRefusal::SignatureInvalid)?;

        let id = grant_id(g);
        if seen.contains(&id) {
            return Err(AuthzRefusal::ChainRepeatsAGrant(id));
        }
        seen.push(id.clone());
        issuers.push(LinkIssuer {
            did: g.issuer.to_string(),
            signing_public: *link.issuer_public,
        });
        // ⓘ `index` is carried only to keep the bound honest against a chain that grew between the
        // length check and here, which it cannot — the assertion is free and says so.
        debug_assert!(index < MAX_DELEGATION_DEPTH);
        previous = Some((id, g));
    }

    let (id, last) = previous.expect("the chain was checked non-empty");
    Ok(SignatureCheckedGrant {
        subject: last.subject.to_string(),
        scope: last.scope.clone(),
        not_before: last.not_before,
        not_after: last.not_after,
        id,
        remaining_depth: last.max_depth,
        issuers,
    })
}

impl SignatureCheckedGrant {
    /// Whether this proves the holder may take `action` on `resource`.
    ///
    /// ⚠ The question is asked of the **narrowest** grant in the chain, which is what
    /// [`check_delegation_chain`] returns. Asking it of the root would answer about what the
    /// authority holds rather than about what this person was given.
    pub fn permits(&self, resource: &[String], action: &str) -> bool {
        self.scope.path.len() <= resource.len()
            && self.scope.path.iter().zip(resource).all(|(a, b)| a == b)
            && self.scope.actions.iter().any(|a| a == action)
    }
}
