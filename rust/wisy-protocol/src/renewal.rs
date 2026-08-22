//! How a device keeps working past its thirtieth day without asking the account for anything.
//!
//! ⚡⚡ **A device key lasts 30 days, and [`crate::delegation`] refuses to let a device sign a device
//! key package.** Both of those are right and together they said: an endorsed browser's authority
//! simply ends, and the way back is to run the whole enrollment ceremony again, on two screens, with
//! a person present. That is a product that stops working while nobody is looking.
//!
//! ⛔⛔ **The refusal it must not weaken.** *A device may sign packages* would mean a device may
//! authorise **any** device — its own successor, and also a machine that has never been near this
//! account. Then the 30-day window is not a window, a single compromise is permanent, and a revoke is
//! a request to the party being revoked. Nothing here touches that.
//!
//! ## What a renewal is
//!
//! One key of one device, naming **its own predecessor**, carried forward under the **same stable
//! `device_id`**, and signed by both halves of the succession. It is not a package: no identity
//! signature exists anywhere in it, and it introduces nobody.
//!
//! | the rule | why it is that rule |
//! |---|---|
//! | the predecessor must be **live at the renewal's own instant** | a dead key renewing itself is a key that never expires |
//! | the `device_id` must be **identical** | a renewal that could change it would be an introduction wearing a succession's clothes |
//! | `predecessor_key_id` is a **key id**, so it binds the predecessor's whole signed body | a name a host could re-point is not a predecessor |
//! | the successor **countersigns** | possession proved by the party receiving the authority, not asserted by the party giving it |
//! | the window is **derived** from `created_at`, never stated | a window a caller writes is a dial, and a dial is turned |
//! | no earlier than [`DEVICE_KEY_ROTATE_AFTER_MS`] into the predecessor's window | a renewal on day one is not a renewal, it is a second key — and a second key is what enrollment is for |
//! | at most [`MAX_RENEWAL_CHAIN`] links deep | a verifier's work has to be bounded by something other than the publisher's patience |
//! | rivals at one predecessor are a **contest, and nothing here settles it** | see below — every local rule for picking a winner is one the attacker gets to play |
//!
//! ## ⛔⛔ Rivals: verify first, and then do not choose
//!
//! ⚠⚠ **An earlier draft of this module picked the lowest successor signing key *before* verifying
//! anything, and that was a P0.** Two attacks, both free:
//!
//! - anyone whose bytes reach a reader publishes a **forged** rival with an artificially low key.
//!   It loses no signature check, because none has run yet; it wins the pick, then fails
//!   verification, and the honest succession it displaced never gets looked at. ⇒ **one junk record
//!   turns a working device off.**
//! - the predecessor's own holder **grinds** successor key pairs until one sorts low, and then wins
//!   every contest it will ever be in, deterministically and for free.
//!
//! ⇒ ⚡⚡ **the order is fixed: every candidate is judged on its own, completely, and only the ones
//! that survive are counted.** After that there is no tie-break at all. One survivor is the
//! succession; several *different* survivors are a [`DeviceContest`], and this module names it and
//! carries **neither**.
//!
//! ⛔ **This is not a new rule, it is the one this project already settled.** `DESIGN_REVIEW` I13 and
//! the contested-height work say it in the general case: *any purely local tie-break over record
//! content is grindable, because the attacker chooses the content* — lowest CID, longest branch,
//! earliest timestamp and arrival order are all named there and all refused. A rival **joins a set**;
//! it never displaces anything; and a contest is closed only by an authority that already exists.
//!
//! ⚡ For a device that authority is the one that made the device a device: **the identity holder.**
//! Withdrawing the identity-signed root kills every rival at once (they inherit its `revokedAt`), and
//! an identity-signed package gives the device a fresh, uncontested start. Both acts exist, both are
//! signed by the account, and no new mechanism was invented to close this.
//!
//! ⚠ A contest is therefore an **honest, typed state and not a failure**: it is neither *this
//! signature is wrong* nor *this device is unavailable*. It says the account published two futures
//! for one device, and only the account can say which.
//!
//! ## ⛔⛔ Revocation stands above all of it
//!
//! A chain is live only while the **identity-signed root it descends from** is unrevoked. Withdraw
//! that one package and every key ever renewed from it dies at the same instant, however long the
//! chain had grown and whatever windows its links state.
//!
//! ⇒ the thing an owner revokes is a **device**, not a key — and that is the honest sentence for a
//! screen anyway. ⚠ It also means a renewal is worth nothing to a thief who is about to be revoked:
//! there is no length of chain that outlives the withdrawal of its root.
//!
//! ## ⚠⚠ What it does not fix
//!
//! [`crate::delegation`]'s backdating residual reaches here unchanged and one step further: a stolen
//! key can sign a renewal instant-stamped inside the predecessor's window and before the revocation,
//! and that link was valid when it says it was. It still dies with the root, because the root's
//! revocation is judged at the instant *the artefact* names — so a backdated chain is admissible only
//! for artefacts backdated the same way, which is the interval the height contest already covers.

use crate::device::{
    Attestation, DeviceKeyPackage, DeviceKeyPair, DEVICE_KEY_LIFETIME_MS,
    DEVICE_KEY_ROTATE_AFTER_MS, MAX_DEVICE_KEYS,
};
use crate::instant::representable;
use crate::wire::{device_key_id, device_renewal_transcript, DeviceKeyHeader};
use std::collections::BTreeMap;
use wisy_crypto::sign::verify;

/// The longest succession a reader will walk.
///
/// ⚠⚠ **This is a product limit and not only a bound on work, and it must be said out loud
/// somewhere a person can read it.** 24 links of honest 21-day rotations is about **1 year and
/// 4 months**; past that a device is refused rather than truncated, and the way back is to enrol it
/// again — two screens, a minute, a person present. ⇒ a browser profile that lives longer than that
/// *will* be asked to re-enrol, and a surface that lets that arrive as a silent expiry is wrong. The
/// device list owes a person the end of their own chain before it is reached.
pub const MAX_RENEWAL_CHAIN: usize = 24;

/// The most succession records a reader will look at in one call.
///
/// ⚡ Separate from [`MAX_RENEWAL_CHAIN`] because rivals are legitimate evidence: a contested
/// predecessor contributes several records and **no** depth. Conflating the two would let one junk
/// rival make an honest chain *too long*, which is the shape of the fault this module was corrected
/// for. ⓘ The work is one signature pair per record, so the bound is on records.
pub const MAX_RENEWAL_EVIDENCE: usize = 128;

/// One step of a device's own succession, as it is published and read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceRenewal {
    /// The account this device belongs to.
    pub did: String,
    /// The stable per-device identifier — the **same** as the predecessor's, always.
    pub device_id: String,
    /// The key id of the predecessor being succeeded.
    pub predecessor_key_id: String,
    /// The successor's raw uncompressed SEC1 ECDH public point.
    pub ecdh_public: [u8; 65],
    /// The successor's raw ML-KEM-768 public key bytes.
    pub mlkem_public: Vec<u8>,
    /// The successor's raw Ed25519 verifying key.
    pub signing_public: [u8; 32],
    /// When the succession was made (milliseconds since the Unix epoch).
    ///
    /// ⚡ The window is a function of this and nothing else — see [`window_of`].
    pub created_at: u64,
    /// The predecessor's signature over [`device_renewal_transcript`].
    pub by_predecessor: [u8; 64],
    /// The successor's signature over the same bytes.
    pub by_successor: [u8; 64],
}

/// The window a renewal made at `created_at` carries: exactly one device-key lifetime, derived.
///
/// ⚡⚡ **Not a field, and that is the point.** Every other bound in this module is a comparison a
/// forger can try to satisfy; this one is arithmetic a forger cannot reach, because there is nothing
/// to write.
pub fn window_of(created_at: u64) -> (u64, u64) {
    (
        created_at,
        created_at.saturating_add(DEVICE_KEY_LIFETIME_MS),
    )
}

/// Why a succession is not one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RenewalRefusal {
    /// It names a predecessor no resolved key of this account is.
    UnknownPredecessor(String),
    /// It belongs to a different account, or to a different device of this one.
    WrongDevice(String),
    /// The predecessor was not live at the instant this succession names.
    ///
    /// ⓘ Covers both halves of *cannot renew*: a key past its window, and a key whose root the owner
    /// has revoked.
    PredecessorNotLive(String),
    /// Made before the predecessor's rotation point.
    TooEarly {
        /// The renewal's own instant.
        at: u64,
        /// The earliest instant its predecessor could be succeeded at.
        allowed_from: u64,
    },
    /// An instant this protocol cannot carry back to a client.
    InstantUnrepresentable(String),
    /// The predecessor did not sign it.
    NotSignedByThePredecessor(String),
    /// The successor did not countersign, so nobody proved they hold the key being authorised.
    NotSignedByTheSuccessor(String),
    /// The succession is longer than [`MAX_RENEWAL_CHAIN`].
    ChainTooLong(usize),
    /// More succession records than a reader will examine in one call.
    TooMuchEvidence(usize),
    /// More keys than an account may publish, once the successions are counted.
    TooManyKeys(usize),
}

impl RenewalRefusal {
    /// The same objection as a fixed, secret-free sentence a binding can hand a host.
    pub fn reason(&self) -> &'static str {
        match self {
            RenewalRefusal::UnknownPredecessor(_) => {
                "this renewal succeeds a key this account does not publish"
            }
            RenewalRefusal::WrongDevice(_) => {
                "this renewal carries a different device forward from the key it names"
            }
            RenewalRefusal::PredecessorNotLive(_) => {
                "the key that signed this renewal was not live when it signed it"
            }
            RenewalRefusal::TooEarly { .. } => {
                "this renewal was made before its predecessor was due to be succeeded"
            }
            RenewalRefusal::InstantUnrepresentable(_) => {
                "this renewal names an instant this protocol cannot carry"
            }
            RenewalRefusal::NotSignedByThePredecessor(_) => {
                "this renewal is not signed by the key it says it succeeds"
            }
            RenewalRefusal::NotSignedByTheSuccessor(_) => {
                "nobody proved they hold the key this renewal authorises"
            }
            RenewalRefusal::ChainTooLong(_) => {
                "this device's succession is longer than a reader will walk"
            }
            RenewalRefusal::TooMuchEvidence(_) => {
                "this account publishes more device successions than a reader will examine"
            }
            RenewalRefusal::TooManyKeys(_) => {
                "this account publishes more keys than a reader holds"
            }
        }
    }
}

/// One predecessor with **two or more different successors, each of which verifies on its own**.
///
/// ⛔⛔ **Not an error, and not an absence.** Every candidate here passed every check — the account
/// really did sign two futures for one device, which is something only the holder of that
/// predecessor key could do. ⇒ the honest reading is *this device is in an unresolved state*, and a
/// surface that renders it as a bad signature or as an offline device is lying about which party has
/// the problem.
///
/// ⚡ **Nothing in this crate closes it.** The identity holder does: withdraw the identity-signed root
/// and every rival dies with it, then enrol the device again for a fresh, uncontested start.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceContest {
    /// The key id every rival claims to succeed.
    pub predecessor_key_id: String,
    /// The stable device the contest is about.
    pub device_id: String,
    /// The key ids of the rival successors, ascending. Always at least two, and all distinct.
    ///
    /// ⓘ Ascending because a reader has to be able to compare two readers' reports — **not** because
    /// the first of them means anything. Nothing picks from this list.
    pub successor_key_ids: Vec<String>,
}

/// What a set of successions resolves to, in full: what held, what is unresolved, what was refused.
///
/// ⚠⚠ **Three fields rather than a `Result`, because a bad record must not be able to switch a
/// device off.** These lists arrive from an untrusted index as often as from the account's own
/// repository, so *one junk succession refuses the whole call* would hand any relay a way to stop an
/// account minting. ⇒ a fault is contained to the chain it is on and **reported**, never dropped and
/// never allowed to spread.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Resolution {
    /// The keys the successions add to the identity-signed ones, in resolution order.
    pub keys: Vec<DeviceKeyPackage>,
    /// Devices the account published two futures for. Carries **no** key, by construction.
    pub contested: Vec<DeviceContest>,
    /// Candidates that did not survive, kept so a reader can say why rather than shrug.
    ///
    /// ⓘ A refusal here is only reported when **no** candidate at that predecessor held. A junk rival
    /// beside an honest succession is not a refusal at all — it simply loses on its own merits, which
    /// is the whole point of judging before counting.
    pub refused: Vec<RenewalRefusal>,
}

/// Sign one step of a device's succession with both halves.
///
/// ⚠ Both key pairs are needed and neither is the identity's. On a real device the predecessor is
/// this browser's current key and the successor is the pair it has just generated, so the two
/// signatures are made microseconds apart on one machine — which is exactly the claim: *the same
/// device is still here, and it holds both*.
pub fn renew(
    predecessor: &DeviceKeyPackage,
    predecessor_pair: &DeviceKeyPair,
    successor: &DeviceKeyPair,
    created_at: u64,
) -> DeviceRenewal {
    let (not_before, not_after) = window_of(created_at);
    let (ecdh_public, mlkem_public, signing_public) = successor.public_halves();
    let header = DeviceKeyHeader {
        did: &predecessor.did,
        device_id: &predecessor.device_id,
        ecdh_public: &ecdh_public,
        mlkem_public: &mlkem_public,
        signing_public: &signing_public,
        not_before,
        not_after,
        created_at,
    };
    let transcript = device_renewal_transcript(&header, &predecessor.key_id);
    DeviceRenewal {
        did: predecessor.did.clone(),
        device_id: predecessor.device_id.clone(),
        predecessor_key_id: predecessor.key_id.clone(),
        ecdh_public,
        mlkem_public: mlkem_public.clone(),
        signing_public,
        created_at,
        by_predecessor: predecessor_pair.sign(&transcript),
        by_successor: successor.sign(&transcript),
    }
}

/// The package a renewal would produce, if it holds. `revoked_at` is the **root's**.
fn package_of(link: &DeviceRenewal, root_revoked_at: Option<u64>) -> DeviceKeyPackage {
    let (not_before, not_after) = window_of(link.created_at);
    let header = DeviceKeyHeader {
        did: &link.did,
        device_id: &link.device_id,
        ecdh_public: &link.ecdh_public,
        mlkem_public: &link.mlkem_public,
        signing_public: &link.signing_public,
        not_before,
        not_after,
        created_at: link.created_at,
    };
    DeviceKeyPackage {
        key_id: device_key_id(&header),
        did: link.did.clone(),
        device_id: link.device_id.clone(),
        ecdh_public: link.ecdh_public,
        mlkem_public: link.mlkem_public.clone(),
        signing_public: link.signing_public,
        not_before,
        not_after,
        created_at: link.created_at,
        // ⛔⛔ **The root's, inherited, and this is the whole of *revocation above rotation*.** A
        // renewed key cannot be withdrawn on its own — nothing identity-signed names it — so the
        // withdrawal of the key it descends from has to *become* its withdrawal. Carrying it here
        // rather than checking it somewhere means every liveness rule in the system already enforces
        // it: coverage, the wrap set, [`crate::delegation`]'s acting keys, the session that tries to
        // reload. ⇒ there is no path that had to remember.
        revoked_at: root_revoked_at,
        attested_by: Attestation::Renewal {
            predecessor_key_id: link.predecessor_key_id.clone(),
            by_predecessor: link.by_predecessor,
            by_successor: link.by_successor,
        },
    }
}

/// Every key these successions add to the ones the identity record already publishes.
///
/// ⚡⚡ **`roots` is what a reader *verified*, never what an artefact claimed** — the same split every
/// other rule in this crate keeps. The caller resolves the identity record, runs
/// [`crate::device::verify_device_set`] over it, and hands the result in.
///
/// ⚠⚠ **There is no `now` here, and there must not be.** Every link is judged at the instant it
/// signs, which is signed; whether the key it produces is *live* is the caller's ordinary liveness
/// question, asked at whatever instant that caller is judging — and a withdrawn root reaches its
/// successors because they inherit its `revoked_at`, not because this function was told the time.
/// ⇒ resolution is a pure function of the documents, so two readers with the same evidence produce
/// the same set whenever either of them runs it.
///
/// ⓘ Order-independent, and tested in both directions: links arrive in whatever order a repository
/// listed them, are sorted into a fixed order that mentions nothing about arrival, and are folded by
/// predecessor until nothing more resolves. A link whose predecessor never resolves is **reported**
/// rather than skipped — an unchecked field is one a reader eventually mistakes for a checked one.
///
/// ⛔⛔ **The order of operations is the security property.** Every candidate at a predecessor is
/// verified *completely and independently* before the count is taken, so a forged rival can never
/// displace an honest succession and grinding a successor key pair buys nothing: the survivors are
/// counted, not ranked. One survivor holds; several distinct survivors are a [`DeviceContest`] and
/// **neither is carried**.
pub fn resolve(
    roots: &[DeviceKeyPackage],
    links: &[DeviceRenewal],
) -> Result<Resolution, RenewalRefusal> {
    let mut out = Resolution::default();
    if links.is_empty() {
        return Ok(out);
    }
    if links.len() > MAX_RENEWAL_EVIDENCE {
        return Err(RenewalRefusal::TooMuchEvidence(links.len()));
    }

    // ⚡ One fixed order, derived from the records alone, so two readers holding the same evidence
    // walk it identically however their repositories listed it. ⚠ This decides **nothing** about
    // validity or about who wins — it exists so that a report is comparable between readers.
    let mut ordered: Vec<&DeviceRenewal> = links.iter().collect();
    ordered.sort_by(|a, b| {
        a.predecessor_key_id
            .cmp(&b.predecessor_key_id)
            .then(a.signing_public.cmp(&b.signing_public))
            .then(a.created_at.cmp(&b.created_at))
    });
    let mut by_predecessor: BTreeMap<&str, Vec<&DeviceRenewal>> = BTreeMap::new();
    for link in ordered {
        by_predecessor
            .entry(link.predecessor_key_id.as_str())
            .or_default()
            .push(link);
    }

    let mut frontier: Vec<DeviceKeyPackage> = roots.to_vec();
    // ⓘ Which identity-signed root each resolved key descends from, so revocation reaches the whole
    // chain rather than the link that happens to name it.
    let mut root_of: BTreeMap<String, String> = roots
        .iter()
        .map(|p| (p.key_id.clone(), p.key_id.clone()))
        .collect();

    for depth in 0..=MAX_RENEWAL_CHAIN {
        if frontier.is_empty() || by_predecessor.is_empty() {
            break;
        }
        // ⛔ The depth bound is refused, never truncated: a reader that quietly stopped walking would
        // report a live device as expired, which is the fault this module exists to remove.
        if depth == MAX_RENEWAL_CHAIN {
            return Err(RenewalRefusal::ChainTooLong(depth));
        }
        let mut next: Vec<DeviceKeyPackage> = Vec::new();
        for predecessor in &frontier {
            let Some(candidates) = by_predecessor.remove(predecessor.key_id.as_str()) else {
                continue;
            };
            // ⚡⚡ **Judged first, every one of them, on its own.** Nothing below may look at how many
            // candidates there are, and nothing above may look at a signature.
            let mut held: Vec<DeviceKeyPackage> = Vec::new();
            let mut refusals: Vec<RenewalRefusal> = Vec::new();
            for link in candidates {
                match check(predecessor, link, roots, &root_of) {
                    Ok(key) => held.push(key),
                    Err(refusal) => refusals.push(refusal),
                }
            }
            // ⓘ Two records describing the *same* successor package — a duplicate, a re-publish, the
            // same succession read from two repositories — collapse to one result and are not a
            // contest. The key id is the whole signed header, so this is identity and not a guess.
            held.sort_by(|a, b| a.key_id.cmp(&b.key_id));
            held.dedup_by(|a, b| a.key_id == b.key_id);

            match held.len() {
                // ⛔ Every candidate failed. Reported with its own reason rather than as silence.
                0 => out.refused.extend(refusals),
                1 => {
                    let key = held.remove(0);
                    root_of.insert(key.key_id.clone(), root_of[&predecessor.key_id].clone());
                    next.push(key);
                }
                // ⛔⛔ Several different successors, all of them genuine. Nothing here chooses, and
                // the chain stops: an account that published two futures for one device has to say
                // which, with the identity key that made the device in the first place.
                _ => out.contested.push(DeviceContest {
                    predecessor_key_id: predecessor.key_id.clone(),
                    device_id: predecessor.device_id.clone(),
                    successor_key_ids: held.into_iter().map(|k| k.key_id).collect(),
                }),
            }
        }
        out.keys.extend(next.iter().cloned());
        frontier = next;
    }

    if roots.len() + out.keys.len() > MAX_DEVICE_KEYS {
        return Err(RenewalRefusal::TooManyKeys(roots.len() + out.keys.len()));
    }

    // ⛔ Anything left named a predecessor that never resolved — unknown, refused, or on the losing
    // side of a contest. Reported rather than dropped, for the same reason as above.
    for (id, candidates) in by_predecessor {
        for _ in candidates {
            out.refused
                .push(RenewalRefusal::UnknownPredecessor(id.to_string()));
        }
    }
    Ok(out)
}

/// One link, against the predecessor it names.
fn check(
    predecessor: &DeviceKeyPackage,
    link: &DeviceRenewal,
    roots: &[DeviceKeyPackage],
    root_of: &BTreeMap<String, String>,
) -> Result<DeviceKeyPackage, RenewalRefusal> {
    let named = link.predecessor_key_id.clone();
    if !representable(link.created_at)
        || !representable(link.created_at.saturating_add(DEVICE_KEY_LIFETIME_MS))
    {
        return Err(RenewalRefusal::InstantUnrepresentable(named));
    }
    // ⛔⛔ A succession carries **one** device forward. Letting either half move would make this an
    // introduction, which is the one thing a device may never do.
    if link.did != predecessor.did || link.device_id != predecessor.device_id {
        return Err(RenewalRefusal::WrongDevice(named));
    }
    // ⚠ The predecessor's own window, judged at the instant the link signs — a dead key renewing
    // itself is a key that never expires.
    if link.created_at < predecessor.not_before || link.created_at >= predecessor.not_after {
        return Err(RenewalRefusal::PredecessorNotLive(named));
    }
    // ⛔⛔ **The root's withdrawal, at the link's own instant.** A device already withdrawn cannot
    // sign a succession, however well-formed. ⓘ Whether the withdrawal reaches *forward* from here is
    // not a check — it is inherited onto the produced key below, so every liveness rule enforces it
    // without a single one of them having to know renewals exist.
    let root_id = &root_of[&predecessor.key_id];
    let root = roots
        .iter()
        .find(|p| &p.key_id == root_id)
        .ok_or_else(|| RenewalRefusal::UnknownPredecessor(root_id.clone()))?;
    if root.is_revoked_at(link.created_at) {
        return Err(RenewalRefusal::PredecessorNotLive(named));
    }
    let allowed_from = predecessor
        .not_before
        .saturating_add(DEVICE_KEY_ROTATE_AFTER_MS);
    if link.created_at < allowed_from {
        return Err(RenewalRefusal::TooEarly {
            at: link.created_at,
            allowed_from,
        });
    }

    let key = package_of(link, root.revoked_at);
    let transcript = device_renewal_transcript(&key.header(), &link.predecessor_key_id);
    if verify(
        &predecessor.signing_public,
        &transcript,
        &link.by_predecessor,
    )
    .is_err()
    {
        return Err(RenewalRefusal::NotSignedByThePredecessor(named));
    }
    if verify(&link.signing_public, &transcript, &link.by_successor).is_err() {
        return Err(RenewalRefusal::NotSignedByTheSuccessor(named));
    }
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::device::package_over;
    use crate::identity::Identity;
    use wisy_crypto::sign::Ed25519KeyPair;

    const T0: u64 = 1_721_800_000_000;
    const DID: &str = "did:plc:alice";
    /// The earliest instant the laptop below may be succeeded at.
    const DUE: u64 = T0 + DEVICE_KEY_ROTATE_AFTER_MS;

    fn account() -> Identity {
        Identity::from_seed(&[5u8; 32]).unwrap()
    }

    fn root(me: &Identity, device_id: &str) -> (DeviceKeyPair, DeviceKeyPackage) {
        let (pair, _) = DeviceKeyPair::generate().unwrap();
        let (ecdh, mlkem, signing) = pair.public_halves();
        let pkg = package_over(me.signing(), DID, device_id, &ecdh, &mlkem, &signing, T0);
        (pair, pkg)
    }

    /// One honest succession of `predecessor`, made at `at`.
    fn step(
        predecessor: &DeviceKeyPair,
        of: &DeviceKeyPackage,
        at: u64,
    ) -> (DeviceKeyPair, DeviceRenewal) {
        let (next, _) = DeviceKeyPair::generate().unwrap();
        let link = renew(of, predecessor, &next, at);
        (next, link)
    }

    /// The keys, where the test's subject is what resolved and nothing was disputed or refused.
    fn only(roots: &[DeviceKeyPackage], links: &[DeviceRenewal]) -> Vec<DeviceKeyPackage> {
        let out = resolve(roots, links).unwrap();
        assert!(out.contested.is_empty(), "unexpected contest: {out:?}");
        assert!(out.refused.is_empty(), "unexpected refusal: {out:?}");
        out.keys
    }

    /// The single reason one lone candidate did not hold.
    fn refusal(root: &DeviceKeyPackage, link: &DeviceRenewal) -> RenewalRefusal {
        let mut out = resolve(std::slice::from_ref(root), std::slice::from_ref(link)).unwrap();
        assert!(out.keys.is_empty(), "expected nothing to resolve: {out:?}");
        assert!(out.contested.is_empty(), "expected no contest: {out:?}");
        assert_eq!(out.refused.len(), 1, "expected one reason: {out:?}");
        out.refused.remove(0)
    }

    #[test]
    fn a_live_key_carries_its_own_device_forward() {
        // ⚡⚡ The whole feature in one assertion: past the predecessor's rotation point the device
        // has a new key, under the same stable id, and nobody was asked for anything.
        let me = account();
        let (pair, laptop) = root(&me, "laptop");
        let (_, link) = step(&pair, &laptop, DUE);

        let out = only(std::slice::from_ref(&laptop), &[link]);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].device_id, "laptop");
        assert_eq!(out[0].did, DID);
        assert!(out[0].is_live_at(DUE));
        // ⓘ And it outlives the key that made it, which is the point of a succession.
        assert!(!laptop.is_live_at(laptop.not_after));
        assert!(out[0].is_live_at(laptop.not_after));
        assert!(matches!(out[0].attested_by, Attestation::Renewal { .. }));
    }

    #[test]
    fn a_renewal_is_not_a_way_to_introduce_a_device() {
        // ⛔⛔ The refusal the whole module is built around. Everything else here bounds *when* a
        // device may succeed itself; this bounds *what* a succession is.
        let me = account();
        let (pair, laptop) = root(&me, "laptop");
        let (_, mut link) = step(&pair, &laptop, DUE);
        link.device_id = "phone".into();
        assert!(matches!(
            refusal(&laptop, &link),
            RenewalRefusal::WrongDevice(_)
        ));
    }

    #[test]
    fn a_revoked_root_kills_every_key_ever_renewed_from_it() {
        // ⛔⛔⛔ Revocation above rotation, and the chain's length does not help the thief: the
        // succession was honest and is refused anyway, because what it descends from is withdrawn.
        let me = account();
        let (pair, mut laptop) = root(&me, "laptop");
        let (_, link) = step(&pair, &laptop, DUE);
        // ⚡ The positive control: with the root standing, the successor is live.
        let standing = only(std::slice::from_ref(&laptop), std::slice::from_ref(&link));
        assert!(standing[0].is_live_at(DUE + 1));

        // ⇒ The withdrawal is **inherited** rather than checked: the succession stays resolvable,
        // because it did happen, and the key it produces carries the root's `revokedAt` — so every
        // liveness rule in the system refuses it without any of them knowing renewals exist.
        laptop.revoked_at = Some(DUE + 1);
        let withdrawn = only(std::slice::from_ref(&laptop), std::slice::from_ref(&link));
        assert_eq!(withdrawn[0].revoked_at, Some(DUE + 1));
        assert!(!withdrawn[0].is_live_at(DUE + 1));

        // ⓘ And the chain cannot be *extended* past it either: a dead root signs nothing.
        let (_, after) = step(&pair, &laptop, DUE + 2);
        let out = resolve(std::slice::from_ref(&laptop), std::slice::from_ref(&after)).unwrap();
        assert!(out.keys.is_empty());
        assert_eq!(
            out.refused,
            vec![RenewalRefusal::PredecessorNotLive(laptop.key_id.clone())]
        );

        // ⚡ And beside the honest one it changes nothing at all: the survivor is counted, the
        // failure is not, and a reader that had only the honest record reaches the same set.
        let both = only(std::slice::from_ref(&laptop), &[after, link]);
        assert_eq!(both, withdrawn);
    }

    #[test]
    fn an_expired_key_cannot_renew_itself() {
        let me = account();
        let (pair, laptop) = root(&me, "laptop");
        let (_, link) = step(&pair, &laptop, laptop.not_after);
        assert!(matches!(
            refusal(&laptop, &link),
            RenewalRefusal::PredecessorNotLive(_)
        ));
    }

    #[test]
    fn a_renewal_before_the_rotation_point_is_a_second_key_and_is_refused() {
        let me = account();
        let (pair, laptop) = root(&me, "laptop");
        let (_, link) = step(&pair, &laptop, DUE - 1);
        assert!(matches!(
            refusal(&laptop, &link),
            RenewalRefusal::TooEarly { .. }
        ));
    }

    #[test]
    fn both_halves_of_the_succession_have_to_sign_it() {
        let me = account();
        let (pair, laptop) = root(&me, "laptop");
        let (_, honest) = step(&pair, &laptop, DUE);

        // ⛔ The predecessor's half: a stranger cannot hand this device a successor.
        let stranger = Ed25519KeyPair::from_seed(&[9u8; 32]);
        let mut unendorsed = honest.clone();
        unendorsed.by_predecessor = stranger.sign(b"anything at all");
        assert!(matches!(
            refusal(&laptop, &unendorsed),
            RenewalRefusal::NotSignedByThePredecessor(_)
        ));

        // ⛔ The successor's half: a device cannot hand authority to a key nobody proved they hold.
        let mut unclaimed = honest;
        unclaimed.by_successor = stranger.sign(b"anything at all");
        assert!(matches!(
            refusal(&laptop, &unclaimed),
            RenewalRefusal::NotSignedByTheSuccessor(_)
        ));
    }

    #[test]
    fn a_forged_rival_with_a_lower_key_cannot_shadow_an_honest_succession() {
        // ⛔⛔⛔ **The P0 this module was corrected for, as one assertion.** The earlier resolver
        // picked the lowest successor key *before* verifying anything, so a record anybody could
        // write — a key of all zeroes, no valid signature over it — displaced the real succession
        // and then failed its own check. One junk document turned a working device off.
        let me = account();
        let (pair, laptop) = root(&me, "laptop");
        let (_, honest) = step(&pair, &laptop, DUE);

        let mut forged = honest.clone();
        forged.signing_public = [0u8; 32]; // the lowest key there is, and nobody holds it
        let expected = only(std::slice::from_ref(&laptop), std::slice::from_ref(&honest));

        let out = only(std::slice::from_ref(&laptop), &[forged, honest]);
        assert_eq!(out, expected, "the forgery changed the answer");
        assert_ne!(out[0].signing_public, [0u8; 32]);
    }

    #[test]
    fn an_invalid_candidate_never_changes_what_a_valid_one_resolves_to() {
        // ⚡ Four different ways of being wrong, all at the same predecessor as one honest
        // succession. Every one of them is judged on its own and loses on its own.
        let me = account();
        let (pair, laptop) = root(&me, "laptop");
        let (_, honest) = step(&pair, &laptop, DUE);
        let expected = only(std::slice::from_ref(&laptop), std::slice::from_ref(&honest));

        let stranger = Ed25519KeyPair::from_seed(&[9u8; 32]);
        let mut wrong_device = honest.clone();
        wrong_device.device_id = "phone".into();
        let mut too_early = honest.clone();
        too_early.created_at = DUE - 1;
        let mut unendorsed = honest.clone();
        unendorsed.by_predecessor = stranger.sign(b"anything at all");
        let mut unclaimed = honest.clone();
        unclaimed.by_successor = stranger.sign(b"anything at all");

        let out = only(
            std::slice::from_ref(&laptop),
            &[wrong_device, too_early, unendorsed, unclaimed, honest],
        );
        assert_eq!(out, expected);
    }

    #[test]
    fn two_different_valid_successors_are_a_contest_and_neither_is_carried() {
        // ⛔⛔ Two successors of one key, both genuine — only that key's own holder can produce
        // this. Nothing here picks, in either order, and the loser is not an error because there is
        // no loser: both are named, and the account has to say which with its identity key.
        let me = account();
        let (pair, laptop) = root(&me, "laptop");
        let (a, _) = DeviceKeyPair::generate().unwrap();
        let (b, _) = DeviceKeyPair::generate().unwrap();
        let one = renew(&laptop, &pair, &a, DUE);
        let two = renew(&laptop, &pair, &b, DUE);

        let forward = resolve(std::slice::from_ref(&laptop), &[one.clone(), two.clone()]).unwrap();
        let backward = resolve(std::slice::from_ref(&laptop), &[two, one]).unwrap();
        assert_eq!(
            forward, backward,
            "two readers, one evidence set, one answer"
        );
        assert!(forward.keys.is_empty(), "a contest carries no key");
        assert_eq!(forward.contested.len(), 1);
        assert_eq!(forward.contested[0].predecessor_key_id, laptop.key_id);
        assert_eq!(forward.contested[0].device_id, "laptop");
        assert_eq!(forward.contested[0].successor_key_ids.len(), 2);
    }

    #[test]
    fn the_same_succession_published_twice_is_one_result_and_not_a_contest() {
        // ⚡ A re-publish, a mirror, the same record read from two repositories. The key id is the
        // whole signed header, so *identical successor* is identity rather than a guess.
        let me = account();
        let (pair, laptop) = root(&me, "laptop");
        let (_, link) = step(&pair, &laptop, DUE);

        let once = only(std::slice::from_ref(&laptop), std::slice::from_ref(&link));
        let twice = only(std::slice::from_ref(&laptop), &[link.clone(), link]);
        assert_eq!(once, twice);
        assert_eq!(twice.len(), 1);
    }

    #[test]
    fn grinding_successor_keys_cannot_produce_a_winner() {
        // ⛔⛔ The second half of the P0: the predecessor's holder used to be able to grind key
        // pairs until one sorted low and then win every contest for ever. There is nothing left to
        // grind *towards* — more rivals are more contest, never a stronger claim.
        let me = account();
        let (pair, laptop) = root(&me, "laptop");
        let mut links: Vec<DeviceRenewal> = Vec::new();
        for _ in 0..6 {
            let (next, _) = DeviceKeyPair::generate().unwrap();
            links.push(renew(&laptop, &pair, &next, DUE));
        }
        // ⓘ Including the one a content tie-break would have crowned, so the assertion is not
        // accidentally about a set that happens to exclude it.
        let lowest = links
            .iter()
            .map(|l| l.signing_public)
            .min()
            .expect("six rivals");

        let out = resolve(std::slice::from_ref(&laptop), &links).unwrap();
        assert!(out.keys.is_empty());
        assert_eq!(out.contested.len(), 1);
        assert_eq!(out.contested[0].successor_key_ids.len(), 6);
        assert!(!out.keys.iter().any(|k| k.signing_public == lowest));
    }

    #[test]
    fn the_identity_key_is_the_only_thing_that_closes_a_contest() {
        // ⚡⚡ The whole resolution story, and it invents nothing: **more evidence never settles it,
        // and the account's own identity key always does** — first by withdrawing the root every
        // rival descends from, then by making the device a device again.
        let me = account();
        let (pair, mut laptop) = root(&me, "laptop");
        let (a, _) = DeviceKeyPair::generate().unwrap();
        let (b, _) = DeviceKeyPair::generate().unwrap();
        let (c, _) = DeviceKeyPair::generate().unwrap();
        let rivals = [
            renew(&laptop, &pair, &a, DUE),
            renew(&laptop, &pair, &b, DUE),
        ];

        // ⛔ Adding a third genuine successor is more of the same problem, not an answer to it.
        let mut louder = rivals.to_vec();
        louder.push(renew(&laptop, &pair, &c, DUE + 1));
        let out = resolve(std::slice::from_ref(&laptop), &louder).unwrap();
        assert!(out.keys.is_empty());
        assert_eq!(out.contested[0].successor_key_ids.len(), 3);

        // ✅ The identity holder withdraws the root, before any of them was signed. Both rival
        // chains die at once, and what is reported is *the predecessor was not live* — the true
        // sentence — rather than a contest a person is invited to arbitrate.
        laptop.revoked_at = Some(DUE - 1);
        let closed = resolve(std::slice::from_ref(&laptop), &rivals).unwrap();
        assert!(closed.keys.is_empty());
        assert!(
            closed.contested.is_empty(),
            "a withdrawn root has no dispute"
        );
        assert_eq!(closed.refused.len(), 2);

        // ✅ And the way back is the one that was always there: an identity-signed package for the
        // same device. ⓘ A fresh root, so nothing about it descends from the disputed key.
        let (_, again) = root(&me, "laptop");
        assert!(matches!(again.attested_by, Attestation::Identity(_)));
        assert!(again.is_live_at(T0));
    }

    #[test]
    fn every_arrival_order_of_one_evidence_set_resolves_identically() {
        // ⚡⚡ I13, at this layer: a reader with less evidence is behind, never wrong — and a reader
        // with the same evidence in another order is neither. ⓘ The set deliberately mixes a
        // two-deep honest chain, a contest on a second device and a record naming nothing.
        let me = account();
        let (laptop_pair, laptop) = root(&me, "laptop");
        let (phone_pair, phone) = root(&me, "phone");
        let (second, first) = step(&laptop_pair, &laptop, DUE);
        let carried = only(std::slice::from_ref(&laptop), std::slice::from_ref(&first));
        let far = carried[0].not_before + DEVICE_KEY_ROTATE_AFTER_MS;
        let (_, deeper) = step(&second, &carried[0], far);
        let (x, _) = DeviceKeyPair::generate().unwrap();
        let (y, _) = DeviceKeyPair::generate().unwrap();
        let mut orphan = renew(&phone, &phone_pair, &x, DUE);
        orphan.predecessor_key_id = "a key nobody published".into();

        let evidence = [
            first,
            deeper,
            renew(&phone, &phone_pair, &x, DUE),
            renew(&phone, &phone_pair, &y, DUE),
            orphan,
        ];
        let roots = [laptop, phone];
        let expected = resolve(&roots, &evidence).unwrap();
        assert_eq!(expected.keys.len(), 2, "the laptop's chain, both links");
        assert_eq!(expected.contested.len(), 1, "the phone");
        assert_eq!(expected.refused.len(), 1, "the orphan");

        // ⓘ Every rotation of the same five records, which is what two repositories listing them
        // differently actually looks like.
        for shift in 1..evidence.len() {
            let mut rotated = evidence.to_vec();
            rotated.rotate_left(shift);
            assert_eq!(
                resolve(&roots, &rotated).unwrap(),
                expected,
                "shift {shift}"
            );
        }
    }

    #[test]
    fn a_succession_longer_than_a_reader_will_walk_is_refused_rather_than_truncated() {
        // ⚠ A real chain rather than one record repeated: the bound is on **depth**, and conflating
        // it with the number of records would let one rival make an honest chain too long.
        let me = account();
        let (root_pair, laptop) = root(&me, "laptop");
        let mut pair = root_pair;
        let mut held = laptop.clone();
        let mut links: Vec<DeviceRenewal> = Vec::new();
        for _ in 0..MAX_RENEWAL_CHAIN {
            let at = held.not_before + DEVICE_KEY_ROTATE_AFTER_MS;
            let (next, link) = step(&pair, &held, at);
            held = package_of(&link, None);
            links.push(link);
            pair = next;
        }
        // ⓘ Exactly at the bound the whole chain resolves.
        assert_eq!(
            only(std::slice::from_ref(&laptop), &links).len(),
            MAX_RENEWAL_CHAIN
        );

        let at = held.not_before + DEVICE_KEY_ROTATE_AFTER_MS;
        let (_, one_more) = step(&pair, &held, at);
        links.push(one_more);
        assert!(matches!(
            resolve(std::slice::from_ref(&laptop), &links),
            Err(RenewalRefusal::ChainTooLong(_))
        ));
    }

    #[test]
    fn more_evidence_than_a_reader_will_examine_is_refused_before_a_signature_is_checked() {
        let me = account();
        let (pair, laptop) = root(&me, "laptop");
        let (next, _) = DeviceKeyPair::generate().unwrap();
        let link = renew(&laptop, &pair, &next, DUE);
        let many: Vec<DeviceRenewal> =
            std::iter::repeat_n(link, MAX_RENEWAL_EVIDENCE + 1).collect();
        assert!(matches!(
            resolve(std::slice::from_ref(&laptop), &many),
            Err(RenewalRefusal::TooMuchEvidence(_))
        ));
    }

    #[test]
    fn a_link_whose_predecessor_never_resolves_is_reported_and_not_a_shrug() {
        let me = account();
        let (pair, laptop) = root(&me, "laptop");
        let (_, mut link) = step(&pair, &laptop, DUE);
        link.predecessor_key_id = "a key nobody published".into();
        assert!(matches!(
            refusal(&laptop, &link),
            RenewalRefusal::UnknownPredecessor(_)
        ));
    }

    #[test]
    fn a_chain_of_two_carries_the_root_forward_and_still_dies_with_it() {
        let me = account();
        let (pair, mut laptop) = root(&me, "laptop");
        let (second, first) = step(&pair, &laptop, DUE);
        let one = only(std::slice::from_ref(&laptop), std::slice::from_ref(&first));
        let far = one[0].not_before + DEVICE_KEY_ROTATE_AFTER_MS;
        let (_, next) = step(&second, &one[0], far);

        let both = only(
            std::slice::from_ref(&laptop),
            &[first.clone(), next.clone()],
        );
        assert_eq!(both.len(), 2, "the root's succession is two links deep");
        assert!(both.iter().all(|k| k.is_live_at(far)));

        // ⛔⛔ And withdrawing the identity-signed root reaches **both**, although neither of them is
        // named anywhere the account ever signed. ⓘ Withdrawn *after* both links were made, so this
        // is the interesting case: honest successions, killed by the revoke rather than refused by it.
        laptop.revoked_at = Some(far + 1);
        let after = only(std::slice::from_ref(&laptop), &[first, next]);
        assert_eq!(after.len(), 2);
        assert!(after.iter().all(|k| k.is_live_at(far)));
        assert!(after.iter().all(|k| !k.is_live_at(far + 1)));
    }
}
