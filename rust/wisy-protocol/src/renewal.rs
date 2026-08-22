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
//! | at most [`MAX_RENEWAL_CHAIN`] links | a verifier's work has to be bounded by something other than the publisher's patience |
//! | rivals at one predecessor settle on the **lowest successor key** | two readers holding the same evidence must reach the same set, and arrival order is not evidence |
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
/// ⓘ 24 links is about a year and a half of honest 21-day rotations, which is longer than any
/// browser profile survives. It is a bound on *work*, not a policy about devices: past it the answer
/// is to enrol again, which is a thing a person does in a minute.
pub const MAX_RENEWAL_CHAIN: usize = 24;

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
            RenewalRefusal::TooManyKeys(_) => {
                "this account publishes more keys than a reader holds"
            }
        }
    }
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
/// ⓘ Order-independent: links arrive in whatever order a repository listed them, and are folded by
/// predecessor until nothing more resolves. A link whose predecessor never resolves is a refusal
/// rather than a skip — an unchecked field is one a reader eventually mistakes for a checked one.
pub fn resolve(
    roots: &[DeviceKeyPackage],
    links: &[DeviceRenewal],
) -> Result<Vec<DeviceKeyPackage>, RenewalRefusal> {
    if links.is_empty() {
        return Ok(Vec::new());
    }
    if links.len() > MAX_RENEWAL_CHAIN {
        return Err(RenewalRefusal::ChainTooLong(links.len()));
    }
    if roots.len() + links.len() > MAX_DEVICE_KEYS {
        return Err(RenewalRefusal::TooManyKeys(roots.len() + links.len()));
    }

    // ⚡ Rivals settle here, before anything is verified, and on the successor's **key** rather than
    // on anything a publisher orders: two readers holding the same evidence pick the same link.
    // ⓘ Signature-independent on purpose — a forger who could make the choice depend on a signature
    // could make two readers disagree by publishing one extra document to one of them.
    let mut by_predecessor: BTreeMap<&str, &DeviceRenewal> = BTreeMap::new();
    for link in links {
        by_predecessor
            .entry(link.predecessor_key_id.as_str())
            .and_modify(|held| {
                if link.signing_public < held.signing_public {
                    *held = link;
                }
            })
            .or_insert(link);
    }

    let mut resolved: Vec<DeviceKeyPackage> = Vec::new();
    let mut frontier: Vec<DeviceKeyPackage> = roots.to_vec();
    // ⓘ Which identity-signed root each resolved key descends from, so revocation reaches the whole
    // chain rather than the link that happens to name it.
    let mut root_of: BTreeMap<String, String> = roots
        .iter()
        .map(|p| (p.key_id.clone(), p.key_id.clone()))
        .collect();

    for _ in 0..MAX_RENEWAL_CHAIN {
        let mut next: Vec<DeviceKeyPackage> = Vec::new();
        for predecessor in &frontier {
            let Some(link) = by_predecessor.remove(predecessor.key_id.as_str()) else {
                continue;
            };
            let key = check(predecessor, link, roots, &root_of)?;
            root_of.insert(key.key_id.clone(), root_of[&predecessor.key_id].clone());
            next.push(key);
        }
        if next.is_empty() {
            break;
        }
        resolved.extend(next.iter().cloned());
        frontier = next;
    }

    // ⛔ Anything left named a predecessor that never resolved. Refused rather than dropped: a
    // succession a reader silently ignores is a device that quietly loses its authority, which is
    // indistinguishable from the fault this module exists to remove.
    if let Some((id, _)) = by_predecessor.into_iter().next() {
        return Err(RenewalRefusal::UnknownPredecessor(id.to_string()));
    }
    Ok(resolved)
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

    #[test]
    fn a_live_key_carries_its_own_device_forward() {
        // ⚡⚡ The whole feature in one assertion: past the predecessor's rotation point the device
        // has a new key, under the same stable id, and nobody was asked for anything.
        let me = account();
        let (pair, laptop) = root(&me, "laptop");
        let (_, link) = step(&pair, &laptop, DUE);

        let out = resolve(std::slice::from_ref(&laptop), &[link]).unwrap();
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
            resolve(std::slice::from_ref(&laptop), &[link]),
            Err(RenewalRefusal::WrongDevice(_))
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
        let standing = resolve(std::slice::from_ref(&laptop), std::slice::from_ref(&link)).unwrap();
        assert!(standing[0].is_live_at(DUE + 1));

        // ⇒ The withdrawal is **inherited** rather than checked: the succession stays resolvable,
        // because it did happen, and the key it produces carries the root's `revokedAt` — so every
        // liveness rule in the system refuses it without any of them knowing renewals exist.
        laptop.revoked_at = Some(DUE + 1);
        let withdrawn =
            resolve(std::slice::from_ref(&laptop), std::slice::from_ref(&link)).unwrap();
        assert_eq!(withdrawn[0].revoked_at, Some(DUE + 1));
        assert!(!withdrawn[0].is_live_at(DUE + 1));

        // ⓘ And the chain cannot be *extended* past it either: a dead root signs nothing.
        let (_, after) = step(&pair, &laptop, DUE + 2);
        assert!(matches!(
            resolve(std::slice::from_ref(&laptop), &[link, after]),
            Err(RenewalRefusal::PredecessorNotLive(_))
        ));
    }

    #[test]
    fn an_expired_key_cannot_renew_itself() {
        let me = account();
        let (pair, laptop) = root(&me, "laptop");
        let (_, link) = step(&pair, &laptop, laptop.not_after);
        assert!(matches!(
            resolve(std::slice::from_ref(&laptop), &[link]),
            Err(RenewalRefusal::PredecessorNotLive(_))
        ));
    }

    #[test]
    fn a_renewal_before_the_rotation_point_is_a_second_key_and_is_refused() {
        let me = account();
        let (pair, laptop) = root(&me, "laptop");
        let (_, link) = step(&pair, &laptop, DUE - 1);
        assert!(matches!(
            resolve(std::slice::from_ref(&laptop), &[link]),
            Err(RenewalRefusal::TooEarly { .. })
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
            resolve(
                std::slice::from_ref(&laptop),
                std::slice::from_ref(&unendorsed)
            ),
            Err(RenewalRefusal::NotSignedByThePredecessor(_))
        ));

        // ⛔ The successor's half: a device cannot hand authority to a key nobody proved they hold.
        let mut unclaimed = honest;
        unclaimed.by_successor = stranger.sign(b"anything at all");
        assert!(matches!(
            resolve(std::slice::from_ref(&laptop), &[unclaimed]),
            Err(RenewalRefusal::NotSignedByTheSuccessor(_))
        ));
    }

    #[test]
    fn rivals_at_one_predecessor_settle_the_same_way_for_every_reader() {
        // ⚡⚡ Two successors of one key — a device restored twice from a backup, or a thief racing
        // the owner. Both readers hold both links, in opposite orders, and must produce one set.
        let me = account();
        let (pair, laptop) = root(&me, "laptop");
        let (a, _) = DeviceKeyPair::generate().unwrap();
        let (b, _) = DeviceKeyPair::generate().unwrap();
        let one = renew(&laptop, &pair, &a, DUE);
        let two = renew(&laptop, &pair, &b, DUE);

        let forward = resolve(std::slice::from_ref(&laptop), &[one.clone(), two.clone()]);
        let backward = resolve(std::slice::from_ref(&laptop), &[two, one]);
        // ⓘ Both orders resolve to the same one key — the lower signing key wins, and the loser is
        // not an error: it is a rival nobody carried.
        assert_eq!(forward.unwrap(), backward.unwrap());
    }

    #[test]
    fn a_succession_longer_than_a_reader_will_walk_is_refused_rather_than_truncated() {
        let me = account();
        let (pair, laptop) = root(&me, "laptop");
        let (next, _) = DeviceKeyPair::generate().unwrap();
        let link = renew(&laptop, &pair, &next, DUE);
        let many: Vec<DeviceRenewal> = std::iter::repeat_n(link, MAX_RENEWAL_CHAIN + 1).collect();
        assert!(matches!(
            resolve(std::slice::from_ref(&laptop), &many),
            Err(RenewalRefusal::ChainTooLong(_))
        ));
    }

    #[test]
    fn a_link_whose_predecessor_never_resolves_is_a_refusal_and_not_a_shrug() {
        let me = account();
        let (pair, laptop) = root(&me, "laptop");
        let (_, mut link) = step(&pair, &laptop, DUE);
        link.predecessor_key_id = "a key nobody published".into();
        assert!(matches!(
            resolve(std::slice::from_ref(&laptop), &[link]),
            Err(RenewalRefusal::UnknownPredecessor(_))
        ));
    }

    #[test]
    fn a_chain_of_two_carries_the_root_forward_and_still_dies_with_it() {
        let me = account();
        let (pair, mut laptop) = root(&me, "laptop");
        let (second, first) = step(&pair, &laptop, DUE);
        let one = resolve(std::slice::from_ref(&laptop), std::slice::from_ref(&first)).unwrap();
        let far = one[0].not_before + DEVICE_KEY_ROTATE_AFTER_MS;
        let (_, next) = step(&second, &one[0], far);

        let both = resolve(
            std::slice::from_ref(&laptop),
            &[first.clone(), next.clone()],
        )
        .unwrap();
        assert_eq!(both.len(), 2, "the root's succession is two links deep");
        assert!(both.iter().all(|k| k.is_live_at(far)));

        // ⛔⛔ And withdrawing the identity-signed root reaches **both**, although neither of them is
        // named anywhere the account ever signed. ⓘ Withdrawn *after* both links were made, so this
        // is the interesting case: honest successions, killed by the revoke rather than refused by it.
        laptop.revoked_at = Some(far + 1);
        let after = resolve(std::slice::from_ref(&laptop), &[first, next]).unwrap();
        assert_eq!(after.len(), 2);
        assert!(after.iter().all(|k| k.is_live_at(far)));
        assert!(after.iter().all(|k| !k.is_live_at(far + 1)));
    }
}
