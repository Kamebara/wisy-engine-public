//! Device keys: the recipient that can stop existing.
//!
//! ⚡⚡ **The one move this whole protocol version is.** Today an epoch key is wrapped to a member's
//! long-term identity key, that key is one 32-byte scalar in the DNA backup, and every wrap sits in a
//! public record for ever — so every epoch key that has ever existed is a pure function of one backup
//! and of data anyone can fetch. *A key that verifies history and a key that opens history cannot be
//! the same key.* From protocol 5 the wrap is addressed to a **device** key: minted by the device's
//! own CSPRNG, never derived from the DNA, and destroyed on a schedule. The identity key keeps
//! signing, and stops opening.
//!
//! **What a package is.** A device key package is a public, identity-signed statement: *these two
//! public keys belong to this device of mine, and only between these two instants.* It carries no
//! secret and is safe to publish. The private halves live in [`DeviceKeyPair`].
//!
//! **⚠⚠ One secret leaves, and it is named.** [`DeviceKeyPair::generate_seed`] hands the host a
//! 32-byte seed, because a device key that cannot be recomputed from the DNA has to be *stored* and
//! only the host can store it — that is D45, and the guarantee it leaves standing is *the DNA cannot
//! reach it* and *it expires*, not secrecy from the host. Everything else about this type is
//! deliberately narrow: it agrees, it decapsulates, it signs, it publishes its public halves, and
//! there is no second way to reach a private scalar. ⚡ **A boundary with two exits has no audit** —
//! one of them is always the one nobody remembered.
//!
//! **⚡⚡ Three keys, and the third one speaks.** A device receives with the ECDH and ML-KEM halves and
//! writes with an Ed25519 key drawn from the same stored seed. It is what makes a message attributable
//! to a person: the epoch root every member holds derives every member's message chain, so a ratchet
//! alone authenticates *the group* and says nothing about which member sealed a ciphertext (Q24). ⓘ
//! The verify key is inside the package's signed transcript and therefore inside the key id, so a
//! recipient a wrap is addressed to and a sender a message is attributed to are named by one value.
//!
//! **Revocation is a positive statement, never an absence.** A revoked package stays in the identity
//! record with `revoked_at` set. An entry that simply vanished would be indistinguishable from a
//! record a reader has not caught up with, and "I did not see it" is not a fact anybody can check —
//! the same argument that puts `notWrapped` in the signed transcript rather than leaving an omission
//! to speak for itself (D43).
//!
//! **⚠⚠ The lifetime is a protocol constant, not a preference.** `notAfter` is simultaneously *how
//! long a member may be away and still be delivered to* and *how much past traffic one stolen device
//! private key opens* — the wraps addressed to it are public and permanent, so a thief who takes the
//! private half opens retroactively to `notBefore`. Those are one dial with two names. Letting each
//! client choose its own would mean the channel's exposure window is whatever its least careful member
//! picked, so [`verify_device_set`] refuses a package that claims a longer one.
//!
//! **⚠ The engine has no clock.** Every function here takes `now_ms` from the caller. That is
//! deliberate: a verifier's answer is *relative to a time it names*, which is checkable, rather than
//! to a machine's own clock, which is not. It also keeps the engine free of a time source it would
//! otherwise have to provide identically in wasm, node and uniffi.

use crate::info::{device_ecdh_scalar_info, device_mlkem_seed_info, device_signing_seed_info};
use crate::instant::representable;
use crate::wire::{
    device_key_id, sign_device_key, verify_device_key, DeviceKeyHeader, DeviceListEntry,
};
use std::collections::BTreeSet;
use wisy_crypto::ecdh::{
    EcdhKeyPair, PUBLIC_LEN as ECDH_PUBLIC_LEN, SCALAR_LEN as ECDH_SCALAR_LEN,
};
use wisy_crypto::error::Result as CryptoResult;
use wisy_crypto::hybrid::hybrid_from_seed;
use wisy_crypto::kdf::hkdf_sha256;
use wisy_crypto::mlkem::{self, MlKemKeyPair, SHARED_LEN as MLKEM_SHARED_LEN};
use wisy_crypto::random;
use wisy_crypto::sign::{self, Ed25519KeyPair, KEY_LEN as SIGN_KEY_LEN, SIG_LEN};
use zeroize::{Zeroize, Zeroizing};

const DAY_MS: u64 = 24 * 60 * 60 * 1000;

/// How long a device key may ever be valid: **30 days**.
///
/// Settled by the owner 2026-08-04 after three separate numbers turned out to be this one. See the
/// module docs for why it is not a per-device choice.
pub const DEVICE_KEY_LIFETIME_MS: u64 = 30 * DAY_MS;

/// When a device should mint its successor: **21 days** into the window.
///
/// A hint, not a rule — nothing refuses a package for being old, because refusing one would take the
/// key away from a device that is simply offline. The nine-day overlap with the outgoing key is what
/// makes rotation invisible to everybody else.
pub const DEVICE_KEY_ROTATE_AFTER_MS: u64 = 21 * DAY_MS;

/// How long after `not_after` a device keeps the private half before erasing it: **7 days**.
///
/// ⚡ This is the price of delivering to somebody with no handshake. A minter working from a snapshot
/// it read minutes ago may address a wrap to a key that expired in between; the grace window is what
/// makes that wrap still open instead of silently costing the recipient an epoch. ⚠ It is also the
/// last week of the exposure window — erasure lag is `DEVICE_KEY_LIFETIME_MS + this`, 37 days, and
/// that number is owed to the person in plain words.
pub const DEVICE_KEY_ERASURE_GRACE_MS: u64 = 7 * DAY_MS;

/// Length of the seed a device key is reproduced from.
pub const DEVICE_SEED_LEN: usize = wisy_crypto::hybrid::SEED_LEN;

/// The most device key packages one identity record may list: **64**.
///
/// ⚠⚠ **This is a bound on somebody else's work, not on the owner's convenience.** Under D43 a minter
/// is *obliged* to wrap to every live key of every member, so the length of this list is a cost a
/// member imposes on the whole channel. Without a ceiling one member can make every future epoch
/// arbitrarily expensive to mint, and the obligation is what turns that from rudeness into a stop.
///
/// ⚡ One number bounds both halves and needs no clock to check: no key may outlive
/// [`DEVICE_KEY_LIFETIME_MS`], so a list of at most 64 can put at most 64 recipients on a minter at
/// any one instant. A separate live-count rule would be a second dial saying the same thing.
///
/// **Why 64 is not tight.** Rotation at 21 days with a 37-day erasure horizon leaves a device roughly
/// two or three current packages; four devices is a dozen. The headroom is for the eager, not for the
/// hoarder — because the list is prunable, below.
///
/// ⚡ **A package may leave the list once it is past `not_after`.** From then on it can never be a
/// recipient again and its `revoked_at` can never change any answer, so keeping it says nothing.
/// ⓘ That is safe *only* because D43 pins each epoch to the `identityRecordId` its minter read: a wrap
/// verified years later is checked against the snapshot of the day, never against today's list. The
/// append-only rule is about revocation being a positive statement while it can still matter — not
/// about a list that grows for ever.
pub const MAX_DEVICE_KEYS: usize = 64;

/// The private halves of one device key. Drawn from OS randomness and **never derived from the DNA**.
///
/// ⚠⚠ **The seed leaves the engine, and that is the design rather than a leak.** An identity is
/// re-derived from the DNA every session; a device key cannot be, because being underivable from the
/// backup is the entire point of D33. So it has to be *stored*, and the only place that can store it
/// is the host: a keychain entry on mobile, an origin-private store in the browser, a file the CLI
/// owns. [`DeviceKeyPair::generate_seed`] hands out that one value and [`DeviceKeyPair::from_seed`]
/// takes it back.
///
/// ⚡ What the guarantee then rests on is not secrecy from the host — the host is where it lives —
/// but on the two properties that survive it: **it is not reachable from the DNA backup**, and **it
/// expires**. A stolen device store therefore opens the last [`DEVICE_KEY_LIFETIME_MS`] and not the
/// channel's whole history. ⚠ That is exactly §5.5.1's scope, and it is why a device that also holds
/// an unprotected DNA gives up both at once.
pub struct DeviceKeyPair {
    ecdh: EcdhKeyPair,
    mlkem: MlKemKeyPair,
    signing: Ed25519KeyPair,
}

impl DeviceKeyPair {
    /// Draw a fresh device seed from operating-system randomness. The caller stores this, and nothing
    /// else, in whatever secret store the host provides.
    pub fn generate_seed() -> CryptoResult<Zeroizing<[u8; DEVICE_SEED_LEN]>> {
        let mut seed = Zeroizing::new([0u8; DEVICE_SEED_LEN]);
        random::fill(seed.as_mut_slice())?;
        Ok(seed)
    }

    /// Reproduce a device key from its stored seed.
    ///
    /// ⚡ One stored value, two key pairs, both by HKDF with distinct labels — the same shape the DNA
    /// takes in protocol 5, so a host has one thing to keep safe per device instead of three. The
    /// derivation itself is [`hybrid_from_seed`], shared with the vault key ([`crate::archive`]); the
    /// two are different keys because the **labels** here are different ones, and for no other reason.
    pub fn from_seed(seed: &[u8; DEVICE_SEED_LEN]) -> CryptoResult<Self> {
        let (ecdh, mlkem) =
            hybrid_from_seed(seed, &device_mlkem_seed_info(), device_ecdh_scalar_info)?;
        // ⚡ A third key from the same stored value, under a label of its own. The alternative — a
        // second secret for the host to keep — would have changed the DNA, the seed format and every
        // keychain slot to say something the one seed already says.
        let signing_seed = hkdf_sha256(seed, &[], &device_signing_seed_info(), SIGN_KEY_LEN);
        let mut bytes = [0u8; SIGN_KEY_LEN];
        bytes.copy_from_slice(&signing_seed);
        let signing = Ed25519KeyPair::from_seed(&bytes);
        bytes.zeroize();
        Ok(Self {
            ecdh,
            mlkem,
            signing,
        })
    }

    /// Mint a fresh device key and hand back the seed that reproduces it.
    pub fn generate() -> CryptoResult<(Self, Zeroizing<[u8; DEVICE_SEED_LEN]>)> {
        let seed = Self::generate_seed()?;
        Ok((Self::from_seed(&seed)?, seed))
    }

    /// The uncompressed SEC1 ECDH public point.
    pub fn ecdh_public(&self) -> [u8; ECDH_PUBLIC_LEN] {
        self.ecdh.public_raw()
    }

    /// The ML-KEM-768 encapsulation (public) key bytes.
    pub fn mlkem_public(&self) -> Vec<u8> {
        self.mlkem.public_bytes()
    }

    /// The Ed25519 verifying key this device's messages are signed under.
    pub fn signing_public(&self) -> [u8; SIGN_KEY_LEN] {
        self.signing.public_bytes()
    }

    /// Every public half this pair has, as one comparable value.
    ///
    /// ⚡⚡ **For the callers that ask *are these two the same device key*, and it destructures.** Asked
    /// as a list of `||`s that question is answered by whoever wrote the list, and the list had left
    /// the signing half out — which is the one half a wrong seed can replace with no wrap failing
    /// afterwards. ⇒ a fourth key added to this type is a compile error here rather than a check
    /// somebody forgets to widen. ⓘ Public values, so no constant time is owed.
    pub fn public_halves(&self) -> ([u8; ECDH_PUBLIC_LEN], Vec<u8>, [u8; SIGN_KEY_LEN]) {
        let Self {
            ecdh,
            mlkem,
            signing,
        } = self;
        (
            ecdh.public_raw(),
            mlkem.public_bytes(),
            signing.public_bytes(),
        )
    }

    /// Sign one transcript with this device's own signing key.
    ///
    /// ⚡ The operation, never the key pair — the same rule [`DeviceKeyPair::agree`] follows, and for
    /// the same reason: a signing key that can be written down is one that outlives the device key it
    /// belongs to.
    pub fn sign(&self, transcript: &[u8]) -> [u8; SIG_LEN] {
        self.signing.sign(transcript)
    }

    /// Agree with a wrap's ephemeral public point — the classical half of opening an epoch key.
    ///
    /// ⚡ The operation is exposed, the key pair is not. Handing out `&EcdhKeyPair` would hand out
    /// [`EcdhKeyPair::scalar_bytes`] with it, and a device scalar that can be written down is a device
    /// key that cannot die — which is the one thing this whole module exists to fix.
    pub fn agree(&self, ephemeral_public: &[u8]) -> CryptoResult<Zeroizing<[u8; ECDH_SCALAR_LEN]>> {
        self.ecdh.diffie_hellman(ephemeral_public)
    }

    /// Decapsulate a wrap's ML-KEM ciphertext — the post-quantum half.
    pub fn decapsulate(
        &self,
        ciphertext: &[u8],
    ) -> CryptoResult<Zeroizing<[u8; MLKEM_SHARED_LEN]>> {
        self.mlkem.decapsulate(ciphertext)
    }

    /// Build and identity-sign the public package for this key.
    ///
    /// ⚡ `not_after` is computed here rather than accepted: the window is the protocol's, not the
    /// caller's. A binding that wanted a different one would have to say so to [`verify_device_set`],
    /// which refuses it.
    ///
    /// ⓘ The self-minting case of [`package_over`], and written as one so it cannot drift: the only
    /// difference between minting for yourself and endorsing another machine is where the three public
    /// halves came from, which is a question this crate answers before either is called.
    pub fn package(
        &self,
        identity_signing: &Ed25519KeyPair,
        did: &str,
        device_id: &str,
        created_at: u64,
    ) -> DeviceKeyPackage {
        let (ecdh_public, mlkem_public, signing_public) = self.public_halves();
        package_over(
            identity_signing,
            did,
            device_id,
            &ecdh_public,
            &mlkem_public,
            &signing_public,
            created_at,
        )
    }
}

/// Build and identity-sign a package over public halves this signer does **not** hold.
///
/// ⚡⚡ **The endorsement, and it needed no new record shape because a package was already only ever a
/// statement about public keys.** [`DeviceKeyPair::package`] reads the three halves off the pair
/// because that is convenient when the signer is also the holder; nothing in the transcript, the key
/// id or [`verify_device_set`] ever depended on it. ⇒ what comes out of here is byte-identical to a
/// self-minted package, and a reader cannot tell — which is right: whether the account's owner was
/// sitting at that machine or at another one of theirs is not a fact their identity record should
/// publish.
///
/// ⚠⚠ **Signing this is the whole authorisation.** There is no second check downstream: from the
/// moment this signature exists, every minter in every channel is *obliged* to wrap to that key. It is
/// [`crate::enrollment`]'s job to establish that the halves came from a device the owner meant to take
/// in, and this function assumes it has been done.
///
/// ⓘ `not_after` is derived here exactly as it is for a self-minted key: the window is the protocol's,
/// and an endorsed device is not on a different clock from a minted one.
#[allow(clippy::too_many_arguments)]
pub fn package_over(
    identity_signing: &Ed25519KeyPair,
    did: &str,
    device_id: &str,
    ecdh_public: &[u8; ECDH_PUBLIC_LEN],
    mlkem_public: &[u8],
    signing_public: &[u8; SIGN_KEY_LEN],
    created_at: u64,
) -> DeviceKeyPackage {
    let header = DeviceKeyHeader {
        did,
        device_id,
        ecdh_public,
        mlkem_public,
        signing_public,
        not_before: created_at,
        not_after: created_at.saturating_add(DEVICE_KEY_LIFETIME_MS),
        created_at,
    };
    let key_id = device_key_id(&header);
    let signature = sign_device_key(identity_signing, &header);
    let (not_before, not_after) = (header.not_before, header.not_after);
    DeviceKeyPackage {
        key_id,
        did: did.to_string(),
        device_id: device_id.to_string(),
        ecdh_public: *ecdh_public,
        mlkem_public: mlkem_public.to_vec(),
        signing_public: *signing_public,
        not_before,
        not_after,
        created_at,
        revoked_at: None,
        attested_by: Attestation::Identity(signature),
    }
}

/// One device key package as it appears inside a signed identity record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceKeyPackage {
    /// Base64 SHA-256 of the package's own signed contents — see [`crate::wire::device_key_id`].
    pub key_id: String,
    /// DID of the identity this device belongs to.
    pub did: String,
    /// Stable per-device identifier, the same across that device's successive keys.
    pub device_id: String,
    /// Raw uncompressed SEC1 ECDH public point.
    pub ecdh_public: [u8; ECDH_PUBLIC_LEN],
    /// Raw ML-KEM-768 public key bytes.
    pub mlkem_public: Vec<u8>,
    /// Raw Ed25519 verifying key — the one value that says which device wrote a message (Q24).
    pub signing_public: [u8; SIGN_KEY_LEN],
    /// Start of the validity window (milliseconds since the Unix epoch).
    pub not_before: u64,
    /// End of the validity window (milliseconds since the Unix epoch).
    pub not_after: u64,
    /// When the package was minted (milliseconds since the Unix epoch).
    pub created_at: u64,
    /// When the owner revoked it, if they did. ⚠ Outside the signed transcript by design: revoking is
    /// a later act by the same identity, and the record it lives in is signed as a whole.
    pub revoked_at: Option<u64>,
    /// What makes this package acceptable.
    pub attested_by: Attestation,
}

/// Why a device key package is one of this account's.
///
/// ⚡⚡ **Two, and there will not be a third.** Everything downstream of a package — the wrap it
/// receives, the coverage obligation it creates, the signature it may make under
/// [`crate::delegation`] — is identical either way, so a renewed key is *the same type* and differs
/// only in who vouched. Modelling it as a second type would have made every one of those paths
/// choose, and a path that chooses is a path where one of the two is eventually forgotten.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Attestation {
    /// The account's identity key signed this package's own transcript.
    Identity([u8; 64]),
    /// A still-live key of the **same device** endorsed it, and the successor countersigned.
    ///
    /// ⛔⛔ **This is not the identity delegating the power to authorise devices.** A renewal names
    /// one predecessor and carries one stable `device_id` forward; it cannot introduce a device, and
    /// the whole chain dies the moment the identity-signed key it descends from is revoked. See
    /// [`crate::renewal`].
    Renewal {
        /// The key id of the predecessor that endorsed this one.
        predecessor_key_id: String,
        /// The predecessor's signature over [`crate::wire::device_renewal_transcript`].
        by_predecessor: [u8; 64],
        /// The successor's own signature over the same bytes — possession, proved by the party being
        /// given the authority rather than asserted by the party giving it.
        by_successor: [u8; 64],
    },
}

impl Attestation {
    /// The identity signature, if the identity is what attested this package.
    pub fn identity_signature(&self) -> Option<&[u8; 64]> {
        match self {
            Attestation::Identity(sig) => Some(sig),
            Attestation::Renewal { .. } => None,
        }
    }
}

impl DeviceKeyPackage {
    /// The signed view of this package.
    pub fn header(&self) -> DeviceKeyHeader<'_> {
        DeviceKeyHeader {
            did: &self.did,
            device_id: &self.device_id,
            ecdh_public: &self.ecdh_public,
            mlkem_public: &self.mlkem_public,
            signing_public: &self.signing_public,
            not_before: self.not_before,
            not_after: self.not_after,
            created_at: self.created_at,
        }
    }

    /// This package's line in its identity record's device list.
    pub fn list_entry(&self) -> DeviceListEntry<'_> {
        DeviceListEntry {
            key_id: &self.key_id,
            revoked_at: self.revoked_at,
        }
    }

    /// Whether the revocation has taken effect by `now_ms`.
    ///
    /// ⓘ A `revoked_at` in the future is a stated intention and not yet a fact, so it reads as live.
    pub fn is_revoked_at(&self, now_ms: u64) -> bool {
        matches!(self.revoked_at, Some(at) if at <= now_ms)
    }

    /// Whether a wrap may be addressed to this key at `now_ms`: inside its window and not revoked.
    ///
    /// ⚡ A superseded key is still live. Its device has a newer key but has not thrown this one away,
    /// and a minter working from a snapshot that predates the rotation must still be able to reach it
    /// — that is the whole of "offline delivery with no handshake". Under D43 this is also the set a
    /// minter is *obliged* to cover: every live key id, never one per member.
    pub fn is_live_at(&self, now_ms: u64) -> bool {
        now_ms >= self.not_before && now_ms < self.not_after && !self.is_revoked_at(now_ms)
    }

    /// Whether the device may destroy the private half at `now_ms`.
    ///
    /// Revocation erases immediately — that is what makes it worth doing. Otherwise the private half
    /// outlives the window by [`DEVICE_KEY_ERASURE_GRACE_MS`], so a wrap addressed just before expiry
    /// still opens.
    pub fn is_erasable_at(&self, now_ms: u64) -> bool {
        if self.is_revoked_at(now_ms) {
            return true;
        }
        now_ms >= self.not_after.saturating_add(DEVICE_KEY_ERASURE_GRACE_MS)
    }

    /// Whether the device should mint its successor by `now_ms`. A hint for the owning device only.
    pub fn needs_rotation_at(&self, now_ms: u64) -> bool {
        now_ms >= self.not_before.saturating_add(DEVICE_KEY_ROTATE_AFTER_MS)
    }
}

/// Where one device key stands at a named instant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeviceKeyState {
    /// Published, but its window has not opened yet.
    Pending,
    /// Live, and the newest key its device has.
    Active,
    /// Live, but its device has published a newer one. Still a required wrap recipient.
    Superseded,
    /// Past `not_after`. The private half survives until [`DeviceKeyPackage::is_erasable_at`].
    Expired,
    /// Revoked by its owner. Never a recipient, and erased at once.
    Revoked,
}

/// Why a device key package, or a set of them, is not admissible.
///
/// Every variant names the key it is about, because a refusal a client cannot attribute to one device
/// is a refusal it can only show as "something is wrong with your account".
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum DeviceRefusal {
    /// The signature does not verify under the identity's signing key.
    NotSignedByTheIdentity(String),
    /// The claimed key id is not the derivation of the package's own contents.
    KeyIdIsNotItsContents {
        /// The id the package claims.
        claimed: String,
        /// The id its contents actually derive to.
        derived: String,
    },
    /// The package names a different DID than the identity record carrying it.
    WrongSubject(String),
    /// The window ends no later than it begins.
    ImpossibleWindow(String),
    /// The window is longer than [`DEVICE_KEY_LIFETIME_MS`].
    LifetimeTooLong {
        /// The offending key id.
        key_id: String,
        /// The lifetime it claims, in milliseconds.
        claimed_ms: u64,
    },
    /// The window opens before the package was minted, which would backdate the exposure it carries.
    BackdatedWindow(String),
    /// A public key is not one anybody could wrap to — wrong length, or not a usable key.
    MalformedPublicKey(String),
    /// The list is longer than [`MAX_DEVICE_KEYS`], which would make minting cost what its author
    /// chose. ⚠ Names no key id, because the fault is the set and not a member of it.
    TooManyDeviceKeys {
        /// How many packages the list carries.
        count: usize,
    },
    /// The same key id appears twice in one set.
    DuplicateKeyId(String),
    /// The package claims to have been revoked before it existed.
    RevokedBeforeIssued(String),
    /// One of the package's instants is past the last one this protocol carries.
    ///
    /// ⛔⛔ **The same rule as an admission window and an epoch's own date**, on the third structure
    /// that dates itself — see [`crate::instant`]. ⚠ It runs **before** the window rules below it: with
    /// `createdAt: u64::MAX` the derived `notAfter` saturates to `u64::MAX` too, so
    /// [`DeviceRefusal::ImpossibleWindow`] answers *this ends no later than it begins* — true, and an
    /// account of the arithmetic rather than of the fault.
    InstantUnrepresentable(String),
}

impl DeviceRefusal {
    /// The same objection with no key id in it — the sentence a binding hands a host. See
    /// [`crate::transition::Refusal::reason`] for why it lives beside the variant and not in the
    /// binding that maps it.
    pub fn reason(&self) -> &'static str {
        match self {
            DeviceRefusal::NotSignedByTheIdentity(_) => {
                "a device key is not signed by this identity"
            }
            DeviceRefusal::KeyIdIsNotItsContents { .. } => "a device key does not match its own id",
            DeviceRefusal::WrongSubject(_) => "a device key belongs to a different account",
            DeviceRefusal::ImpossibleWindow(_) => "a device key expires no later than it begins",
            DeviceRefusal::LifetimeTooLong { .. } => {
                "a device key claims a longer life than the protocol allows"
            }
            DeviceRefusal::BackdatedWindow(_) => "a device key is valid from before it was made",
            DeviceRefusal::MalformedPublicKey(_) => {
                "a device key carries a public key nobody can wrap to"
            }
            DeviceRefusal::TooManyDeviceKeys { .. } => {
                "this identity lists more device keys than the protocol allows"
            }
            DeviceRefusal::DuplicateKeyId(_) => "a device key is listed twice",
            DeviceRefusal::RevokedBeforeIssued(_) => "a device key was revoked before it was made",
            DeviceRefusal::InstantUnrepresentable(_) => {
                "a device key is dated past the last instant this protocol carries"
            }
        }
    }
}

impl core::fmt::Display for DeviceRefusal {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            DeviceRefusal::NotSignedByTheIdentity(id) => {
                write!(f, "device key {id} is not signed by this identity")
            }
            DeviceRefusal::KeyIdIsNotItsContents { claimed, derived } => {
                write!(f, "device key {claimed} names itself {derived}")
            }
            DeviceRefusal::WrongSubject(id) => {
                write!(f, "device key {id} belongs to a different account")
            }
            DeviceRefusal::ImpossibleWindow(id) => {
                write!(f, "device key {id} expires no later than it begins")
            }
            DeviceRefusal::LifetimeTooLong { key_id, claimed_ms } => write!(
                f,
                "device key {key_id} claims {} days, and the protocol allows {}",
                claimed_ms / DAY_MS,
                DEVICE_KEY_LIFETIME_MS / DAY_MS
            ),
            DeviceRefusal::BackdatedWindow(id) => {
                write!(f, "device key {id} is valid from before it was made")
            }
            DeviceRefusal::MalformedPublicKey(id) => {
                write!(f, "device key {id} carries a public key nobody can wrap to")
            }
            DeviceRefusal::TooManyDeviceKeys { count } => write!(
                f,
                "this identity lists {count} device keys, and the protocol allows {MAX_DEVICE_KEYS}"
            ),
            DeviceRefusal::DuplicateKeyId(id) => write!(f, "device key {id} is listed twice"),
            DeviceRefusal::RevokedBeforeIssued(id) => {
                write!(f, "device key {id} was revoked before it was made")
            }
            DeviceRefusal::InstantUnrepresentable(id) => write!(
                f,
                "device key {id} is dated past the last instant this protocol carries"
            ),
        }
    }
}

/// Whether every package in an identity record's device list is admissible.
///
/// ⚠ **This is not a freshness check and there is no such thing.** It answers only whether the list a
/// reader is holding is internally sound and genuinely this identity's. Whether a newer list exists
/// somewhere is unanswerable from any artefact, which is why D43 anchors an epoch to the *content
/// address* of the list its minter read rather than to the list itself.
pub fn verify_device_set(
    packages: &[DeviceKeyPackage],
    did: &str,
    identity_signing_public: &[u8; 32],
) -> Result<(), DeviceRefusal> {
    if packages.len() > MAX_DEVICE_KEYS {
        return Err(DeviceRefusal::TooManyDeviceKeys {
            count: packages.len(),
        });
    }

    let mut seen: BTreeSet<&str> = BTreeSet::new();

    for pkg in packages {
        let id = pkg.key_id.clone();

        if pkg.did != did {
            return Err(DeviceRefusal::WrongSubject(id));
        }
        // ⚡⚡ **Parsed, not measured.** The length check that used to stand alone here answered a
        // different question from the one that matters: an off-curve point or a malformed
        // encapsulation key is exactly the right length and fails only when somebody tries to *use*
        // it. Under D43 the somebody is a minter with no choice — every live key must be wrapped to —
        // so an unusable key published by one member is a channel that cannot mint. ⚠ The cost of
        // refusing lands on its author, who signed it, and lands nowhere else.
        if EcdhKeyPair::validate_public(&pkg.ecdh_public).is_err()
            || mlkem::validate_public(&pkg.mlkem_public).is_err()
            || sign::validate_public(&pkg.signing_public).is_err()
        {
            return Err(DeviceRefusal::MalformedPublicKey(id));
        }
        // ⛔⛔ **Every instant this package names, before any arithmetic is done on them.** All four
        // cross to a client as numbers, and above 2⁵³ they come back as different numbers — at which
        // point `pending`, `live` and `expired` are verdicts about a window nobody wrote. ⓘ First,
        // because the rules below would otherwise answer the sentinel with a true statement about its
        // saturated arithmetic instead of with what is wrong with it.
        if [
            pkg.created_at,
            pkg.not_before,
            pkg.not_after,
            pkg.revoked_at.unwrap_or_default(),
        ]
        .iter()
        .any(|ms| !representable(*ms))
        {
            return Err(DeviceRefusal::InstantUnrepresentable(id));
        }
        if pkg.not_after <= pkg.not_before {
            return Err(DeviceRefusal::ImpossibleWindow(id));
        }
        if pkg.not_before < pkg.created_at {
            return Err(DeviceRefusal::BackdatedWindow(id));
        }
        // With the check above, this bounds the window against the mint time too: a key can never be
        // live more than DEVICE_KEY_LIFETIME_MS after it was made. Both halves are needed — either one
        // alone leaves a way to stretch the dial.
        let lifetime = pkg.not_after - pkg.not_before;
        if lifetime > DEVICE_KEY_LIFETIME_MS {
            return Err(DeviceRefusal::LifetimeTooLong {
                key_id: id,
                claimed_ms: lifetime,
            });
        }
        if matches!(pkg.revoked_at, Some(at) if at < pkg.created_at) {
            return Err(DeviceRefusal::RevokedBeforeIssued(id));
        }

        let header = pkg.header();
        let derived = device_key_id(&header);
        if derived != pkg.key_id {
            return Err(DeviceRefusal::KeyIdIsNotItsContents {
                claimed: id,
                derived,
            });
        }
        // ⛔ This function is about the set the **identity record** publishes, and every member of
        // that set is identity-signed. A renewed key never appears here: it is not in the record, it
        // is resolved beside it — see [`crate::renewal::resolve`].
        let Some(signature) = pkg.attested_by.identity_signature() else {
            return Err(DeviceRefusal::NotSignedByTheIdentity(id));
        };
        if verify_device_key(identity_signing_public, &header, signature).is_err() {
            return Err(DeviceRefusal::NotSignedByTheIdentity(id));
        }
        if !seen.insert(pkg.key_id.as_str()) {
            return Err(DeviceRefusal::DuplicateKeyId(id));
        }
    }
    Ok(())
}

/// Where `key_id` stands at `now_ms`, or `None` if the set does not contain it.
///
/// [`DeviceKeyState::Superseded`] is the one state a package cannot report about itself: it means
/// *this device has published a newer live key*, which is a fact about the set.
pub fn state_at(
    packages: &[DeviceKeyPackage],
    key_id: &str,
    now_ms: u64,
) -> Option<DeviceKeyState> {
    let pkg = packages.iter().find(|p| p.key_id == key_id)?;
    if pkg.is_revoked_at(now_ms) {
        return Some(DeviceKeyState::Revoked);
    }
    if now_ms < pkg.not_before {
        return Some(DeviceKeyState::Pending);
    }
    if now_ms >= pkg.not_after {
        return Some(DeviceKeyState::Expired);
    }
    let superseded = packages.iter().any(|other| {
        other.device_id == pkg.device_id
            && other.key_id != pkg.key_id
            && other.created_at > pkg.created_at
            && other.is_live_at(now_ms)
    });
    Some(if superseded {
        DeviceKeyState::Superseded
    } else {
        DeviceKeyState::Active
    })
}

/// Every key id a wrap may — and under D43 must — be addressed to at `now_ms`, sorted.
///
/// Sorted so that two clients holding the same list produce the same recipient order, which is what
/// keeps a wrapped-keys digest reproducible.
pub fn live_key_ids_at(packages: &[DeviceKeyPackage], now_ms: u64) -> Vec<String> {
    let mut ids: Vec<String> = packages
        .iter()
        .filter(|p| p.is_live_at(now_ms))
        .map(|p| p.key_id.clone())
        .collect();
    ids.sort();
    ids
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::instant::MAX_INSTANT;

    const T0: u64 = 1_721_800_000_000;

    fn identity() -> Ed25519KeyPair {
        Ed25519KeyPair::from_seed(&[7u8; 32])
    }

    fn package(device_id: &str, created_at: u64) -> DeviceKeyPackage {
        DeviceKeyPair::generate().unwrap().0.package(
            &identity(),
            "did:plc:aaa",
            device_id,
            created_at,
        )
    }

    fn one(pkg: &DeviceKeyPackage) -> &[DeviceKeyPackage] {
        std::slice::from_ref(pkg)
    }

    #[test]
    fn a_seed_reproduces_the_same_device_key_and_a_different_seed_does_not() {
        // The host stores one value and gets the same two key pairs back — which is the whole reason
        // the seed leaves the engine at all.
        let seed = [3u8; DEVICE_SEED_LEN];
        let a = DeviceKeyPair::from_seed(&seed).unwrap();
        let b = DeviceKeyPair::from_seed(&seed).unwrap();
        assert_eq!(a.ecdh_public(), b.ecdh_public());
        assert_eq!(a.mlkem_public(), b.mlkem_public());

        let other = DeviceKeyPair::from_seed(&[4u8; DEVICE_SEED_LEN]).unwrap();
        assert_ne!(a.ecdh_public(), other.ecdh_public());
        assert_ne!(a.mlkem_public(), other.mlkem_public());
    }

    #[test]
    fn a_packages_verify_key_is_bound_to_its_own_key_id() {
        // ⚡⚡ **The whole of Q24's plumbing in one assertion.** A message names a key id and is judged
        // under the verify key the package with that id carries — so if the id did not hash the key,
        // anything that could serve a member's identity record could swap their signing key while every
        // id, digest and signature still matched, and then write in their name for ever.
        let pkg = package("phone", T0);
        assert!(verify_device_set(one(&pkg), "did:plc:aaa", &identity().public_bytes()).is_ok());

        let mut swapped = pkg.clone();
        swapped.signing_public = DeviceKeyPair::generate().unwrap().0.signing_public();
        assert_ne!(swapped.signing_public, pkg.signing_public);
        match verify_device_set(one(&swapped), "did:plc:aaa", &identity().public_bytes()) {
            Err(DeviceRefusal::KeyIdIsNotItsContents { claimed, .. }) => {
                assert_eq!(claimed, pkg.key_id)
            }
            other => panic!("expected KeyIdIsNotItsContents, got {other:?}"),
        }
    }

    #[test]
    fn a_devices_signing_key_comes_back_with_its_seed_and_signs_under_the_published_one() {
        // The seed is the only thing a host keeps, so the key that speaks has to be reproducible from
        // it — and the published half has to be the one that verifies what the private half wrote.
        let seed = [11u8; DEVICE_SEED_LEN];
        let device = DeviceKeyPair::from_seed(&seed).unwrap();
        let restored = DeviceKeyPair::from_seed(&seed).unwrap();
        assert_eq!(device.signing_public(), restored.signing_public());

        let signature = device.sign(b"a transcript");
        assert!(sign::verify(&device.signing_public(), b"a transcript", &signature).is_ok());
        assert!(sign::verify(&device.signing_public(), b"another one", &signature).is_err());

        // ⚡ And it is a third key rather than a second name for one of the other two: the halves that
        // receive cannot be the half that speaks, or a signature would be a decryption capability.
        let other = DeviceKeyPair::from_seed(&[12u8; DEVICE_SEED_LEN]).unwrap();
        assert_ne!(device.signing_public(), other.signing_public());
        assert_ne!(
            device.signing_public().to_vec(),
            device.mlkem_public()[..32]
        );
    }

    #[test]
    fn a_device_key_is_not_reachable_from_the_identity() {
        // ⚡ The property the whole module exists for, asserted rather than asserted about: two
        // devices of one identity share no key material, and neither is a function of the identity.
        let identity_ecdh = crate::identity::Identity::from_seed(&[9u8; 32])
            .unwrap()
            .ecdh_public_raw();
        let (device, _) = DeviceKeyPair::generate().unwrap();
        assert_ne!(device.ecdh_public(), identity_ecdh);
    }

    #[test]
    fn a_minted_package_verifies_and_names_itself() {
        let pkg = package("phone", T0);
        assert!(verify_device_set(one(&pkg), "did:plc:aaa", &identity().public_bytes()).is_ok());
        assert_eq!(pkg.not_after, T0 + DEVICE_KEY_LIFETIME_MS);
        assert_eq!(pkg.key_id, device_key_id(&pkg.header()));
    }

    #[test]
    fn two_devices_of_one_account_get_distinct_key_ids() {
        let a = package("phone", T0);
        let b = package("laptop", T0);
        assert_ne!(a.key_id, b.key_id);
        assert!(verify_device_set(&[a, b], "did:plc:aaa", &identity().public_bytes()).is_ok());
    }

    #[test]
    fn a_package_signed_by_another_identity_is_refused() {
        let pkg = package("phone", T0);
        let stranger = Ed25519KeyPair::from_seed(&[9u8; 32]);
        assert_eq!(
            verify_device_set(one(&pkg), "did:plc:aaa", &stranger.public_bytes()),
            Err(DeviceRefusal::NotSignedByTheIdentity(pkg.key_id))
        );
    }

    #[test]
    fn a_device_key_names_only_instants_this_protocol_can_carry() {
        // ⛔⛔ **The same rule as an admission window, on the other structure that dates itself.** A
        // package carries four instants, crosses to a client as four numbers, and above 2⁵³ comes back
        // as different ones — at which point `pending`, `live` and `expired` are verdicts about a
        // window nobody wrote.
        //
        // ⚡⚡ **The last instant a device key can be *minted* at is the bound minus its own lifetime**,
        // and that is the substance of this rather than an off-by-one: `notAfter` is derived here rather
        // than accepted, so a `createdAt` well inside the bound still pushes the end of the window past
        // it.
        let public = identity().public_bytes();
        let last = MAX_INSTANT - DEVICE_KEY_LIFETIME_MS;
        let ok = package("phone", last);
        assert_eq!(ok.not_after, MAX_INSTANT);
        assert!(verify_device_set(one(&ok), "did:plc:aaa", &public).is_ok());

        let over = package("phone", last + 1);
        assert_eq!(
            verify_device_set(one(&over), "did:plc:aaa", &public),
            Err(DeviceRefusal::InstantUnrepresentable(over.key_id.clone()))
        );

        // ⚠⚠ **And the sentinel is refused for what is actually wrong with it.** `u64::MAX` saturates
        // the derived `notAfter` to `u64::MAX` too, so the old rules answered *this window ends no later
        // than it begins* — true, and an account of the arithmetic rather than of the fault. ⇒ this
        // check runs before them.
        let sentinel = package("phone", u64::MAX);
        assert_eq!(
            verify_device_set(one(&sentinel), "did:plc:aaa", &public),
            Err(DeviceRefusal::InstantUnrepresentable(
                sentinel.key_id.clone()
            ))
        );

        // ⚡ And revocation, which is **not** in the signed transcript — so unlike the three above it is
        // written by whoever serves the record, and is the one of the four an attacker can choose
        // freely on a package they did not mint.
        let mut revoked = package("phone", T0);
        revoked.revoked_at = Some(u64::MAX);
        assert_eq!(
            verify_device_set(one(&revoked), "did:plc:aaa", &public),
            Err(DeviceRefusal::InstantUnrepresentable(
                revoked.key_id.clone()
            ))
        );
    }

    #[test]
    fn a_rewritten_window_no_longer_matches_its_own_key_id() {
        // The positive control is `a_minted_package_verifies_and_names_itself`: the same package,
        // untouched, passes. Stretching the window is caught before the signature is even consulted,
        // because the id is a function of the bytes being stretched.
        let mut pkg = package("phone", T0);
        pkg.not_after = T0 + DEVICE_KEY_LIFETIME_MS;
        let honest = pkg.key_id.clone();
        pkg.not_after += DAY_MS;
        match verify_device_set(&[pkg], "did:plc:aaa", &identity().public_bytes()) {
            Err(DeviceRefusal::LifetimeTooLong { key_id, claimed_ms }) => {
                assert_eq!(key_id, honest);
                assert_eq!(claimed_ms, DEVICE_KEY_LIFETIME_MS + DAY_MS);
            }
            other => panic!("expected LifetimeTooLong, got {other:?}"),
        }
    }

    #[test]
    fn a_relabelled_package_is_refused_even_with_a_legal_window() {
        let mut pkg = package("phone", T0);
        pkg.device_id = "someone-elses-device".into();
        match verify_device_set(&[pkg], "did:plc:aaa", &identity().public_bytes()) {
            Err(DeviceRefusal::KeyIdIsNotItsContents { .. }) => {}
            other => panic!("expected KeyIdIsNotItsContents, got {other:?}"),
        }
    }

    #[test]
    fn a_package_from_another_account_is_refused() {
        let pkg = package("phone", T0);
        assert_eq!(
            verify_device_set(one(&pkg), "did:plc:bbb", &identity().public_bytes()),
            Err(DeviceRefusal::WrongSubject(pkg.key_id))
        );
    }

    #[test]
    fn a_public_key_of_the_right_length_that_is_not_a_key_is_refused() {
        // ⚡ The positive control is what makes this test say anything: the *same* package with its
        // real point passes, so what is caught is unusability and not length. An off-curve point
        // costs its author nothing at publication and costs the next minter the whole epoch, because
        // under D43 wrapping to every live key is an obligation rather than an attempt.
        let pkg = package("phone", T0);
        assert!(verify_device_set(one(&pkg), "did:plc:aaa", &identity().public_bytes()).is_ok());

        let mut off_curve = pkg.clone();
        off_curve.ecdh_public[40] ^= 0xff;
        assert_eq!(off_curve.ecdh_public.len(), ECDH_PUBLIC_LEN);
        match verify_device_set(one(&off_curve), "did:plc:aaa", &identity().public_bytes()) {
            Err(DeviceRefusal::MalformedPublicKey(_)) => {}
            other => panic!("expected MalformedPublicKey for the point, got {other:?}"),
        }

        let mut bad_kem = pkg;
        // FIPS 203's modulus check: an encapsulation key is `ByteEncode12(t̂) || ρ`, and every 12-bit
        // coefficient must be below q = 3329. ⚠ The last 32 bytes are ρ and accept anything, so the
        // corruption has to land in the coefficients — `0xff 0xff` decodes to 4095.
        bad_kem.mlkem_public[0] = 0xff;
        bad_kem.mlkem_public[1] = 0xff;
        match verify_device_set(one(&bad_kem), "did:plc:aaa", &identity().public_bytes()) {
            Err(DeviceRefusal::MalformedPublicKey(_)) => {}
            other => panic!("expected MalformedPublicKey for the KEM key, got {other:?}"),
        }
    }

    #[test]
    fn a_list_longer_than_the_ceiling_is_refused_as_a_set() {
        // ⚠⚠ The cost of a long list is paid by whoever has to wrap to it, not by its author, so the
        // ceiling is checked before anything about the individual packages. At the ceiling exactly,
        // the same list passes.
        let mut list: Vec<DeviceKeyPackage> = (0..MAX_DEVICE_KEYS)
            .map(|i| package(&format!("device-{i}"), T0 + i as u64))
            .collect();
        assert!(verify_device_set(&list, "did:plc:aaa", &identity().public_bytes()).is_ok());

        list.push(package("one-too-many", T0));
        assert_eq!(
            verify_device_set(&list, "did:plc:aaa", &identity().public_bytes()),
            Err(DeviceRefusal::TooManyDeviceKeys {
                count: MAX_DEVICE_KEYS + 1
            })
        );
    }

    #[test]
    fn the_same_package_twice_is_refused() {
        let pkg = package("phone", T0);
        assert_eq!(
            verify_device_set(
                &[pkg.clone(), pkg.clone()],
                "did:plc:aaa",
                &identity().public_bytes()
            ),
            Err(DeviceRefusal::DuplicateKeyId(pkg.key_id))
        );
    }

    #[test]
    fn a_backdated_window_is_refused() {
        let mut pkg = package("phone", T0);
        pkg.not_before = T0 - DAY_MS;
        pkg.not_after = pkg.not_before + DEVICE_KEY_LIFETIME_MS;
        match verify_device_set(&[pkg], "did:plc:aaa", &identity().public_bytes()) {
            Err(DeviceRefusal::BackdatedWindow(_)) => {}
            other => panic!("expected BackdatedWindow, got {other:?}"),
        }
    }

    #[test]
    fn a_revoked_key_never_receives_a_wrap() {
        let mut pkg = package("phone", T0);
        pkg.revoked_at = Some(T0 + DAY_MS);
        // The positive control and the refusal in one line each: live the day before, gone the day of.
        assert_eq!(live_key_ids_at(&[pkg.clone()], T0 + DAY_MS - 1).len(), 1);
        assert!(live_key_ids_at(&[pkg.clone()], T0 + DAY_MS).is_empty());
        assert_eq!(
            state_at(&[pkg.clone()], &pkg.key_id, T0 + DAY_MS),
            Some(DeviceKeyState::Revoked)
        );
    }

    #[test]
    fn a_revoked_key_is_erased_at_once_and_an_expired_one_after_the_grace() {
        let mut revoked = package("phone", T0);
        revoked.revoked_at = Some(T0 + DAY_MS);
        assert!(!revoked.is_erasable_at(T0 + DAY_MS - 1));
        assert!(revoked.is_erasable_at(T0 + DAY_MS));

        // The erasure point is exactly not_after + grace, and the instant before it is not.
        let ordinary = package("laptop", T0);
        let erase = ordinary.not_after + DEVICE_KEY_ERASURE_GRACE_MS;
        assert!(!ordinary.is_erasable_at(erase - 1));
        assert!(ordinary.is_erasable_at(erase));
        assert_eq!(erase, T0 + 37 * DAY_MS);
    }

    #[test]
    fn a_stale_minters_wrap_still_opens_because_a_superseded_key_stays_live() {
        // The device rotates on day 21. A minter reading a snapshot from before that addresses the old
        // key; the device has not thrown it away, so the wrap opens — and under D43 that old key is
        // still one the minter was *obliged* to cover.
        let old = package("phone", T0);
        let new = package("phone", T0 + DEVICE_KEY_ROTATE_AFTER_MS);
        let set = [old.clone(), new.clone()];
        let day_25 = T0 + 25 * DAY_MS;

        assert_eq!(
            state_at(&set, &old.key_id, day_25),
            Some(DeviceKeyState::Superseded)
        );
        assert_eq!(
            state_at(&set, &new.key_id, day_25),
            Some(DeviceKeyState::Active)
        );
        assert_eq!(live_key_ids_at(&set, day_25).len(), 2);
        assert!(!old.is_erasable_at(day_25));

        // Day 31: the old window has closed, so it stops being a recipient — but the private half is
        // still held, which is what covers a wrap made on day 29 and read on day 31.
        let day_31 = T0 + 31 * DAY_MS;
        assert_eq!(
            state_at(&set, &old.key_id, day_31),
            Some(DeviceKeyState::Expired)
        );
        assert_eq!(live_key_ids_at(&set, day_31), vec![new.key_id.clone()]);
        assert!(!old.is_erasable_at(day_31));
    }

    #[test]
    fn a_pending_key_is_not_yet_a_recipient() {
        let pkg = package("phone", T0);
        assert_eq!(
            state_at(one(&pkg), &pkg.key_id, T0 - 1),
            Some(DeviceKeyState::Pending)
        );
        assert!(live_key_ids_at(&[pkg], T0 - 1).is_empty());
    }

    #[test]
    fn rotation_is_a_hint_and_never_a_refusal() {
        let pkg = package("phone", T0);
        assert!(!pkg.needs_rotation_at(T0 + DEVICE_KEY_ROTATE_AFTER_MS - 1));
        assert!(pkg.needs_rotation_at(T0 + DEVICE_KEY_ROTATE_AFTER_MS));
        // Overdue and still perfectly valid: nothing here refuses an old key, only an expired one.
        assert!(pkg.is_live_at(T0 + 29 * DAY_MS));
        assert!(verify_device_set(&[pkg], "did:plc:aaa", &identity().public_bytes()).is_ok());
    }

    #[test]
    fn a_key_id_the_set_does_not_contain_has_no_state() {
        let pkg = package("phone", T0);
        assert_eq!(state_at(&[pkg], "not-a-key-id", T0), None);
    }

    #[test]
    fn live_ids_are_sorted_so_two_clients_agree() {
        let a = package("phone", T0);
        let b = package("laptop", T0);
        let one = live_key_ids_at(&[a.clone(), b.clone()], T0 + DAY_MS);
        let other = live_key_ids_at(&[b, a], T0 + DAY_MS);
        assert_eq!(one, other);
    }
}
